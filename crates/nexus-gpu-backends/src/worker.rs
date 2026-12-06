// =============================================================================
// File: crates/nexus-gpu-backends/src/worker.rs
// Purpose: Run every CubeCL GPU call on one dedicated thread and wait for it with a deadline, so a hung or slow GPU
//          never freezes the caller (GPU safety rule GS-4) and a backend panic becomes an error (GS-7).
// Inputs: an init closure (opens the device on the worker thread) and jobs (closures over the worker's state).
// Outputs: job results or `GpuError::Timeout` / `GpuError::Backend`.
// Security: deadlines on every wait (CWE-835, CWE-400); `catch_unwind` around driver code (CWE-755); a timed-out
//           worker is abandoned and never reused (fail closed, no retry loop on the GPU); `gpu_safety::lock()` is
//           held for the device's whole life so only one NEXUS GPU job runs at a time (GS-5, CWE-662).
// Dependencies: std only.
// =============================================================================

use crate::GpuError;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::mpsc::{self, RecvTimeoutError, Sender};
use std::time::Duration;

/// Message a job sends back: `Step` after each finished GPU submission (resets the deadline), then `Done`.
pub enum Msg {
    Step,
    Done(Result<(Vec<f32>, Vec<Duration>), GpuError>),
}

type Job<S> =
    Box<dyn FnOnce(&mut S, &Sender<Msg>) -> Result<(Vec<f32>, Vec<Duration>), GpuError> + Send>;

/// A GPU device owned by one worker thread.
pub struct Worker<S: 'static> {
    tx: Option<Sender<(Job<S>, Sender<Msg>)>>,
}

impl<S: 'static> Worker<S> {
    /// Start the worker and open the device on it with `init`, waiting at most `timeout`.
    pub fn start<F>(name: &str, timeout: Duration, init: F) -> Result<Self, GpuError>
    where
        F: FnOnce() -> Result<S, GpuError> + Send + 'static,
    {
        let (job_tx, job_rx) = mpsc::channel::<(Job<S>, Sender<Msg>)>();
        let (ready_tx, ready_rx) = mpsc::channel::<Result<(), GpuError>>();
        std::thread::Builder::new()
            .name(format!("nexus-gpu-{name}"))
            .spawn(move || {
                // SECURITY (GS-5): one NEXUS GPU job at a time, from device creation to the last readback.
                let _gpu = nexus_ternary_kernels::gpu_safety::lock();
                // SECURITY (GS-7, CWE-755): drivers and runtimes may panic (missing library, lost device).
                let state = match catch_unwind(AssertUnwindSafe(init)) {
                    Ok(Ok(s)) => s,
                    Ok(Err(e)) => {
                        let _ = ready_tx.send(Err(e));
                        return;
                    }
                    Err(p) => {
                        let _ = ready_tx.send(Err(GpuError::Backend(panic_text(&p))));
                        return;
                    }
                };
                let mut state = state;
                if ready_tx.send(Ok(())).is_err() {
                    return; // the caller gave up waiting: drop the device now
                }
                while let Ok((job, reply)) = job_rx.recv() {
                    let r = catch_unwind(AssertUnwindSafe(|| job(&mut state, &reply)))
                        .unwrap_or_else(|p| Err(GpuError::Backend(panic_text(&p))));
                    if reply.send(Msg::Done(r)).is_err() {
                        return; // caller timed out and left: release the device
                    }
                }
            })
            .map_err(|e| {
                GpuError::Backend(format!("could not start the GPU worker thread: {e}"))
            })?;
        match ready_rx.recv_timeout(timeout) {
            Ok(Ok(())) => Ok(Self { tx: Some(job_tx) }),
            Ok(Err(e)) => Err(e),
            Err(RecvTimeoutError::Timeout) => Err(GpuError::Timeout(format!(
                "opening the GPU took longer than {} s; NEXUS stopped waiting",
                timeout.as_secs()
            ))),
            Err(RecvTimeoutError::Disconnected) => {
                Err(GpuError::Backend("GPU worker stopped".into()))
            }
        }
    }

    /// Run `job`. The first message may take `first_timeout` (kernel compilation on the CPU happens there); every
    /// later wait is `SUBMISSION_TIMEOUT`. On a timeout the worker is abandoned: this `Worker` refuses all later jobs.
    pub fn run<J>(
        &mut self,
        first_timeout: Duration,
        job: J,
    ) -> Result<(Vec<f32>, Vec<Duration>), GpuError>
    where
        J: FnOnce(&mut S, &Sender<Msg>) -> Result<(Vec<f32>, Vec<Duration>), GpuError>
            + Send
            + 'static,
    {
        let tx = self.tx.as_ref().ok_or_else(|| {
            GpuError::Backend("this GPU device timed out earlier and is no longer used".into())
        })?;
        let (reply_tx, reply_rx) = mpsc::channel();
        tx.send((Box::new(job), reply_tx))
            .map_err(|_| GpuError::Backend("GPU worker stopped".into()))?;
        let mut wait = first_timeout;
        loop {
            match reply_rx.recv_timeout(wait) {
                Ok(Msg::Step) => wait = crate::SUBMISSION_TIMEOUT,
                Ok(Msg::Done(r)) => return r,
                Err(RecvTimeoutError::Timeout) => {
                    // SECURITY (GS-4, GS-7): stop waiting, never reuse this device, no automatic retry.
                    self.tx = None;
                    return Err(GpuError::Timeout(format!(
                        "a GPU submission did not finish within {} ms; NEXUS stopped waiting and abandoned the device",
                        wait.as_millis()
                    )));
                }
                Err(RecvTimeoutError::Disconnected) => {
                    self.tx = None;
                    return Err(GpuError::Backend("GPU worker stopped".into()));
                }
            }
        }
    }
}

fn panic_text(p: &Box<dyn std::any::Any + Send>) -> String {
    // SECURITY (CWE-209): only the panic message, no backtrace; truncated so driver output cannot flood logs.
    let s = p
        .downcast_ref::<String>()
        .cloned()
        .or_else(|| p.downcast_ref::<&str>().map(|s| s.to_string()))
        .unwrap_or_else(|| "GPU backend panicked".into());
    s.chars().take(300).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn init_error_and_panic_become_errors() {
        assert!(
            Worker::<()>::start("t1", Duration::from_secs(5), || Err(GpuError::NoDevice(
                "none".into()
            )))
            .is_err()
        );
        let e = Worker::<()>::start("t2", Duration::from_secs(5), || panic!("driver missing"))
            .err()
            .unwrap();
        assert!(matches!(e, GpuError::Backend(ref m) if m.contains("driver missing")));
    }

    #[test]
    fn slow_job_times_out_and_worker_is_abandoned() {
        let mut w = Worker::<u32>::start("t3", Duration::from_secs(5), || Ok(1)).unwrap();
        let ok = w
            .run(Duration::from_secs(5), |s, _| Ok((vec![*s as f32], vec![])))
            .unwrap();
        assert_eq!(ok.0, vec![1.0]);
        let e = w
            .run(Duration::from_millis(50), |_, _| {
                std::thread::sleep(Duration::from_millis(400));
                Ok((vec![], vec![]))
            })
            .unwrap_err();
        assert!(matches!(e, GpuError::Timeout(_)));
        assert!(w
            .run(Duration::from_secs(5), |_, _| Ok((vec![], vec![])))
            .is_err());
    }
}
