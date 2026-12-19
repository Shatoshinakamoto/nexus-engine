//! File: crates/nexus-runtime/src/desktop_tasks.rs
//!
//! Purpose: a small in-process registry of long-running desktop tasks (owner request 2026-12-01, thread "Bring
//! command-line-only tools into the desktop app"). Work that was command-line only and does not fit the production
//! job pipeline (one signed output file per job) runs here: big-model slice runs and slice fuses (many shards or no
//! output file), GPU checks and single-tensor GPU benchmarks, `.nxu` signing, and streamed music and speech, whose
//! audio chunks the desktop reads while they are still being generated.
//!
//! Inputs: work closures started by the routes in `server/desktop_task_routes.rs` (already validated there).
//! Outputs: task views (`state`, progress, result, error, audio chunks from an index) as JSON.
//!
//! Trust boundaries: the registry holds no paths and no prompt text, only results the work produced; every route
//! that reaches it is a management route (token + local origin, CWE-306).
//!
//! Security controls:
//!  - CWE-400 / CWE-770: at most one running task per kind and [`MAX_RUNNING`] overall; [`MAX_KEPT`] finished tasks
//!    are kept (oldest dropped); streamed chunks are capped at [`MAX_CHUNK_BYTES`] per task and one poll returns at
//!    most [`MAX_POLL_BYTES`] (below the desktop bridge's 8 MiB reply cap).
//!  - CWE-330: task ids are 96 random bits from the OS CSPRNG (`getrandom`), so one task's id cannot be guessed from
//!    another's.
//!  - Fail closed: a panicking or cancelled task ends as `failed` / `cancelled` with a short fixed reason; errors are
//!    short texts, never internals (CWE-209).
//!
//! Dependencies: std, serde_json, getrandom (already used by the crate), tokio (spawn_blocking).

use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Instant;

use serde_json::{json, Value};

/// Most tasks running at once across every kind.
pub const MAX_RUNNING: usize = 4;
/// Finished tasks kept for reading back (oldest dropped first).
pub const MAX_KEPT: usize = 32;
/// Total size of the chunks one task may hold (base64 text counted).
pub const MAX_CHUNK_BYTES: usize = 96 * 1024 * 1024;
/// Most chunk bytes one poll returns.
pub const MAX_POLL_BYTES: usize = 4 * 1024 * 1024;

/// Life cycle of a task.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TaskState {
    Running,
    Done,
    Failed,
    Cancelled,
}

impl TaskState {
    fn as_str(self) -> &'static str {
        match self {
            TaskState::Running => "running",
            TaskState::Done => "done",
            TaskState::Failed => "failed",
            TaskState::Cancelled => "cancelled",
        }
    }
}

struct Task {
    kind: &'static str,
    state: TaskState,
    started: Instant,
    finished_ms: Option<u128>,
    /// `done` counts units of work; `total` is the expected count when known.
    done: Arc<AtomicU64>,
    total: Option<u64>,
    note: String,
    result: Option<Value>,
    error: Option<String>,
    chunks: Vec<Value>,
    chunk_bytes: usize,
    cancel: Arc<AtomicBool>,
}

#[derive(Default)]
struct Registry {
    tasks: HashMap<String, Task>,
    /// Finished task ids, oldest first.
    finished: VecDeque<String>,
}

fn registry() -> &'static Mutex<Registry> {
    static REG: OnceLock<Mutex<Registry>> = OnceLock::new();
    REG.get_or_init(|| Mutex::new(Registry::default()))
}

fn lock() -> std::sync::MutexGuard<'static, Registry> {
    // A poisoned lock still holds consistent plain data; keep serving (fail safe, never panic in a route).
    registry().lock().unwrap_or_else(|p| p.into_inner())
}

/// A fresh task id: `task_` + 24 hex characters (96 bits from the OS CSPRNG).
fn new_id() -> Result<String, String> {
    let mut b = [0u8; 12];
    // SECURITY: OS CSPRNG, never a counter or clock (CWE-330).
    getrandom::getrandom(&mut b).map_err(|_| "no random source".to_string())?;
    Ok(format!("task_{}", hex::encode(b)))
}

/// What a running task can see and do.
#[derive(Clone)]
pub struct TaskCtx {
    id: String,
    cancel: Arc<AtomicBool>,
    done: Arc<AtomicU64>,
}

impl TaskCtx {
    /// The task's id.
    pub fn id(&self) -> &str {
        &self.id
    }
    /// True once the person pressed Cancel.
    pub fn cancelled(&self) -> bool {
        self.cancel.load(Ordering::Relaxed)
    }
    /// The shared stop flag (handed to long library calls).
    pub fn stop_flag(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.cancel)
    }
    /// The shared progress counter (handed to long library calls).
    pub fn done_counter(&self) -> Arc<AtomicU64> {
        Arc::clone(&self.done)
    }
    /// Sets the expected amount of work and a short note shown with the progress.
    pub fn set_total(&self, total: Option<u64>, note: &str) {
        if let Some(t) = lock().tasks.get_mut(&self.id) {
            t.total = total;
            t.note = note.chars().take(120).collect();
        }
    }
    /// Adds one streamed chunk. Fails (and the caller stops) once the task's chunk cap is reached.
    ///
    /// Security: CWE-400, the cap bounds the memory one task can hold.
    pub fn push_chunk(&self, chunk: Value, approx_bytes: usize) -> Result<(), String> {
        let mut reg = lock();
        let Some(t) = reg.tasks.get_mut(&self.id) else {
            return Err("task-gone".into());
        };
        if t.chunk_bytes.saturating_add(approx_bytes) > MAX_CHUNK_BYTES {
            return Err("output-too-large".into());
        }
        t.chunk_bytes += approx_bytes;
        t.chunks.push(chunk);
        t.done.store(t.chunks.len() as u64, Ordering::Relaxed);
        Ok(())
    }
}

/// Registers a new running task of `kind`, refusing when one of that kind already runs or too many run.
fn register(kind: &'static str) -> Result<TaskCtx, String> {
    let id = new_id()?;
    let mut reg = lock();
    let running: Vec<&Task> = reg
        .tasks
        .values()
        .filter(|t| t.state == TaskState::Running)
        .collect();
    // SECURITY: bounded concurrency (CWE-770): one per kind, MAX_RUNNING overall.
    if running.iter().any(|t| t.kind == kind) {
        return Err(format!(
            "a {kind} task is already running; wait for it or cancel it"
        ));
    }
    if running.len() >= MAX_RUNNING {
        return Err("too many tasks are running; wait for one to finish".into());
    }
    let cancel = Arc::new(AtomicBool::new(false));
    let done = Arc::new(AtomicU64::new(0));
    reg.tasks.insert(
        id.clone(),
        Task {
            kind,
            state: TaskState::Running,
            started: Instant::now(),
            finished_ms: None,
            done: Arc::clone(&done),
            total: None,
            note: String::new(),
            result: None,
            error: None,
            chunks: Vec::new(),
            chunk_bytes: 0,
            cancel: Arc::clone(&cancel),
        },
    );
    Ok(TaskCtx { id, cancel, done })
}

/// Records the end of a task and drops the oldest finished ones beyond [`MAX_KEPT`].
fn finish(id: &str, outcome: Result<Value, String>) {
    let mut reg = lock();
    let Some(t) = reg.tasks.get_mut(id) else {
        return;
    };
    t.finished_ms = Some(t.started.elapsed().as_millis());
    let cancelled = t.cancel.load(Ordering::Relaxed);
    match outcome {
        Ok(v) if !cancelled => {
            t.state = TaskState::Done;
            t.result = Some(v);
        }
        Ok(_) => t.state = TaskState::Cancelled,
        Err(_) if cancelled => t.state = TaskState::Cancelled,
        Err(e) => {
            t.state = TaskState::Failed;
            // SECURITY: short text only (CWE-209); library errors are already short reason strings.
            t.error = Some(e.chars().take(300).collect());
        }
    }
    reg.finished.push_back(id.to_string());
    while reg.finished.len() > MAX_KEPT {
        if let Some(old) = reg.finished.pop_front() {
            reg.tasks.remove(&old);
        }
    }
}

/// Starts blocking work (file reading, decoding, generation) on the blocking pool.
///
/// Returns the task id at once; the work's `Ok` value becomes the task's result.
pub fn start_blocking<F>(kind: &'static str, work: F) -> Result<String, String>
where
    F: FnOnce(TaskCtx) -> Result<Value, String> + Send + 'static,
{
    let ctx = register(kind)?;
    let id = ctx.id.clone();
    let id_c = id.clone();
    tokio::spawn(async move {
        let res = tokio::task::spawn_blocking(move || work(ctx)).await;
        // A panic in the work ends the task as failed with a fixed text (fail closed, CWE-209).
        finish(
            &id_c,
            res.unwrap_or_else(|_| Err("the task stopped unexpectedly".into())),
        );
    });
    Ok(id)
}

/// Starts async work (for example reading a generation stream).
pub fn start_async<F, Fut>(kind: &'static str, work: F) -> Result<String, String>
where
    F: FnOnce(TaskCtx) -> Fut,
    Fut: std::future::Future<Output = Result<Value, String>> + Send + 'static,
{
    let ctx = register(kind)?;
    let id = ctx.id.clone();
    let fut = work(ctx);
    let id_c = id.clone();
    tokio::spawn(async move {
        let res = tokio::spawn(fut).await;
        finish(
            &id_c,
            res.unwrap_or_else(|_| Err("the task stopped unexpectedly".into())),
        );
    });
    Ok(id)
}

/// Asks a running task to stop. `false` when there is no such task.
pub fn cancel(id: &str) -> bool {
    match lock().tasks.get(id) {
        Some(t) => {
            t.cancel.store(true, Ordering::Relaxed);
            true
        }
        None => false,
    }
}

/// True for a well-formed task id (`task_` + 24 lowercase hex). Checked before any lookup (CWE-20).
pub fn valid_id(id: &str) -> bool {
    id.len() == 29
        && id.starts_with("task_")
        && id[5..]
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// One task's view. `from` is the first chunk index wanted; chunks after it are returned up to
/// [`MAX_POLL_BYTES`] and `next` says where to continue.
pub fn view(id: &str, from: usize) -> Option<Value> {
    let reg = lock();
    let t = reg.tasks.get(id)?;
    let mut chunks = Vec::new();
    let mut bytes = 0usize;
    let mut next = from.min(t.chunks.len());
    for c in t.chunks.iter().skip(from) {
        let size = c.to_string().len();
        if !chunks.is_empty() && bytes + size > MAX_POLL_BYTES {
            break;
        }
        bytes += size;
        chunks.push(c.clone());
        next += 1;
    }
    Some(json!({
        "id": id,
        "kind": t.kind,
        "state": t.state.as_str(),
        "elapsed_ms": t.finished_ms.unwrap_or_else(|| t.started.elapsed().as_millis()),
        "progress": { "done": t.done.load(Ordering::Relaxed), "total": t.total, "note": t.note },
        "result": t.result,
        "error": t.error,
        "chunks": chunks,
        "chunk_count": t.chunks.len(),
        "next": next,
    }))
}

/// Every kept task, newest first, without results or chunks.
pub fn list() -> Value {
    let reg = lock();
    let mut v: Vec<(&String, &Task)> = reg.tasks.iter().collect();
    v.sort_by_key(|(_, t)| std::cmp::Reverse(t.started));
    Value::Array(
        v.into_iter()
            .map(|(id, t)| {
                json!({
                    "id": id,
                    "kind": t.kind,
                    "state": t.state.as_str(),
                    "elapsed_ms": t.finished_ms.unwrap_or_else(|| t.started.elapsed().as_millis()),
                })
            })
            .collect(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn wait_done(id: &str) -> Value {
        for _ in 0..200 {
            let v = view(id, 0).unwrap();
            if v["state"] != "running" {
                return v;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        panic!("task did not finish");
    }

    #[tokio::test]
    async fn tasks_run_report_and_cancel() {
        // A finished task keeps its result.
        let id = start_blocking("t-ok", |ctx| {
            ctx.set_total(Some(2), "two steps");
            ctx.push_chunk(json!({"n": 1}), 8)?;
            ctx.push_chunk(json!({"n": 2}), 8)?;
            Ok(json!({"answer": 42}))
        })
        .unwrap();
        assert!(valid_id(&id));
        let v = wait_done(&id).await;
        assert_eq!(v["state"], "done");
        assert_eq!(v["result"]["answer"], 42);
        assert_eq!(v["chunk_count"], 2);
        assert_eq!(view(&id, 1).unwrap()["chunks"].as_array().unwrap().len(), 1);
        assert_eq!(view(&id, 9).unwrap()["next"], 2);

        // Only one running task per kind.
        let gate = Arc::new(AtomicBool::new(false));
        let g = Arc::clone(&gate);
        let long = start_blocking("t-long", move |ctx| {
            while !ctx.cancelled() && !g.load(Ordering::Relaxed) {
                std::thread::sleep(std::time::Duration::from_millis(5));
            }
            if ctx.cancelled() {
                return Err("cancelled".into());
            }
            Ok(json!({}))
        })
        .unwrap();
        assert!(start_blocking("t-long", |_| Ok(json!({}))).is_err());
        assert!(cancel(&long));
        assert_eq!(wait_done(&long).await["state"], "cancelled");

        // Errors are kept short; a panic is a fixed text.
        let bad = start_blocking("t-bad", |_| Err("x".repeat(1000))).unwrap();
        assert_eq!(wait_done(&bad).await["error"].as_str().unwrap().len(), 300);
        let boom = start_blocking("t-boom", |_| panic!("internal detail")).unwrap();
        let v = wait_done(&boom).await;
        assert_eq!(v["state"], "failed");
        assert_eq!(v["error"], "the task stopped unexpectedly");

        // The chunk cap stops a runaway stream.
        let cap = start_blocking("t-cap", |ctx| {
            ctx.push_chunk(json!({}), MAX_CHUNK_BYTES)?;
            ctx.push_chunk(json!({}), 1)?;
            Ok(json!({}))
        })
        .unwrap();
        assert_eq!(wait_done(&cap).await["error"], "output-too-large");

        // Ids are checked before any lookup.
        assert!(!valid_id("task_../../x"));
        assert!(!valid_id("task_ABCDEF0123456789abcdef01"));
        assert!(view("task_000000000000000000000000", 0).is_none());
        assert!(list().as_array().unwrap().len() >= 5);
    }
}
