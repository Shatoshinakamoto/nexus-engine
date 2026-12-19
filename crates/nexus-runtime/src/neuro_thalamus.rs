// =============================================================================
// @security NIST SP 800-53 SI-10 / SC-5, OWASP ASVS L2 V5.1, CWE-20, CWE-400.
// File: crates/nexus-runtime/src/neuro_thalamus.rs
// Purpose: Neuro-Synaptic plan task NNS-8 (mechanism NNS-M4, docs/roadmap/NEURO-SYNAPTIC-PLAN.md): `ThalamusMux`, one
//          event-driven intake for the typed packets of a live session (text, image, audio, video frame, tool
//          result, control). Each back end ("receptor") attaches for the packet kinds it handles and gets its own
//          worker thread that sleeps in a blocking receive until a packet for it arrives: nothing polls, so an idle
//          session costs no CPU, and a packet wakes only the receptors that handle its kind.
//          A control `Interrupt` raises the session's interrupt flag at once (from the sender's thread, not through
//          a queue), so a long-running receptor such as the native TTS (`ParlerTts::set_cancel_flag`) stops within
//          one step: this is what lets a session listen while it speaks (full duplex, barge-in).
//          The mux only routes and wakes; it never changes what a model computes (plan rule for NNS-8 / MPI), and it
//          holds no model state (that stays in the RCR session context).
// Inputs/Outputs: packets from in-process callers (the server routes, tests); handler closures supplied by the
//          caller. No file, network or model access here.
// Trust Boundaries: packet payloads may carry client data (text, pictures, audio); the mux never interprets them, it
//          only bounds their size and count. Handlers are trusted in-process code.
// Security Controls:
//   - CWE-400 / NIST SC-5: bounded sessions, bounded queue per receptor, bounded packets in flight per session,
//     bounded payload bytes per packet. A full queue refuses the packet (`Busy`) instead of blocking the sender or
//     growing memory; the caller decides whether to drop or retry (back-pressure).
//   - CWE-20: configuration validated against fixed ranges; unknown sessions and kinds with no receptor are refused
//     with fixed messages that echo no payload.
//   - CWE-248: a panicking handler is caught per packet, counted, and its worker keeps serving.
//   - CWE-664 / CWE-362: in-flight counts are released by a drop guard, so a panic or a closed session never leaks a
//     slot; per-session state sits behind one mutex and atomics; workers are joined when the mux is dropped.
//   - CWE-200 / CWE-532: no payload is logged; stats are counts only.
// Dependencies: std only (mpsc bounded channels, threads, atomics). No new crate.
// =============================================================================

//! `ThalamusMux`: typed, bounded, wake-on-packet intake for live sessions (NNS-8).

use std::collections::HashMap;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::mpsc::{sync_channel, Receiver, SyncSender, TrySendError};
use std::sync::{Arc, Mutex, RwLock};
use std::thread::JoinHandle;
use std::time::Instant;

use crate::image_codec::Rgb;

/// Most live sessions one mux accepts (`CWE-400`).
pub const THALAMUS_MAX_SESSIONS: usize = 4096;
/// Most receptors one mux accepts (each owns one thread).
pub const THALAMUS_MAX_RECEPTORS: usize = 32;
/// Largest accepted queue depth per receptor.
pub const THALAMUS_MAX_QUEUE: usize = 65_536;
/// Largest accepted payload per packet: 64 MiB (a 4K RGB frame is 25 MiB).
pub const THALAMUS_MAX_PACKET_BYTES: usize = 64 << 20;

/// The kind of a packet; receptors attach per kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PacketKind {
    /// User or system text.
    Text,
    /// A still picture.
    Image,
    /// Mono 16 kHz audio samples.
    Audio,
    /// One video frame.
    Video,
    /// The result of a tool call.
    Tool,
    /// Session control (interrupt, end of input).
    Control,
}

impl PacketKind {
    /// Every kind, in a fixed order (indexes the routing table).
    pub const ALL: [PacketKind; 6] = [
        PacketKind::Text,
        PacketKind::Image,
        PacketKind::Audio,
        PacketKind::Video,
        PacketKind::Tool,
        PacketKind::Control,
    ];

    fn index(self) -> usize {
        self as usize
    }
}

/// Session control signals.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Control {
    /// Stop the current response (barge-in). Raises the session's interrupt flag before it is queued.
    Interrupt,
    /// The client finished sending input for this turn.
    EndOfInput,
}

/// One typed packet. Large payloads are shared (`Arc`), so routing never copies them.
#[derive(Debug, Clone)]
pub enum Packet {
    /// Text.
    Text(String),
    /// A picture.
    Image(Arc<Rgb>),
    /// Mono 16 kHz samples in -1..1.
    Audio(Arc<Vec<f32>>),
    /// A video frame with its timestamp in the clip, in milliseconds.
    Video { frame: Arc<Rgb>, at_ms: u64 },
    /// A tool result: the call id and its (untrusted) output text.
    Tool { call_id: String, output: String },
    /// A control signal.
    Control(Control),
}

impl Packet {
    /// The packet's kind.
    pub fn kind(&self) -> PacketKind {
        match self {
            Packet::Text(_) => PacketKind::Text,
            Packet::Image(_) => PacketKind::Image,
            Packet::Audio(_) => PacketKind::Audio,
            Packet::Video { .. } => PacketKind::Video,
            Packet::Tool { .. } => PacketKind::Tool,
            Packet::Control(_) => PacketKind::Control,
        }
    }

    /// Payload size in bytes, for the per-packet cap.
    pub fn payload_bytes(&self) -> usize {
        match self {
            Packet::Text(s) => s.len(),
            Packet::Image(p) | Packet::Video { frame: p, .. } => p.pixels.len(),
            Packet::Audio(a) => a.len().saturating_mul(4),
            Packet::Tool { call_id, output } => call_id.len().saturating_add(output.len()),
            Packet::Control(_) => 0,
        }
    }
}

/// A packet on its way to a receptor.
#[derive(Debug)]
pub struct Envelope {
    /// The session it belongs to (an id the caller generated, never request text).
    pub session: u64,
    /// Per-session sequence number, from 0, in send order.
    pub seq: u64,
    /// When it was accepted (for wake latency).
    pub sent_at: Instant,
    /// The packet.
    pub packet: Packet,
}

/// Limits of one mux.
#[derive(Debug, Clone)]
pub struct ThalamusConfig {
    /// Live sessions at once (1..=`THALAMUS_MAX_SESSIONS`).
    pub max_sessions: usize,
    /// Queue depth of each receptor (1..=`THALAMUS_MAX_QUEUE`).
    pub queue_per_receptor: usize,
    /// Packets one session may have queued or running at once, over all receptors (1..=`THALAMUS_MAX_QUEUE`).
    pub max_in_flight_per_session: usize,
    /// Largest payload of one packet (1..=`THALAMUS_MAX_PACKET_BYTES`).
    pub max_packet_bytes: usize,
}

impl Default for ThalamusConfig {
    fn default() -> Self {
        Self {
            max_sessions: 64,
            queue_per_receptor: 256,
            max_in_flight_per_session: 128,
            max_packet_bytes: 32 << 20,
        }
    }
}

impl ThalamusConfig {
    /// Checks every limit against its fixed range.
    ///
    /// # Errors
    /// A fixed message naming the setting (`CWE-20`).
    pub fn validate(&self) -> Result<(), String> {
        if !(1..=THALAMUS_MAX_SESSIONS).contains(&self.max_sessions) {
            return Err("thalamus: max_sessions out of range".into());
        }
        if !(1..=THALAMUS_MAX_QUEUE).contains(&self.queue_per_receptor) {
            return Err("thalamus: queue_per_receptor out of range".into());
        }
        if !(1..=THALAMUS_MAX_QUEUE).contains(&self.max_in_flight_per_session) {
            return Err("thalamus: max_in_flight_per_session out of range".into());
        }
        if !(1..=THALAMUS_MAX_PACKET_BYTES).contains(&self.max_packet_bytes) {
            return Err("thalamus: max_packet_bytes out of range".into());
        }
        Ok(())
    }
}

/// Why a packet was not accepted. Messages are fixed and never echo the payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SendError {
    /// The session is not open (never opened, or closed).
    UnknownSession,
    /// No receptor handles this kind.
    NoReceptor(PacketKind),
    /// Payload over `max_packet_bytes`.
    TooLarge,
    /// The session has `max_in_flight_per_session` packets pending, or a receptor queue is full (back-pressure).
    Busy,
    /// The mux is shutting down.
    Closed,
}

impl std::fmt::Display for SendError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SendError::UnknownSession => f.write_str("thalamus: unknown session"),
            SendError::NoReceptor(k) => write!(f, "thalamus: no receptor for {k:?} packets"),
            SendError::TooLarge => f.write_str("thalamus: packet too large"),
            SendError::Busy => f.write_str("thalamus: busy, try again"),
            SendError::Closed => f.write_str("thalamus: shutting down"),
        }
    }
}

impl std::error::Error for SendError {}

/// Counters of one mux (monotonic, except `sessions`).
#[derive(Debug, Clone, Default, serde::Serialize)]
pub struct ThalamusStats {
    /// Sessions open now.
    pub sessions: usize,
    /// Packets accepted.
    pub accepted: u64,
    /// Packets refused as `Busy`.
    pub busy: u64,
    /// Packets refused for another reason.
    pub refused: u64,
    /// Handler runs (one per packet per receptor).
    pub delivered: u64,
    /// Packets dropped by a worker because their session closed before they ran.
    pub dropped_closed: u64,
    /// Handler panics caught.
    pub panics: u64,
    /// Interrupts raised.
    pub interrupts: u64,
}

#[derive(Default)]
struct Counters {
    accepted: AtomicU64,
    busy: AtomicU64,
    refused: AtomicU64,
    delivered: AtomicU64,
    dropped_closed: AtomicU64,
    panics: AtomicU64,
    interrupts: AtomicU64,
}

struct SessionSlot {
    next_seq: u64,
    in_flight: Arc<AtomicUsize>,
    interrupt: Arc<AtomicBool>,
    open: Arc<AtomicBool>,
}

/// What a handler is given besides the envelope: the session's flags.
pub struct Delivery {
    interrupt: Arc<AtomicBool>,
    open: Arc<AtomicBool>,
}

impl Delivery {
    /// The session's interrupt flag: set by `Control::Interrupt`, cleared by `clear_interrupt`. Hand it to a
    /// cancellable back end (for example `ParlerTts::set_cancel_flag`) so a barge-in stops it within one step.
    pub fn interrupt_flag(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.interrupt)
    }

    /// True once an interrupt was raised and not yet cleared.
    pub fn interrupted(&self) -> bool {
        self.interrupt.load(Ordering::Acquire)
    }

    /// Clears the interrupt flag, before starting a new response.
    pub fn clear_interrupt(&self) {
        self.interrupt.store(false, Ordering::Release);
    }

    /// True while the session is open.
    pub fn open(&self) -> bool {
        self.open.load(Ordering::Acquire)
    }
}

struct Job {
    env: Envelope,
    interrupt: Arc<AtomicBool>,
    open: Arc<AtomicBool>,
    in_flight: Arc<AtomicUsize>,
}

/// Releases one in-flight slot when dropped, whatever happens to the job (CWE-664).
struct Slot(Arc<AtomicUsize>);

impl Drop for Slot {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

struct Route {
    name: String,
    tx: SyncSender<Job>,
}

struct Inner {
    cfg: ThalamusConfig,
    routes: RwLock<Vec<Vec<usize>>>,
    receptors: RwLock<Vec<Route>>,
    sessions: Mutex<HashMap<u64, SessionSlot>>,
    counters: Counters,
}

/// The mux. Dropping it closes every receptor queue and joins the worker threads.
pub struct ThalamusMux {
    inner: Arc<Inner>,
    workers: Mutex<Vec<JoinHandle<()>>>,
}

impl ThalamusMux {
    /// A mux with no receptors and no sessions.
    ///
    /// # Errors
    /// An invalid configuration (`ThalamusConfig::validate`).
    pub fn new(cfg: ThalamusConfig) -> Result<Self, String> {
        cfg.validate()?;
        Ok(Self {
            inner: Arc::new(Inner {
                cfg,
                routes: RwLock::new(vec![Vec::new(); PacketKind::ALL.len()]),
                receptors: RwLock::new(Vec::new()),
                sessions: Mutex::new(HashMap::new()),
                counters: Counters::default(),
            }),
            workers: Mutex::new(Vec::new()),
        })
    }

    /// Attaches a receptor for `kinds`, served by its own worker thread `nexus-thal-<name>`. The worker blocks in a
    /// receive until a packet arrives (no polling, no timer), runs `handler` once per packet, and exits when the mux
    /// is dropped. Packets of one session reach one receptor in send order.
    ///
    /// # Parameters
    /// - `name`: 1..=24 ASCII letters, digits, `-` or `_` (thread name; diagnostics only).
    /// - `kinds`: the packet kinds this receptor handles (at least one).
    /// - `handler`: runs on the worker thread; must not block forever (it holds that receptor).
    ///
    /// # Errors
    /// A bad name, no kinds, too many receptors, or a thread that could not start.
    pub fn attach<F>(&self, name: &str, kinds: &[PacketKind], handler: F) -> Result<(), String>
    where
        F: FnMut(Envelope, &Delivery) + Send + 'static,
    {
        // SECURITY: the name becomes a thread name; allow-list it (CWE-20).
        if name.is_empty()
            || name.len() > 24
            || !name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            return Err("thalamus: receptor name must be 1-24 letters, digits, - or _".into());
        }
        if kinds.is_empty() {
            return Err("thalamus: a receptor needs at least one packet kind".into());
        }
        let mut receptors = self
            .inner
            .receptors
            .write()
            .map_err(|_| "thalamus: lock poisoned".to_string())?;
        if receptors.len() >= THALAMUS_MAX_RECEPTORS {
            return Err("thalamus: too many receptors".into());
        }
        let (tx, rx) = sync_channel::<Job>(self.inner.cfg.queue_per_receptor);
        let inner = Arc::clone(&self.inner);
        let handle = std::thread::Builder::new()
            .name(format!("nexus-thal-{name}"))
            .spawn(move || worker(rx, handler, inner))
            .map_err(|_| "thalamus: cannot start receptor thread".to_string())?;
        let id = receptors.len();
        receptors.push(Route {
            name: name.to_string(),
            tx,
        });
        let mut routes = self
            .inner
            .routes
            .write()
            .map_err(|_| "thalamus: lock poisoned".to_string())?;
        for k in kinds {
            if !routes[k.index()].contains(&id) {
                routes[k.index()].push(id);
            }
        }
        self.workers
            .lock()
            .map_err(|_| "thalamus: lock poisoned".to_string())?
            .push(handle);
        Ok(())
    }

    /// Names of the attached receptors, in attach order.
    pub fn receptor_names(&self) -> Vec<String> {
        self.inner
            .receptors
            .read()
            .map(|r| r.iter().map(|x| x.name.clone()).collect())
            .unwrap_or_default()
    }

    /// Opens session `id`.
    ///
    /// # Errors
    /// The id is already open, or `max_sessions` are open.
    pub fn open(&self, id: u64) -> Result<(), String> {
        let mut s = self
            .inner
            .sessions
            .lock()
            .map_err(|_| "thalamus: lock poisoned".to_string())?;
        if s.contains_key(&id) {
            return Err("thalamus: session already open".into());
        }
        // SECURITY: bounded sessions (CWE-400).
        if s.len() >= self.inner.cfg.max_sessions {
            return Err("thalamus: too many sessions".into());
        }
        s.insert(
            id,
            SessionSlot {
                next_seq: 0,
                in_flight: Arc::new(AtomicUsize::new(0)),
                interrupt: Arc::new(AtomicBool::new(false)),
                open: Arc::new(AtomicBool::new(true)),
            },
        );
        Ok(())
    }

    /// Closes session `id`: later sends are refused, queued packets are dropped unrun, and its interrupt flag is
    /// raised so a running handler can stop. Returns whether it was open.
    pub fn close(&self, id: u64) -> bool {
        let Ok(mut s) = self.inner.sessions.lock() else {
            return false;
        };
        match s.remove(&id) {
            Some(slot) => {
                slot.open.store(false, Ordering::Release);
                slot.interrupt.store(true, Ordering::Release);
                true
            }
            None => false,
        }
    }

    /// Sends one packet of session `session` to every receptor of its kind, without blocking. A
    /// `Control::Interrupt` raises the session's interrupt flag before anything is queued, so it takes effect even
    /// when every queue is full.
    ///
    /// # Errors
    /// `UnknownSession`, `NoReceptor`, `TooLarge`, `Busy` (back-pressure; nothing was queued for any receptor when
    /// the session's in-flight cap is hit), `Closed`.
    pub fn send(&self, session: u64, packet: Packet) -> Result<u64, SendError> {
        let c = &self.inner.counters;
        let refuse = |e: SendError| {
            if e == SendError::Busy {
                c.busy.fetch_add(1, Ordering::Relaxed);
            } else {
                c.refused.fetch_add(1, Ordering::Relaxed);
            }
            Err(e)
        };
        // SECURITY: bound the payload before touching any queue (CWE-400).
        if packet.payload_bytes() > self.inner.cfg.max_packet_bytes {
            return refuse(SendError::TooLarge);
        }
        let kind = packet.kind();
        let targets: Vec<usize> = match self.inner.routes.read() {
            Ok(r) => r[kind.index()].clone(),
            Err(_) => return refuse(SendError::Closed),
        };
        if targets.is_empty() {
            return refuse(SendError::NoReceptor(kind));
        }
        let (seq, interrupt, open, in_flight) = {
            let Ok(mut s) = self.inner.sessions.lock() else {
                return refuse(SendError::Closed);
            };
            let Some(slot) = s.get_mut(&session) else {
                return refuse(SendError::UnknownSession);
            };
            if packet_is_interrupt(&packet) {
                slot.interrupt.store(true, Ordering::Release);
                c.interrupts.fetch_add(1, Ordering::Relaxed);
            }
            // SECURITY: per-session in-flight cap, reserved for every target at once (CWE-400).
            let want = targets.len();
            let cap = self.inner.cfg.max_in_flight_per_session;
            let now = slot.in_flight.load(Ordering::Acquire);
            if now.saturating_add(want) > cap {
                drop(s);
                return refuse(SendError::Busy);
            }
            slot.in_flight.fetch_add(want, Ordering::AcqRel);
            let seq = slot.next_seq;
            slot.next_seq += 1;
            (
                seq,
                Arc::clone(&slot.interrupt),
                Arc::clone(&slot.open),
                Arc::clone(&slot.in_flight),
            )
        };
        let Ok(receptors) = self.inner.receptors.read() else {
            in_flight.fetch_sub(targets.len(), Ordering::AcqRel);
            return refuse(SendError::Closed);
        };
        let sent_at = Instant::now();
        let mut queued_any = false;
        let mut full = false;
        // Payloads are `Arc`-shared or small, so a clone per extra receptor copies no picture or audio.
        let mut packet = Some(packet);
        for (i, &r) in targets.iter().enumerate() {
            let p = if i + 1 == targets.len() {
                packet.take()
            } else {
                packet.clone()
            };
            let Some(p) = p else { break };
            let job = Job {
                env: Envelope {
                    session,
                    seq,
                    sent_at,
                    packet: p,
                },
                interrupt: Arc::clone(&interrupt),
                open: Arc::clone(&open),
                in_flight: Arc::clone(&in_flight),
            };
            match receptors[r].tx.try_send(job) {
                Ok(()) => queued_any = true,
                Err(TrySendError::Full(_)) | Err(TrySendError::Disconnected(_)) => {
                    // The slot reserved for this target is released here; the job was not queued.
                    in_flight.fetch_sub(1, Ordering::AcqRel);
                    full = true;
                }
            }
        }
        if full && !queued_any {
            return refuse(SendError::Busy);
        }
        c.accepted.fetch_add(1, Ordering::Relaxed);
        if full {
            // Some receptors took it and one was full: report back-pressure, but the packet is partly delivered.
            c.busy.fetch_add(1, Ordering::Relaxed);
        }
        Ok(seq)
    }

    /// Raises session `session`'s interrupt flag without queueing anything. Returns whether the session is open.
    pub fn interrupt(&self, session: u64) -> bool {
        let Ok(s) = self.inner.sessions.lock() else {
            return false;
        };
        match s.get(&session) {
            Some(slot) => {
                slot.interrupt.store(true, Ordering::Release);
                self.inner
                    .counters
                    .interrupts
                    .fetch_add(1, Ordering::Relaxed);
                true
            }
            None => false,
        }
    }

    /// The interrupt flag of an open session (see [`Delivery::interrupt_flag`]).
    pub fn interrupt_flag(&self, session: u64) -> Option<Arc<AtomicBool>> {
        self.inner
            .sessions
            .lock()
            .ok()?
            .get(&session)
            .map(|s| Arc::clone(&s.interrupt))
    }

    /// Packets of `session` queued or running now.
    pub fn in_flight(&self, session: u64) -> usize {
        self.inner
            .sessions
            .lock()
            .ok()
            .and_then(|s| s.get(&session).map(|x| x.in_flight.load(Ordering::Acquire)))
            .unwrap_or(0)
    }

    /// A snapshot of the counters.
    pub fn stats(&self) -> ThalamusStats {
        let c = &self.inner.counters;
        ThalamusStats {
            sessions: self.inner.sessions.lock().map(|s| s.len()).unwrap_or(0),
            accepted: c.accepted.load(Ordering::Relaxed),
            busy: c.busy.load(Ordering::Relaxed),
            refused: c.refused.load(Ordering::Relaxed),
            delivered: c.delivered.load(Ordering::Relaxed),
            dropped_closed: c.dropped_closed.load(Ordering::Relaxed),
            panics: c.panics.load(Ordering::Relaxed),
            interrupts: c.interrupts.load(Ordering::Relaxed),
        }
    }
}

fn packet_is_interrupt(p: &Packet) -> bool {
    matches!(p, Packet::Control(Control::Interrupt))
}

impl Drop for ThalamusMux {
    fn drop(&mut self) {
        // Close every queue: the senders live in `receptors`, so clearing it ends each worker's receive loop.
        if let Ok(mut r) = self.inner.receptors.write() {
            r.clear();
        }
        if let Ok(mut s) = self.inner.sessions.lock() {
            for slot in s.values() {
                slot.open.store(false, Ordering::Release);
                slot.interrupt.store(true, Ordering::Release);
            }
            s.clear();
        }
        if let Ok(mut w) = self.workers.lock() {
            for h in w.drain(..) {
                let _ = h.join();
            }
        }
    }
}

/// One receptor's worker: blocks in `recv` (the thread sleeps in the kernel; no timer, no spin) until a job arrives
/// or every sender is gone.
fn worker<F>(rx: Receiver<Job>, mut handler: F, inner: Arc<Inner>)
where
    F: FnMut(Envelope, &Delivery),
{
    while let Ok(job) = rx.recv() {
        let _slot = Slot(Arc::clone(&job.in_flight));
        if !job.open.load(Ordering::Acquire) {
            inner
                .counters
                .dropped_closed
                .fetch_add(1, Ordering::Relaxed);
            continue;
        }
        let delivery = Delivery {
            interrupt: job.interrupt,
            open: job.open,
        };
        // SECURITY: a handler panic is contained to this packet (CWE-248); the worker keeps serving.
        let ok = catch_unwind(AssertUnwindSafe(|| handler(job.env, &delivery))).is_ok();
        if ok {
            inner.counters.delivered.fetch_add(1, Ordering::Relaxed);
        } else {
            inner.counters.panics.fetch_add(1, Ordering::Relaxed);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::mpsc::channel;
    use std::time::Duration;

    fn mux() -> ThalamusMux {
        ThalamusMux::new(ThalamusConfig {
            max_sessions: 4,
            queue_per_receptor: 8,
            max_in_flight_per_session: 6,
            max_packet_bytes: 1024,
        })
        .unwrap()
    }

    #[test]
    fn config_limits_are_checked() {
        for cfg in [
            ThalamusConfig {
                max_sessions: 0,
                ..ThalamusConfig::default()
            },
            ThalamusConfig {
                queue_per_receptor: THALAMUS_MAX_QUEUE + 1,
                ..ThalamusConfig::default()
            },
            ThalamusConfig {
                max_in_flight_per_session: 0,
                ..ThalamusConfig::default()
            },
            ThalamusConfig {
                max_packet_bytes: THALAMUS_MAX_PACKET_BYTES + 1,
                ..ThalamusConfig::default()
            },
        ] {
            assert!(ThalamusMux::new(cfg).is_err());
        }
        let m = mux();
        assert!(m
            .attach("bad name!", &[PacketKind::Text], |_, _| {})
            .is_err());
        assert!(m.attach("x", &[], |_, _| {}).is_err());
    }

    #[test]
    fn packets_reach_only_their_receptors_in_order() {
        let m = mux();
        let (ttx, trx) = channel();
        let (atx, arx) = channel();
        m.attach(
            "text",
            &[PacketKind::Text, PacketKind::Control],
            move |e, _| ttx.send((e.session, e.seq, e.packet.kind())).unwrap(),
        )
        .unwrap();
        m.attach("audio", &[PacketKind::Audio], move |e, _| {
            atx.send((e.session, e.seq)).unwrap()
        })
        .unwrap();
        m.open(7).unwrap();
        m.send(7, Packet::Text("a".into())).unwrap();
        m.send(7, Packet::Audio(Arc::new(vec![0.0; 16]))).unwrap();
        m.send(7, Packet::Text("b".into())).unwrap();
        m.send(7, Packet::Control(Control::EndOfInput)).unwrap();
        let t: Vec<_> = (0..3)
            .map(|_| trx.recv_timeout(Duration::from_secs(5)).unwrap())
            .collect();
        assert_eq!(
            t,
            vec![
                (7, 0, PacketKind::Text),
                (7, 2, PacketKind::Text),
                (7, 3, PacketKind::Control)
            ]
        );
        assert_eq!(arx.recv_timeout(Duration::from_secs(5)).unwrap(), (7, 1));
        assert!(arx.try_recv().is_err(), "audio receptor must not see text");
        assert_eq!(
            m.send(
                7,
                Packet::Image(Arc::new(Rgb {
                    width: 1,
                    height: 1,
                    pixels: vec![0; 3]
                }))
            ),
            Err(SendError::NoReceptor(PacketKind::Image))
        );
    }

    #[test]
    fn limits_refuse_instead_of_growing() {
        let m = mux();
        let (gate_tx, gate_rx) = channel::<()>();
        let gate = Mutex::new(gate_rx);
        // A receptor that holds each packet until the test releases it, so packets pile up.
        m.attach("slow", &[PacketKind::Text], move |_, _| {
            let _ = gate.lock().unwrap().recv();
        })
        .unwrap();
        assert_eq!(
            m.send(1, Packet::Text("x".into())),
            Err(SendError::UnknownSession)
        );
        for id in 0..4 {
            m.open(id).unwrap();
        }
        assert!(m.open(4).is_err(), "max_sessions");
        assert!(m.open(0).is_err(), "duplicate");
        assert_eq!(
            m.send(0, Packet::Text("x".repeat(2000))),
            Err(SendError::TooLarge)
        );
        let mut ok = 0;
        while m.send(0, Packet::Text("x".into())).is_ok() {
            ok += 1;
            assert!(ok <= 6);
        }
        assert_eq!(ok, 6, "in-flight cap per session");
        assert_eq!(m.send(0, Packet::Text("x".into())), Err(SendError::Busy));
        // Another session still fits until the receptor queue (8) plus the one running packet is full.
        let mut more = 0;
        while m.send(1, Packet::Text("y".into())).is_ok() {
            more += 1;
            assert!(more <= 6);
        }
        assert!(
            more >= 1 && 6 + more <= 9,
            "queue depth bounds the total: {more}"
        );
        for _ in 0..(6 + more) {
            gate_tx.send(()).unwrap();
        }
        let t0 = Instant::now();
        while m.in_flight(0) + m.in_flight(1) > 0 {
            assert!(
                t0.elapsed() < Duration::from_secs(5),
                "slots must be released"
            );
            std::thread::yield_now();
        }
        assert!(m.stats().busy >= 2);
    }

    #[test]
    fn interrupt_is_immediate_and_close_drops_queued_packets() {
        let m = mux();
        let (started_tx, started_rx) = channel();
        let (seen_tx, seen_rx) = channel();
        m.attach("speaker", &[PacketKind::Text], move |e, d| {
            d.clear_interrupt();
            started_tx.send(e.seq).unwrap();
            // A long response that checks the flag each "step".
            let t0 = Instant::now();
            while !d.interrupted() && t0.elapsed() < Duration::from_secs(5) {
                std::thread::yield_now();
            }
            seen_tx.send(t0.elapsed()).unwrap();
        })
        .unwrap();
        m.attach("ctl", &[PacketKind::Control], |_, _| {}).unwrap();
        m.open(3).unwrap();
        m.send(3, Packet::Text("speak".into())).unwrap();
        started_rx.recv_timeout(Duration::from_secs(5)).unwrap();
        m.send(3, Packet::Control(Control::Interrupt)).unwrap();
        assert!(seen_rx.recv_timeout(Duration::from_secs(5)).unwrap() < Duration::from_secs(4));
        // Queue two more, close the session while the first runs: the second is dropped unrun.
        m.send(3, Packet::Text("a".into())).unwrap();
        m.send(3, Packet::Text("b".into())).unwrap();
        started_rx.recv_timeout(Duration::from_secs(5)).unwrap();
        assert!(m.close(3));
        seen_rx.recv_timeout(Duration::from_secs(5)).unwrap();
        let t0 = Instant::now();
        while m.stats().dropped_closed < 1 {
            assert!(t0.elapsed() < Duration::from_secs(5));
            std::thread::yield_now();
        }
        assert!(
            started_rx.try_recv().is_err(),
            "closed session's packet must not run"
        );
        assert_eq!(
            m.send(3, Packet::Text("c".into())),
            Err(SendError::UnknownSession)
        );
    }

    #[test]
    fn a_panicking_handler_is_contained() {
        let m = mux();
        let (tx, rx) = channel();
        m.attach("p", &[PacketKind::Tool], move |e, _| {
            if let Packet::Tool { output, .. } = &e.packet {
                if output == "boom" {
                    panic!("handler panic in test");
                }
            }
            tx.send(e.seq).unwrap();
        })
        .unwrap();
        m.open(1).unwrap();
        m.send(
            1,
            Packet::Tool {
                call_id: "c".into(),
                output: "boom".into(),
            },
        )
        .unwrap();
        m.send(
            1,
            Packet::Tool {
                call_id: "c".into(),
                output: "ok".into(),
            },
        )
        .unwrap();
        assert_eq!(rx.recv_timeout(Duration::from_secs(5)).unwrap(), 1);
        assert_eq!(m.stats().panics, 1);
        // The handler reports before it returns; the slot is freed just after, on the worker thread. Wait for it
        // (bounded) instead of racing it.
        let t0 = std::time::Instant::now();
        while m.in_flight(1) != 0 && t0.elapsed() < Duration::from_secs(5) {
            std::thread::yield_now();
        }
        assert_eq!(m.in_flight(1), 0);
    }

    /// Idle receptors use no CPU: their threads sleep in `recv`. Measured per thread from /proc (Linux only), so
    /// other tests running in this process do not disturb it.
    #[cfg(target_os = "linux")]
    #[test]
    fn idle_receptor_threads_use_no_cpu() {
        let m = mux();
        for i in 0..6 {
            m.attach(&format!("idle{i}"), &[PacketKind::ALL[i]], |_, _| {})
                .unwrap();
        }
        for id in 0..4 {
            m.open(id).unwrap();
        }
        std::thread::sleep(Duration::from_millis(100));
        let before = thal_ticks();
        std::thread::sleep(Duration::from_secs(1));
        let after = thal_ticks();
        assert_eq!(before.0, after.0);
        assert!(before.0 >= 6, "found {} receptor threads", before.0);
        // Clock ticks are 10 ms; an idle second must not add any.
        assert_eq!(
            after.1 - before.1,
            0,
            "idle receptors used {} ticks",
            after.1 - before.1
        );
    }

    /// (number of `nexus-thal-idle*` threads, their summed utime+stime in clock ticks).
    #[cfg(target_os = "linux")]
    fn thal_ticks() -> (usize, u64) {
        let mut n = 0;
        let mut ticks = 0;
        for e in std::fs::read_dir("/proc/self/task").unwrap().flatten() {
            let comm = std::fs::read_to_string(e.path().join("comm")).unwrap_or_default();
            if !comm.starts_with("nexus-thal-idle") {
                continue;
            }
            let stat = std::fs::read_to_string(e.path().join("stat")).unwrap_or_default();
            // Fields after the ")" that closes the name: state is field 3, utime 14, stime 15.
            let rest = stat.rsplit_once(')').map(|x| x.1).unwrap_or("");
            let f: Vec<&str> = rest.split_whitespace().collect();
            ticks += f.get(11).and_then(|v| v.parse::<u64>().ok()).unwrap_or(0)
                + f.get(12).and_then(|v| v.parse::<u64>().ok()).unwrap_or(0);
            n += 1;
        }
        (n, ticks)
    }
}
