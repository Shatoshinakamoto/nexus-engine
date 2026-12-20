// =============================================================================
// File: crates/nexus-store/src/telemetry.rs
// Purpose: Real-time telemetry for the store's database operations (fourth mode Domain VII
//          "telemetry" quality, CAP-1286..1293, 2026-12-08). SQLite-NX topics (latent cursors,
//          hybrid query, ledger, twin, twin sync, artifact_exists, savepoint sub-goals, sandbox)
//          publish small structured events (progress, coverage, epistemic metrics); the proxy
//          streams them to the desktop UI and CLI over SSE at
//          `GET /v1/nexus/db/telemetry/stream?topics=db.twin,db.hybrid`.
//
//          Same event schema and the same 60 Hz-per-(topic, id) coalescing as nexus-runtime's
//          `telemetry_bus.rs` (nexus-store is Track 1 and cannot depend on that crate). The bus is
//          OFF by default: until `enable(true)` every publish is one relaxed atomic load.
//
// Inputs:  publish calls from store code (trusted, still validated); subscription filters (from
//          the proxy, untrusted, validated there with `parse_filter`).
// Outputs: `TelemetryEvent`s to bounded subscriber channels and a recent-events ring.
// Security controls:
//   - CWE-200: events carry operation names and numbers only: never claim text, SQL, document
//     bodies, file contents or paths. Ids are operation kinds (`sync`, `select`), not data.
//   - CWE-400: ring of RING_CAP events; every subscriber channel bounded (SUB_CAP), a full channel
//     drops the event for that subscriber and counts it (`lagged`), never blocks the store;
//     at most MAX_SUBSCRIBERS; per-(topic, id) rate limit of 60 events per second.
//   - CWE-20 / CWE-117: topic and id must match `[a-z0-9_.:-]{1,64}`; NaN / inf dropped.
// Dependencies: std, serde (already used).
// =============================================================================

use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{sync_channel, Receiver, SyncSender, TrySendError};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

/// Recent events kept for `recent()`.
pub const RING_CAP: usize = 4096;
/// Depth of each subscriber channel.
pub const SUB_CAP: usize = 1024;
/// Most concurrent subscribers.
pub const MAX_SUBSCRIBERS: usize = 64;
/// Most topics in one subscription filter.
pub const MAX_TOPICS: usize = 32;
/// Minimum gap between two delivered events of one (topic, id): 60 per second.
pub const FRAME: Duration = Duration::from_nanos(16_666_667);

/// Topic names the store publishes.
pub const TOPICS: [&str; 8] = [
    "db.cursor",
    "db.hybrid",
    "db.ledger",
    "db.twin",
    "db.twin_sync",
    "db.exists",
    "db.subgoal",
    "db.sandbox",
];

/// Kind of metric.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TelemetryKind {
    Progress,
    Coverage,
    Epistemic,
}

/// One event (same fields as nexus-runtime's telemetry events).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TelemetryEvent {
    pub seq: u64,
    pub at_unix_ms: u64,
    pub topic: String,
    pub id: String,
    pub kind: TelemetryKind,
    pub value: f64,
    pub total: Option<f64>,
    pub done: bool,
    /// Updates of this (topic, id) folded into this event by the 60 Hz limit.
    pub coalesced: u64,
}

/// Counters since process start.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TelemetryStats {
    pub published: u64,
    pub delivered: u64,
    pub coalesced: u64,
    pub dropped_invalid: u64,
    /// Events a full subscriber channel could not take.
    pub lagged: u64,
}

struct Bus {
    seq: u64,
    ring: VecDeque<TelemetryEvent>,
    last_sent: HashMap<String, Instant>,
    /// Latest coalesced update per (topic, id) not yet delivered, with how many earlier
    /// coalesced updates it supersedes. `flush_due` delivers it once its frame has passed, so the
    /// last value of a burst always reaches viewers (trailing edge).
    pending: HashMap<String, (Pending, u64)>,
    subs: Vec<(u64, SyncSender<TelemetryEvent>, std::sync::Arc<AtomicU64>)>,
    stats: TelemetryStats,
}

static ENABLED: AtomicBool = AtomicBool::new(false);

fn bus() -> std::sync::MutexGuard<'static, Bus> {
    static BUS: OnceLock<Mutex<Bus>> = OnceLock::new();
    BUS.get_or_init(|| {
        Mutex::new(Bus {
            seq: 0,
            ring: VecDeque::new(),
            last_sent: HashMap::new(),
            pending: HashMap::new(),
            subs: Vec::new(),
            stats: TelemetryStats::default(),
        })
    })
    .lock()
    .unwrap_or_else(|e| e.into_inner())
}

/// Turns publishing on or off (off by default; the proxy turns it on with the db routes).
pub fn enable(on: bool) {
    ENABLED.store(on, Ordering::Relaxed);
}

/// Whether publishing is on.
pub fn enabled() -> bool {
    ENABLED.load(Ordering::Relaxed)
}

/// `[a-z0-9_.:-]{1,64}`.
pub fn valid_name(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.bytes().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b'.' | b':' | b'-')
        })
}

/// Publishes one metric. Returns true when delivered now; false when off, coalesced or invalid.
pub fn publish(
    topic: &str,
    id: &str,
    kind: TelemetryKind,
    value: f64,
    total: Option<f64>,
    done: bool,
) -> bool {
    if !enabled() {
        return false;
    }
    let mut b = bus();
    b.stats.published += 1;
    // SECURITY: allow-listed names, finite numbers only (CWE-20, CWE-117).
    if !valid_name(topic)
        || !valid_name(id)
        || !value.is_finite()
        || total.is_some_and(|t| !t.is_finite())
    {
        b.stats.dropped_invalid += 1;
        return false;
    }
    let now = Instant::now();
    let key = format!("{topic}/{id}");
    let upd = Pending {
        topic: topic.to_string(),
        id: id.to_string(),
        kind,
        value,
        total,
        done,
    };
    if !done {
        if let Some(last) = b.last_sent.get(&key) {
            if now.duration_since(*last) < FRAME {
                // Inside this key's frame: keep only the latest value; the one it replaces is
                // counted as coalesced (it will be reported in the delivered event's `coalesced`).
                b.stats.coalesced += 1;
                match b.pending.get_mut(&key) {
                    Some((p, n)) => {
                        *p = upd;
                        *n += 1;
                    }
                    None => {
                        b.pending.insert(key, (upd, 0));
                    }
                }
                return false;
            }
        }
    }
    // A delivered update supersedes whatever was still pending for this key.
    let carried = b.pending.remove(&key).map(|(_, n)| n + 1).unwrap_or(0);
    deliver(&mut b, key, upd, carried, now);
    true
}

/// One coalesced update waiting for its frame.
#[derive(Clone)]
struct Pending {
    topic: String,
    id: String,
    kind: TelemetryKind,
    value: f64,
    total: Option<f64>,
    done: bool,
}

/// Appends one event to the ring and every subscriber channel (lock held by the caller).
fn deliver(b: &mut Bus, key: String, p: Pending, coalesced: u64, now: Instant) {
    b.seq += 1;
    let ev = TelemetryEvent {
        seq: b.seq,
        at_unix_ms: SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0),
        topic: p.topic,
        id: p.id,
        kind: p.kind,
        value: p.value,
        total: p.total,
        done: p.done,
        coalesced,
    };
    b.last_sent.insert(key, now);
    if b.last_sent.len() > 4 * RING_CAP {
        // SECURITY: bound the rate-limit maps (CWE-400); forgetting a key only relaxes its limit
        // once (pending values of forgotten keys are dropped, counted in `coalesced` already).
        b.last_sent.clear();
        b.pending.clear();
    }
    if b.ring.len() == RING_CAP {
        b.ring.pop_front();
    }
    b.ring.push_back(ev.clone());
    b.stats.delivered += 1;
    let mut lagged = 0;
    // SECURITY: never block the store on a slow viewer: full channel -> drop + count (CWE-400).
    b.subs.retain(|(_, s, lag)| match s.try_send(ev.clone()) {
        Ok(()) => true,
        Err(TrySendError::Full(_)) => {
            lag.fetch_add(1, Ordering::Relaxed);
            lagged += 1;
            true
        }
        Err(TrySendError::Disconnected(_)) => false,
    });
    b.stats.lagged += lagged;
}

/// Delivers every pending (coalesced) latest value whose frame has passed; returns how many.
/// Stream bridges call this on each poll, so the final value of a burst arrives within one
/// frame plus one poll interval even if the publisher went quiet.
pub fn flush_due() -> usize {
    if !enabled() {
        return 0;
    }
    let mut b = bus();
    if b.pending.is_empty() {
        return 0;
    }
    let now = Instant::now();
    let due: Vec<String> = b
        .pending
        .keys()
        .filter(|k| {
            b.last_sent
                .get(*k)
                .is_none_or(|t| now.duration_since(*t) >= FRAME)
        })
        .cloned()
        .collect();
    for k in &due {
        if let Some((p, n)) = b.pending.remove(k) {
            // The shown value replaces `n` earlier coalesced updates; it was itself counted as
            // coalesced when it arrived, so move it back to delivered.
            b.stats.coalesced -= 1;
            deliver(&mut b, k.clone(), p, n, now);
        }
    }
    due.len()
}

/// A live subscription. Dropping it detaches it from the bus at once, so a closed viewer frees
/// its slot even when nothing is being published (CWE-400: no slot leak toward MAX_SUBSCRIBERS).
pub struct Subscription {
    id: u64,
    rx: Receiver<TelemetryEvent>,
    lag: std::sync::Arc<AtomicU64>,
}

impl Subscription {
    /// Waits up to `timeout` for the next event. `Err(Timeout)` lets a bridge thread check
    /// whether its client is still there; `Err(Disconnected)` cannot happen while attached.
    pub fn recv_timeout(
        &self,
        timeout: Duration,
    ) -> Result<TelemetryEvent, std::sync::mpsc::RecvTimeoutError> {
        self.rx.recv_timeout(timeout)
    }

    /// Events this subscription missed because its channel was full, since the last call.
    pub fn take_lagged(&self) -> u64 {
        self.lag.swap(0, Ordering::Relaxed)
    }

    /// Next event without waiting, if one is queued.
    pub fn try_recv(&self) -> Option<TelemetryEvent> {
        self.rx.try_recv().ok()
    }
}

impl Drop for Subscription {
    fn drop(&mut self) {
        bus().subs.retain(|(id, _, _)| *id != self.id);
    }
}

/// A new subscription; `None` when MAX_SUBSCRIBERS are already attached (the proxy answers 503).
pub fn subscribe() -> Option<Subscription> {
    static NEXT: AtomicU64 = AtomicU64::new(1);
    let mut b = bus();
    if b.subs.len() >= MAX_SUBSCRIBERS {
        return None;
    }
    let (tx, rx) = sync_channel(SUB_CAP);
    let id = NEXT.fetch_add(1, Ordering::Relaxed);
    let lag = std::sync::Arc::new(AtomicU64::new(0));
    b.subs.push((id, tx, lag.clone()));
    Some(Subscription { id, rx, lag })
}

/// Subscribers attached now.
pub fn subscribers() -> usize {
    bus().subs.len()
}

/// Up to `n` most recent events of `topic` (or all), oldest first.
pub fn recent(topic: Option<&str>, n: usize) -> Vec<TelemetryEvent> {
    let b = bus();
    let mut v: Vec<TelemetryEvent> = b
        .ring
        .iter()
        .rev()
        .filter(|e| topic.is_none_or(|t| e.topic == t))
        .take(n.min(RING_CAP))
        .cloned()
        .collect();
    v.reverse();
    v
}

/// Events with `seq > after` matching `filter` (empty = all), oldest first, at most `max` (the
/// newest win), plus the latest sequence number and the oldest one still in the ring. Same
/// contract as nexus-runtime's `telemetry_bus::since`, so one client reads both buses.
///
/// Security: copy of the bounded ring; `max` clamped to RING_CAP (CWE-400).
pub fn since(after: u64, filter: &[String], max: usize) -> (Vec<TelemetryEvent>, u64, u64) {
    let b = bus();
    let mut v: Vec<TelemetryEvent> = b
        .ring
        .iter()
        .rev()
        .take_while(|e| e.seq > after)
        .filter(|e| filter.is_empty() || filter.contains(&e.topic))
        .take(max.min(RING_CAP))
        .cloned()
        .collect();
    v.reverse();
    let oldest = b.ring.front().map(|e| e.seq).unwrap_or(b.seq + 1);
    (v, b.seq, oldest)
}

/// Counters since process start.
pub fn stats() -> TelemetryStats {
    bus().stats
}

/// Parses `topics=a,b` (empty = all). Errors on more than MAX_TOPICS or an invalid name.
pub fn parse_filter(q: Option<&str>) -> Result<Vec<String>, &'static str> {
    let Some(q) = q.filter(|s| !s.is_empty()) else {
        return Ok(Vec::new());
    };
    let v: Vec<String> = q.split(',').map(|s| s.trim().to_string()).collect();
    if v.len() > MAX_TOPICS {
        return Err("too many topics (max 32)");
    }
    if v.iter().any(|t| !valid_name(t)) {
        return Err("invalid topic name");
    }
    Ok(v)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_are_allow_listed() {
        assert!(valid_name("db.twin_sync"));
        assert!(!valid_name("Db Twin"));
        assert!(!valid_name("db\ntwin"));
        assert!(parse_filter(Some("db.twin,BAD")).is_err());
        assert_eq!(parse_filter(Some("")).unwrap(), Vec::<String>::new());
    }

    /// Trailing edge: the last value of a burst is delivered by `flush_due` after its frame, and every
    /// valid publish is either delivered or counted in a later event's `coalesced`.
    #[test]
    fn burst_is_coalesced_then_flushed() {
        enable(true);
        let sub = subscribe().unwrap();
        for i in 0..=50u32 {
            publish(
                "unit.flush",
                "burst",
                TelemetryKind::Progress,
                f64::from(i),
                Some(50.0),
                false,
            );
        }
        std::thread::sleep(FRAME + Duration::from_millis(5));
        flush_due();
        let mut got = Vec::new();
        while let Some(e) = sub.try_recv() {
            if e.topic == "unit.flush" {
                got.push(e);
            }
        }
        assert!(got.len() >= 2 && got.len() < 51, "{}", got.len());
        assert_eq!(got.last().unwrap().value, 50.0);
        assert_eq!(got.iter().map(|e| 1 + e.coalesced).sum::<u64>(), 51);
        let (page, last, oldest) = since(got[0].seq - 1, &["unit.flush".to_string()], 10);
        assert_eq!(page.len(), got.len());
        assert!(last >= got.last().unwrap().seq && oldest <= got[0].seq);
    }
}
