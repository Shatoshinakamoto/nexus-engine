// =============================================================================
// File: crates/nexus-runtime/src/telemetry_bus.rs
// Purpose: Real-time telemetry stream for the desktop UI and CLI, the shared fourth mode
//          "telemetry" profile quality (2026-12-08). Subsystems publish small structured events
//          (progress, coverage, epistemic metrics); dashboards subscribe over SSE at
//          `GET /v1/nexus/telemetry/stream?topics=a,b` (management route) or read the recent ring
//          with `recent()`. Each (topic, id) is limited to 60 events per second: intermediate
//          updates inside one 1/60 s frame are coalesced (counted, not sent), and a final event
//          (`done = true`) is always delivered.
//
// Inputs:  publish calls from runtime code (trusted callers, still validated); SSE query string
//          (untrusted).
// Outputs: `TelemetryEvent` JSON over SSE; `recent()` snapshots; `stats()` counters.
// Security controls:
//   - CWE-200: events carry topic names, ids and numbers only (no prompts, no weights, no paths);
//     the route is a management route (token when configured).
//   - CWE-400: ring of RING_CAP events; broadcast channel bounded (slow subscribers get a
//     `lagged` event, never unbounded buffering); at most MAX_TOPICS filter topics; topic and id
//     strings capped; 60 Hz rate limit per (topic, id).
//   - CWE-20 / CWE-117: topic and id must match `[a-z0-9_.:-]{1,64}`; anything else is dropped,
//     so no control characters reach a log or a terminal.
//   - NaN/inf values are dropped (CWE-20).
// Dependencies: tokio (broadcast; already used), serde.
// =============================================================================

use std::collections::{HashMap, VecDeque};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

/// Recent events kept for `recent()`.
pub const RING_CAP: usize = 4096;
/// Broadcast channel depth per subscriber.
pub const CHANNEL_CAP: usize = 1024;
/// Most topics in one subscription filter.
pub const MAX_TOPICS: usize = 32;
/// Minimum gap between two delivered events of one topic (60 per second).
pub const FRAME: Duration = Duration::from_nanos(16_666_667);

/// Kind of metric.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TelemetryKind {
    Progress,
    Coverage,
    Epistemic,
}

/// One telemetry event.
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
    /// Updates of this topic coalesced since the previous delivered event.
    pub coalesced: u64,
}

/// Bus counters.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
pub struct TelemetryStats {
    pub published: u64,
    pub delivered: u64,
    pub coalesced: u64,
    pub dropped_invalid: u64,
}

struct Bus {
    ring: VecDeque<TelemetryEvent>,
    last_sent: HashMap<String, Instant>,
    pending_coalesced: HashMap<String, u64>,
    stats: TelemetryStats,
    seq: u64,
    tx: tokio::sync::broadcast::Sender<TelemetryEvent>,
}

static BUS: OnceLock<Mutex<Bus>> = OnceLock::new();

fn bus() -> std::sync::MutexGuard<'static, Bus> {
    BUS.get_or_init(|| {
        let (tx, _) = tokio::sync::broadcast::channel(CHANNEL_CAP);
        Mutex::new(Bus {
            ring: VecDeque::new(),
            last_sent: HashMap::new(),
            pending_coalesced: HashMap::new(),
            stats: TelemetryStats::default(),
            seq: 0,
            tx,
        })
    })
    .lock()
    .unwrap_or_else(|p| p.into_inner())
}

/// True for `[a-z0-9_.:-]{1,64}` (topics, ids, filter entries).
pub fn valid_name(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.bytes().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b'.' | b':' | b'-')
        })
}

/// Maps any id to a valid telemetry id: lower-cased, disallowed bytes dropped, at most 64 bytes.
pub fn id_of(s: &str) -> String {
    let v: String = s
        .chars()
        .map(|c| c.to_ascii_lowercase())
        .filter(|c| {
            c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '_' | '.' | ':' | '-')
        })
        .take(64)
        .collect();
    if v.is_empty() {
        "x".into()
    } else {
        v
    }
}

/// Publishes one metric. Returns true when delivered now, false when coalesced or invalid.
pub fn publish(
    topic: &str,
    id: &str,
    kind: TelemetryKind,
    value: f64,
    total: Option<f64>,
    done: bool,
) -> bool {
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
    // Rate limit per (topic, id): each job or branch streams at most 60 events per second.
    let key = format!("{topic}/{id}");
    if !done {
        if let Some(last) = b.last_sent.get(&key) {
            if now.duration_since(*last) < FRAME {
                *b.pending_coalesced.entry(key).or_insert(0) += 1;
                b.stats.coalesced += 1;
                return false;
            }
        }
    }
    b.seq += 1;
    let coalesced = b.pending_coalesced.remove(&key).unwrap_or(0);
    let ev = TelemetryEvent {
        seq: b.seq,
        at_unix_ms: SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0),
        topic: topic.to_string(),
        id: id.to_string(),
        kind,
        value,
        total,
        done,
        coalesced,
    };
    b.last_sent.insert(key, now);
    if b.last_sent.len() > 4 * RING_CAP {
        // SECURITY: bound the per-topic map (CWE-400); forgetting a topic only relaxes its rate limit once.
        b.last_sent.clear();
    }
    if b.ring.len() == RING_CAP {
        b.ring.pop_front();
    }
    b.ring.push_back(ev.clone());
    b.stats.delivered += 1;
    let _ = b.tx.send(ev); // no subscribers is fine
    true
}

/// Up to `n` most recent events of `topic` (or all topics), oldest first.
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

/// Counters since process start.
pub fn stats() -> TelemetryStats {
    bus().stats
}

/// A new subscription receiver.
pub fn subscribe() -> tokio::sync::broadcast::Receiver<TelemetryEvent> {
    bus().tx.subscribe()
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

/// Query for the SSE route.
#[derive(Debug, Default, Deserialize)]
pub struct StreamQuery {
    pub topics: Option<String>,
}

/// `GET /v1/nexus/telemetry/stream?topics=a,b`: SSE, one `telemetry` event per delivered metric;
/// a slow client gets a `lagged` event with the number of skipped events.
pub async fn handle_telemetry_stream(
    axum::extract::Query(q): axum::extract::Query<StreamQuery>,
) -> axum::response::Response {
    use axum::response::sse::{Event, KeepAlive, Sse};
    use axum::response::IntoResponse;
    let filter = match parse_filter(q.topics.as_deref()) {
        Ok(f) => f,
        Err(m) => return (axum::http::StatusCode::BAD_REQUEST, m).into_response(),
    };
    let rx = subscribe();
    let events = futures_util::stream::unfold((rx, filter), |(mut rx, filter)| async move {
        loop {
            match rx.recv().await {
                Ok(ev) => {
                    if filter.is_empty() || filter.contains(&ev.topic) {
                        let data = serde_json::to_string(&ev).unwrap_or_default();
                        return Some((
                            Ok::<Event, std::convert::Infallible>(
                                Event::default().event("telemetry").data(data),
                            ),
                            (rx, filter),
                        ));
                    }
                }
                Err(tokio::sync::broadcast::error::RecvError::Lagged(n)) => {
                    return Some((
                        Ok(Event::default()
                            .event("lagged")
                            .data(format!("{{\"skipped\":{n}}}"))),
                        (rx, filter),
                    ));
                }
                Err(tokio::sync::broadcast::error::RecvError::Closed) => return None,
            }
        }
    });
    Sse::new(events)
        .keep_alive(KeepAlive::default())
        .into_response()
}

/// Most events one `/recent` page returns (the desktop panel keeps the same number).
pub const RECENT_MAX: usize = 500;

/// Events with `seq > after` that match `filter` (empty = all), oldest first, at most `max` (the newest ones win),
/// plus the bus's latest sequence number.
///
/// Security: read-only copy of the bounded ring; `max` is clamped to RING_CAP (CWE-400).
pub fn since(after: u64, filter: &[String], max: usize) -> (Vec<TelemetryEvent>, u64) {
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
    (v, b.seq)
}

/// Query for the polling route.
#[derive(Debug, Default, Deserialize)]
pub struct RecentQuery {
    pub topics: Option<String>,
    /// Only events with a larger sequence number (0 = everything still in the ring).
    pub after: Option<u64>,
}

/// `GET /v1/nexus/telemetry/recent?topics=a,b&after=N`: JSON page for clients that cannot hold an SSE stream (the
/// desktop bridge, `nexus-runtime telemetry tail`). Returns `{events, stats, last_seq, ring_cap, oldest_seq}`.
/// A client that falls more than `ring_cap` events behind sees `oldest_seq > after + 1` and knows events were lost.
///
/// Security: behind the management token like the stream (the `/v1/nexus/telemetry/` prefix is in
/// MANAGEMENT_READ_PREFIXES, NIST AC-3); the topic filter is allow-listed by `parse_filter` (CWE-20); a page holds at
/// most RECENT_MAX events (CWE-400). Bad input gets a fixed 400 message, nothing echoed (CWE-209).
pub async fn handle_telemetry_recent(
    q: Result<axum::extract::Query<RecentQuery>, axum::extract::rejection::QueryRejection>,
) -> axum::response::Response {
    use axum::response::IntoResponse;
    let Ok(axum::extract::Query(q)) = q else {
        return (axum::http::StatusCode::BAD_REQUEST, "invalid query").into_response();
    };
    let filter = match parse_filter(q.topics.as_deref()) {
        Ok(f) => f,
        Err(m) => return (axum::http::StatusCode::BAD_REQUEST, m).into_response(),
    };
    let after = q.after.unwrap_or(0);
    let (events, last_seq) = since(after, &filter, RECENT_MAX);
    let oldest_seq = bus().ring.front().map(|e| e.seq).unwrap_or(last_seq + 1);
    axum::Json(serde_json::json!({
        "events": events,
        "stats": stats(),
        "last_seq": last_seq,
        "ring_cap": RING_CAP,
        "oldest_seq": oldest_seq,
    }))
    .into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn invalid_names_and_values_dropped() {
        assert!(!publish(
            "Bad Topic",
            "x",
            TelemetryKind::Progress,
            1.0,
            None,
            false
        ));
        assert!(!publish(
            "t",
            "x\n",
            TelemetryKind::Progress,
            1.0,
            None,
            false
        ));
        assert!(!publish(
            "unit-t",
            "x",
            TelemetryKind::Progress,
            f64::NAN,
            None,
            false
        ));
        assert!(parse_filter(Some("a,b")).unwrap().len() == 2);
        assert!(parse_filter(Some("a,B")).is_err());
    }

    #[test]
    fn rate_limit_coalesces_and_done_always_delivered() {
        let t = "unit-rate";
        assert!(publish(
            t,
            "j",
            TelemetryKind::Progress,
            0.0,
            Some(100.0),
            false
        ));
        let mut coalesced = 0;
        for i in 1..50 {
            if !publish(
                t,
                "j",
                TelemetryKind::Progress,
                i as f64,
                Some(100.0),
                false,
            ) {
                coalesced += 1;
            }
        }
        assert!(coalesced > 0);
        assert!(publish(
            t,
            "j",
            TelemetryKind::Progress,
            100.0,
            Some(100.0),
            true
        ));
        let r = recent(Some(t), 100);
        assert!(r.last().unwrap().done);
        let before = r.first().unwrap().seq - 1;
        let (page, last) = since(before, &[t.to_string()], RECENT_MAX);
        assert_eq!(page.len(), r.len());
        assert!(last >= page.last().unwrap().seq);
        assert!(since(last, &[], RECENT_MAX).0.is_empty());
        assert_eq!(
            r.iter().map(|e| e.coalesced).sum::<u64>() as usize,
            coalesced
        );
    }
}
