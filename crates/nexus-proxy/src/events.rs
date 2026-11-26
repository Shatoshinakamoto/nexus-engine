//! File: crates/nexus-proxy/src/events.rs
//!
//! Purpose: the proxy's live event stream (plan section 8, idea 9). Parts of the proxy report what just happened
//! (a tool ran, the airlock kept a large output, a failure was recorded, a chat turn's token counts) and
//! `GET /nexus/events` sends those reports to local viewers, such as the desktop app's Activity page, as
//! Server-Sent Events.
//!
//! Inputs/outputs: [`emit`] is called from inside the proxy; [`events_handler`] answers HTTP clients on the
//! loopback interface. Trust boundary: the HTTP client is any local process that can reach the proxy.
//!
//! Security controls:
//! - CWE-200 / CWE-532: an event carries ids, names and counts only, never prompt text, tool arguments, tool
//!   output or error text. Every text field goes through [`clean_label`], which drops control characters and
//!   caps the length (CWE-117, log injection into a viewer).
//! - CWE-400 / CWE-770: the hub keeps at most [`EVENT_BUFFER`] events per viewer and at most
//!   [`MAX_SUBSCRIBERS`] viewers at once; a further viewer gets HTTP 503. A slow viewer that falls behind gets a
//!   `lagged` notice with the number of dropped events instead of slowing the proxy down.
//! - NIST AU-12: the stream is a view of security-relevant activity (failures, airlock captures) for the owner.
//!
//! Dependencies: tokio's broadcast channel (already a dependency) and futures-util's `stream::unfold` (already a
//! dependency), so no new crate is added.

use std::convert::Infallible;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::OnceLock;
use std::time::Duration;

use axum::extract::Query;
use axum::http::StatusCode;
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use tokio::sync::{broadcast, watch};

/// Events kept for each viewer before the oldest are dropped for that viewer.
pub const EVENT_BUFFER: usize = 256;
/// Viewers connected at once; one more gets HTTP 503.
pub const MAX_SUBSCRIBERS: usize = 8;
/// Longest label (session id, tool name, model name) an event carries, in characters.
pub const MAX_LABEL_CHARS: usize = 128;

/// One event as viewers receive it.
///
/// `seq` grows by one for every event the process emits, so a viewer can tell when it missed some.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct NexusEvent {
    /// Process-wide sequence number, starting at 1.
    pub seq: u64,
    /// Milliseconds since the Unix epoch.
    pub at_ms: i64,
    /// One of `tool.executed`, `airlock.captured`, `failure.recorded`, `tokens.recorded`.
    pub kind: String,
    /// Ids and counts for this kind; never content.
    pub data: Value,
}

/// The process-wide hub. Held in a global so that every `AppState` (the server's and the ones tests build)
/// reports into one stream without changing how those states are built.
struct EventHub {
    tx: broadcast::Sender<NexusEvent>,
    seq: AtomicU64,
    subscribers: AtomicUsize,
    /// Turns true once when the server shuts down; every open stream then ends.
    closing: watch::Sender<bool>,
}

fn hub() -> &'static EventHub {
    static HUB: OnceLock<EventHub> = OnceLock::new();
    HUB.get_or_init(|| {
        let (tx, _) = broadcast::channel(EVENT_BUFFER);
        let (closing, _) = watch::channel(false);
        EventHub {
            tx,
            seq: AtomicU64::new(0),
            subscribers: AtomicUsize::new(0),
            closing,
        }
    })
}

/// Makes a text field safe to show: control characters removed, at most [`MAX_LABEL_CHARS`] characters.
///
/// # Security
/// Stops a crafted session id or tool name from injecting line breaks or terminal escapes into a viewer's log
/// (CWE-117) and stops a huge id from growing every event (CWE-400).
pub fn clean_label(raw: &str) -> String {
    raw.chars()
        .filter(|c| !c.is_control())
        .take(MAX_LABEL_CHARS)
        .collect()
}

fn now_ms() -> i64 {
    crate::cache::now_epoch_ms()
}

/// Sends one event to every connected viewer. Never blocks and never fails: with no viewers the event is dropped.
fn emit(kind: &str, data: Value) {
    let h = hub();
    let seq = h.seq.fetch_add(1, Ordering::Relaxed) + 1;
    // SECURITY: send() only errors when nobody listens; dropping the event then is the intended behaviour.
    let _ = h.tx.send(NexusEvent {
        seq,
        at_ms: now_ms(),
        kind: kind.to_string(),
        data,
    });
}

/// The offline switch changed (`UNX-SEC-13`); booleans only, no URLs or tokens.
pub fn offline_policy_changed(offline_mode: bool, allow_lan_p2p: bool) {
    emit(
        "offline.policy_changed",
        json!({
            "offline_mode": offline_mode,
            "allow_lan_p2p": allow_lan_p2p,
        }),
    );
}

/// An outbound connection was refused by the offline switch; the reason is the
/// fixed loopback-only message (host only, already sanitised by the policy).
pub fn outbound_blocked(reason: &str, blocked_outbound_attempts: u64) {
    emit(
        "offline.blocked",
        json!({
            "reason": clean_label(reason),
            "blocked_outbound_attempts": blocked_outbound_attempts,
        }),
    );
}

/// A tool call finished successfully (`cache_hit` true when the answer came from the tool cache).
pub fn tool_executed(
    session_id: &str,
    tool_name: &str,
    cache_hit: bool,
    artifact_id: Option<&str>,
) {
    emit(
        "tool.executed",
        json!({
            "session_id": clean_label(session_id),
            "tool": clean_label(tool_name),
            "cache_hit": cache_hit,
            "artifact_id": artifact_id.map(clean_label),
        }),
    );
}

/// The airlock kept a large output as an artifact; `source` says which part of the proxy asked
/// (`tool`, `chat` or `ingest`).
pub fn airlock_captured(session_id: &str, source: &str, artifact_id: &str) {
    emit(
        "airlock.captured",
        json!({
            "session_id": clean_label(session_id),
            "source": clean_label(source),
            "artifact_id": clean_label(artifact_id),
        }),
    );
}

/// The MCP gateway held a tool call for the owner's approval (backend idea 11); the arguments stay out.
pub fn approval_requested(session_id: &str, tool_name: &str, approval_id: &str) {
    emit(
        "approval.requested",
        json!({
            "session_id": clean_label(session_id),
            "tool": clean_label(tool_name),
            "approval_id": clean_label(approval_id),
        }),
    );
}

/// A failed tool call was recorded in failure memory. The error text is left out on purpose (CWE-209).
pub fn failure_recorded(session_id: &str, tool_name: &str) {
    emit(
        "failure.recorded",
        json!({ "session_id": clean_label(session_id), "tool": clean_label(tool_name) }),
    );
}

/// A chat or generate turn was packed; the counts are the ones the token ledger adds up.
pub fn tokens_recorded(
    session_id: &str,
    model: &str,
    original: usize,
    packed: usize,
    saved: usize,
) {
    emit(
        "tokens.recorded",
        json!({
            "session_id": clean_label(session_id),
            "model": clean_label(model),
            "original_tokens": original,
            "packed_tokens": packed,
            "tokens_saved": saved,
        }),
    );
}

/// Ends every open event stream. Called by the server's shutdown signal, because an SSE viewer never closes its
/// connection by itself and would otherwise hold the graceful shutdown open forever (CWE-404).
pub fn end_streams() {
    hub().closing.send_replace(true);
}

/// Query of `GET /nexus/events`.
#[derive(Debug, Default, Deserialize)]
pub struct EventsQuery {
    /// When given, only events of this session are sent.
    pub session_id: Option<String>,
}

/// Frees a viewer slot when its stream ends (client gone or server shutting down).
struct SubscriberSlot;

impl Drop for SubscriberSlot {
    fn drop(&mut self) {
        hub().subscribers.fetch_sub(1, Ordering::AcqRel);
    }
}

/// Takes a viewer slot, or `None` when [`MAX_SUBSCRIBERS`] are already connected.
fn take_slot() -> Option<SubscriberSlot> {
    let h = hub();
    // SECURITY: compare-and-swap so two clients racing for the last slot cannot both get it (CWE-362).
    // SECURITY: the slot is built only after the count was raised. `then_some(SubscriberSlot)` would build it
    // eagerly and drop it on refusal, and its Drop would lower a count it never raised, so the cap could be
    // exceeded (CWE-770).
    #[allow(clippy::unnecessary_lazy_evaluations)]
    take_below(&h.subscribers, MAX_SUBSCRIBERS).then(|| SubscriberSlot)
}

/// Adds one to `counter` when it is below `max`; returns whether a slot was taken.
///
/// A compare-and-swap loop, so two callers racing for the last slot cannot both get it (CWE-362, CWE-770). Written
/// out instead of `AtomicUsize::fetch_update`, which Rust 1.99 deprecates in favour of `try_update`, a name the
/// workspace's minimum Rust version (1.89) does not have yet.
fn take_below(counter: &AtomicUsize, max: usize) -> bool {
    let mut n = counter.load(Ordering::Acquire);
    while n < max {
        match counter.compare_exchange_weak(n, n + 1, Ordering::AcqRel, Ordering::Acquire) {
            Ok(_) => return true,
            Err(now) => n = now,
        }
    }
    false
}

/// Turns one event into an SSE frame, named after its kind.
fn frame(ev: &NexusEvent) -> Event {
    Event::default()
        .event(ev.kind.clone())
        .id(ev.seq.to_string())
        .data(serde_json::to_string(ev).unwrap_or_else(|_| "{}".to_string()))
}

/// `GET /nexus/events`: live events as Server-Sent Events, with a keep-alive comment every 15 seconds.
///
/// Returns HTTP 503 with a fixed message when [`MAX_SUBSCRIBERS`] viewers are already connected.
///
/// # Security
/// Read-only, ids and counts only (see the module notes). The optional `session_id` filter is compared after
/// [`clean_label`], the same cleaning the events went through.
pub async fn events_handler(Query(q): Query<EventsQuery>) -> Response {
    let Some(slot) = take_slot() else {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            axum::Json(json!({ "error": "too many event viewers are connected; try again later" })),
        )
            .into_response();
    };
    let filter = q
        .session_id
        .as_deref()
        .map(clean_label)
        .filter(|s| !s.is_empty());
    let rx = hub().tx.subscribe();
    let closing = hub().closing.subscribe();
    let stream = futures_util::stream::unfold(
        (rx, slot, filter, closing),
        |(mut rx, slot, filter, mut closing)| async move {
            loop {
                if *closing.borrow() {
                    return None;
                }
                let next = tokio::select! {
                    r = rx.recv() => r,
                    // SECURITY: the stream ends when the server shuts down, so shutdown cannot hang (CWE-404).
                    _ = closing.changed() => return None,
                };
                match next {
                    Ok(ev) => {
                        let wanted = match &filter {
                            Some(f) => {
                                ev.data.get("session_id").and_then(Value::as_str)
                                    == Some(f.as_str())
                            }
                            None => true,
                        };
                        if wanted {
                            return Some((
                                Ok::<Event, Infallible>(frame(&ev)),
                                (rx, slot, filter, closing),
                            ));
                        }
                    }
                    // SECURITY: a slow viewer is told how many events it missed instead of holding the proxy back.
                    Err(broadcast::error::RecvError::Lagged(skipped)) => {
                        let notice = Event::default()
                            .event("lagged")
                            .data(json!({ "skipped": skipped }).to_string());
                        return Some((Ok(notice), (rx, slot, filter, closing)));
                    }
                    Err(broadcast::error::RecvError::Closed) => return None,
                }
            }
        },
    );
    Sse::new(stream)
        .keep_alive(KeepAlive::new().interval(Duration::from_secs(15)))
        .into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn take_below_stops_at_the_cap_even_when_raced() {
        let c = AtomicUsize::new(0);
        assert!(take_below(&c, 2) && take_below(&c, 2));
        assert!(!take_below(&c, 2), "a third slot is refused");
        assert_eq!(c.load(Ordering::Acquire), 2);
        let c = std::sync::Arc::new(AtomicUsize::new(0));
        let taken: usize = (0..8)
            .map(|_| {
                let c = c.clone();
                std::thread::spawn(move || (0..1000).filter(|_| take_below(&c, 5)).count())
            })
            .collect::<Vec<_>>()
            .into_iter()
            .map(|h| h.join().unwrap())
            .sum();
        assert_eq!(taken, 5, "eight racing threads get five slots in all");
    }

    #[test]
    fn labels_lose_control_characters_and_are_capped() {
        assert_eq!(clean_label("a\nb\u{1b}[31mc"), "ab[31mc");
        assert_eq!(
            clean_label(&"x".repeat(500)).chars().count(),
            MAX_LABEL_CHARS
        );
    }

    #[tokio::test]
    async fn events_reach_a_subscriber_in_order_and_carry_no_content() {
        let mut rx = hub().tx.subscribe();
        let sid = "events-unit-test-session";
        failure_recorded(sid, "fs.read");
        tokens_recorded(sid, "llama3", 100, 40, 60);
        let mut got = Vec::new();
        while got.len() < 2 {
            let ev = rx.recv().await.expect("event");
            if ev.data["session_id"] == sid {
                got.push(ev);
            }
        }
        assert_eq!(got[0].kind, "failure.recorded");
        assert_eq!(got[1].kind, "tokens.recorded");
        assert!(got[1].seq > got[0].seq);
        assert_eq!(got[1].data["tokens_saved"], 60);
        assert!(
            got[0].data.get("error").is_none(),
            "the error text never reaches the stream"
        );
    }

    #[test]
    fn slots_are_capped() {
        // Other tests may hold slots briefly, so only check that the cap is never exceeded.
        let mut held = Vec::new();
        while let Some(s) = take_slot() {
            held.push(s);
            assert!(held.len() <= MAX_SUBSCRIBERS);
        }
        assert!(take_slot().is_none());
        drop(held);
        assert!(
            take_slot().is_some(),
            "a slot is free again once viewers leave"
        );
    }
}
