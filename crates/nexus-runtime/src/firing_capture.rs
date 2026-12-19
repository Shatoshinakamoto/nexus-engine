// =============================================================================
// File: crates/nexus-runtime/src/firing_capture.rs
// Purpose: Live neural firing capture for fourth mode CAP-114 ("Sparse Activation Topology Visualization
//          Stream / Live 3D Neural Firing Telemetry"). While switched on, every dense FFN block of a real
//          forward pass (engine.rs `run_dense_mlp_block`) hands its activation vector to `observe`, which keeps
//          the strongest cells of that layer as sparse `(layer, cell, activation norm, surprise)` events in a
//          fixed ring. Readers page the ring by a cursor as checksummed binary frames (the `NXFT` frame of
//          fourth_mode_iii_v_closure.rs):
//            - GET  /v1/nexus/telemetry/firing?after=<id>   one page (the desktop Runtime > Neural firing tab),
//            - GET  /v1/nexus/telemetry/firing/stream       Server-Sent Events, one `firing` frame per 60 Hz tick,
//            - POST /v1/nexus/telemetry/firing/capture      {"enabled": bool} switches capture on or off.
// Inputs:  activation vectors from the engine (trusted, in-process); cursors from management-token callers.
// Outputs: frames of numbers only: layer index, cell index, norm and surprise. No prompt text, token ids or
//          weights leave this module (CWE-200).
// Security:
//  - Off by default; when off `observe` is a single relaxed atomic load, so inference is unchanged (NIST CM-7).
//  - All three routes are management routes (token required, cross-origin refused; server.rs prefixes),
//    because firing patterns reveal what the machine is working on (NIST AC-3, CWE-306, CWE-200).
//  - Every buffer is bounded: ring RING_CAP events, TOP_CELLS per layer per token, the surprise table
//    MAX_TRACKED cells, a page MAX_PAGE events (CWE-400, CWE-770). Non-finite values are refused (CWE-20).
//  - Frames carry a SHA-256 tag; the desktop decoder checks length, magic, version and tag (CWE-345, CWE-20).
//  - The cursor is a plain u64 parsed by serde; a bad query gets a fixed 400 text (CWE-209).
// Dependencies: std (atomics, Mutex), sha2 through the frame encoder, base64 (already a runtime dependency),
//               axum / tokio / futures-util for the routes (already used by server.rs).
// =============================================================================

use crate::fourth_mode_iii_v_closure::{encode_firing_frame, FiringEvent, FramePacer};
use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{LazyLock, Mutex};

/// Activations per cell: the FFN intermediate vector is split into consecutive cells of this many values.
pub const CELL_SIZE: usize = 64;
/// Cells kept per layer per token (the sparse "firing" set: the strongest cells by activation norm).
pub const TOP_CELLS: usize = 16;
/// Events the ring keeps; the oldest are overwritten (and counted) when it is full.
pub const RING_CAP: usize = 65_536;
/// Most events one page or one stream frame carries.
pub const MAX_PAGE: usize = 4096;
/// Most (layer, cell) running means kept for the surprise value (bounded memory, CWE-770).
pub const MAX_TRACKED: usize = 1 << 20;
/// Weight of a new norm in a cell's running mean (exponential moving average).
const EMA_ALPHA: f32 = 0.1;

/// Whether capture is on. Off by default.
static ON: AtomicBool = AtomicBool::new(false);

/// Ring of captured events with absolute ids, plus the running means behind `surprise`.
struct Capture {
    /// (id, event), oldest first; ids increase by one per event.
    ring: VecDeque<(u64, FiringEvent)>,
    /// Id the next event gets (ids start at 1, so cursor 0 means "from the start").
    next_id: u64,
    /// Events overwritten before anyone could read them.
    overwritten: u64,
    /// Non-finite activations refused.
    refused: u64,
    /// Forward-pass layers observed while capture was on.
    layers_seen: u64,
    /// Running mean of each (layer, cell) norm.
    means: HashMap<(u16, u32), f32>,
}

static CAP: LazyLock<Mutex<Capture>> = LazyLock::new(|| {
    Mutex::new(Capture {
        ring: VecDeque::with_capacity(1024),
        next_id: 1,
        overwritten: 0,
        refused: 0,
        layers_seen: 0,
        means: HashMap::new(),
    })
});

/// Locks the capture state; a poisoned lock is recovered because the state is plain counters and numbers.
fn cap() -> std::sync::MutexGuard<'static, Capture> {
    CAP.lock().unwrap_or_else(|p| p.into_inner())
}

/// Switches capture on or off. Turning it on does not clear older events (cursors stay valid).
pub fn set_enabled(on: bool) {
    ON.store(on, Ordering::Relaxed);
}

/// True while capture is on.
pub fn is_enabled() -> bool {
    ON.load(Ordering::Relaxed)
}

/// Called by the engine with one layer's FFN activations (after the gate/up activation, before the down
/// projection). Keeps the TOP_CELLS strongest cells as firing events.
///
/// `surprise` is the cell's relative deviation from its own running mean norm, `(norm - mean) / (mean + 1e-6)`:
/// 0 for a cell firing as usual, positive when it fires harder than usual. It is a forward-only signal (the
/// runtime does not compute gradients during inference); docs/features/neural-firing-view.md says so.
///
/// Security: a no-op when capture is off; non-finite activations make the whole layer count as refused
/// (CWE-20); the layer index is clamped into u16 and the cell into u32 (CWE-190).
pub fn observe(layer: usize, acts: &[f32]) {
    if !ON.load(Ordering::Relaxed) || acts.is_empty() {
        return;
    }
    // Norm of every cell, computed outside the lock.
    let mut norms: Vec<(u32, f32)> = acts
        .chunks(CELL_SIZE)
        .enumerate()
        .map(|(i, c)| {
            (
                u32::try_from(i).unwrap_or(u32::MAX),
                c.iter().map(|v| v * v).sum::<f32>().sqrt(),
            )
        })
        .collect();
    let mut st = cap();
    st.layers_seen += 1;
    if norms.iter().any(|(_, n)| !n.is_finite()) {
        st.refused += 1;
        return;
    }
    let layer = u16::try_from(layer).unwrap_or(u16::MAX);
    // Strongest cells first; ties broken by the lower cell index so the order is deterministic.
    let k = TOP_CELLS.min(norms.len());
    norms.sort_unstable_by(|a, b| b.1.total_cmp(&a.1).then(a.0.cmp(&b.0)));
    norms.truncate(k);
    norms.sort_unstable_by_key(|(c, _)| *c);
    for (cell, norm) in norms {
        let key = (layer, cell);
        let mean = st.means.get(&key).copied();
        let surprise = match mean {
            Some(m) => (norm - m) / (m + 1e-6),
            None => 0.0,
        };
        let new_mean = match mean {
            Some(m) => m + EMA_ALPHA * (norm - m),
            None => norm,
        };
        // SECURITY: bounded table; once full, cells not seen before keep surprise 0 (CWE-770).
        if mean.is_some() || st.means.len() < MAX_TRACKED {
            st.means.insert(key, new_mean);
        }
        if !surprise.is_finite() {
            st.refused += 1;
            continue;
        }
        if st.ring.len() == RING_CAP {
            st.ring.pop_front();
            st.overwritten += 1;
        }
        let id = st.next_id;
        st.next_id += 1;
        st.ring.push_back((
            id,
            FiringEvent {
                layer,
                cell,
                norm,
                surprise,
            },
        ));
    }
}

/// One page of the ring after a cursor.
#[derive(Debug, Clone)]
pub struct FiringPage {
    /// `NXFT` frame: seq = id of the last event in the page (or the cursor when empty), dropped = events
    /// between the cursor and the oldest kept event that were overwritten before this read.
    pub frame: Vec<u8>,
    /// Events in the frame.
    pub events: usize,
    /// Id of the last event in the page (the next cursor).
    pub last_id: u64,
    /// Id of the oldest event still in the ring (`next_id` when empty).
    pub oldest_id: u64,
    /// Events missed by this cursor.
    pub missed: u64,
}

/// Events with id > `after`, oldest first, at most `max` (clamped to MAX_PAGE), encoded as one frame.
///
/// Security: read-only copy of the bounded ring (CWE-400).
pub fn page(after: u64, max: usize) -> FiringPage {
    let st = cap();
    let oldest_id = st.ring.front().map(|(i, _)| *i).unwrap_or(st.next_id);
    let missed = oldest_id.saturating_sub(after.saturating_add(1));
    let evs: Vec<(u64, FiringEvent)> = st
        .ring
        .iter()
        .filter(|(i, _)| *i > after)
        .take(max.min(MAX_PAGE))
        .copied()
        .collect();
    drop(st);
    let last_id = evs.last().map(|(i, _)| *i).unwrap_or(after);
    let list: Vec<FiringEvent> = evs.iter().map(|(_, e)| *e).collect();
    FiringPage {
        frame: encode_firing_frame(last_id, missed, &list),
        events: list.len(),
        last_id,
        oldest_id,
        missed,
    }
}

/// Id of the newest event so far (0 before any): a cursor that skips everything already captured.
pub fn cursor() -> u64 {
    cap().next_id - 1
}

/// Counters for the status fields of the page route.
pub fn stats() -> serde_json::Value {
    let st = cap();
    serde_json::json!({
        "next_id": st.next_id,
        "kept": st.ring.len(),
        "overwritten": st.overwritten,
        "refused": st.refused,
        "layers_seen": st.layers_seen,
    })
}

/// Query of the page and stream routes.
#[derive(Debug, Default, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FiringQuery {
    /// Cursor: only events with a larger id come back. Absent = 0 (from the start of the ring).
    pub after: Option<u64>,
}

/// `GET /v1/nexus/telemetry/firing?after=<id>`: one page as JSON with the frame in base64.
pub async fn handle_firing_page(
    q: Result<axum::extract::Query<FiringQuery>, axum::extract::rejection::QueryRejection>,
) -> axum::response::Response {
    use axum::response::IntoResponse;
    use base64::Engine;
    // SECURITY: fixed message for any malformed query, no parser detail echoed (CWE-209).
    let Ok(axum::extract::Query(q)) = q else {
        return (axum::http::StatusCode::BAD_REQUEST, "invalid query").into_response();
    };
    let p = page(q.after.unwrap_or(0), MAX_PAGE);
    axum::Json(serde_json::json!({
        "enabled": is_enabled(),
        "frame": base64::engine::general_purpose::STANDARD.encode(&p.frame),
        "events": p.events,
        "last_id": p.last_id,
        "oldest_id": p.oldest_id,
        "missed": p.missed,
        "cell_size": CELL_SIZE,
        "top_cells": TOP_CELLS,
        "ring_cap": RING_CAP,
        "stats": stats(),
    }))
    .into_response()
}

/// Body of the capture switch.
#[derive(Debug, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CaptureBody {
    pub enabled: bool,
}

/// `POST /v1/nexus/telemetry/firing/capture` `{"enabled": bool}`: switches capture on or off.
///
/// Security: management route (server.rs MANAGEMENT_PREFIXES); unknown keys refused (CWE-915); the change is
/// logged with a timestamp through tracing (NIST AU-2).
pub async fn handle_firing_capture(
    body: Result<axum::Json<CaptureBody>, axum::extract::rejection::JsonRejection>,
) -> axum::response::Response {
    use axum::response::IntoResponse;
    let Ok(axum::Json(b)) = body else {
        return (axum::http::StatusCode::BAD_REQUEST, "invalid body").into_response();
    };
    set_enabled(b.enabled);
    tracing::info!(enabled = b.enabled, "neural firing capture switched");
    axum::Json(serde_json::json!({ "enabled": b.enabled, "stats": stats() })).into_response()
}

/// Frames per second of the stream route.
pub const STREAM_FPS: u32 = 60;

/// `GET /v1/nexus/telemetry/firing/stream?after=<id>`: Server-Sent Events; on each 60 Hz tick that has new
/// events, one `firing` event whose data is the base64 frame. Ticks without new events send nothing (keep-alive
/// comments hold the connection).
pub async fn handle_firing_stream(
    q: Result<axum::extract::Query<FiringQuery>, axum::extract::rejection::QueryRejection>,
) -> axum::response::Response {
    use axum::response::sse::{Event, KeepAlive, Sse};
    use axum::response::IntoResponse;
    use base64::Engine;
    let Ok(axum::extract::Query(q)) = q else {
        return (axum::http::StatusCode::BAD_REQUEST, "invalid query").into_response();
    };
    let Ok(pacer) = FramePacer::new(STREAM_FPS) else {
        return (axum::http::StatusCode::INTERNAL_SERVER_ERROR, "pacer").into_response();
    };
    let start = q.after.unwrap_or(0);
    let events =
        futures_util::stream::unfold((start, pacer), |(mut after, mut pacer)| async move {
            loop {
                // Sleep to the next 1/60 s grid point, then send whatever arrived since the cursor.
                tokio::time::sleep(std::time::Duration::from_millis(4)).await;
                if !pacer.due(std::time::Instant::now()) {
                    continue;
                }
                let p = page(after, MAX_PAGE);
                if p.events == 0 && p.missed == 0 {
                    continue;
                }
                after = p.last_id;
                let data = base64::engine::general_purpose::STANDARD.encode(&p.frame);
                return Some((
                    Ok::<Event, std::convert::Infallible>(
                        Event::default().event("firing").data(data),
                    ),
                    (after, pacer),
                ));
            }
        });
    Sse::new(events)
        .keep_alive(KeepAlive::default())
        .into_response()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fourth_mode_iii_v_closure::decode_firing_frame;

    #[test]
    fn off_records_nothing_and_on_keeps_top_cells() {
        set_enabled(false);
        let before = page(0, MAX_PAGE).last_id;
        observe(0, &[1.0; 256]);
        assert_eq!(page(before, MAX_PAGE).events, 0);
        set_enabled(true);
        let mut acts = vec![0.0f32; CELL_SIZE * 40];
        for c in 0..40 {
            acts[c * CELL_SIZE] = c as f32;
        }
        observe(65_000, &acts);
        observe(65_000, &[f32::NAN; 64]);
        set_enabled(false);
        let p = page(before, MAX_PAGE);
        let (_, _, evs) = decode_firing_frame(&p.frame).unwrap();
        let mine: Vec<_> = evs.iter().filter(|e| e.layer == 65_000).collect();
        assert_eq!(mine.len(), TOP_CELLS);
        assert!(mine.iter().all(|e| e.cell >= 24));
    }
}
