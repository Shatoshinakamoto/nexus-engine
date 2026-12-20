// =============================================================================
// File: crates/nexus-runtime/src/realtime_thalamus.rs
// Purpose: NNS-8 route wiring (2026-12-12): one `ThalamusMux` session per realtime
//          voice socket (`realtime_ws.rs`, UNX-RUN-11). Opt-in with
//          `NEXUS_REALTIME_THALAMUS=1`. The socket's decoded audio chunks and its
//          control signals (barge-in, `response.cancel`) travel as typed packets
//          through the process-wide mux, so the realtime channel shows up in the
//          mux counters next to every other live back end and a barge-in raises the
//          session's interrupt flag before anything is queued (neuro_thalamus.rs).
//          The voice-activity detector and Whisper still run in the socket task:
//          the duplex test (NEURO-SYNAPTIC-PLAN 7.16) measured them fast enough
//          there, so they were not moved into receptors.
// Inputs:  decoded PCM samples and control signals from `realtime_ws.rs` (already
//          size-checked there); nothing client-controlled reaches this file raw.
// Outputs: mux packets; counters (`stats_json`).
// Trust boundary: in-process only.
// Security controls:
//   - CWE-400: the mux caps sessions (= realtime `MAX_CHANNELS`), queue depth,
//     in-flight packets per session and payload size; a full queue drops the
//     metering packet (back-pressure), it never blocks the socket.
//   - CWE-664: the mux session is closed when the link is dropped (socket end).
//   - Deny by default: off unless the environment switch is exactly `1`.
// Dependencies: crate::neuro_thalamus only; no new crates.
// =============================================================================

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};

use crate::neuro_thalamus::{Control, Packet, PacketKind, ThalamusConfig, ThalamusMux};

/// Environment switch for the wiring (exactly `1` turns it on).
pub const ENV_SWITCH: &str = "NEXUS_REALTIME_THALAMUS";

static NEXT_SESSION: AtomicU64 = AtomicU64::new(1);

/// The process-wide mux for realtime sockets, built on first use when the switch is on.
///
/// Returns `None` when the switch is off or the mux could not start (the socket then works exactly as before).
pub fn shared_mux() -> Option<&'static ThalamusMux> {
    static MUX: OnceLock<Option<ThalamusMux>> = OnceLock::new();
    MUX.get_or_init(|| {
        if std::env::var(ENV_SWITCH).ok().as_deref() != Some("1") {
            return None;
        }
        new_mux().ok()
    })
    .as_ref()
}

/// A mux sized for realtime sockets with the metering receptor attached.
///
/// # Errors
/// A configuration or thread start failure (fixed message).
pub fn new_mux() -> Result<ThalamusMux, String> {
    let cfg = ThalamusConfig {
        // SECURITY: no more mux sessions than realtime channels (CWE-400).
        max_sessions: crate::realtime::MAX_CHANNELS,
        queue_per_receptor: 256,
        max_in_flight_per_session: 128,
        // A realtime audio chunk is at most 64 KiB of PCM16 = 32k samples = 128 KiB as f32.
        max_packet_bytes: 256 * 1024,
    };
    let mux = ThalamusMux::new(cfg)?;
    // The receptor only meters: packets are counted by the mux; the handler returns at once so the worker thread
    // sleeps in its bounded channel between packets (no polling).
    mux.attach(
        "realtime-meter",
        &[PacketKind::Audio, PacketKind::Control],
        |_env, _d| {},
    )?;
    Ok(mux)
}

/// One realtime socket's mux session. Dropping it closes the session.
pub struct MuxLink {
    mux: &'static ThalamusMux,
    sid: u64,
}

impl MuxLink {
    /// Opens a session on the shared mux, or `None` when the wiring is off or the mux is full.
    pub fn open() -> Option<MuxLink> {
        Self::open_on(shared_mux()?)
    }

    /// Opens a session on `mux` (tests pass their own leaked mux).
    pub fn open_on(mux: &'static ThalamusMux) -> Option<MuxLink> {
        let sid = NEXT_SESSION.fetch_add(1, Ordering::Relaxed);
        mux.open(sid).ok()?;
        Some(MuxLink { mux, sid })
    }

    /// The mux session id (diagnostics only).
    pub fn id(&self) -> u64 {
        self.sid
    }

    /// Sends a decoded audio chunk. A full queue drops the packet (metering only, never blocks the socket).
    pub fn audio(&self, samples: &[f32]) {
        let _ = self
            .mux
            .send(self.sid, Packet::Audio(Arc::new(samples.to_vec())));
    }

    /// Barge-in or cancel: raises the session's interrupt flag through the mux (before anything is queued).
    pub fn interrupt(&self) {
        let _ = self.mux.send(self.sid, Packet::Control(Control::Interrupt));
    }

    /// True once an interrupt was raised for this session and not yet cleared by `new_response`.
    pub fn interrupted(&self) -> bool {
        self.mux
            .interrupt_flag(self.sid)
            .is_some_and(|f| f.load(Ordering::Acquire))
    }

    /// A new response starts: clear the session's interrupt flag. The response keeps its own cancel flag, so an
    /// older response that is still winding down is never un-cancelled by this.
    pub fn new_response(&self) {
        if let Some(f) = self.mux.interrupt_flag(self.sid) {
            f.store(false, Ordering::Release);
        }
    }
}

impl Drop for MuxLink {
    fn drop(&mut self) {
        // SECURITY: CWE-664 - the session never outlives its socket.
        self.mux.close(self.sid);
    }
}

/// Counters of the shared mux as JSON, or `None` when the wiring is off.
pub fn stats_json() -> Option<serde_json::Value> {
    shared_mux().and_then(|m| serde_json::to_value(m.stats()).ok())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn leaked() -> &'static ThalamusMux {
        Box::leak(Box::new(new_mux().unwrap()))
    }

    #[test]
    fn a_link_carries_audio_and_interrupts_and_closes_on_drop() {
        let mux = leaked();
        let link = MuxLink::open_on(mux).unwrap();
        link.audio(&[0.0; 1600]);
        assert!(!link.interrupted());
        link.interrupt();
        // The flag is raised before the packet is queued, so it is visible at once.
        assert!(link.interrupted());
        link.new_response();
        assert!(!link.interrupted());
        let before = mux.stats();
        assert_eq!(before.sessions, 1);
        drop(link);
        assert_eq!(mux.stats().sessions, 0);
    }

    #[test]
    fn sessions_are_capped_at_the_realtime_channel_limit() {
        let mux = leaked();
        let links: Vec<_> = (0..crate::realtime::MAX_CHANNELS)
            .map(|_| MuxLink::open_on(mux).unwrap())
            .collect();
        // SECURITY: one more socket than channels gets no mux session (CWE-400); the socket still works without it.
        assert!(MuxLink::open_on(mux).is_none());
        drop(links);
        assert!(MuxLink::open_on(mux).is_some());
    }

    #[test]
    fn an_oversized_chunk_is_refused_not_queued() {
        let mux = leaked();
        let link = MuxLink::open_on(mux).unwrap();
        let refused = mux.stats().refused;
        link.audio(&vec![0.0; 70_000]);
        assert_eq!(mux.stats().refused, refused + 1);
    }
}
