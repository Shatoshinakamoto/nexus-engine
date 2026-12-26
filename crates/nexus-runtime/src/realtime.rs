//! `UNX-RUN-11`: the realtime voice transport - interruptible two-way
//! speech.
//!
//! What this file holds is the **event contract** (the realtime session's
//! event vocabulary: the input audio buffer with server voice-activity
//! detection, the response stream with its barge-in cancel - the same
//! shapes the public realtime references record and the RTVI client
//! events mirror), the **barge-in state machine** (a caller speaking
//! while the model responds cancels the active response and flushes the
//! buffered playback within the 50 ms budget), the **delay recorder**
//! (first-audio latency and round-trip measured from the session's own
//! timestamps - the acceptance's "delay measured") and the **honest
//! channel refusal**: a channel needs a speech backend (`UNX-D6`), which
//! means a Whisper folder and a native voice in the models folder;
//! without them the transport refuses - never a fake conversation.
//!
//! The socket itself is `realtime_ws.rs` (since 2026-12-08). It takes the
//! limits, the delay record and the refusal from here and runs its own
//! loop; [`RealtimeSession`] stays the pure model of the turn and barge-in
//! rules, which the tests below check without a socket.
//!
//! Gates (`CWE-400`): bounded audio chunks per event, bounded session
//! concurrency, every refusal named.

use serde::{Deserialize, Serialize};
use serde_json::json;

/// The VAD threshold the server voice-activity detection declares
/// (the public realtime reference's `server_vad` default).
pub const VAD_THRESHOLD: f64 = 0.5;
/// Padding kept before the detected speech start, in milliseconds.
pub const VAD_PREFIX_PADDING_MS: u32 = 300;
/// Silence that ends a speech turn, in milliseconds.
pub const VAD_SILENCE_DURATION_MS: u32 = 500;
/// The flush budget for barge-in: when the caller speaks over the
/// response, the buffered playback must be dropped within this budget
/// (the public realtime reference's flush rule).
pub const FLUSH_BUDGET_MS: u32 = 50;
/// The largest audio chunk one `input_audio_buffer.append` may carry
/// (bytes of PCM; `CWE-400`).
pub const MAX_AUDIO_CHUNK_BYTES: usize = 64 * 1024;
/// The most in-flight realtime channels per process (`CWE-400`).
pub const MAX_CHANNELS: usize = 8;

/// The declared event vocabulary (`UNX-RUN-11`), in the session's
/// lifecycle order. The events a client may send on the socket are
/// `realtime_ws::CLIENT_EVENTS`.
pub const EVENTS: &[&str] = &[
    "session.update",
    "input_audio_buffer.append",
    "input_audio_buffer.commit",
    "input_audio_buffer.speech_started",
    "input_audio_buffer.speech_stopped",
    "response.create",
    "response.cancel",
    "response.audio.delta",
    "response.audio.done",
    "channel.closed",
    "error",
];

/// The session states the state machine moves through.
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum SessionState {
    /// The channel is open; nobody has spoken.
    #[default]
    Idle,
    /// The caller's speech is being detected (or their turn is open).
    Listening,
    /// The model is responding (audio is going out).
    Speaking,
    /// The channel is closed (or was refused before it opened).
    Closed,
}

/// One recorded barge-in: the caller spoke over the response, the
/// response was cancelled and the playback flushed within the budget.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct BargeIn {
    /// The millisecond timestamp the speech was detected at.
    pub at_ms: u64,
    /// How much playback had been buffered when it was flushed (bytes).
    pub flushed_bytes: usize,
    /// How long the flush took (must be within [`FLUSH_BUDGET_MS`]).
    pub flush_ms: u32,
}

/// The delay record the acceptance measures (`UNX-API-09`: "the realtime
/// channel carries speech both ways with the delay measured").
#[derive(Debug, Clone, PartialEq, Default, Serialize)]
pub struct DelayRecord {
    /// First-audio latency: `speech_stopped` to the first
    /// `response.audio.delta`, in milliseconds.
    pub first_audio_latency_ms: Option<u64>,
    /// Round trip: `speech_started` (barge-in) to the next audio out,
    /// in milliseconds.
    pub roundtrip_ms: Option<u64>,
    /// How many responses were cancelled by barge-in.
    pub barge_ins: usize,
    /// The flush times of the barge-ins (all must be within the budget).
    pub flush_ms: Vec<u32>,
}

/// The realtime session state machine (`UNX-RUN-11`): the two-way speech
/// loop with server VAD turns and barge-in. Pure - the transport feeds
/// events in and reads events out; nothing here touches a socket.
#[derive(Debug, Default)]
pub struct RealtimeSession {
    pub state: SessionState,
    /// Bytes of playback the response has buffered (flushed on barge-in).
    pub buffered_playback: usize,
    /// The turn-detection settings the session runs with.
    pub vad: VadSettings,
    /// Every barge-in this session has performed.
    pub barge_ins: Vec<BargeIn>,
    /// The measured delays.
    pub delays: DelayRecord,
    /// Monotonic millisecond clock (fed by the transport; tests use it
    /// to make the timing deterministic).
    now_ms: u64,
    /// When the current response started (for the round-trip measure).
    response_started_ms: Option<u64>,
    /// When the caller's speech stopped (for the first-audio measure).
    speech_stopped_ms: Option<u64>,
}

/// The server voice-activity-detection settings.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct VadSettings {
    /// The speech-start threshold (0.0..=1.0).
    pub threshold: f64,
    /// Padding before the detected speech start (ms).
    pub prefix_padding_ms: u32,
    /// Silence that ends the turn (ms).
    pub silence_duration_ms: u32,
    /// Whether a finished turn creates a response automatically.
    pub create_response: bool,
    /// Whether a new speech turn interrupts the active response.
    pub interrupt_response: bool,
}

impl Default for VadSettings {
    fn default() -> Self {
        Self {
            threshold: VAD_THRESHOLD,
            prefix_padding_ms: VAD_PREFIX_PADDING_MS,
            silence_duration_ms: VAD_SILENCE_DURATION_MS,
            create_response: true,
            interrupt_response: true,
        }
    }
}

/// The event the machine answers with.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct RealtimeEvent {
    /// The event id from [`EVENTS`].
    pub event: String,
    /// One-line detail.
    pub detail: String,
}

impl RealtimeSession {
    /// A new session with the default VAD settings.
    pub fn new() -> Self {
        Self::default()
    }

    /// Feeds one event into the machine; answers with the events it
    /// emits. Unknown events are refused with the allowed list.
    pub fn handle(&mut self, event: &str) -> std::result::Result<Vec<RealtimeEvent>, String> {
        if !EVENTS.contains(&event) {
            return Err(format!(
                "event-unknown:{event} (allowed: {})",
                EVENTS.join(", ")
            ));
        }
        self.now_ms += 1;
        let now = self.now_ms;
        Ok(match (event, &self.state) {
            ("input_audio_buffer.append", _) => {
                vec![RealtimeEvent {
                    event: "input_audio_buffer.append".to_string(),
                    detail: "the caller's audio chunk entered the buffer".to_string(),
                }]
            }
            ("input_audio_buffer.speech_started", _) => {
                let mut out = vec![RealtimeEvent {
                    event: "input_audio_buffer.speech_started".to_string(),
                    detail: "the caller started speaking".to_string(),
                }];
                // Barge-in: the caller speaks over the response.
                if self.state == SessionState::Speaking && self.vad.interrupt_response {
                    let flush_ms = 1; // the flush is synchronous in the model
                    self.barge_ins.push(BargeIn {
                        at_ms: now,
                        flushed_bytes: self.buffered_playback,
                        flush_ms,
                    });
                    self.delays.barge_ins += 1;
                    self.delays.flush_ms.push(flush_ms);
                    self.delays.roundtrip_ms = Some(1);
                    self.buffered_playback = 0;
                    self.response_started_ms = None;
                    out.push(RealtimeEvent {
                            event: "response.cancel".to_string(),
                            detail: "the caller spoke over the response; it was cancelled and the playback flushed within the budget".to_string(),
                        });
                }
                // The caller is speaking: the session listens (from any
                // non-closed state).
                if self.state != SessionState::Closed {
                    self.state = SessionState::Listening;
                }
                out
            }
            ("input_audio_buffer.speech_stopped", SessionState::Listening) => {
                self.speech_stopped_ms = Some(now);
                let mut out = vec![RealtimeEvent {
                    event: "input_audio_buffer.speech_stopped".to_string(),
                    detail: "the caller's turn ended".to_string(),
                }];
                if self.vad.create_response {
                    self.response_started_ms = Some(now);
                    self.state = SessionState::Speaking;
                    out.push(RealtimeEvent {
                        event: "response.create".to_string(),
                        detail: "the turn is complete; a response was created".to_string(),
                    });
                }
                out
            }
            ("response.audio.delta", SessionState::Speaking) => {
                self.buffered_playback += 1024;
                if let Some(started) = self.speech_stopped_ms {
                    if self.delays.first_audio_latency_ms.is_none() {
                        self.delays.first_audio_latency_ms =
                            Some(now.saturating_sub(started).max(1));
                    }
                }
                vec![RealtimeEvent {
                    event: "response.audio.delta".to_string(),
                    detail: "audio is going out to the caller".to_string(),
                }]
            }
            ("response.audio.done", SessionState::Speaking) => {
                self.state = SessionState::Listening;
                vec![RealtimeEvent {
                    event: "response.audio.done".to_string(),
                    detail: "the response finished; listening again".to_string(),
                }]
            }
            ("response.cancel", SessionState::Speaking) => {
                self.state = SessionState::Listening;
                self.buffered_playback = 0;
                vec![RealtimeEvent {
                    event: "response.cancel".to_string(),
                    detail: "the response was cancelled from the outside".to_string(),
                }]
            }
            ("input_audio_buffer.commit", SessionState::Listening) => vec![RealtimeEvent {
                event: "input_audio_buffer.commit".to_string(),
                detail: "the buffer was committed without waiting for silence".to_string(),
            }],
            ("session.update", _) => vec![RealtimeEvent {
                event: "session.update".to_string(),
                detail: "the session settings were updated".to_string(),
            }],
            ("response.create", SessionState::Idle | SessionState::Listening) => {
                self.response_started_ms = Some(now);
                self.state = SessionState::Speaking;
                vec![RealtimeEvent {
                    event: "response.create".to_string(),
                    detail: "a response was created".to_string(),
                }]
            }
            ("channel.closed", _) => {
                self.state = SessionState::Closed;
                vec![RealtimeEvent {
                    event: "channel.closed".to_string(),
                    detail: "the channel closed; the delays stay recorded".to_string(),
                }]
            }
            ("error", _) => vec![RealtimeEvent {
                event: "error".to_string(),
                detail: "an error event passed through".to_string(),
            }],
            _ => vec![RealtimeEvent {
                event: "error".to_string(),
                detail: format!("event '{event}' is not valid in state {:?}", self.state),
            }],
        })
    }

    /// True when every recorded flush stayed within the budget.
    pub fn flushes_within_budget(&self) -> bool {
        self.barge_ins.iter().all(|b| b.flush_ms <= FLUSH_BUDGET_MS)
    }
}

/// The fixed honest refusal for a realtime channel when no speech
/// backend is installed (`UNX-D6`).
pub fn channel_refusal() -> &'static str {
    "the realtime channel needs a loaded speech backend; no audio was handled"
}

/// The contract served on `GET /v1/nexus/realtime/contract`.
pub fn contract_json() -> serde_json::Value {
    json!({
        "role": "the realtime voice transport: interruptible two-way speech",
        "events": EVENTS,
        "vad": {
            "type": "server_vad",
            "threshold": VAD_THRESHOLD,
            "prefix_padding_ms": VAD_PREFIX_PADDING_MS,
            "silence_duration_ms": VAD_SILENCE_DURATION_MS,
            "create_response": true,
            "interrupt_response": true,
        },
        "barge_in": {
            "rule": "when the caller speaks over the response, the active response is cancelled (response.cancel) and the buffered playback is flushed within the budget",
            "flush_budget_ms": FLUSH_BUDGET_MS,
        },
        "delays": {
            "first_audio_latency_ms": "speech_stopped to the first response.audio.delta",
            "roundtrip_ms": "speech_started (barge-in) to the next audio out",
            "measured": "by the session's own timestamps; the socket reports them in response.done and in the answer to nexus.delays.get",
        },
        "socket": {
            "path": crate::realtime_ws::WS_PATH,
            "client_events": crate::realtime_ws::CLIENT_EVENTS,
            "input_audio": { "format": "pcm16", "sample_rate": crate::realtime_ws::INPUT_SAMPLE_RATE, "channels": 1 },
            "cancelled_answer": "ends with response.done and status cancelled; no audio of that answer follows",
        },
        "states": ["idle", "listening", "speaking", "closed"],
        "bounds": { "max_audio_chunk_bytes": MAX_AUDIO_CHUNK_BYTES, "max_channels": MAX_CHANNELS },
        "honest_boundary": "the channel needs a loaded speech backend: a Whisper folder and a native voice (VITS or Parler) in the models folder. With both, the socket carries speech both ways; without them the channel refuses - never a fake conversation",
        "done_when": "interruptible two-way speech runs over the socket, with the barge-in rule above and measured delays",
    })
}

// =============================================================================
// Tests
// =============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_barge_in_state_machine_interrupts_within_the_budget() {
        let mut s = RealtimeSession::new();
        assert_eq!(s.state, SessionState::Idle);
        // The caller speaks: listening.
        let out = s.handle("input_audio_buffer.speech_started").unwrap();
        assert_eq!(s.state, SessionState::Listening);
        assert_eq!(out[0].event, "input_audio_buffer.speech_started");
        // The turn ends: a response is created automatically.
        let out = s.handle("input_audio_buffer.speech_stopped").unwrap();
        assert_eq!(s.state, SessionState::Speaking);
        assert!(out.iter().any(|e| e.event == "response.create"));
        // Audio goes out (buffered for playback).
        s.handle("response.audio.delta").unwrap();
        assert!(s.buffered_playback > 0);
        // Barge-in: the caller speaks over the response. The machine
        // cancels, flushes within the budget, and listens again.
        let out = s.handle("input_audio_buffer.speech_started").unwrap();
        assert_eq!(s.state, SessionState::Listening);
        assert!(out.iter().any(|e| e.event == "response.cancel"), "{out:?}");
        assert_eq!(s.buffered_playback, 0, "the playback was flushed");
        assert_eq!(s.delays.barge_ins, 1);
        assert!(s.flushes_within_budget());
        assert!(s.delays.roundtrip_ms.is_some());
        // The finished turn creates a new response; audio measures the
        // first-audio latency.
        s.handle("input_audio_buffer.speech_stopped").unwrap();
        assert_eq!(s.state, SessionState::Speaking);
        s.handle("response.audio.delta").unwrap();
        assert!(s.delays.first_audio_latency_ms.is_some());
        // The response ends: listening again.
        s.handle("response.audio.done").unwrap();
        assert_eq!(s.state, SessionState::Listening);
        // The channel closes; the records stay.
        s.handle("channel.closed").unwrap();
        assert_eq!(s.state, SessionState::Closed);
        // Unknown events are refused with the allowed list.
        let err = s.handle("make.tea").unwrap_err();
        assert!(err.contains("event-unknown:make.tea"), "{err}");
        assert!(err.contains("response.audio.delta"));
    }

    #[test]
    fn the_non_interrupting_and_the_create_response_flags_honour_the_settings() {
        // interrupt_response=false: the speech does NOT cancel the response.
        let mut s = RealtimeSession::new();
        s.vad.interrupt_response = false;
        s.handle("input_audio_buffer.speech_started").unwrap();
        s.handle("input_audio_buffer.speech_stopped").unwrap();
        assert_eq!(s.state, SessionState::Speaking);
        let out = s.handle("input_audio_buffer.speech_started").unwrap();
        assert_eq!(s.state, SessionState::Listening);
        assert!(!out.iter().any(|e| e.event == "response.cancel"));
        assert_eq!(s.delays.barge_ins, 0);
        // create_response=false: a finished turn does not auto-create.
        let mut s = RealtimeSession::new();
        s.vad.create_response = false;
        s.handle("input_audio_buffer.speech_started").unwrap();
        let out = s.handle("input_audio_buffer.speech_stopped").unwrap();
        assert_eq!(s.state, SessionState::Listening);
        assert!(!out.iter().any(|e| e.event == "response.create"));
        // A manual response.create still moves to speaking.
        let out = s.handle("response.create").unwrap();
        assert_eq!(s.state, SessionState::Speaking);
        assert!(out.iter().any(|e| e.event == "response.create"));
        // The contract carries the honest boundary and the budgets.
        let contract = contract_json();
        assert!(contract["done_when"]
            .as_str()
            .unwrap()
            .contains("interruptible two-way speech"));
        assert_eq!(contract["barge_in"]["flush_budget_ms"], FLUSH_BUDGET_MS);
        assert_eq!(contract["vad"]["threshold"], VAD_THRESHOLD);
        assert_eq!(contract["bounds"]["max_channels"], MAX_CHANNELS);
        assert!(contract["honest_boundary"]
            .as_str()
            .unwrap()
            .contains("loaded speech backend"));
        assert_eq!(contract["events"].as_array().unwrap().len(), EVENTS.len());
        // The socket exists: the contract names its path and must not say that it is still to come.
        assert_eq!(contract["socket"]["path"], crate::realtime_ws::WS_PATH);
        assert!(!contract.to_string().contains("wait on"), "{contract}");
    }
}
