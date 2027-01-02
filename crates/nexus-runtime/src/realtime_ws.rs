// =============================================================================
// Security references in this file: CWE-306, CWE-346, CWE-400, CWE-20, CWE-209, CWE-532, CWE-22 (cited in the comments below).
//
// File: crates/nexus-runtime/src/realtime_ws.rs
// Purpose: The realtime voice channel (UNX-RUN-11, 2026-12-08): a WebSocket at
//          `GET /v1/nexus/realtime/ws?model=<chat model>` that carries speech both
//          ways. The caller streams 16 kHz PCM16; the server finds the turns with
//          its own voice-activity detector (`speech_vad::StreamingVad`), writes the
//          turn down with the native Whisper backend, answers with the chosen chat
//          model, and speaks the answer sentence by sentence with the native voice
//          (VITS, else Parler) while the model is still writing. A caller who
//          speaks over the answer cancels it (barge-in): the queued audio is
//          dropped and the delays are measured on the wall clock.
// Inputs:  Untrusted JSON events from the client (event names follow the OpenAI
//          Realtime API: `session.update`, `input_audio_buffer.append` /
//          `commit` / `clear`, `response.create` / `cancel`) and base64 audio.
// Outputs: Server events (`session.created`, `input_audio_buffer.speech_started`
//          / `speech_stopped` / `committed`, the transcript, `response.*`,
//          `error`) with the measured delays; the spoken answer is stored with
//          its provenance mark like every other generated audio file.
// Trust boundary: everything on the socket is client controlled; the models
//          folder is local and read only.
// Security controls:
//   - CWE-306 / CWE-346: the upgrade is a management route (token required,
//     cross-origin refused by the management middleware in `server.rs`).
//   - CWE-400: at most `MAX_CHANNELS` channels; WebSocket messages at most
//     128 KiB; audio chunks at most 64 KiB; a turn at most 30 s; history at most
//     12 messages; answer at most 512 tokens; idle channels close after 5 min;
//     every queue is bounded.
//   - CWE-20: events are parsed into typed structs, unknown event names and
//     out-of-range settings are refused with the setting's name.
//   - W5-F6 / OGEC-SR-1: the transcript and every spoken sentence pass the
//     content gate before they are sent or spoken.
//   - EU AI Act Art. 50: the spoken answer is stored through `finish_output`
//     (provenance mark and record).
//   - CWE-209 / CWE-532: errors sent to the client are fixed strings; no audio
//     or text is logged.
// Dependencies: axum's WebSocket support (already a workspace feature), base64
//          (=0.22.1, already pinned), futures-util; no new crates.
// =============================================================================

use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::{Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use base64::Engine as _;
use serde::Deserialize;
use serde_json::{json, Value};

use crate::engine::NexusEngine;
use crate::media_content_gate::Stage;
use crate::media_safeguards::MediaKind;
use crate::realtime::{DelayRecord, FLUSH_BUDGET_MS, MAX_AUDIO_CHUNK_BYTES, MAX_CHANNELS};
use crate::sampler::GenParams;
use crate::server::RuntimeAppState;
use crate::speech_vad::{StreamingVad, VadEvent, VadParams};
use crate::tokenizer::ChatMessageInput;

/// The WebSocket path.
pub const WS_PATH: &str = "/v1/nexus/realtime/ws";
/// Input audio: mono PCM16 little-endian at this rate.
pub const INPUT_SAMPLE_RATE: usize = 16_000;
/// Largest WebSocket message (a 64 KiB chunk is about 87 KiB as base64).
pub const MAX_WS_MESSAGE_BYTES: usize = 128 * 1024;
/// Longest turn; a longer turn is committed at this length.
pub const MAX_TURN_SECONDS: usize = 30;
/// Conversation messages kept (oldest dropped first).
pub const MAX_HISTORY_MESSAGES: usize = 12;
/// Answer length (tokens): default and largest allowed.
pub const DEFAULT_RESPONSE_TOKENS: usize = 96;
pub const MAX_RESPONSE_TOKENS: usize = 512;
/// A channel with no client message for this long is closed.
pub const IDLE_TIMEOUT: Duration = Duration::from_secs(300);
/// Longest system instructions (characters).
pub const MAX_INSTRUCTIONS_CHARS: usize = 2000;
/// Longest text handed to the voice in one call (the speech route's own cap is 600).
const MAX_SENTENCE_CHARS: usize = 500;
/// Default system instructions.
pub const DEFAULT_INSTRUCTIONS: &str =
    "You are a helpful voice assistant. Answer in one or two short, plain sentences.";

/// Open channels (process wide).
static OPEN_CHANNELS: AtomicUsize = AtomicUsize::new(0);

/// Releases a channel slot when the channel ends.
struct ChannelSlot;
impl ChannelSlot {
    fn acquire() -> Option<Self> {
        OPEN_CHANNELS
            .try_update(Ordering::AcqRel, Ordering::Acquire, |n| {
                (n < MAX_CHANNELS).then_some(n + 1)
            })
            .ok()
            .map(|_| ChannelSlot)
    }
}
impl Drop for ChannelSlot {
    fn drop(&mut self) {
        OPEN_CHANNELS.fetch_sub(1, Ordering::AcqRel);
    }
}

/// Query of the upgrade request.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RealtimeWsQuery {
    /// The chat model that answers (any name `/v1/chat/completions` takes).
    pub model: String,
    /// The Whisper folder (default: the first installed one).
    #[serde(default)]
    pub asr_model: Option<String>,
}

/// True when both speech halves are installed: a Whisper folder and a native voice.
pub fn backends_installed(models_dir: &std::path::Path) -> bool {
    crate::speech_transcribe::find_whisper_dir(models_dir, "").is_some()
        && (crate::ogec_vits::find_vits_text_dir(models_dir).is_some()
            || crate::ogec_tts::find_parler_dir(models_dir).is_some())
}

fn refuse(status: StatusCode, msg: &str) -> Response {
    (
        status,
        Json(json!({"error": {"message": msg, "type": "realtime"}})),
    )
        .into_response()
}

/// `GET /v1/nexus/realtime/ws` - upgrades to the realtime voice channel.
///
/// Everything that can be refused is refused before the upgrade with a plain
/// HTTP status: a missing speech backend (503, the honest `UNX-D6` refusal),
/// a model that cannot be loaded (400/404), every channel in use (429).
///
/// # Security
/// Management route (token, same origin); the model name goes through the
/// runtime's own name validation in `get_or_load_engine` (CWE-22).
pub async fn handle_realtime_ws(
    State(state): State<Arc<RuntimeAppState>>,
    Query(q): Query<RealtimeWsQuery>,
    ws: WebSocketUpgrade,
) -> Response {
    let asr_name = q.asr_model.clone().unwrap_or_default();
    // SECURITY: CWE-22 - the Whisper name is allow-listed inside find_whisper_dir and only joined below the
    // models folder; an unknown name falls back to the first installed folder, never to a path.
    let Some(asr_dir) = crate::speech_transcribe::find_whisper_dir(&state.models_dir, &asr_name)
    else {
        return refuse(
            StatusCode::SERVICE_UNAVAILABLE,
            crate::realtime::channel_refusal(),
        );
    };
    if crate::ogec_vits::find_vits_text_dir(&state.models_dir).is_none()
        && crate::ogec_tts::find_parler_dir(&state.models_dir).is_none()
    {
        return refuse(
            StatusCode::SERVICE_UNAVAILABLE,
            crate::realtime::channel_refusal(),
        );
    }
    // SECURITY: CWE-400 - a fixed number of channels; the slot is released when the session ends.
    let Some(slot) = ChannelSlot::acquire() else {
        return refuse(
            StatusCode::TOO_MANY_REQUESTS,
            "realtime-channels-busy:8 channels are open",
        );
    };
    let engine = match state.get_or_load_engine(&q.model).await {
        Ok(e) => e,
        Err(_) => {
            return refuse(
                StatusCode::BAD_REQUEST,
                "model-unavailable:the chat model could not be loaded",
            )
        }
    };
    let asr_key = asr_dir
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_default();
    let model_name = q.model.clone();
    ws.max_message_size(MAX_WS_MESSAGE_BYTES)
        .max_frame_size(MAX_WS_MESSAGE_BYTES)
        .on_upgrade(move |sock| async move {
            let _slot = slot;
            session(state, sock, engine, model_name, asr_dir, asr_key).await
        })
}

// ---------------------------------------------------------------------------
// Settings
// ---------------------------------------------------------------------------

/// Session settings (`session.update`).
#[derive(Debug, Clone)]
struct Settings {
    instructions: String,
    /// `None` = no server VAD: the client commits turns itself.
    vad: Option<VadParams>,
    create_response: bool,
    interrupt_response: bool,
    max_tokens: usize,
    language: Option<String>,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            instructions: DEFAULT_INSTRUCTIONS.to_string(),
            vad: Some(VadParams::default()),
            create_response: true,
            interrupt_response: true,
            max_tokens: DEFAULT_RESPONSE_TOKENS,
            language: None,
        }
    }
}

impl Settings {
    fn to_json(&self) -> Value {
        json!({
            "instructions": self.instructions,
            "input_audio_format": "pcm16",
            "input_sample_rate": INPUT_SAMPLE_RATE,
            "output_audio_format": "pcm16",
            "turn_detection": self.vad.map(|v| json!({
                "type": "server_vad",
                "threshold": v.threshold,
                "prefix_padding_ms": v.prefix_padding_ms,
                "silence_duration_ms": v.silence_duration_ms,
                "min_speech_ms": v.min_speech_ms,
                "create_response": self.create_response,
                "interrupt_response": self.interrupt_response,
            })),
            "max_response_output_tokens": self.max_tokens,
            "input_audio_transcription": {"language": self.language},
        })
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct TurnDetectionUpdate {
    #[serde(rename = "type")]
    kind: String,
    #[serde(default)]
    threshold: Option<f32>,
    #[serde(default)]
    prefix_padding_ms: Option<u32>,
    #[serde(default)]
    silence_duration_ms: Option<u32>,
    #[serde(default)]
    min_speech_ms: Option<u32>,
    #[serde(default)]
    create_response: Option<bool>,
    #[serde(default)]
    interrupt_response: Option<bool>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct TranscriptionUpdate {
    #[serde(default)]
    language: Option<String>,
    #[serde(default)]
    model: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct SessionUpdate {
    #[serde(default)]
    instructions: Option<String>,
    /// `null` switches server VAD off (the client commits turns).
    #[serde(default, deserialize_with = "double_option")]
    turn_detection: Option<Option<TurnDetectionUpdate>>,
    #[serde(default)]
    max_response_output_tokens: Option<usize>,
    #[serde(default)]
    input_audio_transcription: Option<TranscriptionUpdate>,
    #[serde(default)]
    input_audio_format: Option<String>,
    #[serde(default)]
    output_audio_format: Option<String>,
}

fn double_option<'de, D, T>(d: D) -> Result<Option<Option<T>>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de>,
{
    Option::<T>::deserialize(d).map(Some)
}

/// Applies an update to a copy of the settings; the error names the bad setting (CWE-20).
fn apply_update(cur: &Settings, u: SessionUpdate) -> Result<Settings, String> {
    let mut s = cur.clone();
    if let Some(i) = u.instructions {
        if i.chars().count() > MAX_INSTRUCTIONS_CHARS {
            return Err("instructions-too-long:2000 characters at most".into());
        }
        s.instructions = i;
    }
    if let Some(f) = u.input_audio_format {
        if f != "pcm16" {
            return Err("input-audio-format-unsupported:send pcm16 (mono, 16 kHz)".into());
        }
    }
    if let Some(f) = u.output_audio_format {
        if f != "pcm16" {
            return Err("output-audio-format-unsupported:pcm16 only".into());
        }
    }
    if let Some(n) = u.max_response_output_tokens {
        if !(1..=MAX_RESPONSE_TOKENS).contains(&n) {
            return Err("max-response-output-tokens-out-of-range:1..=512".into());
        }
        s.max_tokens = n;
    }
    if let Some(t) = u.input_audio_transcription {
        if let Some(l) = t.language {
            // SECURITY: CWE-20 - a language code is 2..=8 ASCII letters or "auto".
            if l == "auto" {
                s.language = None;
            } else if (2..=8).contains(&l.len()) && l.bytes().all(|b| b.is_ascii_lowercase()) {
                s.language = Some(l);
            } else {
                return Err("language-invalid:send a lowercase code such as en, or auto".into());
            }
        }
        if t.model.is_some() {
            return Err("transcription-model-fixed:choose it with asr_model on the upgrade".into());
        }
    }
    match u.turn_detection {
        None => {}
        Some(None) => s.vad = None,
        Some(Some(td)) => {
            if td.kind != "server_vad" {
                return Err("turn-detection-unsupported:server_vad or null".into());
            }
            let base = s.vad.unwrap_or_default();
            let v = VadParams {
                threshold: td.threshold.unwrap_or(base.threshold),
                prefix_padding_ms: td.prefix_padding_ms.unwrap_or(base.prefix_padding_ms),
                silence_duration_ms: td.silence_duration_ms.unwrap_or(base.silence_duration_ms),
                min_speech_ms: td.min_speech_ms.unwrap_or(base.min_speech_ms),
            };
            v.validate().map_err(|e| e.to_string())?;
            s.vad = Some(v);
            if let Some(c) = td.create_response {
                s.create_response = c;
            }
            if let Some(i) = td.interrupt_response {
                s.interrupt_response = i;
            }
        }
    }
    Ok(s)
}

// ---------------------------------------------------------------------------
// Outgoing queue and wall-clock measurement
// ---------------------------------------------------------------------------

/// Wall-clock marks of one response.
struct ResponseClock {
    id: u64,
    /// When the caller's turn ended (VAD stop or commit).
    turn_end: Instant,
    /// When the caller started the barge-in that this response answers.
    barge_in_at: Option<Instant>,
    /// When the first audio of the response was written to the socket.
    first_audio: OnceLock<Instant>,
    /// When the response was cancelled.
    cancelled_at: OnceLock<Instant>,
}

/// What the writer task sends, in order.
enum Out {
    Event(Value),
    /// An audio delta of a response; dropped if that response is no longer the active one (the flush).
    Audio {
        clock: Arc<ResponseClock>,
        ev: Value,
    },
    /// The cancellation notice; the writer fills in the measured flush time.
    Cancelled {
        detected: Instant,
        ev: Value,
    },
    /// The final `response.done`; the writer fills in the measured delays.
    Done {
        clock: Arc<ResponseClock>,
        ev: Value,
    },
    /// A summary of the session's delays (`nexus.delays.get`).
    Delays,
}

/// Shared between the reader, the response tasks and the writer.
struct Shared {
    /// The response whose audio may go out (0 = none).
    active: AtomicU64,
    delays: Mutex<DelayRecord>,
    dropped_audio_frames: AtomicU64,
}

fn ms(d: Duration) -> u64 {
    d.as_millis().min(u64::MAX as u128) as u64
}

async fn writer(
    mut sink: futures_util::stream::SplitSink<WebSocket, Message>,
    mut rx: tokio::sync::mpsc::Receiver<Out>,
    shared: Arc<Shared>,
) {
    use futures_util::SinkExt;
    while let Some(o) = rx.recv().await {
        let ev = match o {
            Out::Event(ev) => ev,
            Out::Audio { clock, ev } => {
                // SECURITY / barge-in: audio of a cancelled response never reaches the caller.
                if shared.active.load(Ordering::Acquire) != clock.id {
                    shared.dropped_audio_frames.fetch_add(1, Ordering::Relaxed);
                    continue;
                }
                if clock.first_audio.set(Instant::now()).is_ok() {
                    let mut d = shared.delays.lock().unwrap_or_else(|p| p.into_inner());
                    if d.first_audio_latency_ms.is_none() {
                        d.first_audio_latency_ms = Some(ms(clock.turn_end.elapsed()));
                    }
                    if let Some(b) = clock.barge_in_at {
                        d.roundtrip_ms = Some(ms(b.elapsed()));
                    }
                }
                ev
            }
            Out::Cancelled { detected, mut ev } => {
                // Every audio frame queued before this notice was dropped above: the flush ends here.
                let flush = ms(detected.elapsed()).min(u32::MAX as u64) as u32;
                shared
                    .delays
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .flush_ms
                    .push(flush);
                ev["response"]["nexus_flush_ms"] = json!(flush);
                ev["response"]["nexus_flush_within_budget"] = json!(flush <= FLUSH_BUDGET_MS);
                ev
            }
            Out::Done { clock, mut ev } => {
                let first = clock
                    .first_audio
                    .get()
                    .map(|t| ms(t.duration_since(clock.turn_end)));
                ev["response"]["nexus_delays"]["first_audio_latency_ms"] = json!(first);
                ev["response"]["nexus_delays"]["turn_to_done_ms"] =
                    json!(ms(clock.turn_end.elapsed()));
                if let (Some(b), Some(f)) = (clock.barge_in_at, clock.first_audio.get()) {
                    ev["response"]["nexus_delays"]["roundtrip_ms"] = json!(ms(f.duration_since(b)));
                }
                ev
            }
            Out::Delays => {
                let d = shared
                    .delays
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .clone();
                json!({"type": "nexus.delays", "delays": d,
                       "flush_budget_ms": FLUSH_BUDGET_MS,
                       "dropped_audio_frames": shared.dropped_audio_frames.load(Ordering::Relaxed)})
            }
        };
        if sink.send(Message::Text(ev.to_string())).await.is_err() {
            break;
        }
    }
    let _ = sink.close().await;
}

// ---------------------------------------------------------------------------
// The session
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
struct ClientEvent {
    #[serde(rename = "type")]
    kind: String,
    #[serde(default)]
    event_id: Option<String>,
    #[serde(default)]
    audio: Option<String>,
    #[serde(default)]
    session: Option<Value>,
}

/// Client event names the channel takes.
pub const CLIENT_EVENTS: &[&str] = &[
    "session.update",
    "input_audio_buffer.append",
    "input_audio_buffer.commit",
    "input_audio_buffer.clear",
    "response.create",
    "response.cancel",
    "nexus.delays.get",
];

/// The live response.
struct Active {
    id: u64,
    cancel: Arc<AtomicBool>,
    clock: Arc<ResponseClock>,
}

/// Everything a response task needs.
struct Ctx {
    state: Arc<RuntimeAppState>,
    engine: Arc<NexusEngine>,
    asr_dir: std::path::PathBuf,
    asr_key: String,
    tx: tokio::sync::mpsc::Sender<Out>,
    shared: Arc<Shared>,
    history: Mutex<VecDeque<ChatMessageInput>>,
    current: Mutex<Option<Active>>,
    /// NNS-8: this socket's mux session when `NEXUS_REALTIME_THALAMUS=1` (closed when the socket ends).
    mux: Option<crate::realtime_thalamus::MuxLink>,
}

fn error_event(code: &str, message: &str, event_id: Option<&str>) -> Value {
    json!({"type": "error", "error": {"type": "invalid_request_error", "code": code,
           "message": message, "event_id": event_id}})
}

/// Audio the caller sent since the last turn ended (bounded).
struct InputBuffer {
    /// Samples; `samples[0]` is stream sample `start`.
    samples: Vec<f32>,
    start: u64,
    /// Stream samples seen so far.
    total: u64,
    /// Start (stream sample) of the open turn, with its prefix padding.
    turn_start: Option<u64>,
}

impl InputBuffer {
    fn new() -> Self {
        Self {
            samples: Vec::new(),
            start: 0,
            total: 0,
            turn_start: None,
        }
    }
    fn push(&mut self, s: &[f32]) {
        self.samples.extend_from_slice(s);
        self.total += s.len() as u64;
    }
    /// Keeps at most `keep` samples while no turn is open (memory bound, CWE-400).
    fn trim_idle(&mut self, keep: usize) {
        if self.turn_start.is_none() && self.samples.len() > keep {
            let cut = self.samples.len() - keep;
            self.samples.drain(..cut);
            self.start += cut as u64;
        }
    }
    /// Takes the turn's audio (from the turn start, or everything) and empties the buffer.
    fn take_turn(&mut self) -> Vec<f32> {
        let from = self
            .turn_start
            .take()
            .map(|t| t.saturating_sub(self.start) as usize)
            .unwrap_or(0)
            .min(self.samples.len());
        let out = self.samples[from..].to_vec();
        self.start = self.total;
        self.samples.clear();
        out
    }
    fn turn_len(&self) -> u64 {
        self.turn_start
            .map(|t| self.total.saturating_sub(t))
            .unwrap_or(0)
    }
    fn clear(&mut self) {
        self.start = self.total;
        self.samples.clear();
        self.turn_start = None;
    }
}

/// Decodes one base64 PCM16 chunk (CWE-20, CWE-400: size and alignment checked first).
fn decode_chunk(b64: &str) -> Result<Vec<f32>, &'static str> {
    if b64.len() > MAX_AUDIO_CHUNK_BYTES * 4 / 3 + 4 {
        return Err("audio-chunk-too-large:64 KiB of PCM16 at most");
    }
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(b64)
        .map_err(|_| "audio-invalid:base64 PCM16 expected")?;
    if bytes.len() > MAX_AUDIO_CHUNK_BYTES {
        return Err("audio-chunk-too-large:64 KiB of PCM16 at most");
    }
    if bytes.len() % 2 != 0 {
        return Err("audio-invalid:PCM16 has an even number of bytes");
    }
    Ok(bytes
        .as_chunks::<2>()
        .0
        .iter()
        .map(|c| i16::from_le_bytes([c[0], c[1]]) as f32 / 32768.0)
        .collect())
}

/// Cancels the live response (barge-in or `response.cancel`). Returns true when one was live.
async fn cancel_active(ctx: &Ctx, detected: Instant, reason: &str) -> bool {
    let taken = ctx.current.lock().unwrap_or_else(|p| p.into_inner()).take();
    let Some(a) = taken else { return false };
    // Order matters: first stop the writer from sending this response's audio, then tell the engines.
    ctx.shared.active.store(0, Ordering::Release);
    a.cancel.store(true, Ordering::Release);
    // NNS-8: the barge-in / cancel also raises the socket's mux interrupt flag (before anything is queued).
    if let Some(m) = ctx.mux.as_ref() {
        m.interrupt();
    }
    let _ = a.clock.cancelled_at.set(detected);
    if reason == "turn_detected" {
        ctx.shared
            .delays
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .barge_ins += 1;
    }
    let _ = ctx
        .tx
        .send(Out::Cancelled {
            detected,
            ev: json!({"type": "response.done", "response": {
                "id": format!("resp_{}", a.id), "status": "cancelled",
                "status_details": {"type": "cancelled", "reason": reason}}}),
        })
        .await;
    true
}

async fn session(
    state: Arc<RuntimeAppState>,
    sock: WebSocket,
    engine: Arc<NexusEngine>,
    model_name: String,
    asr_dir: std::path::PathBuf,
    asr_key: String,
) {
    use futures_util::StreamExt;
    let (sink, mut source) = sock.split();
    // SECURITY: CWE-400 - bounded queue; a slow client holds the engines back instead of growing memory.
    let (tx, rx) = tokio::sync::mpsc::channel::<Out>(64);
    let shared = Arc::new(Shared {
        active: AtomicU64::new(0),
        delays: Mutex::new(DelayRecord::default()),
        dropped_audio_frames: AtomicU64::new(0),
    });
    let writer_task = tokio::spawn(writer(sink, rx, Arc::clone(&shared)));
    let ctx = Arc::new(Ctx {
        state,
        engine,
        asr_dir,
        asr_key,
        tx: tx.clone(),
        shared,
        history: Mutex::new(VecDeque::new()),
        current: Mutex::new(None),
        mux: crate::realtime_thalamus::MuxLink::open(),
    });
    let mut settings = Settings::default();
    let mut vad = settings.vad.map(StreamingVad::new).and_then(Result::ok);
    let mut buf = InputBuffer::new();
    let mut next_id = 1u64;
    // A committed turn waiting for `response.create` (create_response = false).
    let mut pending_turn: Option<(Vec<f32>, Instant)> = None;
    let mut last_barge_in: Option<Instant> = None;
    let _ = tx
        .send(Out::Event(json!({"type": "session.created", "session": {
            "model": model_name, "asr_model": ctx.asr_key,
            "client_events": CLIENT_EVENTS, "settings": settings.to_json(),
            "thalamus": ctx.mux.is_some()}})))
        .await;
    loop {
        let msg = match tokio::time::timeout(IDLE_TIMEOUT, source.next()).await {
            Ok(Some(Ok(m))) => m,
            // SECURITY: CWE-400 - idle channels close.
            Err(_) => break,
            _ => break,
        };
        let text = match msg {
            Message::Text(t) => t,
            Message::Close(_) => break,
            Message::Binary(_) => {
                let _ = tx
                    .send(Out::Event(error_event(
                        "binary-unsupported",
                        "send JSON text events",
                        None,
                    )))
                    .await;
                continue;
            }
            _ => continue,
        };
        let ev: ClientEvent = match serde_json::from_str(&text) {
            Ok(e) => e,
            Err(_) => {
                let _ = tx
                    .send(Out::Event(error_event(
                        "event-invalid",
                        "the event is not valid JSON with a type",
                        None,
                    )))
                    .await;
                continue;
            }
        };
        let eid = ev
            .event_id
            .as_deref()
            .map(|s| s.chars().take(64).collect::<String>());
        let eid = eid.as_deref();
        let mut turn_done: Option<Instant> = None;
        match ev.kind.as_str() {
            "session.update" => {
                let parsed = ev
                    .session
                    .clone()
                    .ok_or_else(|| "session-missing".to_string())
                    .and_then(|v| {
                        serde_json::from_value::<SessionUpdate>(v)
                            .map_err(|_| "session-invalid:unknown or mistyped setting".to_string())
                    })
                    .and_then(|u| apply_update(&settings, u));
                match parsed {
                    Ok(s) => {
                        if s.vad != settings.vad {
                            vad = s.vad.map(StreamingVad::new).and_then(Result::ok);
                            buf.clear();
                        }
                        settings = s;
                        let _ = tx
                            .send(Out::Event(
                                json!({"type": "session.updated", "session": settings.to_json()}),
                            ))
                            .await;
                    }
                    Err(e) => {
                        let _ = tx
                            .send(Out::Event(error_event("session-invalid", &e, eid)))
                            .await;
                    }
                }
            }
            "input_audio_buffer.append" => {
                let Some(b64) = ev.audio.as_deref() else {
                    let _ = tx
                        .send(Out::Event(error_event(
                            "audio-missing",
                            "append needs audio",
                            eid,
                        )))
                        .await;
                    continue;
                };
                let samples = match decode_chunk(b64) {
                    Ok(s) => s,
                    Err(e) => {
                        let _ = tx
                            .send(Out::Event(error_event("audio-invalid", e, eid)))
                            .await;
                        continue;
                    }
                };
                buf.push(&samples);
                // NNS-8: the chunk also travels through this socket's mux session (metering, back-pressure-safe).
                if let Some(m) = ctx.mux.as_ref() {
                    m.audio(&samples);
                }
                if let Some(v) = vad.as_mut() {
                    let pad = settings.vad.map(|p| p.prefix_padding_ms).unwrap_or(300) as u64;
                    for e in v.push(&samples) {
                        match e {
                            VadEvent::SpeechStarted { at_ms, .. } => {
                                let detected = Instant::now();
                                // Barge-in: the caller speaks over the live response.
                                let speaking = ctx
                                    .current
                                    .lock()
                                    .unwrap_or_else(|p| p.into_inner())
                                    .is_some();
                                if speaking && settings.interrupt_response {
                                    cancel_active(&ctx, detected, "turn_detected").await;
                                    last_barge_in = Some(detected);
                                }
                                let start =
                                    at_ms.saturating_sub(pad) * INPUT_SAMPLE_RATE as u64 / 1000;
                                buf.turn_start = Some(start.max(buf.start));
                                let _ = tx
                                    .send(Out::Event(
                                        json!({"type": "input_audio_buffer.speech_started",
                                        "audio_start_ms": at_ms}),
                                    ))
                                    .await;
                            }
                            VadEvent::SpeechStopped { at_ms, .. } => {
                                let _ = tx
                                    .send(Out::Event(
                                        json!({"type": "input_audio_buffer.speech_stopped",
                                        "audio_end_ms": at_ms}),
                                    ))
                                    .await;
                                turn_done = Some(Instant::now());
                            }
                        }
                    }
                } else if buf.turn_start.is_none() {
                    // Manual turns: everything appended belongs to the turn.
                    buf.turn_start = Some(buf.start);
                }
                // SECURITY: CWE-400 - a turn longer than 30 s is committed at that length.
                if turn_done.is_none()
                    && buf.turn_len() >= (MAX_TURN_SECONDS * INPUT_SAMPLE_RATE) as u64
                {
                    turn_done = Some(Instant::now());
                }
                let keep = (settings.vad.map(|p| p.prefix_padding_ms).unwrap_or(300) as usize
                    + 2000)
                    * INPUT_SAMPLE_RATE
                    / 1000;
                buf.trim_idle(keep);
            }
            "input_audio_buffer.commit" => {
                if buf.samples.is_empty() {
                    let _ = tx
                        .send(Out::Event(error_event(
                            "buffer-empty",
                            "nothing to commit",
                            eid,
                        )))
                        .await;
                    continue;
                }
                turn_done = Some(Instant::now());
            }
            "input_audio_buffer.clear" => {
                buf.clear();
                if let Some(p) = settings.vad {
                    vad = StreamingVad::new(p).ok();
                }
                let _ = tx
                    .send(Out::Event(json!({"type": "input_audio_buffer.cleared"})))
                    .await;
            }
            "response.create" => match pending_turn.take() {
                Some((audio, end)) => {
                    start_response(
                        &ctx,
                        &settings,
                        &mut next_id,
                        audio,
                        end,
                        last_barge_in.take(),
                    )
                    .await;
                }
                None => {
                    let _ = tx
                        .send(Out::Event(error_event(
                            "nothing-to-answer",
                            "commit a turn first",
                            eid,
                        )))
                        .await;
                }
            },
            "response.cancel" => {
                if !cancel_active(&ctx, Instant::now(), "client_cancelled").await {
                    let _ = tx
                        .send(Out::Event(error_event(
                            "no-active-response",
                            "no response is live",
                            eid,
                        )))
                        .await;
                }
            }
            "nexus.delays.get" => {
                let _ = tx.send(Out::Delays).await;
            }
            other => {
                let msg = format!("event-unknown (allowed: {})", CLIENT_EVENTS.join(", "));
                let _ = other;
                let _ = tx
                    .send(Out::Event(error_event("event-unknown", &msg, eid)))
                    .await;
            }
        }
        if let Some(end) = turn_done {
            let audio = buf.take_turn();
            if let Some(p) = settings.vad {
                // A fresh detector for the next turn (the old one may still be inside the trailing silence).
                vad = StreamingVad::new(p).ok();
            }
            let _ = tx
                .send(Out::Event(json!({"type": "input_audio_buffer.committed",
                    "audio_ms": audio.len() as u64 * 1000 / INPUT_SAMPLE_RATE as u64})))
                .await;
            if settings.create_response {
                start_response(
                    &ctx,
                    &settings,
                    &mut next_id,
                    audio,
                    end,
                    last_barge_in.take(),
                )
                .await;
            } else {
                pending_turn = Some((audio, end));
            }
        }
    }
    // The caller left: stop whatever is still running; nothing more is sent.
    if let Some(a) = ctx.current.lock().unwrap_or_else(|p| p.into_inner()).take() {
        ctx.shared.active.store(0, Ordering::Release);
        a.cancel.store(true, Ordering::Release);
    }
    drop(tx);
    drop(ctx);
    let _ = writer_task.await;
}

async fn start_response(
    ctx: &Arc<Ctx>,
    settings: &Settings,
    next_id: &mut u64,
    audio: Vec<f32>,
    turn_end: Instant,
    barge_in_at: Option<Instant>,
) {
    // One response at a time: a new turn replaces a response that was not interrupted.
    if ctx
        .current
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .is_some()
    {
        cancel_active(ctx, Instant::now(), "replaced_by_new_turn").await;
    }
    let id = *next_id;
    *next_id += 1;
    let cancel = Arc::new(AtomicBool::new(false));
    // NNS-8: a new response clears the mux session flag; the response keeps its own `cancel` flag, so an older
    // response still winding down is never un-cancelled.
    if let Some(m) = ctx.mux.as_ref() {
        m.new_response();
    }
    let clock = Arc::new(ResponseClock {
        id,
        turn_end,
        barge_in_at,
        first_audio: OnceLock::new(),
        cancelled_at: OnceLock::new(),
    });
    *ctx.current.lock().unwrap_or_else(|p| p.into_inner()) = Some(Active {
        id,
        cancel: Arc::clone(&cancel),
        clock: Arc::clone(&clock),
    });
    ctx.shared.active.store(id, Ordering::Release);
    let c = Arc::clone(ctx);
    let s = settings.clone();
    tokio::spawn(async move {
        run_response(&c, &s, id, cancel, audio, clock).await;
        // The response is over: it is no longer live (unless a newer one already replaced it).
        let mut cur = c.current.lock().unwrap_or_else(|p| p.into_inner());
        if cur.as_ref().is_some_and(|a| a.id == id) {
            *cur = None;
            c.shared
                .active
                .compare_exchange(id, 0, Ordering::AcqRel, Ordering::Acquire)
                .ok();
        }
    });
}

/// Ends a sentence at `.`, `!`, `?` or a newline followed by whitespace, or when it is too long.
fn split_sentence(buf: &mut String, flush: bool) -> Option<String> {
    let bytes = buf.as_bytes();
    let mut cut = None;
    for (i, &b) in bytes.iter().enumerate() {
        let ends = matches!(b, b'.' | b'!' | b'?' | b'\n');
        let next_ws = bytes.get(i + 1).map(|n| n.is_ascii_whitespace());
        if ends && (next_ws == Some(true) || (flush && next_ws.is_none())) {
            cut = Some(i + 1);
            break;
        }
    }
    if cut.is_none() && buf.chars().count() >= MAX_SENTENCE_CHARS {
        // Long run without punctuation: cut at the last space within the cap.
        let limit = buf
            .char_indices()
            .nth(MAX_SENTENCE_CHARS)
            .map(|(i, _)| i)
            .unwrap_or(buf.len());
        cut = Some(buf[..limit].rfind(' ').map(|i| i + 1).unwrap_or(limit));
    }
    if cut.is_none() && flush && !buf.trim().is_empty() {
        cut = Some(buf.len());
    }
    let cut = cut?;
    let s: String = buf.drain(..cut).collect();
    let t = s.trim().to_string();
    if t.is_empty() {
        None
    } else {
        Some(t)
    }
}

fn speakable(s: &str) -> bool {
    s.chars().any(|c| c.is_alphanumeric())
}

async fn run_response(
    ctx: &Arc<Ctx>,
    settings: &Settings,
    id: u64,
    cancel: Arc<AtomicBool>,
    audio: Vec<f32>,
    clock: Arc<ResponseClock>,
) {
    let tx = ctx.tx.clone();
    let rid = format!("resp_{id}");
    let t0 = Instant::now();
    // 1. Write the turn down (native Whisper).
    let asr = match crate::speech_transcribe::load_asr(&ctx.state, &ctx.asr_dir, &ctx.asr_key).await
    {
        Ok(a) => a,
        Err(()) => {
            let _ = tx
                .send(Out::Event(error_event(
                    "asr-unavailable",
                    "the speech model could not be loaded",
                    None,
                )))
                .await;
            return;
        }
    };
    let lang = settings.language.clone();
    let res = tokio::task::spawn_blocking(move || {
        let mut g = asr.lock().map_err(|_| "engine-poisoned".to_string())?;
        g.run(
            &audio,
            lang.as_deref(),
            crate::speech_asr_candle::Task::Transcribe,
            false,
        )
    })
    .await;
    let transcript = match res {
        Ok(Ok(t)) => t.text.trim().to_string(),
        _ => {
            let _ = tx
                .send(Out::Event(error_event(
                    "transcription-failed",
                    "the turn could not be transcribed",
                    None,
                )))
                .await;
            return;
        }
    };
    let asr_ms = ms(t0.elapsed());
    if cancel.load(Ordering::Acquire) {
        return;
    }
    // SECURITY: W5-F6 - the transcript passes the content gate before it is sent or answered.
    if crate::media_produce::gate_text(
        &ctx.state,
        MediaKind::Voice,
        &transcript,
        Stage::Prompt,
        "realtime-transcript",
    )
    .await
    .is_err()
    {
        let _ = tx
            .send(Out::Event(error_event(
                "content-blocked",
                "the turn was blocked by the content gate",
                None,
            )))
            .await;
        return;
    }
    let _ = tx
        .send(Out::Event(
            json!({"type": "conversation.item.input_audio_transcription.completed",
            "item_id": format!("item_{id}"), "transcript": transcript, "nexus_asr_ms": asr_ms}),
        ))
        .await;
    if transcript.is_empty() || !speakable(&transcript) {
        let _ = tx
            .send(Out::Done {
                clock,
                ev: json!({"type": "response.done", "response": {"id": rid, "status": "incomplete",
                    "status_details": {"type": "incomplete", "reason": "empty_turn"}}}),
            })
            .await;
        return;
    }
    let _ = tx
        .send(Out::Event(
            json!({"type": "response.created", "response": {"id": rid, "status": "in_progress"}}),
        ))
        .await;
    // 2. The chat model writes the answer; complete sentences go to the voice while it keeps writing.
    let mut messages = vec![ChatMessageInput {
        role: "system".into(),
        content: settings.instructions.clone(),
    }];
    messages.extend(
        ctx.history
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .iter()
            .cloned(),
    );
    messages.push(ChatMessageInput {
        role: "user".into(),
        content: transcript.clone(),
    });
    let params = GenParams {
        max_tokens: settings.max_tokens,
        temperature: 0.0,
        ..GenParams::default()
    };
    let (sent_tx, mut sent_rx) = tokio::sync::mpsc::channel::<String>(16);
    let engine = Arc::clone(&ctx.engine);
    let c2 = Arc::clone(&cancel);
    let t_llm = Instant::now();
    let first_text_ms = Arc::new(OnceLock::<u64>::new());
    let ft = Arc::clone(&first_text_ms);
    let llm = tokio::task::spawn_blocking(move || {
        let mut pending = String::new();
        let r = engine.generate_chat(&messages, &params, |_, piece| {
            if c2.load(Ordering::Acquire) {
                return false;
            }
            let _ = ft.set(ms(t_llm.elapsed()));
            pending.push_str(piece);
            while let Some(s) = split_sentence(&mut pending, false) {
                if sent_tx.blocking_send(s).is_err() {
                    return false;
                }
            }
            true
        });
        if let Some(s) = split_sentence(&mut pending, true) {
            let _ = sent_tx.blocking_send(s);
        }
        r.map(|g| (g.generated_tokens, g.tokens_per_sec))
            .map_err(|_| ())
    });
    // 3. Speak each sentence as it arrives.
    let mut spoken = String::new();
    let mut all_audio: Vec<i16> = Vec::new();
    let mut voice: Option<(String, u32, &'static str, &'static str)> = None;
    let mut seq = 0u64;
    let mut tts_ms = 0u64;
    let mut failed: Option<&'static str> = None;
    while let Some(sentence) = sent_rx.recv().await {
        if cancel.load(Ordering::Acquire) {
            break;
        }
        if !speakable(&sentence) {
            continue;
        }
        // SECURITY: OGEC-SR-1 / W5-F6 - the sentence passes the output gate before its text is sent; the voice
        // gates it again before it speaks (realtime_speak).
        if crate::media_produce::gate_text(
            &ctx.state,
            MediaKind::Voice,
            &sentence,
            Stage::Output,
            "realtime-answer",
        )
        .await
        .is_err()
        {
            failed = Some("content-blocked");
            cancel.store(true, Ordering::Release);
            break;
        }
        let _ = tx
            .send(Out::Event(
                json!({"type": "response.audio_transcript.delta", "response_id": rid,
                "delta": format!("{}{}", if spoken.is_empty() { "" } else { " " }, sentence)}),
            ))
            .await;
        if !spoken.is_empty() {
            spoken.push(' ');
        }
        spoken.push_str(&sentence);
        let (tx2, clock2, rid2) = (tx.clone(), Arc::clone(&clock), rid.clone());
        let rate_hint = Arc::new(AtomicU64::new(0));
        let rh = Arc::clone(&rate_hint);
        let on_chunk: Box<dyn FnMut(&crate::audio_musicgen_candle::AudioChunk) -> bool + Send> =
            Box::new(move |c| {
                let mut b = Vec::with_capacity(c.samples.len() * 2);
                for s in &c.samples {
                    b.extend_from_slice(&s.to_le_bytes());
                }
                let ev = json!({"type": "response.audio.delta", "response_id": rid2,
                    "delta": base64::engine::general_purpose::STANDARD.encode(&b),
                    "sample_rate": rh.load(Ordering::Relaxed)});
                // SECURITY: OGEC-SR-4 - a closed queue means the caller left: stop the voice.
                tx2.blocking_send(Out::Audio {
                    clock: Arc::clone(&clock2),
                    ev,
                })
                .is_ok()
            });
        let ts = Instant::now();
        // The sample rate is known once the engine is chosen; VITS is 22.05 kHz, Parler 44.1 kHz.
        rate_hint.store(
            if crate::ogec_vits::find_vits_text_dir(&ctx.state.models_dir).is_some() {
                crate::ogec_vits::SAMPLE_RATE as u64
            } else {
                crate::ogec_tts::SAMPLE_RATE as u64
            },
            Ordering::Relaxed,
        );
        match crate::ogec_speech::realtime_speak(
            &ctx.state,
            &sentence,
            Arc::clone(&cancel),
            on_chunk,
        )
        .await
        {
            Ok((samples, sha, rate, model, backend)) => {
                all_audio.extend_from_slice(&samples);
                voice.get_or_insert((sha, rate, model, backend));
            }
            Err((StatusCode::FORBIDDEN, _)) => {
                failed = Some("content-blocked");
                cancel.store(true, Ordering::Release);
                break;
            }
            Err(_) => {
                failed = Some("speech-failed");
                cancel.store(true, Ordering::Release);
                break;
            }
        }
        tts_ms += ms(ts.elapsed());
        seq += 1;
    }
    // Drain so the model thread can finish, then wait for it.
    sent_rx.close();
    let gen = llm.await.ok().and_then(Result::ok);
    let cancelled_at = clock.cancelled_at.get().copied();
    // Keep the conversation (the part the caller actually heard counts as said).
    {
        let mut h = ctx.history.lock().unwrap_or_else(|p| p.into_inner());
        h.push_back(ChatMessageInput {
            role: "user".into(),
            content: transcript.clone(),
        });
        if !spoken.is_empty() {
            h.push_back(ChatMessageInput {
                role: "assistant".into(),
                content: spoken.clone(),
            });
        }
        while h.len() > MAX_HISTORY_MESSAGES {
            h.pop_front();
        }
    }
    if let Some(at) = cancelled_at {
        // The engines have stopped; say how long that took (the flush itself was measured by the writer).
        let _ = tx
            .send(Out::Event(
                json!({"type": "nexus.response.stopped", "response_id": rid,
                "engine_stop_ms": ms(at.elapsed())}),
            ))
            .await;
        return;
    }
    if let Some(code) = failed {
        let _ = tx
            .send(Out::Event(error_event(
                code,
                "the answer could not be spoken",
                None,
            )))
            .await;
        let _ = tx
            .send(Out::Done {
                clock,
                ev: json!({"type": "response.done", "response": {"id": rid, "status": "failed",
                    "status_details": {"type": "failed", "reason": code}}}),
            })
            .await;
        return;
    }
    // 4. Store the spoken answer with its provenance mark (EU AI Act Art. 50).
    let mut output = Value::Null;
    if let Some((sha, rate, model, backend)) = &voice {
        let wav = crate::audio_musicgen_candle::encode_wav_mono16(&all_audio, *rate);
        if let Ok(rec) = crate::media_produce::finish_output(
            &ctx.state, "speech", "wav", wav, model, sha, backend, None,
        )
        .await
        {
            output = json!({"id": rec.id, "provenance": rec.provenance, "model": model, "sample_rate": rate,
                "seconds": all_audio.len() as f64 / *rate as f64});
        }
    }
    let _ = tx
        .send(Out::Event(
            json!({"type": "response.audio.done", "response_id": rid}),
        ))
        .await;
    let _ = tx
        .send(Out::Event(json!({"type": "response.audio_transcript.done", "response_id": rid, "transcript": spoken})))
        .await;
    let (tokens, tps) = gen.unwrap_or((0, 0.0));
    let _ = tx
        .send(Out::Done {
            clock,
            ev: json!({"type": "response.done", "response": {"id": rid, "status": "completed",
                "output_text": spoken, "nexus_output": output,
                "usage": {"output_tokens": tokens, "tokens_per_sec": tps},
                "nexus_delays": {"asr_ms": asr_ms, "first_text_ms": first_text_ms.get(),
                    "tts_ms": tts_ms, "sentences": seq}}}),
        })
        .await;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sentences_split_on_punctuation_and_length() {
        let mut b = String::from("Hello there. How are");
        assert_eq!(
            split_sentence(&mut b, false).as_deref(),
            Some("Hello there.")
        );
        assert_eq!(split_sentence(&mut b, false), None);
        b.push_str(" you?");
        assert_eq!(split_sentence(&mut b, false), None, "no space after ? yet");
        assert_eq!(
            split_sentence(&mut b, true).as_deref(),
            Some("How are you?")
        );
        let mut long = "word ".repeat(200);
        let s = split_sentence(&mut long, false).unwrap();
        assert!(s.chars().count() <= MAX_SENTENCE_CHARS);
        // Decimal numbers are not sentence ends.
        let mut n = String::from("It is 3.5 metres. Yes");
        assert_eq!(
            split_sentence(&mut n, false).as_deref(),
            Some("It is 3.5 metres.")
        );
    }

    #[test]
    fn chunks_are_bounded_and_aligned() {
        assert!(decode_chunk("AA==").is_err(), "odd byte count");
        assert!(decode_chunk("not base64!").is_err());
        let big =
            base64::engine::general_purpose::STANDARD.encode(vec![0u8; MAX_AUDIO_CHUNK_BYTES + 2]);
        assert!(decode_chunk(&big).is_err());
        let ok = base64::engine::general_purpose::STANDARD.encode([0x00u8, 0x40, 0x00, 0xC0]);
        assert_eq!(decode_chunk(&ok).unwrap(), vec![0.5, -0.5]);
    }

    #[test]
    fn settings_updates_are_range_checked() {
        let s = Settings::default();
        let u: SessionUpdate =
            serde_json::from_value(json!({"turn_detection": {"type": "server_vad",
            "silence_duration_ms": 10}}))
            .unwrap();
        assert_eq!(
            apply_update(&s, u).unwrap_err(),
            "silence-duration-out-of-range"
        );
        let u: SessionUpdate = serde_json::from_value(json!({"turn_detection": null})).unwrap();
        assert!(apply_update(&s, u).unwrap().vad.is_none());
        let u: SessionUpdate =
            serde_json::from_value(json!({"max_response_output_tokens": 0})).unwrap();
        assert!(apply_update(&s, u).is_err());
        assert!(
            serde_json::from_value::<SessionUpdate>(json!({"voice": "x"})).is_err(),
            "unknown keys refused"
        );
        let u: SessionUpdate =
            serde_json::from_value(json!({"input_audio_transcription": {"language": "../x"}}))
                .unwrap();
        assert!(apply_update(&s, u).is_err());
    }

    #[test]
    fn input_buffer_keeps_turn_with_padding_and_trims_idle() {
        let mut b = InputBuffer::new();
        b.push(&vec![0.0; 16_000]);
        b.trim_idle(8_000);
        assert_eq!(b.samples.len(), 8_000);
        assert_eq!(b.start, 8_000);
        b.turn_start = Some(12_000);
        b.push(&vec![0.1; 4_000]);
        let t = b.take_turn();
        assert_eq!(t.len(), 8_000);
        assert!(b.samples.is_empty() && b.turn_start.is_none() && b.start == b.total);
    }
}
