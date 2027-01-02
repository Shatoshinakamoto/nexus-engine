//! File: claude-rust/core/src/voice_bridge.rs (a child module of crate::bridge)
//!
//! Purpose: dictation for Develop chats (plan DEV-29). Bridge methods:
//! - `voice.arm {on}`: opens (on: true) or closes the short window in which the shell's web permission handler
//!   lets the page open the microphone. The first open in each app run asks in a native dialog.
//! - `voice.transcribe {audio}`: sends one checked WAV recording (base64) to the local runtime's
//!   `/v1/audio/transcriptions` and returns the text.
//!
//! - `voice.speak {text}` (DEV-29b, read aloud): sends at most MAX_SPEAK_CHARS of cleaned text to the local runtime's
//!   `/v1/audio/speech` (voice `default`, WAV) and returns the checked WAV as base64 for the page to play.
//!
//! Inputs: window payloads (untrusted); the runtime's answer (local service, still checked).
//! Outputs: `{ok, armed}`; `{ok, text, seconds}`; `{ok, audio, seconds}`.
//!
//! Security controls: the microphone stays denied unless the person allowed dictation in this run and a
//! recording window is open (crate::voice, NIST AC-3/AC-6, CWE-250); each arm and each transcription is recorded
//! in Activity without audio or text (NIST AU-2, CWE-532); the recording is checked (crate::voice::check_wav,
//! CWE-20, CWE-400) and goes only to the runtime on 127.0.0.1 (crate::http, CWE-918); it is not stored.
//!
//! Dependencies: crate::voice, crate::http, base64 (already in the crate).

use super::*;
use crate::voice;
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;

impl Bridge {
    /// `voice.arm {on}`.
    pub(super) async fn voice_arm(&self, p: &Value) -> Result<Value, BridgeError> {
        if field(p, "on").and_then(Value::as_bool) != Some(true) {
            voice::disarm();
            return Ok(json!({ "ok": true, "armed": false }));
        }
        if !voice::allowed_this_run() {
            // SECURITY: the person allows the microphone once per app run in a native dialog (NIST AC-3).
            let req = ApprovalRequest {
                action: "voice.arm".into(),
                target: "microphone".into(),
                title: "Allow NEXUS Desktop to use the microphone?".into(),
                detail: vec![
                    "NEXUS Desktop listens only while you dictate or speak with a model (at most two minutes each time).".into(),
                    "The recording goes to the NEXUS runtime on this computer to become text. The recording is not stored or sent anywhere else.".into(),
                    "The text, and answers that are read aloud, are kept in Studio › Gallery until you delete them there.".into(),
                    "This lasts until you quit the app.".into(),
                ],
                body: json!({}),
                allow_label: Some("Allow".into()),
            };
            let answer = self.deps.approvals.request(&req).await?;
            if answer.decision != Decision::Allowed {
                return Ok(declined(answer.decision, "The microphone stays off."));
            }
            voice::allow_this_run();
        }
        voice::arm();
        self.audit(NewAuditEntry {
            action: "voice.arm".into(),
            target: "microphone".into(),
            decision: "allowed".into(),
            detail: format!("Microphone open for up to {} s", voice::ARM_SECS),
            digest: NO_DIGEST.into(),
        })
        .await;
        Ok(json!({ "ok": true, "armed": true, "seconds": voice::ARM_SECS }))
    }

    /// `voice.transcribe {audio, language?}`.
    pub(super) async fn voice_transcribe(&self, p: &Value) -> Result<Value, BridgeError> {
        let bad = |m: &str| json!({ "ok": false, "error": m, "code": "E_BAD_REQUEST" });
        let Some(b64) = field(p, "audio").and_then(Value::as_str) else {
            return Ok(bad("No recording was sent."));
        };
        // SECURITY: the encoded size is checked before decoding (CWE-400).
        if b64.len() > voice::MAX_WAV_BYTES / 3 * 4 + 8 {
            return Ok(bad("The recording is too long. Keep it under two minutes."));
        }
        let Ok(bytes) = B64.decode(b64) else {
            return Ok(bad("The recording could not be read."));
        };
        let info = match voice::check_wav(&bytes) {
            Ok(i) => i,
            Err(e) => return Ok(bad(&e)),
        };
        let svc = self.service(ServiceId::Runtime);
        if !svc.state.is_up() {
            return Ok(json!({ "ok": false, "error": "The NEXUS runtime is not running. Start it on Home to use dictation.", "code": "E_UNAVAILABLE" }));
        }
        let mut req = crate::http::HttpRequest::new(svc.port, "POST", "/v1/audio/transcriptions", None);
        req.raw = Some(("audio/wav", bytes));
        req.body_max_bytes = voice::MAX_WAV_BYTES;
        req.timeout = Duration::from_secs(120);
        req.max_bytes = 256 * 1024;
        let reply = match self.deps.http.request(req).await {
            Ok(r) => r,
            Err(e) => return Ok(failure(&e)),
        };
        let answer: Value = serde_json::from_str(&reply.text).unwrap_or(Value::Null);
        let out = if (200..300).contains(&reply.status) {
            match voice::transcript_of(&answer) {
                Some(text) => json!({ "ok": true, "text": text, "seconds": info.seconds }),
                None => json!({ "ok": false, "error": "The runtime did not return text.", "code": "E_UPSTREAM" }),
            }
        } else {
            let why = voice::runtime_error_of(&answer).unwrap_or_else(|| format!("HTTP {}", reply.status));
            json!({ "ok": false, "error": format!("Speech-to-text failed: {why}"), "code": "E_UPSTREAM" })
        };
        self.audit(NewAuditEntry {
            action: "voice.transcribe".into(),
            target: format!("{:.1} s", info.seconds),
            decision: "allowed".into(),
            detail: if out["ok"] == true { "Transcribed".into() } else { "Failed".into() },
            digest: NO_DIGEST.into(),
        })
        .await;
        Ok(out)
    }

    /// `voice.speak {text}`: read aloud through the local runtime. No microphone and no approval: the text is
    /// already on screen and stays on this computer.
    pub(super) async fn voice_speak(&self, p: &Value) -> Result<Value, BridgeError> {
        let bad = |m: &str| json!({ "ok": false, "error": m, "code": "E_BAD_REQUEST" });
        let Some(raw) = field(p, "text").and_then(Value::as_str) else {
            return Ok(bad("No text was sent."));
        };
        // SECURITY: control characters removed and length capped before the runtime sees it (CWE-20, CWE-400).
        let text = match voice::speak_text(raw) {
            Ok(t) => t,
            Err(e) => return Ok(bad(&e)),
        };
        let svc = self.service(ServiceId::Runtime);
        if !svc.state.is_up() {
            return Ok(json!({ "ok": false, "error": "The NEXUS runtime is not running. Start it on Home to read answers aloud.", "code": "E_UNAVAILABLE" }));
        }
        let body = json!({ "model": "tts-1", "input": text, "voice": "default", "response_format": "wav", "speed": 1.0 });
        let mut req = crate::http::HttpRequest::new(svc.port, "POST", "/v1/audio/speech", Some(body));
        req.timeout = Duration::from_secs(120);
        req.max_bytes = voice::MAX_SPEECH_WAV_BYTES;
        req.binary_reply = true;
        let reply = match self.deps.http.request(req).await {
            Ok(r) => r,
            Err(e) => return Ok(failure(&e)),
        };
        let out = if (200..300).contains(&reply.status) {
            // SECURITY: the runtime's audio is checked before the page plays it (CWE-20).
            match B64.decode(&reply.text).map_err(|_| "The runtime's audio could not be read.".to_string()).and_then(|b| voice::check_speech_wav(&b)) {
                Ok(info) => json!({ "ok": true, "audio": reply.text, "seconds": info.seconds }),
                Err(e) => json!({ "ok": false, "error": e, "code": "E_UPSTREAM" }),
            }
        } else {
            let answer: Value = serde_json::from_str(&reply.text).unwrap_or(Value::Null);
            let why = voice::runtime_error_of(&answer).unwrap_or_else(|| format!("HTTP {}", reply.status));
            json!({ "ok": false, "error": format!("Read aloud failed: {why}"), "code": "E_UPSTREAM" })
        };
        // SECURITY: only the length is logged, never the text (CWE-532).
        self.audit(NewAuditEntry {
            action: "voice.speak".into(),
            target: format!("{} characters", text.chars().count()),
            decision: "allowed".into(),
            detail: if out["ok"] == true { "Spoken".into() } else { "Failed".into() },
            digest: NO_DIGEST.into(),
        })
        .await;
        Ok(out)
    }
}
