// =============================================================================
// File: crates/nexus-runtime/src/consent_proof.rs
// @security NIST SP 800-53 AU-10 / AC-3 / SC-28 / SI-10, CWE-287 / CWE-294 / CWE-345 / CWE-359 / CWE-613 (detail below)
// Purpose: Consent that lasts and can be checked (DSV-53). Three parts: the consent records are kept on disk, so a
//          restart does not lose them; a person can agree by speaking a sentence that did not exist before; and a
//          consent can be taken to another computer as a small signed text, together with its revocation.
// Inputs:  requests on `/v1/nexus/media/consent/*` (management routes), a recording, a signed consent from elsewhere:
//          all UNTRUSTED. The record file `<models>/consents/consents.json`.
// Outputs: records in the consent registry, the file, signed consents (`nexus-consent-v1`).
// Security controls:
//   - CWE-294 (replay): the sentence to speak ends with five random words, is good for ten minutes and three tries, and
//     is used up by the first success. A recording from before cannot contain it.
//   - A spoken or imported consent holds the SHA-256 of ONE recording. The voice clone route takes it only together
//     with that recording, so it cannot be used for somebody else's voice (CWE-639).
//   - CWE-345 / NIST AU-10: a signed consent covers every field, with its format name in front (no use in another
//     place). Only the key that signed a consent can revoke it from outside.
//   - CWE-613: a signed consent ends after at most 90 days, so a computer that never hears of a revocation still stops.
//   - CWE-359: the record file is for this user only (0600, or an owner-only ACL on Windows). A signed consent does not
//     hold the name of the person.
//   - Fail closed: if the record file cannot be read, no new record is taken and old ones are unknown, so gated jobs
//     are refused; the file is never overwritten in that state.
// SECURITY-WARNING: speaking the sentence shows that somebody said it now into this recording. It does not show who the
//   person is, and a very good real-time voice copy could speak it too. The page docs/features/media-tools.md says so.
// Dependencies: workspace crates only; Ed25519 through `media_signing` (ring).
// =============================================================================

use std::io::Write;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use axum::extract::State;
use axum::http::{header, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::media_provenance::sha256_hex;
use crate::media_safeguards::{ConsentRecord, ConsentScope};
use crate::media_signing::{MarkSignature, SigningKey};
use crate::server::RuntimeAppState;

/// Format name of a signed consent.
pub const FORMAT: &str = "nexus-consent-v1";
/// Folder and file of the records, below the models folder.
pub const DIR: &str = "consents";
pub const FILE: &str = "consents.json";
/// Most days a signed consent lasts.
pub const MAX_DAYS: u64 = 90;
/// Longest purpose that is spoken.
const MAX_SPOKEN_PURPOSE: usize = 120;
const CHALLENGE_LIFE: Duration = Duration::from_secs(600);
const MAX_CHALLENGES: usize = 32;
const MAX_FILE: u64 = 4 << 20;

/// What stands behind a consent that is more than a written note.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConsentProof {
    /// `spoken` (on this computer) or `signed` (came from another one).
    pub kind: String,
    /// SHA-256 of the only recording this consent is good for.
    pub sample_sha256: String,
    /// What was heard, for a spoken consent.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub heard: String,
    /// The key that signed it, for a consent from another computer (64 hex characters).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub signer: String,
    /// End of the consent in seconds since 1970; 0 = until it is revoked.
    #[serde(default)]
    pub expires_unix: u64,
}

impl ConsentProof {
    pub fn expired(&self) -> bool {
        self.expires_unix != 0 && self.expires_unix <= now()
    }
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn today() -> String {
    crate::security_events::unix_to_rfc3339(now())
        .chars()
        .take(10)
        .collect()
}

/// Reads the records. A missing file is an empty list.
///
/// # Errors
/// `consent-file-unreadable`: the caller must not write over it.
pub fn read_records(file: &Path) -> Result<Vec<ConsentRecord>, String> {
    let bad = || "consent-file-unreadable".to_string();
    match std::fs::metadata(file) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Ok(m) if m.is_file() && m.len() <= MAX_FILE => {}
        _ => return Err(bad()),
    }
    let list: Vec<ConsentRecord> =
        serde_json::from_slice(&std::fs::read(file).map_err(|_| bad())?).map_err(|_| bad())?;
    // SECURITY: the file could have been edited by hand, so it passes the same checks as a request (CWE-20).
    if list.iter().any(|r| r.validate().is_err()) {
        return Err(bad());
    }
    Ok(list)
}

/// Writes the records so that a crash leaves either the old or the new file.
///
/// # Errors
/// `consent-not-saved`.
pub fn write_records(file: &Path, list: &[ConsentRecord]) -> Result<(), String> {
    let bad = |_| "consent-not-saved".to_string();
    let dir = file.parent().ok_or("consent-not-saved")?;
    let existed = dir.exists();
    std::fs::create_dir_all(dir).map_err(|_| "consent-not-saved")?;
    crate::key_file::lock_new_dir(dir, existed).map_err(bad)?;
    let body = serde_json::to_vec_pretty(list).map_err(|_| "consent-not-saved")?;
    let mut r = [0u8; 8];
    getrandom::getrandom(&mut r).map_err(|_| "consent-not-saved")?;
    let tmp = dir.join(format!("{FILE}.{}.tmp", hex::encode(r)));
    // SECURITY: only this user can read it, from before the first byte is written (CWE-359, CWE-732).
    let done = crate::key_file::create_private(&tmp).and_then(|mut f| {
        f.write_all(&body)
            .and_then(|_| f.sync_all())
            .map_err(|e| e.to_string())?;
        drop(f);
        std::fs::rename(&tmp, file).map_err(|e| e.to_string())
    });
    if done.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    done.map_err(bad)
}

// ---- the spoken sentence ------------------------------------------------------------------------------------------

/// Common words that sound clearly different from each other.
const WORDS: [&str; 64] = [
    "river",
    "candle",
    "seven",
    "garden",
    "purple",
    "window",
    "monkey",
    "silver",
    "butter",
    "orange",
    "thunder",
    "pencil",
    "blanket",
    "market",
    "yellow",
    "dragon",
    "coffee",
    "hammer",
    "island",
    "summer",
    "pocket",
    "tiger",
    "bottle",
    "winter",
    "guitar",
    "lemon",
    "castle",
    "rocket",
    "sugar",
    "mountain",
    "kitchen",
    "doctor",
    "ladder",
    "pepper",
    "finger",
    "elephant",
    "bridge",
    "circus",
    "violin",
    "potato",
    "desert",
    "umbrella",
    "chicken",
    "library",
    "diamond",
    "jacket",
    "turtle",
    "football",
    "basket",
    "morning",
    "planet",
    "soldier",
    "camera",
    "tomato",
    "engine",
    "forest",
    "banana",
    "ticket",
    "whisper",
    "airplane",
    "carpet",
    "hospital",
    "mirror",
    "chocolate",
];

struct Challenge {
    id: String,
    subject: String,
    purpose: String,
    words: Vec<&'static str>,
    born: Instant,
    tries: u8,
}

static OPEN: Mutex<Vec<Challenge>> = Mutex::new(Vec::new());

fn sentence(c: &Challenge) -> String {
    format!(
        "My name is {}. I agree that this computer copies my voice for {}. My words are {}.",
        c.subject.trim(),
        c.purpose.trim().trim_end_matches('.'),
        c.words.join(", ")
    )
}

fn plain(s: &str) -> Vec<String> {
    s.split(|c: char| !c.is_alphanumeric() && c != '\'')
        .filter(|w| !w.is_empty())
        .map(str::to_lowercase)
        .collect()
}

/// How many words of `want` appear in `heard` in the same order (longest common subsequence).
fn in_order(want: &[String], heard: &[String]) -> usize {
    let mut row = vec![0usize; heard.len() + 1];
    for w in want {
        let mut diag = 0;
        for (j, h) in heard.iter().enumerate() {
            let up = row[j + 1];
            row[j + 1] = if w == h { diag + 1 } else { up.max(row[j]) };
            diag = up;
        }
    }
    row[heard.len()]
}

/// Decides whether the transcript is the sentence. Speech recognition makes small mistakes, so one of the five random
/// words and a third of the other words may be missing. The name is not compared: recognition often misspells names.
fn spoken_right(c: &Challenge, heard: &str) -> Result<(), String> {
    let all = plain(heard);
    // SECURITY: the comparison takes time in the product of both lengths; a minute of speech has far fewer (CWE-407).
    if all.len() > 600 {
        return Err("spoken-text-too-long".into());
    }
    let words: Vec<String> = c.words.iter().map(|w| w.to_string()).collect();
    if in_order(&words, &all) + 1 < words.len() {
        return Err("spoken-words-missing".into());
    }
    let agree = plain("I agree that this computer copies my voice");
    if in_order(&agree, &all) * 3 < agree.len() * 2 || !all.iter().any(|w| w == "agree") {
        return Err("spoken-agreement-missing".into());
    }
    let why = plain(&c.purpose);
    if in_order(&why, &all) * 3 < why.len() * 2 {
        return Err("spoken-purpose-missing".into());
    }
    Ok(())
}

fn new_consent_id() -> Result<String, String> {
    let mut b = [0u8; 16];
    getrandom::getrandom(&mut b).map_err(|_| "random-source-unavailable")?;
    Ok(format!("consent-{}", hex::encode(b)))
}

/// Body of `/v1/nexus/media/consent/spoken/start`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StartRequest {
    /// The person who will speak.
    pub subject: String,
    /// What the voice is used for, in a few words.
    pub purpose: String,
}

fn start(req: &StartRequest) -> Result<(String, String), String> {
    let probe = ConsentRecord {
        id: new_consent_id()?,
        subject: req.subject.clone(),
        purpose: req.purpose.clone(),
        scope: ConsentScope::VoiceCloning,
        granted_date: today(),
        written: true,
        revoked: false,
        revoked_date: None,
        proof: None,
    };
    probe.validate()?;
    if req.purpose.chars().count() > MAX_SPOKEN_PURPOSE || plain(&req.purpose).is_empty() {
        return Err(format!(
            "spoken-purpose-invalid:1..={MAX_SPOKEN_PURPOSE} characters"
        ));
    }
    let mut r = [0u8; 64];
    getrandom::getrandom(&mut r).map_err(|_| "random-source-unavailable")?;
    // 64 words, so each byte gives every word the same chance. A word that comes twice is hard to hear, so all differ.
    let mut words: Vec<&'static str> = Vec::new();
    for b in r {
        let w = WORDS[b as usize % 64];
        if words.len() < 5 && !words.contains(&w) {
            words.push(w);
        }
    }
    let c = Challenge {
        id: probe.id,
        subject: req.subject.clone(),
        purpose: req.purpose.clone(),
        words,
        born: Instant::now(),
        tries: 0,
    };
    let answer = (c.id.clone(), sentence(&c));
    let mut open = OPEN.lock().map_err(|_| "consent-state-poisoned")?;
    open.retain(|c| c.born.elapsed() < CHALLENGE_LIFE);
    // SECURITY: bounded, and the oldest goes first, so forgotten starts cannot block the next person (CWE-770).
    if open.len() >= MAX_CHALLENGES {
        open.remove(0);
    }
    open.push(c);
    Ok(answer)
}

/// Checks a transcript against an open sentence and returns the record to keep.
fn finish(id: &str, heard: &str, sample_sha256: &str) -> Result<ConsentRecord, String> {
    let mut open = OPEN.lock().map_err(|_| "consent-state-poisoned")?;
    open.retain(|c| c.born.elapsed() < CHALLENGE_LIFE);
    let at = open
        .iter()
        .position(|c| c.id == id)
        .ok_or("spoken-start-unknown-or-expired")?;
    if let Err(e) = spoken_right(&open[at], heard) {
        open[at].tries += 1;
        if open[at].tries >= 3 {
            open.remove(at);
        }
        return Err(e);
    }
    let c = open.remove(at);
    Ok(ConsentRecord {
        id: c.id,
        subject: c.subject,
        purpose: c.purpose,
        scope: ConsentScope::VoiceCloning,
        granted_date: today(),
        written: true,
        revoked: false,
        revoked_date: None,
        proof: Some(ConsentProof {
            kind: "spoken".into(),
            sample_sha256: sample_sha256.into(),
            heard: heard
                .chars()
                .filter(|c| !c.is_control())
                .take(1_000)
                .collect(),
            signer: String::new(),
            expires_unix: 0,
        }),
    })
}

// ---- the signed consent -------------------------------------------------------------------------------------------

/// A consent that can be checked on another computer. It does not hold the name of the person.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedConsent {
    pub format: String,
    pub id: String,
    pub scope: ConsentScope,
    pub purpose: String,
    pub sample_sha256: String,
    pub granted_date: String,
    /// Seconds since 1970.
    pub expires_unix: u64,
    /// True when this text takes the consent back.
    pub revoked: bool,
    pub signature: Option<MarkSignature>,
}

impl SignedConsent {
    /// The signed bytes: one field for each line. No field can hold a line break, so no two consents give the same
    /// text, and other languages can build it without copying a JSON writer.
    fn text(&self) -> String {
        format!(
            "{FORMAT}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n",
            self.id,
            self.scope.as_str(),
            self.purpose,
            self.sample_sha256,
            self.granted_date,
            self.expires_unix,
            if self.revoked { "revoked" } else { "granted" }
        )
    }

    /// Makes the signed form of a record.
    ///
    /// # Errors
    /// `consent-has-no-recording` (a written note cannot be checked elsewhere), `consent-from-another-computer`
    /// (only its own signer can pass it on) or `days-out-of-range:1..=90`.
    pub fn of(r: &ConsentRecord, days: u64, key: &SigningKey) -> Result<Self, String> {
        let p = r.proof.as_ref().ok_or("consent-has-no-recording")?;
        if p.kind != "spoken" {
            return Err("consent-from-another-computer".into());
        }
        if !(1..=MAX_DAYS).contains(&days) {
            return Err(format!("days-out-of-range:1..={MAX_DAYS}"));
        }
        let mut s = Self {
            format: FORMAT.into(),
            id: r.id.clone(),
            scope: r.scope,
            purpose: r.purpose.clone(),
            sample_sha256: p.sample_sha256.clone(),
            granted_date: r.granted_date.clone(),
            expires_unix: now() + days * 86_400,
            revoked: r.revoked,
            signature: None,
        };
        s.signature = Some(key.sign(s.text().as_bytes()));
        Ok(s)
    }

    /// Checks form, signature and end, and returns the record for this computer.
    ///
    /// # Errors
    /// A fixed reason: `consent-format-unknown`, `consent-unsigned`, `consent-signature-invalid`,
    /// `consent-expired`, or a reason of [`ConsentRecord::validate`].
    pub fn open(&self) -> Result<ConsentRecord, String> {
        if self.format != FORMAT || !crate::production_consent::is_sha256_hex(&self.sample_sha256) {
            return Err("consent-format-unknown".into());
        }
        let sig = self.signature.as_ref().ok_or("consent-unsigned")?;
        let r = ConsentRecord {
            id: self.id.clone(),
            subject: format!("signed by {}", &sha256_hex(sig.public_key.as_bytes())[..16]),
            purpose: self.purpose.clone(),
            scope: self.scope,
            granted_date: self.granted_date.clone(),
            written: true,
            revoked: false,
            revoked_date: None,
            proof: Some(ConsentProof {
                kind: "signed".into(),
                sample_sha256: self.sample_sha256.to_lowercase(),
                heard: String::new(),
                signer: sig.public_key.to_lowercase(),
                expires_unix: self.expires_unix,
            }),
        };
        // SECURITY: this also refuses control characters, which the signed text relies on (CWE-93, CWE-345).
        r.validate()?;
        crate::media_signing::verify(sig, self.text().as_bytes())
            .map_err(|_| "consent-signature-invalid")?;
        // A revocation is good for ever; a grant ends, and not later than any grant may.
        if !self.revoked
            && (self.expires_unix <= now() || self.expires_unix > now() + (MAX_DAYS + 1) * 86_400)
        {
            return Err("consent-expired".into());
        }
        Ok(r)
    }
}

// ---- routes -------------------------------------------------------------------------------------------------------

fn refuse(status: StatusCode, reason: &str) -> Response {
    (status, Json(json!({ "ok": false, "refused": reason }))).into_response()
}

/// `POST /v1/nexus/media/consent/spoken/start`: answers the sentence that the person reads aloud.
pub async fn handle_spoken_start(Json(req): Json<StartRequest>) -> Response {
    match start(&req) {
        Ok((id, sentence)) => Json(json!({
            "ok": true, "id": id, "sentence": sentence, "seconds": CHALLENGE_LIFE.as_secs(),
            "note": "read the sentence aloud and record it; the consent is good only for this one recording",
        }))
        .into_response(),
        Err(e) => refuse(StatusCode::BAD_REQUEST, &e),
    }
}

/// `POST /v1/nexus/media/consent/spoken/finish` (multipart: `id`, `file`): listens to the recording and keeps the
/// consent if the sentence was spoken.
pub async fn handle_spoken_finish(
    State(state): State<Arc<RuntimeAppState>>,
    request: axum::extract::Request,
) -> Response {
    let content_type = request
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();
    // SECURITY: the size is limited while reading (CWE-400).
    let limit = crate::api_surface::LIMIT_MEDIA_BYTES as usize;
    let Ok(body) = axum::body::to_bytes(request.into_body(), limit).await else {
        return refuse(
            StatusCode::PAYLOAD_TOO_LARGE,
            "body-too-large-or-unreadable",
        );
    };
    let form = match crate::speech::parse_multipart_audio(&content_type, &body) {
        Ok(f) => f,
        Err(e) => return refuse(StatusCode::BAD_REQUEST, &format!("multipart-invalid:{e}")),
    };
    // SECURITY: allow-list of fields (CWE-20).
    if form.fields.keys().any(|k| k != "id") {
        return refuse(StatusCode::BAD_REQUEST, "field-unknown");
    }
    let id = form.fields.get("id").cloned().unwrap_or_default();
    let sound = form.bytes;
    let sha = sha256_hex(&sound);
    let decoded =
        tokio::task::spawn_blocking(move || crate::audio_decode::decode_any_to_mono_16k(sound));
    let pcm = match decoded.await {
        Ok(Ok(p)) => p,
        Ok(Err(e)) => return refuse(StatusCode::BAD_REQUEST, &format!("recording-invalid:{e}")),
        Err(_) => return refuse(StatusCode::INTERNAL_SERVER_ERROR, "decode-task-failed"),
    };
    // The same limits as the recording of the voice clone route, because it is that recording.
    let (lo, hi) = (
        crate::voice_clone_worker::MIN_REFERENCE_SECS,
        crate::voice_clone_worker::MAX_REFERENCE_SECS,
    );
    if !(lo..=hi).contains(&pcm.input_secs) {
        return refuse(
            StatusCode::BAD_REQUEST,
            "recording-length-out-of-range:3..=60 seconds",
        );
    }
    let Some(dir) = crate::speech_transcribe::find_whisper_dir(&state.models_dir, "") else {
        return refuse(
            StatusCode::SERVICE_UNAVAILABLE,
            "speech-model-not-installed",
        );
    };
    let key = dir
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    let Ok(engine) = crate::speech_transcribe::load_asr(&state, &dir, &key).await else {
        return refuse(StatusCode::INTERNAL_SERVER_ERROR, "speech-model-failed");
    };
    let heard = tokio::task::spawn_blocking(move || {
        let mut g = engine.lock().map_err(|_| "engine-poisoned".to_string())?;
        // The sentence is English, whatever the person's accent sounds like to the model.
        g.transcribe(&pcm.samples, Some("en"))
    })
    .await;
    let Ok(Ok(heard)) = heard else {
        return refuse(StatusCode::INTERNAL_SERVER_ERROR, "transcription-failed");
    };
    let record = match finish(&id, &heard, &sha) {
        Ok(r) => r,
        Err(e) => {
            crate::security_events::record(
                crate::security_events::EventKind::Refusal,
                "spoken-consent",
                "sentence-not-recognised",
                &e,
            );
            return (
                StatusCode::UNPROCESSABLE_ENTITY,
                Json(json!({ "ok": false, "refused": e, "heard": heard })),
            )
                .into_response();
        }
    };
    let kept = state.media_safety.write().await.consents.record(record);
    match kept {
        Ok(id) => Json(json!({ "ok": true, "id": id, "heard": heard, "sample_sha256": sha }))
            .into_response(),
        Err(e) => refuse(StatusCode::INTERNAL_SERVER_ERROR, &e),
    }
}

/// Body of `/v1/nexus/media/consent/export`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExportRequest {
    pub id: String,
    /// Days it is good for, 1 to 90.
    #[serde(default = "month")]
    pub days: u64,
}

fn month() -> u64 {
    30
}

/// `POST /v1/nexus/media/consent/export`: the signed form of a spoken consent. For a revoked one, the signed text that
/// takes it back.
pub async fn handle_export(
    State(state): State<Arc<RuntimeAppState>>,
    Json(req): Json<ExportRequest>,
) -> Response {
    let found = {
        let ms = state.media_safety.read().await;
        ms.consents.list().iter().find(|r| r.id == req.id).cloned()
    };
    let Some(r) = found else {
        return refuse(StatusCode::NOT_FOUND, "consent-unknown");
    };
    let dir = state.models_dir.clone();
    let made = tokio::task::spawn_blocking(move || {
        SignedConsent::of(&r, req.days, &SigningKey::load_or_create(&dir)?)
    })
    .await;
    match made {
        Ok(Ok(s)) => Json(json!({ "ok": true, "consent": s })).into_response(),
        Ok(Err(e)) => refuse(StatusCode::BAD_REQUEST, &e),
        Err(_) => refuse(StatusCode::INTERNAL_SERVER_ERROR, "sign-task-failed"),
    }
}

/// `POST /v1/nexus/media/consent/import`: takes a signed consent, or its revocation, from another computer.
///
/// SECURITY: the caller is this computer's owner (management route). They decide whose consents they take; the
/// signature shows only that all texts with the same key come from the same place.
pub async fn handle_import(
    State(state): State<Arc<RuntimeAppState>>,
    Json(s): Json<SignedConsent>,
) -> Response {
    let r = match s.open() {
        Ok(r) => r,
        Err(e) => return refuse(StatusCode::BAD_REQUEST, &e),
    };
    let signer = r
        .proof
        .as_ref()
        .map(|p| p.signer.clone())
        .unwrap_or_default();
    let (known, same) = {
        let ms = state.media_safety.read().await;
        let old = ms.consents.list().iter().find(|x| x.id == r.id);
        (
            old.is_some(),
            old.and_then(|x| x.proof.as_ref())
                .is_some_and(|p| p.signer == signer),
        )
    };
    // SECURITY: nobody else can end or renew a consent, also not one that was made here (CWE-639).
    if known && !same {
        return refuse(StatusCode::FORBIDDEN, "consent-of-another-signer");
    }
    if !s.revoked {
        let id = r.id.clone();
        return match state.media_safety.write().await.consents.record_signed(r) {
            Ok(()) => Json(json!({ "ok": true, "id": id })).into_response(),
            Err(e) => refuse(StatusCode::CONFLICT, &e),
        };
    }
    if !known {
        // Kept as revoked, so that the grant cannot be brought in later.
        let id = r.id.clone();
        let mut ms = state.media_safety.write().await;
        return match ms.consents.record_signed(ConsentRecord {
            revoked: true,
            revoked_date: Some(today()),
            ..r
        }) {
            Ok(()) => Json(json!({ "ok": true, "revoked": id })).into_response(),
            Err(e) => refuse(StatusCode::CONFLICT, &e),
        };
    }
    // The same path as a revocation by hand: outputs and training jobs of this consent are locked away too.
    crate::unx_routes::revoke_everywhere(&state, &r.id, &today()).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::media_safeguards::ConsentRegistry;

    const SHA: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

    fn folder(tag: &str) -> std::path::PathBuf {
        let mut r = [0u8; 6];
        getrandom::getrandom(&mut r).unwrap();
        let d = std::env::temp_dir().join(format!("nexus-consent-{tag}-{}", hex::encode(r)));
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    fn ask() -> StartRequest {
        StartRequest {
            subject: "Alex Example".into(),
            purpose: "the audio guide of our museum".into(),
        }
    }

    fn spoken() -> ConsentRecord {
        let (id, s) = start(&ask()).unwrap();
        finish(&id, &s, SHA).unwrap()
    }

    #[test]
    fn only_the_new_sentence_is_a_consent() {
        let (id, s) = start(&ask()).unwrap();
        let (_, other) = start(&ask()).unwrap();
        // An older recording has other words (five of 64: the same by chance once in a thousand million).
        assert_eq!(finish(&id, &other, SHA), Err("spoken-words-missing".into()));
        // The words alone are not an agreement, and the purpose must be heard.
        let words = s.split("My words are").nth(1).unwrap().to_string();
        assert_eq!(
            finish(&id, &words, SHA),
            Err("spoken-agreement-missing".into())
        );
        // Recognition may misspell the name, one random word and the marks.
        let first = plain(&words)[0].clone();
        let sloppy = s
            .replace("Alex", "Alec")
            .replacen(&first, "hm", 1)
            .to_uppercase();
        let r = finish(&id, &sloppy, SHA).unwrap();
        assert_eq!(r.proof.as_ref().unwrap().sample_sha256, SHA);
        // Used up.
        assert_eq!(
            finish(&id, &s, SHA),
            Err("spoken-start-unknown-or-expired".into())
        );
        // Three wrong tries end it.
        let (id, s) = start(&ask()).unwrap();
        for _ in 0..3 {
            assert!(finish(&id, "no", SHA).is_err());
        }
        assert_eq!(
            finish(&id, &s, SHA),
            Err("spoken-start-unknown-or-expired".into())
        );
        assert!(start(&StartRequest {
            subject: "A\nB".into(),
            purpose: "x".into()
        })
        .is_err());
        assert!(start(&StartRequest {
            subject: "A".into(),
            purpose: "...".into()
        })
        .is_err());
    }

    #[test]
    fn records_and_revocations_survive_a_restart() {
        let dir = folder("keep");
        let file = dir.join(DIR).join(FILE);
        let r = spoken();
        let mut reg = ConsentRegistry::open(&file);
        reg.record(r.clone()).unwrap();
        crate::key_file::check_private(&file).unwrap();
        let mut again = ConsentRegistry::open(&file);
        assert!(again.check(&r.id, ConsentScope::VoiceCloning).is_ok());
        assert!(again.check_sample(&r.id, SHA).is_ok());
        assert!(again.check_sample(&r.id, &"c".repeat(64)).is_err());
        again.revoke(&r.id, "2026-12-26").unwrap();
        let third = ConsentRegistry::open(&file);
        assert!(third.check(&r.id, ConsentScope::VoiceCloning).is_err());
        // A damaged file: old ids are unknown, new ones are refused, and the file stays as it is.
        std::fs::write(&file, b"[{").unwrap();
        let mut broken = ConsentRegistry::open(&file);
        assert_eq!(
            broken.record(spoken()),
            Err("consent-file-unreadable".into())
        );
        assert_eq!(std::fs::read(&file).unwrap(), b"[{");
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_signed_consent_cannot_be_changed_or_extended() {
        let dir = folder("sign");
        let key = SigningKey::load_or_create(&dir).unwrap();
        let r = spoken();
        let s = SignedConsent::of(&r, 30, &key).unwrap();
        let back = s.open().unwrap();
        assert_eq!(back.id, r.id);
        // The name stays at home.
        assert!(!serde_json::to_string(&s).unwrap().contains("Alex"));
        let bad = |f: &dyn Fn(&mut SignedConsent)| {
            let mut x = s.clone();
            f(&mut x);
            x.open().unwrap_err()
        };
        assert_eq!(bad(&|x| x.purpose.push('!')), "consent-signature-invalid");
        assert_eq!(bad(&|x| x.expires_unix += 1), "consent-signature-invalid");
        assert_eq!(bad(&|x| x.revoked = true), "consent-signature-invalid");
        assert_eq!(
            bad(&|x| x.sample_sha256 = "c".repeat(64)),
            "consent-signature-invalid"
        );
        assert_eq!(bad(&|x| x.signature = None), "consent-unsigned");
        assert_eq!(
            bad(&|x| x.purpose.push('\n')),
            "consent-purpose-not-display-safe"
        );
        // One that lasts longer than allowed is refused although its signature is right.
        let mut long = s.clone();
        long.expires_unix = now() + 400 * 86_400;
        long.signature = Some(key.sign(long.text().as_bytes()));
        assert_eq!(long.open(), Err("consent-expired".into()));
        assert!(SignedConsent::of(&r, 91, &key).is_err());
        assert_eq!(
            SignedConsent::of(&back, 5, &key),
            Err("consent-from-another-computer".into())
        );
        std::fs::remove_dir_all(dir).unwrap();
    }
}
