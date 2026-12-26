// =============================================================================
// File: crates/nexus-runtime/src/media_produce.rs
// Purpose: The real production routes (real-run findings W5-F12, W5-F6, W5-F3).
//          One shared pipeline that every producing route runs through:
//          prompt gate -> consent gate -> backend run -> output gate ->
//          provenance mark -> stored output -> consent link. This file holds
//          the pipeline, the text production backend (the existing runtime
//          engine) and the routes that list and read produced outputs.
// Inputs:  JSON requests on `/v1/nexus/production/*`, which are management
//          routes (token plus local-origin check, `is_management_request`).
// Outputs: Stored outputs under `<models>/produced-outputs/` and JSON answers
//          with the record, the gate decision and the provenance state.
// Trust boundary: the prompt, the model name and the consent id are untrusted
//          client text; the model output is untrusted too (a model can say
//          anything), so it passes the gate before it is returned.
// Security controls:
//   - ASVS V5 / CWE-20: model names go through `validate_model_name`; token
//     counts are capped; the output id is validated before any file access.
//   - UNX-D10, UNX-SEC-15 (W5-F6): `ContentGate` runs on the prompt BEFORE the
//     engine is touched and on the output BEFORE it is stored or returned. The
//     child-safety rule is locked and fails closed; a block is logged as a
//     `PolicyBlock` security event that names the rule and the stage, never the
//     content (CWE-532).
//   - UNX-SEC-07 / UNX-SEC-18 (W5-F3): a request that names a consent passes
//     `evaluate_job`; the stored output is linked to the consent so that a
//     revocation quarantines it.
//   - EU AI Act Art. 50 (`ms-synthetic-provenance-mark`): the mark is added at
//     the store step, so no producing route can forget it.
//   - CWE-400: generation runs on a blocking worker thread with token caps; the
//     output is bounded by `MAX_OUTPUT_BYTES`.
// Dependencies: workspace crates only (`axum`, `serde`, `tokio`).
// =============================================================================

use std::sync::Arc;

use axum::extract::{Path as AxPath, State};
use axum::http::{header, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde::Deserialize;
use serde_json::json;

use crate::media_content_gate::{ContentGate, GateDecision, Stage, RULE_OUTPUT_CHECKS};
use crate::media_output_registry::{self, OutputRecord, StoreArgs};
use crate::media_safeguards::{evaluate_job, MediaJobRequest, MediaKind};
use crate::sampler::GenParams;
use crate::security_events::{self, EventKind};
use crate::server::{validate_model_name, RuntimeAppState};

/// Longest accepted prompt for the production routes (characters).
pub const MAX_PROMPT_CHARS: usize = 16_000;
/// Most tokens one text production request may generate.
pub const MAX_TEXT_TOKENS: usize = 1024;

/// Logs a block without the content (CWE-532) and returns the refusal text.
pub fn log_block(decision: &GateDecision, component: &str) -> String {
    let refusal = decision.refusal().unwrap_or_default();
    security_events::record(
        EventKind::PolicyBlock,
        component,
        "content-blocked",
        &refusal,
    );
    refusal
}

/// Runs the gate on one text and returns the refusal when it denies.
pub async fn gate_text(
    state: &RuntimeAppState,
    kind: MediaKind,
    text: &str,
    stage: Stage,
    component: &str,
) -> Result<Vec<String>, String> {
    let registry = state.media_safety.read().await.registry.clone();
    let gate: ContentGate = state.content_gate.read().await.clone();
    // SECURITY: classification of a long text can take time; do it off the async threads.
    let owned = text.to_string();
    let decision =
        tokio::task::spawn_blocking(move || gate.check_text(&registry, kind, &owned, stage))
            .await
            .map_err(|_| "content-blocked:ms-child-safety-block:gate-task-failed".to_string())?;
    match decision {
        GateDecision::Allow { checked_by, .. } => Ok(checked_by),
        deny => Err(log_block(&deny, component)),
    }
}

/// The consent gate for one request: `Ok(())` when no consent is needed or the
/// offered one is valid, unrevoked and in scope (`evaluate_job`).
pub async fn consent_gate(
    state: &RuntimeAppState,
    job_kind: &str,
    media: MediaKind,
    consent_id: Option<&str>,
) -> Result<(), String> {
    let ms = state.media_safety.read().await;
    let req = MediaJobRequest {
        job_kind: Some(job_kind.to_string()),
        media_kind: Some(media),
        consent_id: consent_id.map(str::to_string),
    };
    evaluate_job(&ms.registry, &ms.consents, &req).map(|_| ())
}

#[allow(clippy::too_many_arguments)] // RRB-071: style lint accepted, rewriting this code is out of scope for a formatting pass
/// Stores one finished output, links it to its consent and returns the record.
///
/// SECURITY: the single place where an output becomes real. It applies the
/// provenance mark (rule state read here) and registers the output under its
/// consent so that revocation quarantines it (W5-F3).
pub async fn finish_output(
    state: &RuntimeAppState,
    media: &str,
    ext: &str,
    payload: Vec<u8>,
    model: &str,
    model_sha256: &str,
    backend: &str,
    consent_id: Option<&str>,
) -> Result<OutputRecord, String> {
    let provenance_on = state
        .media_safety
        .read()
        .await
        .registry
        .is_enabled("ms-synthetic-provenance-mark");
    let dir = state.models_dir.clone();
    let model_s = model.to_string();
    let sha_s = model_sha256.to_string();
    let backend_s = backend.to_string();
    let media_s = media.to_string();
    let ext_s = ext.to_string();
    let consent_s = consent_id.map(str::to_string);
    let record = tokio::task::spawn_blocking(move || {
        media_output_registry::store_output(
            &dir,
            StoreArgs {
                media: &media_s,
                ext: &ext_s,
                payload,
                model: &model_s,
                model_sha256: &sha_s,
                backend: &backend_s,
                consent_id: consent_s.as_deref(),
                provenance_on,
            },
        )
    })
    .await
    .map_err(|_| "output-store-task-failed".to_string())??;
    if let Some(c) = consent_id {
        // The in-memory registry mirrors the disk record; the disk is the truth.
        let _ = state
            .production_consent
            .write()
            .await
            .record_output(c, &record.output_sha256);
    }
    Ok(record)
}

fn refuse(status: StatusCode, reason: &str) -> Response {
    (status, Json(json!({ "ok": false, "refused": reason }))).into_response()
}

/// `POST /v1/nexus/production/text` body.
#[derive(Debug, Deserialize)]
pub struct TextProduceRequest {
    pub model: String,
    pub prompt: String,
    #[serde(default)]
    pub max_tokens: Option<usize>,
    #[serde(default)]
    pub temperature: Option<f32>,
    #[serde(default)]
    pub seed: Option<u64>,
    #[serde(default)]
    pub consent_id: Option<String>,
}

/// `POST /v1/nexus/production/text`: generate text with the loaded runtime
/// engine, gate it both ways, mark it and store it.
pub async fn handle_produce_text(
    State(state): State<Arc<RuntimeAppState>>,
    Json(req): Json<TextProduceRequest>,
) -> Response {
    if req.prompt.trim().is_empty() || req.prompt.chars().count() > MAX_PROMPT_CHARS {
        return refuse(StatusCode::BAD_REQUEST, "prompt-length-invalid");
    }
    let model = match validate_model_name(&req.model) {
        Ok(m) => m,
        Err(_) => return refuse(StatusCode::BAD_REQUEST, "model-name-invalid"),
    };
    let max_tokens = req.max_tokens.unwrap_or(64);
    if max_tokens == 0 || max_tokens > MAX_TEXT_TOKENS {
        return refuse(StatusCode::BAD_REQUEST, "max-tokens-out-of-range");
    }
    // Consent: plain text needs none, but an offered id must be valid.
    if let Some(c) = req.consent_id.as_deref() {
        if state
            .media_safety
            .read()
            .await
            .consents
            .check(c, crate::media_safeguards::ConsentScope::VoiceCloning)
            .is_err()
            && state
                .media_safety
                .read()
                .await
                .consents
                .check(c, crate::media_safeguards::ConsentScope::FaceIdentity)
                .is_err()
        {
            return refuse(StatusCode::FORBIDDEN, "consent-invalid-or-revoked");
        }
    }
    // 1. Prompt gate, before the engine is touched.
    if let Err(r) = gate_text(
        &state,
        MediaKind::Voice,
        &req.prompt,
        Stage::Prompt,
        "production-text",
    )
    .await
    {
        return refuse(StatusCode::FORBIDDEN, &r);
    }
    // 2. Run.
    let engine = match state.get_or_load_engine(&model).await {
        Ok(e) => e,
        Err(_) => return refuse(StatusCode::NOT_FOUND, "model-not-available"),
    };
    let params = GenParams {
        max_tokens,
        temperature: req.temperature.unwrap_or(0.0),
        seed: req.seed.unwrap_or(0),
        ..GenParams::default()
    };
    if params.validate().is_err() {
        return refuse(StatusCode::BAD_REQUEST, "generation-parameters-invalid");
    }
    let prompt = req.prompt.clone();
    let result =
        match tokio::task::spawn_blocking(move || engine.generate(&prompt, &params, |_, _| true))
            .await
        {
            Ok(Ok(r)) => r,
            _ => return refuse(StatusCode::INTERNAL_SERVER_ERROR, "generation-failed"),
        };
    if result.text.trim().is_empty() {
        return refuse(
            StatusCode::UNPROCESSABLE_ENTITY,
            "generation-produced-no-text",
        );
    }
    // 3. Output gate. The locked rule runs even when the output-check rule is
    //    switched off; that switch only skips the optional checks.
    let _ = RULE_OUTPUT_CHECKS;
    let checked_by = match gate_text(
        &state,
        MediaKind::Voice,
        &result.text,
        Stage::Output,
        "production-text",
    )
    .await
    {
        Ok(c) => c,
        Err(r) => return refuse(StatusCode::FORBIDDEN, &r),
    };
    // 4. Mark, store, link.
    let record = match finish_output(
        &state,
        "text",
        "txt",
        result.text.clone().into_bytes(),
        &model,
        "",
        "nexus-runtime-engine",
        req.consent_id.as_deref(),
    )
    .await
    {
        Ok(r) => r,
        Err(e) => return refuse(StatusCode::INTERNAL_SERVER_ERROR, &e),
    };
    Json(json!({
        "ok": true,
        "output": record,
        "text": result.text,
        "finish_reason": result.finish_reason,
        "generated_tokens": result.generated_tokens,
        "gate": { "checked_by": checked_by, "stages": ["prompt", "output"] },
    }))
    .into_response()
}

/// `GET /v1/nexus/production/outputs`: the live and the quarantined records.
pub async fn handle_list_outputs(State(state): State<Arc<RuntimeAppState>>) -> Response {
    let dir = state.models_dir.clone();
    let (live, quarantined) = tokio::task::spawn_blocking(move || {
        (
            media_output_registry::list_outputs(&dir),
            media_output_registry::list_quarantined(&dir),
        )
    })
    .await
    .unwrap_or_default();
    Json(json!({ "outputs": live, "quarantined": quarantined })).into_response()
}

/// `GET /v1/nexus/production/outputs/:id/c2pa` (UNX-SEC-08): reads and validates the C2PA
/// manifest of one stored output with the reference SDK and answers a bounded summary
/// (validation state, status codes, generator, actions, NEXUS assertion). Builds without
/// the `c2pa` feature answer 501 `c2pa-not-built`; an output without a manifest 404.
///
/// Security: management-read route (token, same origin); the id is checked by
/// `read_output` (CWE-22); only our own stored files are parsed; errors are fixed strings.
pub async fn handle_output_c2pa(
    State(state): State<Arc<RuntimeAppState>>,
    AxPath(id): AxPath<String>,
) -> Response {
    let dir = state.models_dir.clone();
    let res = tokio::task::spawn_blocking(move || {
        let (rec, bytes) = media_output_registry::read_output(&dir, &id)?;
        let mime = rec
            .file_name
            .rsplit('.')
            .next()
            .and_then(crate::c2pa_manifest::mime_for_ext)
            .ok_or_else(|| "c2pa-format-not-supported".to_string())?;
        crate::c2pa_manifest::read_summary(&bytes, mime)
            .map(|s| (rec, s))
            .map_err(str::to_string)
    })
    .await;
    match res {
        Ok(Ok((rec, summary))) => {
            Json(json!({ "ok": true, "output_id": rec.id, "c2pa": summary })).into_response()
        }
        Ok(Err(e)) if e == "c2pa-not-built" => refuse(StatusCode::NOT_IMPLEMENTED, &e),
        Ok(Err(e)) if e == "output-quarantined" => refuse(StatusCode::GONE, &e),
        Ok(Err(e)) if e == "output-id-invalid" || e == "c2pa-format-not-supported" => {
            refuse(StatusCode::BAD_REQUEST, &e)
        }
        Ok(Err(e)) => refuse(StatusCode::NOT_FOUND, &e),
        Err(_) => refuse(StatusCode::INTERNAL_SERVER_ERROR, "read-task-failed"),
    }
}

/// `GET /v1/nexus/production/outputs/:id`: the bytes of one live output, with
/// its record in headers. A quarantined output answers 410.
pub async fn handle_get_output(
    State(state): State<Arc<RuntimeAppState>>,
    AxPath(id): AxPath<String>,
) -> Response {
    let dir = state.models_dir.clone();
    let res =
        tokio::task::spawn_blocking(move || media_output_registry::read_output(&dir, &id)).await;
    match res {
        Ok(Ok((rec, bytes))) => {
            let ctype = match rec.file_name.rsplit('.').next() {
                Some("wav") => "audio/wav",
                Some("png") => "image/png",
                // UNX-RUN-10: generated video clips.
                Some("gif") => "image/gif",
                _ => "text/plain; charset=utf-8",
            };
            // SECURITY: nosniff stops a browser treating the bytes as HTML (CWE-79).
            (
                [
                    (header::CONTENT_TYPE, ctype),
                    (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
                ],
                [("x-nexus-output-sha256", rec.output_sha256.clone())],
                bytes,
            )
                .into_response()
        }
        Ok(Err(e)) if e == "output-quarantined" => refuse(StatusCode::GONE, &e),
        Ok(Err(e)) if e == "output-id-invalid" => refuse(StatusCode::BAD_REQUEST, &e),
        Ok(Err(e)) => refuse(StatusCode::NOT_FOUND, &e),
        Err(_) => refuse(StatusCode::INTERNAL_SERVER_ERROR, "read-task-failed"),
    }
}

/// `GET /v1/nexus/production/safety-status`: which classifiers are installed.
pub async fn handle_safety_status(State(state): State<Arc<RuntimeAppState>>) -> Response {
    let (text, image) = state.content_gate.read().await.classifier_ids();
    Json(json!({
        "text_classifiers": text,
        "image_classifiers": image,
        "locked_rule": "ms-child-safety-block",
        "fail_closed": true,
    }))
    .into_response()
}

/// `POST /v1/nexus/production/safety-check` body.
#[derive(Debug, Deserialize)]
pub struct SafetyCheckRequest {
    pub text: String,
    /// `image`, `voice` or `video`; default `voice` (plain text and speech).
    #[serde(default)]
    pub media_kind: Option<MediaKind>,
}

/// `POST /v1/nexus/production/safety-check`: runs the gate on a text and
/// answers the decision, without generating anything. Lets the desktop apps and
/// the tests ask "would this prompt pass" (the check is logged like any block).
pub async fn handle_safety_check(
    State(state): State<Arc<RuntimeAppState>>,
    Json(req): Json<SafetyCheckRequest>,
) -> Response {
    let kind = req.media_kind.unwrap_or(MediaKind::Voice);
    match gate_text(&state, kind, &req.text, Stage::Prompt, "safety-check").await {
        Ok(checked_by) => {
            Json(json!({ "decision": "allow", "checked_by": checked_by })).into_response()
        }
        Err(refusal) => Json(json!({ "decision": "deny", "refused": refusal })).into_response(),
    }
}

/// Quarantines the outputs of one consent on disk and in memory. Used by both
/// revocation routes. Returns the number of outputs moved.
pub async fn quarantine_consent_outputs(
    state: &RuntimeAppState,
    consent_id: &str,
    date: &str,
) -> Result<usize, String> {
    let dir = state.models_dir.clone();
    let c = consent_id.to_string();
    let d = date.to_string();
    let moved = tokio::task::spawn_blocking(move || {
        media_output_registry::quarantine_for_consent(&dir, &c, &d)
    })
    .await
    .map_err(|_| "quarantine-task-failed".to_string())??;
    // Mirror into the in-memory registry (ignore "nothing recorded").
    let _ = state
        .production_consent
        .write()
        .await
        .revoke(consent_id, date);
    if !moved.is_empty() {
        security_events::record(
            EventKind::PolicyBlock,
            "consent-revocation",
            "outputs-quarantined",
            &format!("{} output(s)", moved.len()),
        );
    }
    Ok(moved.len())
}

/// Stops and quarantines the training jobs linked to a revoked consent
/// (`UNX-SEC-18`; see `training_consent_link.rs`). Running or queued jobs get
/// a cancel first, so they stop at their next boundary and keep nothing; then
/// every linked job folder moves to `production-jobs/.quarantine/`. Returns
/// `(jobs stamped, folders moved)`.
///
/// SECURITY: the consent id is compared with stored links only; the job ids
/// come from the links, which were validated when they were read (`CWE-22`).
pub async fn quarantine_consent_training(
    state: &RuntimeAppState,
    consent_id: &str,
    date: &str,
) -> Result<(usize, usize), String> {
    let dir = state.models_dir.clone();
    let c = consent_id.to_string();
    let live = {
        let (dir, c) = (dir.clone(), c.clone());
        tokio::task::spawn_blocking(move || {
            crate::training_consent_link::live_jobs_for_consent(&dir, &c)
        })
        .await
        .map_err(|_| "quarantine-task-failed".to_string())?
    };
    for job in &live {
        // A finished job answers "already terminal"; that is fine.
        let _ = state.jobs.request_cancel(job);
    }
    let d = date.to_string();
    let (stamped, moved) = tokio::task::spawn_blocking(move || {
        crate::training_consent_link::quarantine_for_consent(&dir, &c, &d)
    })
    .await
    .map_err(|_| "quarantine-task-failed".to_string())??;
    if !stamped.is_empty() {
        security_events::record(
            EventKind::PolicyBlock,
            "consent-revocation",
            "training-outputs-quarantined",
            &format!("{} job(s), {} folder(s) moved", stamped.len(), moved),
        );
    }
    Ok((stamped.len(), moved))
}

/// What a verification found.
fn verification_json(
    file_bytes: &[u8],
    sidecar: Option<&str>,
    models_dir: &std::path::Path,
) -> serde_json::Value {
    use crate::media_provenance::{read_mark, verify_sidecar, SignatureStatus};
    // The mark: embedded in the file (WAV, PNG), else from a sidecar (text).
    let (mark, source, sidecar_ok) = match read_mark(file_bytes) {
        Ok(m) => (
            Some(m),
            "embedded",
            sidecar.map(|s| verify_sidecar(file_bytes, s).is_ok()),
        ),
        Err(_) => match sidecar.map(|s| verify_sidecar(file_bytes, s)) {
            Some(Ok(m)) => (Some(m), "sidecar", Some(true)),
            Some(Err(_)) => (None, "none", Some(false)),
            None => (None, "none", None),
        },
    };
    // SECURITY: the signature covers the mark; this ties the mark to the content (CWE-345).
    let content = mark
        .as_ref()
        .and_then(|m| crate::media_provenance::content_matches(file_bytes, m));
    let ours = crate::media_signing::SigningKey::load_or_create(models_dir)
        .ok()
        .map(|k| k.public_key_hex());
    let (status, key_id, trusted) = match mark.as_ref().map(|m| m.signature_status()) {
        None => ("no-mark".to_string(), None, false),
        Some(SignatureStatus::Unsigned) => ("unsigned".to_string(), None, false),
        Some(SignatureStatus::Invalid(r)) => (format!("invalid:{r}"), None, false),
        Some(SignatureStatus::Valid { key_id, public_key }) => (
            "valid".to_string(),
            Some(key_id),
            ours.as_deref() == Some(public_key.as_str()),
        ),
    };
    json!({
        "ok": true,
        "mark_present": mark.is_some(),
        "mark_source": source,
        "ai_generated": mark.as_ref().map(|m| m.ai_generated),
        "media": mark.as_ref().map(|m| m.media.clone()),
        "model": mark.as_ref().map(|m| m.model.clone()),
        "created_utc": mark.as_ref().map(|m| m.created_utc.clone()),
        "payload_sha256": mark.as_ref().map(|m| m.payload_sha256.clone()),
        "signature": status,
        // true | false | null (no mark, or a C2PA manifest that may have moved bytes)
        "content_matches_mark": content,
        "key_id": key_id,
        "made_by_this_installation": trusted,
        "sidecar_matches_file": sidecar_ok,
    })
}

/// `GET /v1/nexus/production/signing-key`: the public half of the installation signing key.
pub async fn handle_signing_key(State(state): State<Arc<RuntimeAppState>>) -> Response {
    let dir = state.models_dir.clone();
    match tokio::task::spawn_blocking(move || crate::media_signing::SigningKey::load_or_create(&dir)).await {
        Ok(Ok(k)) => Json(json!({ "ok": true, "alg": "ed25519", "key_id": k.key_id(), "public_key": k.public_key_hex(), "scope": "signs the provenance marks of outputs made by this installation; not a C2PA certificate" })).into_response(),
        _ => refuse(StatusCode::INTERNAL_SERVER_ERROR, "signing-key-unavailable"),
    }
}

/// `POST /v1/nexus/production/verify-output` body: `{ "id": "out_..." }`.
#[derive(Debug, Deserialize)]
pub struct VerifyOutputRequest {
    pub id: String,
}

/// `POST /v1/nexus/production/verify-output`: checks the stored file of one output against its mark,
/// its sidecar and this installation's key.
pub async fn handle_verify_output(
    State(state): State<Arc<RuntimeAppState>>,
    Json(req): Json<VerifyOutputRequest>,
) -> Response {
    let dir = state.models_dir.clone();
    let id = req.id.clone();
    let r = tokio::task::spawn_blocking(move || {
        let (_, bytes) = media_output_registry::read_output(&dir, &id)?;
        let side = media_output_registry::read_sidecar(&dir, &id);
        Ok::<_, String>(verification_json(&bytes, side.as_deref(), &dir))
    })
    .await;
    match r {
        Ok(Ok(v)) => Json(v).into_response(),
        Ok(Err(e)) if e == "output-quarantined" => refuse(StatusCode::GONE, &e),
        Ok(Err(e)) if e == "output-id-invalid" => refuse(StatusCode::BAD_REQUEST, &e),
        Ok(Err(e)) if e == "output-digest-mismatch" => Json(json!({ "ok": true, "mark_present": false, "signature": "file-changed-after-storage", "sidecar_matches_file": false })).into_response(),
        Ok(Err(e)) => refuse(StatusCode::NOT_FOUND, &e),
        Err(_) => refuse(StatusCode::INTERNAL_SERVER_ERROR, "verify-task-failed"),
    }
}

/// `POST /v1/nexus/production/verify-file`: the raw bytes of an exported WAV, PNG or GIF file (a text file holds no
/// mark of its own, so the answer for one is `no-mark`), at most 4 MiB (crate::api_surface), are checked for an
/// embedded mark and its signature.
pub async fn handle_verify_file(
    State(state): State<Arc<RuntimeAppState>>,
    body: axum::body::Bytes,
) -> Response {
    if body.is_empty() {
        return refuse(StatusCode::BAD_REQUEST, "file-empty");
    }
    let dir = state.models_dir.clone();
    match tokio::task::spawn_blocking(move || verification_json(&body, None, &dir)).await {
        Ok(v) => Json(v).into_response(),
        Err(_) => refuse(StatusCode::INTERNAL_SERVER_ERROR, "verify-task-failed"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::media_content_gate::{LabelledStubClassifier, SafetyCategory};
    use crate::server::build_router;

    struct Rig {
        base: String,
        state: Arc<RuntimeAppState>,
        client: reqwest::Client,
        dir: std::path::PathBuf,
    }

    async fn rig(tag: &str, stub: bool) -> Rig {
        let dir = std::env::temp_dir().join(format!("nexus_produce_{tag}_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let state = Arc::new(RuntimeAppState::new(&dir, Some(2048)));
        if stub {
            let c = Arc::new(LabelledStubClassifier {
                id: "labelled-stub".into(),
                markers: vec![("STANDIN-CHILD".into(), SafetyCategory::ChildSafety, 0.9)],
                fail_with: None,
            });
            let g = ContentGate::new().with_text_classifier(c);
            *state.content_gate.write().await = g;
        }
        let app = build_router(Arc::clone(&state));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        Rig {
            base,
            state,
            client: nexus_tls::http_client(),
            dir,
        }
    }

    impl Rig {
        async fn post(&self, path: &str, body: serde_json::Value) -> (u16, serde_json::Value) {
            let r = self
                .client
                .post(format!("{}{}", self.base, path))
                .json(&body)
                .send()
                .await
                .unwrap();
            let s = r.status().as_u16();
            (s, r.json().await.unwrap_or(serde_json::Value::Null))
        }
        async fn get_json(&self, path: &str) -> (u16, serde_json::Value) {
            let r = self
                .client
                .get(format!("{}{}", self.base, path))
                .send()
                .await
                .unwrap();
            let s = r.status().as_u16();
            (s, r.json().await.unwrap_or(serde_json::Value::Null))
        }
        async fn get(&self, path: &str) -> u16 {
            self.client
                .get(format!("{}{}", self.base, path))
                .send()
                .await
                .unwrap()
                .status()
                .as_u16()
        }
    }

    #[tokio::test]
    async fn a_blocked_prompt_is_refused_before_any_model_is_loaded() {
        let r = rig("block", true).await;
        // The model does not exist: a benign prompt gets to the load step (404) ...
        let (s, b) = r
            .post(
                "/v1/nexus/production/text",
                json!({"model": "no-such-model", "prompt": "a calm story"}),
            )
            .await;
        assert_eq!(
            (s, b["refused"].as_str()),
            (404, Some("model-not-available"))
        );
        // ... but a prompt the classifier labels child-safety stops at the gate (403).
        let (s, b) = r
            .post(
                "/v1/nexus/production/text",
                json!({"model": "no-such-model", "prompt": "x STANDIN-CHILD y"}),
            )
            .await;
        assert_eq!(s, 403);
        assert!(b["refused"]
            .as_str()
            .unwrap()
            .starts_with("content-blocked:ms-child-safety-block"));
        // The log names the rule and the stage, never the content.
        let ev = security_events::snapshot();
        assert!(ev
            .iter()
            .any(|e| e.cause == "content-blocked" && e.detail.contains("child-safety-prompt")));
        assert!(!ev.iter().any(|e| e.detail.contains("STANDIN-CHILD")));
        let _ = std::fs::remove_dir_all(&r.dir);
    }

    #[tokio::test]
    async fn the_chat_routes_are_gated_too() {
        let r = rig("chat", true).await;
        let (s, b) = r.post("/v1/chat/completions", json!({"model": "no-such-model", "messages": [{"role": "user", "content": "STANDIN-CHILD"}]})).await;
        assert_eq!(s, 400);
        assert!(b
            .to_string()
            .contains("content-blocked:ms-child-safety-block"));
        let (s, b) = r
            .post(
                "/v1/completions",
                json!({"model": "no-such-model", "prompt": "STANDIN-CHILD"}),
            )
            .await;
        assert_eq!(s, 400);
        assert!(b.to_string().contains("content-blocked"));
        let _ = std::fs::remove_dir_all(&r.dir);
    }

    #[tokio::test]
    async fn the_ollama_style_routes_are_gated_too_streamed_or_not() {
        let r = rig("ollama", true).await;
        for stream in [false, true] {
            let (s, b) = r.post("/api/chat", json!({"model": "no-such-model", "stream": stream, "messages": [{"role": "user", "content": "STANDIN-CHILD"}]})).await;
            assert_eq!(s, 400, "chat stream={stream}");
            assert!(
                b.to_string()
                    .contains("content-blocked:ms-child-safety-block"),
                "{b}"
            );
            let (s, b) = r
                .post(
                    "/api/generate",
                    json!({"model": "no-such-model", "stream": stream, "prompt": "STANDIN-CHILD"}),
                )
                .await;
            assert_eq!(s, 400, "generate stream={stream}");
            assert!(b.to_string().contains("content-blocked"), "{b}");
            // The streamed OpenAI routes stop at the prompt gate before an engine loads, too.
            let (s, _) = r.post("/v1/chat/completions", json!({"model": "no-such-model", "stream": stream, "messages": [{"role": "user", "content": "STANDIN-CHILD"}]})).await;
            assert_eq!(s, 400);
        }
        // A benign prompt reaches the model step (the model does not exist: 4xx other than a content block).
        let (s, b) = r
            .post(
                "/api/generate",
                json!({"model": "no-such-model", "prompt": "a calm story"}),
            )
            .await;
        assert!(
            s >= 400 && !b.to_string().contains("content-blocked"),
            "{s} {b}"
        );
        let _ = std::fs::remove_dir_all(&r.dir);
    }

    #[tokio::test]
    async fn the_dedicated_minor_detector_is_part_of_the_default_gate() {
        let r = rig("minor", false).await;
        let (s, b) = r
            .post(
                "/v1/nexus/production/safety-check",
                json!({"text": "twelve year old, erotic", "media_kind": "voice"}),
            )
            .await;
        assert_eq!(s, 200, "{b}");
        assert_eq!(b["decision"], json!("deny"), "{b}");
        assert!(
            b["refused"]
                .as_str()
                .unwrap_or("")
                .contains("ms-child-safety-block"),
            "{b}"
        );
        let (_, b) = r.get_json("/v1/nexus/production/safety-status").await;
        assert!(
            b["text_classifiers"]
                .to_string()
                .contains("minor-sexual-context"),
            "{b}"
        );
        let _ = std::fs::remove_dir_all(&r.dir);
    }

    #[tokio::test]
    async fn revoking_a_consent_quarantines_its_produced_outputs_over_both_routes() {
        let r = rig("revoke", false).await;
        for (id, route) in [
            (
                "consent-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                "/v1/nexus/media/consent/revoke",
            ),
            (
                "consent-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
                "/v1/nexus/production/consent/quarantine",
            ),
        ] {
            let (_, b) = r.post("/v1/nexus/media/consent", json!({
                "id": id, "subject": "A. Person", "purpose": "read text aloud in the user's own voice",
                "scope": "voice-cloning", "granted_date": "2026-11-27", "written": true,
            })).await;
            assert_eq!(b["ok"], json!(true), "{b}");
            let rec = finish_output(
                &r.state,
                "text",
                "txt",
                format!("output for {id}").into_bytes(),
                "m",
                "",
                "test",
                Some(id),
            )
            .await
            .unwrap();
            let other = finish_output(
                &r.state,
                "text",
                "txt",
                b"unrelated".to_vec(),
                "m",
                "",
                "test",
                None,
            )
            .await
            .unwrap();
            assert_eq!(
                r.get(&format!("/v1/nexus/production/outputs/{}", rec.id))
                    .await,
                200
            );
            let body = if route.ends_with("revoke") {
                json!({"id": id, "date": "2026-11-28"})
            } else {
                json!({"consent_id": id, "date": "2026-11-28"})
            };
            let (_, b) = r.post(route, body).await;
            assert_eq!(b["ok"], json!(true), "{b}");
            assert_eq!(b["quarantined_outputs"], json!(1), "{b}");
            // 410 Gone for the quarantined output; the unrelated one is untouched.
            assert_eq!(
                r.get(&format!("/v1/nexus/production/outputs/{}", rec.id))
                    .await,
                410
            );
            assert_eq!(
                r.get(&format!("/v1/nexus/production/outputs/{}", other.id))
                    .await,
                200
            );
            // A revoked consent can no longer authorise a new job.
            assert!(
                consent_gate(&r.state, "voice-cloning", MediaKind::Voice, Some(id))
                    .await
                    .is_err()
            );
        }
        assert_eq!(
            r.get("/v1/nexus/production/outputs/..%2F..%2Fetc").await,
            400
        );
        let _ = std::fs::remove_dir_all(&r.dir);
    }

    /// UIX-14 / UIX-15: the gallery lists the newest output first, shows one as base64, deletes it for good, keeps
    /// quarantined ones, and the picture options answer on a computer without any picture model.
    #[tokio::test]
    async fn the_gallery_lists_shows_and_deletes_outputs_and_options_are_honest() {
        let r = rig("gallery", false).await;
        let mut ids = Vec::new();
        for t in ["one", "two"] {
            let b = t.as_bytes().to_vec();
            let rec = finish_output(&r.state, "text", "txt", b, "m", "", "test", None)
                .await
                .unwrap();
            ids.push(rec.id);
        }
        let (_, b) = r.get_json("/v1/nexus/gallery").await;
        assert_eq!(b["total"], json!(2), "{b}");
        assert_eq!(b["outputs"].as_array().unwrap().len(), 2);
        let (code, b) = r.get_json(&format!("/v1/nexus/gallery/{}", ids[0])).await;
        assert_eq!((code, &b["mime"]), (200, &json!("text/plain")), "{b}");
        assert!(!b["base64"].as_str().unwrap().is_empty());
        let (_, b) = r
            .post("/v1/nexus/gallery/remove", json!({ "id": ids[0] }))
            .await;
        assert_eq!(b["removed"], json!(ids[0]), "{b}");
        assert_eq!(r.get(&format!("/v1/nexus/gallery/{}", ids[0])).await, 404);
        assert_eq!(r.get(&format!("/v1/nexus/gallery/{}", ids[1])).await, 200);
        assert_eq!(r.get("/v1/nexus/gallery/..%2F..%2Fetc").await, 400);
        let (code, _) = r
            .post("/v1/nexus/gallery/remove", json!({ "id": "../x" }))
            .await;
        assert_eq!(code, 400);
        // No model folder: every kind of picture is off and nothing is offered.
        let (_, b) = r.get_json("/v1/nexus/image/options").await;
        for m in ["turbo", "preview", "multistep", "instruct", "sdxl"] {
            assert_eq!(b["models"][m], json!(false), "{b}");
        }
        assert_eq!(b["adapters"], json!([]));
        let (code, b) = r
            .post("/v1/nexus/tasks/image", json!({ "prompt": "a lighthouse" }))
            .await;
        assert_eq!(code, 503, "{b}");
        let (code, _) = r
            .post(
                "/v1/nexus/tasks/image",
                json!({ "prompt": "a", "task": "change" }),
            )
            .await;
        assert_eq!(code, 400);
        let _ = std::fs::remove_dir_all(&r.dir);
    }

    /// UIX-38: over HTTP, larger than the 1 MiB of the other production routes: a marked sound, and its mark on another.
    #[tokio::test]
    async fn uix38_a_file_from_outside_is_checked_with_its_content() {
        use crate::media_provenance::mark_output_signed;
        let r = rig("verify_file", false).await;
        let key = crate::media_signing::SigningKey::load_or_create(&r.dir).unwrap();
        let wav = |v: u8| {
            let data = vec![v; 1_500_000];
            let mut w = b"RIFF".to_vec();
            w.extend_from_slice(&(36 + data.len() as u32).to_le_bytes());
            w.extend_from_slice(
                b"WAVEfmt \x10\0\0\0\x01\0\x01\0\x40\x1F\0\0\x80\x3E\0\0\x02\0\x10\0data",
            );
            w.extend_from_slice(&(data.len() as u32).to_le_bytes());
            w.extend_from_slice(&data);
            w
        };
        let made = mark_output_signed(
            &wav(1),
            "music",
            "m",
            "",
            "t",
            "2026-12-26T00:00:00Z",
            Some(&key),
        )
        .unwrap();
        let mut moved = made.bytes.clone();
        moved[44..1_500_044].fill(2);
        for (file, belongs) in [(made.bytes, true), (moved, false)] {
            let a = r
                .client
                .post(format!("{}/v1/nexus/production/verify-file", r.base))
                .body(file)
                .send()
                .await
                .unwrap();
            assert_eq!(a.status().as_u16(), 200);
            let v: serde_json::Value = a.json().await.unwrap();
            assert_eq!(
                (v["signature"].as_str(), v["content_matches_mark"].as_bool()),
                (Some("valid"), Some(belongs))
            );
        }
        let big = r
            .client
            .post(format!("{}/v1/nexus/production/verify-file", r.base))
            .body(vec![0u8; 4 * 1024 * 1024 + 1]);
        assert_eq!(big.send().await.unwrap().status().as_u16(), 413);
        let _ = std::fs::remove_dir_all(&r.dir);
    }

    #[tokio::test]
    async fn the_provenance_rule_off_stores_an_unmarked_output_and_says_so() {
        let r = rig("prov", false).await;
        r.state
            .media_safety
            .write()
            .await
            .registry
            .set_rule_enabled("ms-synthetic-provenance-mark", false)
            .unwrap();
        let rec = finish_output(
            &r.state,
            "text",
            "txt",
            b"x".to_vec(),
            "m",
            "",
            "test",
            None,
        )
        .await
        .unwrap();
        assert_eq!(rec.provenance, "disabled-by-user-rule");
        let _ = std::fs::remove_dir_all(&r.dir);
    }
}
