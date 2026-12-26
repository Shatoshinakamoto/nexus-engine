// File: crates/nexus-runtime/src/media_turn.rs
// @security CWE-20, CWE-362, CWE-400, NIST AC-3 (details below).
// =============================================================================
// Purpose: an assistant as a client of the job queue (LTX-E14). A chat asks for pictures, clips and music through one
//          typed request per job and never waits inside the answer. Every request belongs to a turn (one message of
//          the person) and has a key (the tool call's id). The jobs of a turn are numbered from 1, a repeated request
//          returns the job it made before, an edit can name the number of the job it builds on, and a turn has a cap.
// Routes:  `POST /v1/nexus/jobs/media-turn` queues one job, `GET /v1/nexus/jobs/media-turn?turn=...` lists a turn, and
//          with `&number=...` gives one job with its finished file, for a client that reads JSON only (the recipe
//          gallery of NEXUS Desktop, LTX-D1). Manual: docs/features/media-assistant-queue.md. 404 unless
//          `NEXUS_MEDIA_STUDIO=1`.
// Trust boundary: the request is written by a language model, so it is untrusted input like any other. The model can
//          pick a recipe, words, a seed and numbers inside the engine's limits; it can't name a file, an address, a
//          licence or a consent record.
// Security controls:
//   - CWE-20: unknown fields are refused, ids are allow-listed, every number is checked before the job is queued.
//   - CWE-362: `JobRegistry::create_in_turn` finds, numbers and creates under one lock, so a retry never makes a
//     second job, also after a restart (the turn is stored with the job).
//   - CWE-400: 12 jobs per turn; the queue's own caps apply on top. A file in an answer has at most 5 MiB.
//   - NIST SI-7: a file is given out only when it still has the digest of its record; its kind is read from its bytes.
//   - NIST AC-3: management token required (`/v1/nexus/jobs/` is a management path); every gate of the picture, clip
//     and music routes decides again when the job runs. An outside picture needs a consent record, which a job does
//     not carry, so an edit can only start from a picture made here.
// Dependencies: axum, serde (in the crate already). Removal: see media_recipes.rs.
// =============================================================================

use std::sync::Arc;

use axum::extract::rejection::{JsonRejection, QueryRejection};
use axum::extract::{Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::jobs::{
    JobKind, JobRecord, JobSpec, JobState, PictureSource, MAX_TURN_JOBS, TURN_FULL, TURN_KEY_REUSED,
};
use crate::media_prompt::{add_details, Detailed, DetailsAsk};
use crate::media_recipes::{classifier, enabled, error, prepare, Ask};
use crate::server::RuntimeAppState;

/// What the queue can't do, in sentences an assistant can repeat to the person.
pub const LIMITS: &[&str] = &[
    "It can't start from a picture that was not made here: that needs a consent record, so it is done in the studio.",
    "It can't make a clip from a picture, speech, or a clip with sound.",
    "It can't change a job that is queued already. Cancel it and queue a new one with a new key.",
    "It can't show or judge a result. It gives the output id of a finished job.",
];

/// Largest file in an answer. The desktop's bridge takes answers up to 8 MiB, and base64 adds a third.
const MAX_RESULT_BYTES: usize = 5 << 20;

/// The picture an edit starts from.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum EditFrom {
    /// The job with this number in the same turn. The edit waits for it.
    Number(u32),
    /// A stored output (`out_...`).
    Output(String),
}

/// Body of `POST /v1/nexus/jobs/media-turn`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TurnRequest {
    /// Id of the person's message this job belongs to.
    pub turn: String,
    /// Id of this request inside the turn, for example the tool call's id. A retry sends the same key.
    pub key: String,
    /// Recipe id (`GET /v1/nexus/media/recipes`).
    pub recipe: String,
    pub ask: Ask,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub from: Option<EditFrom>,
    /// Let a chat model add details behind a short picture prompt (LTX-E13). Off unless given.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub details: Option<DetailsAsk>,
}

/// True for 1 to 64 letters, digits, `-`, `_` or `.`.
fn valid_id(id: &str) -> bool {
    (1..=64).contains(&id.len())
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

fn kind_of(spec: &JobSpec) -> JobKind {
    match spec {
        JobSpec::Video(_) => JobKind::Video,
        JobSpec::AudioGen(_) => JobKind::AudioGen,
        _ => JobKind::Image,
    }
}

/// One job of a turn as the assistant sees it: its number, state and result.
fn view(record: &JobRecord) -> Value {
    let tag = record.turn.as_ref();
    json!({
        "number": tag.map(|t| t.number), "key": tag.map(|t| t.key.as_str()), "job": record.id,
        "recipe": record.subject, "state": record.state, "output": record.output_id, "error": record.error,
    })
}

/// The job an edit builds on, as the source of its picture.
///
/// SECURITY: only a picture job of the same turn; a number can never reach another turn's jobs (CWE-639).
fn source(
    state: &RuntimeAppState,
    turn: &str,
    from: &EditFrom,
) -> Result<PictureSource, &'static str> {
    match from {
        EditFrom::Output(id) => Ok(PictureSource::Output(id.clone())),
        EditFrom::Number(n) => {
            let job = state
                .jobs
                .turn_jobs(turn)
                .into_iter()
                .find(|r| r.turn.as_ref().is_some_and(|t| t.number == *n))
                .ok_or("from-number-unknown: no job of this turn has that number")?;
            match (job.kind, job.state) {
                (
                    JobKind::Image,
                    JobState::Failed | JobState::Cancelled | JobState::Interrupted,
                ) => Err("from-number-unfinished: that job did not make a picture"),
                (JobKind::Image, _) => Ok(PictureSource::Job(job.id)),
                _ => Err("from-number-not-a-picture: that job does not make a picture"),
            }
        }
    }
}

/// Queues one job of a turn, or finds the one this request made before.
async fn queue(
    state: &Arc<RuntimeAppState>,
    req: TurnRequest,
) -> Result<Value, (StatusCode, String)> {
    let bad = |m: &str| (StatusCode::BAD_REQUEST, m.to_string());
    if !valid_id(&req.turn) || !valid_id(&req.key) {
        return Err(bad(
            "turn-or-key-invalid: use 1 to 64 letters, digits, '-', '_' or '.'",
        ));
    }
    // The whole request, so a changed word, number or source is another input. Serialising a parsed struct gives the
    // same bytes for the same content, whatever the order and spacing of the client's JSON.
    let bytes = serde_json::to_vec(&req).map_err(|_| bad("invalid request body"))?;
    let input = crate::media_provenance::sha256_hex(&bytes);
    // A retry is answered first: it must not depend on what is installed or finished by now.
    let earlier = state
        .jobs
        .turn_jobs(&req.turn)
        .into_iter()
        .find(|r| r.turn.as_ref().is_some_and(|t| t.key == req.key));
    if let Some(r) = earlier {
        return if r.turn.as_ref().is_some_and(|t| t.input_sha256 == input) {
            Ok(answer(&r, false, None))
        } else {
            Err((StatusCode::CONFLICT, TURN_KEY_REUSED.into()))
        };
    }
    let from = req
        .from
        .as_ref()
        .map(|f| source(state, &req.turn, f))
        .transpose()
        .map_err(|e| (StatusCode::CONFLICT, e.to_string()))?;
    let classifier = classifier(state).await;
    let mut ask = req.ask.clone();
    let make = |ask: Ask, from: Option<PictureSource>| {
        let (models, recipe) = (state.models_dir.clone(), req.recipe.clone());
        async move {
            tokio::task::spawn_blocking(move || prepare(&models, &recipe, &ask, from, classifier))
                .await
                .map_err(|_| {
                    (
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "the recipe could not be read".to_string(),
                    )
                })?
        }
    };
    // Refuse a wrong request before a chat model spends time on it.
    let (recipe, mut spec) = make(ask.clone(), from.clone()).await?;
    if recipe.needs_picture && from.is_none() {
        return Err(bad(
            "from-required: this recipe changes a picture, so say which one",
        ));
    }
    let mut detailed = None;
    if let Some(d) = &req.details {
        if recipe.engine.media() != "image" || recipe.needs_picture {
            return Err(bad(
                "details-unsupported: details are for pictures made from words",
            ));
        }
        let done = add_details(state, &ask.prompt, d).await?;
        ask.prompt.clone_from(&done.prompt);
        spec = make(ask, from).await?.1;
        detailed = Some(done);
    }
    let (record, new) = state
        .jobs
        .create_in_turn(
            &req.turn,
            &req.key,
            &input,
            kind_of(&spec),
            &recipe.id,
            spec,
        )
        .map_err(|e| match e {
            TURN_FULL => (StatusCode::TOO_MANY_REQUESTS, e.to_string()),
            TURN_KEY_REUSED => (StatusCode::CONFLICT, e.to_string()),
            _ => (StatusCode::SERVICE_UNAVAILABLE, e.to_string()),
        })?;
    if new {
        crate::server::spawn_job_runner(state, &record.id);
    }
    Ok(answer(&record, new, detailed))
}

fn answer(record: &JobRecord, new: bool, details: Option<Detailed>) -> Value {
    let mut v = view(record);
    v["new"] = json!(new);
    if let Some(d) = details {
        v["prompt"] = json!(d);
    }
    v
}

/// `POST /v1/nexus/jobs/media-turn`: queue one job of an assistant turn.
///
/// Answers 202 with the job (`new: true`), 200 with the earlier job for a repeated request (`new: false`), 400 for a
/// wrong request, 403 when the content gate blocks the prompt, 404 for an unknown recipe (or while the studio is
/// off), 409 for a key used before, a source without a picture or something missing here, 429 at the cap.
pub async fn handle_turn_post(
    State(state): State<Arc<RuntimeAppState>>,
    body: Result<Json<TurnRequest>, JsonRejection>,
) -> Response {
    if !enabled() {
        return StatusCode::NOT_FOUND.into_response();
    }
    // SECURITY: a fixed message; the parser's own text could echo request content (CWE-209).
    let Ok(Json(req)) = body else {
        return error(StatusCode::BAD_REQUEST, "invalid request body");
    };
    match queue(&state, req).await {
        Ok(v) if v["new"] == json!(true) => (StatusCode::ACCEPTED, Json(v)).into_response(),
        Ok(v) => Json(v).into_response(),
        Err((code, msg)) => error(code, &msg),
    }
}

/// Query of `GET /v1/nexus/jobs/media-turn`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TurnQuery {
    pub turn: String,
    /// Only the job with this number, with its file once it is done.
    #[serde(default)]
    pub number: Option<u32>,
}

/// The media type of a stored picture, clip or sound, from its first bytes; `None` for anything else.
fn media_type(bytes: &[u8]) -> Option<&'static str> {
    match bytes {
        [0x89, b'P', b'N', b'G', ..] => Some("image/png"),
        [b'G', b'I', b'F', b'8', ..] => Some("image/gif"),
        [b'R', b'I', b'F', b'F', _, _, _, _, b'W', b'A', b'V', b'E', ..] => Some("audio/wav"),
        _ => None,
    }
}

/// The finished file of a job, as `{media_type, base64}` or `{error}`; null while there is none.
///
/// # Security
/// The id comes from the job's own record, never from the request (CWE-639); `read_output` refuses a file that was
/// changed or put in quarantine (NIST SI-7).
async fn result(state: &RuntimeAppState, record: &JobRecord) -> Value {
    let Some(id) = record.output_id.clone() else {
        return Value::Null;
    };
    let models = state.models_dir.clone();
    let read = tokio::task::spawn_blocking(move || {
        let bytes = crate::media_output_registry::read_output(&models, &id)?.1;
        if bytes.len() > MAX_RESULT_BYTES {
            return Err("result-too-large".to_string());
        }
        let kind = media_type(&bytes).ok_or("result-kind-unknown")?;
        Ok(json!({ "media_type": kind, "base64": crate::image_produce::base64_encode(&bytes) }))
    })
    .await;
    match read {
        Ok(Ok(v)) => v,
        Ok(Err(e)) => json!({ "error": e }),
        Err(_) => json!({ "error": "result-unreadable" }),
    }
}

/// `GET /v1/nexus/jobs/media-turn?turn=...`: the jobs of a turn by number, the cap and what the queue can't do. With
/// `&number=...` one job and its `result`; 404 when the turn has no job with that number.
pub async fn handle_turn_get(
    State(state): State<Arc<RuntimeAppState>>,
    query: Result<Query<TurnQuery>, QueryRejection>,
) -> Response {
    if !enabled() {
        return StatusCode::NOT_FOUND.into_response();
    }
    let Some(TurnQuery { turn, number }) = query.ok().map(|q| q.0).filter(|q| valid_id(&q.turn))
    else {
        return error(StatusCode::BAD_REQUEST, "turn-or-key-invalid");
    };
    let jobs = state.jobs.turn_jobs(&turn);
    if let Some(n) = number {
        let job = jobs
            .iter()
            .find(|r| r.turn.as_ref().is_some_and(|t| t.number == n));
        let Some(job) = job else {
            return error(StatusCode::NOT_FOUND, "no job of this turn has that number");
        };
        let mut v = view(job);
        v["result"] = result(&state, job).await;
        return Json(v).into_response();
    }
    let jobs: Vec<Value> = jobs.iter().map(view).collect();
    Json(json!({ "turn": turn, "jobs": jobs, "most_jobs": MAX_TURN_JOBS, "limits": LIMITS }))
        .into_response()
}
