// =============================================================================
// File: crates/nexus-runtime/src/media_flow_run.rs
// @security NIST SP 800-53 AC-3 / AU-10 / SC-5 / SI-7 / SI-10, CWE-22 / CWE-200 / CWE-400 / CWE-639 / CWE-770 (below)
// Purpose: Runs the checked flows of `media_flow.rs` (DSV-51, 54, 55, 56) as jobs, and their routes:
//            GET  /v1/nexus/media/tools            the tools and whether each one is ready
//            POST /v1/nexus/media/flow/check       checks a flow without running it
//            POST /v1/nexus/media/flow/run         starts a job
//            GET  /v1/nexus/media/flow/jobs/{id}   state and results of a job
//            POST /v1/nexus/media/flow/cancel      stops a job
// Inputs:  a flow, and for each input the digest of an upload (`/v1/nexus/media/upload`) or the id of a stored output.
//          A file can also be inside the request. All UNTRUSTED; the routes are management routes (token, this computer only).
// Outputs: sound (WAV) and pictures (PNG) in the output registry with their mark; texts in the answer.
// Security controls:
//   - CWE-22 / NIST SI-7: files are found by digest or output id only, and the digest is checked again after reading.
//   - Marks cannot be washed off: if any source carries the AI mark, or a step makes speech, the result carries the AI
//     mark. Otherwise it says what was edited (EU AI Act Art. 50, NIST AU-10).
//   - Consent follows the file: a result made from an output that needed a consent belongs to the same consent, so its
//     revocation locks the result away too (UNX-SEC-18, CWE-639). It is checked before the work and after it.
//   - The content gate of the other production routes looks at every picture that comes in, at every transcript and at
//     every text to speak. The locked child-safety rule therefore holds here as well.
//   - CWE-400 / CWE-770: one job at a time, eight may wait, 32 are remembered; values are dropped after their last use
//     and all values together stay under a limit. A job can be cancelled between and inside steps.
//   - CWE-200: job ids are random; errors are fixed reasons without paths.
// Dependencies: workspace crates only.
// =============================================================================

use std::collections::{HashMap, HashSet, VecDeque};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, LazyLock, Mutex};

use axum::extract::{Path as AxPath, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use base64::Engine as _;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::image_codec::Rgb;
use crate::image_tools::{self, Rgba};
use crate::media_content_gate::Stage;
use crate::media_edit::{self, EditList};
use crate::media_flow::{self, Flow, From, Kind, Line, Plan, Ready};
use crate::media_pcm::{self, Pcm};
use crate::media_produce::gate_text;
use crate::media_provenance::{self, sha256_hex, EditInfo};
use crate::media_safeguards::MediaKind;
use crate::media_sound;
use crate::server::RuntimeAppState;
use crate::speech_word_times::Word;

/// Folder and file of the two picture models (`scripts/real/models.lock.json`).
const ENLARGE_MODEL: &str = "realesr-general-x4v3/model.safetensors";
const CUTOUT_MODEL: &str = "isnet-general-use/model.safetensors";
/// Largest file an input may have.
const MAX_FILE: u64 = 64 << 20;
/// Most bytes that all values of a job may take together.
const MAX_LIVE: usize = 1_500 << 20;
/// Most bytes of files in one answer, and of files inside a request.
const MAX_INLINE: usize = 16 << 20;
const MAX_WAITING: usize = 8;
const MAX_JOBS: usize = 32;

/// A value between two steps.
#[derive(Debug, Clone)]
enum Thing {
    Sound(Arc<Pcm>),
    Picture(Arc<Rgb>),
    Cutout(Arc<Rgba>),
    /// With the length of the recording in ms.
    Words(Arc<Vec<Word>>, u64),
    Cuts(Arc<EditList>),
    Text(Arc<String>),
}

impl Thing {
    fn bytes(&self) -> usize {
        match self {
            Self::Sound(p) => p.samples.len() * 4,
            Self::Picture(p) => p.pixels.len(),
            Self::Cutout(p) => p.pixels.len(),
            Self::Words(w, _) => w.len() * 64,
            Self::Cuts(l) => l.keep.len() * 16,
            Self::Text(t) => t.len(),
        }
    }
}

/// Where a value comes from and what happened to it on the way.
#[derive(Debug, Clone, Default)]
struct Story {
    sources: Vec<String>,
    actions: Vec<String>,
    models: Vec<String>,
    /// A source carries the AI mark, or a step made speech.
    ai: bool,
    consent: Option<String>,
}

fn add(to: &mut Vec<String>, from: &[String]) {
    for x in from {
        if !to.contains(x) {
            to.push(x.clone());
        }
    }
}

impl Story {
    fn join(&mut self, o: &Story) -> Result<(), String> {
        add(&mut self.sources, &o.sources);
        add(&mut self.actions, &o.actions);
        add(&mut self.models, &o.models);
        self.ai |= o.ai;
        match (&self.consent, &o.consent) {
            // An output belongs to one consent, so that a revocation finds it. Two would need two.
            (Some(a), Some(b)) if a != b => {
                return Err("two recordings with different consents cannot be joined".into())
            }
            (None, Some(b)) => self.consent = Some(b.clone()),
            _ => {}
        }
        Ok(())
    }
}

type Has = (Thing, Story);

/// One input of a run.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Source {
    /// SHA-256 of a file sent to `/v1/nexus/media/upload`.
    Upload(String),
    /// Id of a stored output (`out_...`).
    Output(String),
    /// The file itself in base64, for a program that works for somebody else and must not leave files here.
    Inline(String),
}

/// Body of `/v1/nexus/media/flow/run`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RunRequest {
    pub flow: Flow,
    #[serde(default)]
    pub inputs: HashMap<String, Source>,
    /// `false`: files are not kept in the output registry. They come in base64 in the answer of the job, once
    /// (a provider's node uses this, so that nothing of a customer stays on its disk).
    #[serde(default = "yes")]
    pub keep: bool,
}

fn yes() -> bool {
    true
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
enum Phase {
    Waiting,
    Running,
    Done,
    Failed,
    Cancelled,
}

struct Job {
    id: String,
    phase: Phase,
    step: usize,
    steps: usize,
    now: String,
    error: String,
    results: Vec<Value>,
    keep: bool,
    stop: Arc<AtomicBool>,
}

static JOBS: Mutex<VecDeque<Job>> = Mutex::new(VecDeque::new());
/// SECURITY: the tools use all cores and much memory, so jobs run one after the other (CWE-400).
static TURN: LazyLock<tokio::sync::Semaphore> = LazyLock::new(|| tokio::sync::Semaphore::new(1));

fn change(id: &str, f: impl FnOnce(&mut Job)) {
    if let Ok(mut jobs) = JOBS.lock() {
        if let Some(j) = jobs.iter_mut().find(|j| j.id == id) {
            f(j);
        }
    }
}

fn refuse(status: StatusCode, reason: &str) -> Response {
    (status, Json(json!({ "ok": false, "refused": reason }))).into_response()
}

fn ready(state: &RuntimeAppState, needs: &str) -> bool {
    match needs {
        "speech-to-text" => {
            crate::speech_transcribe::find_whisper_dir(&state.models_dir, "").is_some()
        }
        "voice" => crate::ogec_speech::native_installed(state),
        "enlarge" => state.models_dir.join(ENLARGE_MODEL).is_file(),
        "cut-out" => state.models_dir.join(CUTOUT_MODEL).is_file(),
        _ => false,
    }
}

/// `GET /v1/nexus/media/tools`.
pub async fn handle_tools(State(state): State<Arc<RuntimeAppState>>) -> Response {
    let mut v = media_flow::describe(|n| ready(&state, n));
    // Pictures go through the content gate, which refuses all of them while no classifier is installed.
    v["pictures_ready"] = json!(state.content_gate.read().await.has_image_classifier());
    Json(v).into_response()
}

/// `POST /v1/nexus/media/flow/check`.
pub async fn handle_check(Json(flow): Json<Flow>) -> Response {
    match media_flow::check(&flow) {
        Ok(p) => Json(json!({ "ok": true, "steps": p.steps.len() })).into_response(),
        Err(e) => refuse(StatusCode::UNPROCESSABLE_ENTITY, &e),
    }
}

/// In the P2P-AI profile the caller is a node that works for somebody else: files come inside the request and nothing
/// is kept, so that no job can read or leave anything of this computer's library.
///
/// SECURITY: without this a holder of the node's token could name the owner's stored files (CWE-639, CWE-200).
pub(crate) fn fit_for_the_profile(req: &RunRequest) -> bool {
    !req.keep && req.inputs.values().all(|s| matches!(s, Source::Inline(_)))
}

/// `POST /v1/nexus/media/flow/run`: checks everything that can be checked now and answers with a job id.
pub async fn handle_run(
    State(state): State<Arc<RuntimeAppState>>,
    Json(req): Json<RunRequest>,
) -> Response {
    if nexus_p2p_profile::active().is_some() && !fit_for_the_profile(&req) {
        return refuse(
            StatusCode::FORBIDDEN,
            "in the p2p-ai profile files are sent inline and keep is false",
        );
    }
    let plan = match media_flow::check(&req.flow) {
        Ok(p) => p,
        Err(e) => return refuse(StatusCode::UNPROCESSABLE_ENTITY, &e),
    };
    if plan.inputs.len() != req.inputs.len()
        || plan.inputs.keys().any(|k| !req.inputs.contains_key(k))
    {
        return refuse(
            StatusCode::BAD_REQUEST,
            "each input of the flow needs one file",
        );
    }
    if let Some(s) = plan
        .steps
        .iter()
        .find(|s| !s.tool.needs.is_empty() && !ready(&state, s.tool.needs))
    {
        return refuse(
            StatusCode::SERVICE_UNAVAILABLE,
            &format!("step {}: {} is not installed", s.id, s.tool.needs),
        );
    }
    let mut r = [0u8; 16];
    if getrandom::getrandom(&mut r).is_err() {
        return refuse(
            StatusCode::INTERNAL_SERVER_ERROR,
            "random-source-unavailable",
        );
    }
    let id = format!("flow_{}", hex::encode(r));
    let stop = Arc::new(AtomicBool::new(false));
    {
        let Ok(mut jobs) = JOBS.lock() else {
            return refuse(StatusCode::INTERNAL_SERVER_ERROR, "job-list-poisoned");
        };
        let open = |j: &Job| matches!(j.phase, Phase::Waiting | Phase::Running);
        if jobs.iter().filter(|j| open(j)).count() > MAX_WAITING {
            return refuse(
                StatusCode::TOO_MANY_REQUESTS,
                "too many jobs are waiting; try later",
            );
        }
        while jobs.len() >= MAX_JOBS {
            match jobs.iter().position(|j| !open(j)) {
                Some(i) => drop(jobs.remove(i)),
                None => break,
            }
        }
        jobs.push_back(Job {
            id: id.clone(),
            phase: Phase::Waiting,
            step: 0,
            steps: plan.steps.len(),
            now: String::new(),
            error: String::new(),
            results: Vec::new(),
            keep: req.keep,
            stop: stop.clone(),
        });
    }
    let job = id.clone();
    tokio::spawn(async move {
        let _turn = TURN.acquire().await;
        let end = if stop.load(Ordering::Relaxed) {
            Err("cancelled".to_string())
        } else {
            change(&job, |j| j.phase = Phase::Running);
            run(&state, &plan, &req, &job, &stop).await
        };
        change(&job, |j| {
            j.now.clear();
            match end {
                Ok(r) => (j.phase, j.results) = (Phase::Done, r),
                Err(_) if stop.load(Ordering::Relaxed) => j.phase = Phase::Cancelled,
                Err(e) => (j.phase, j.error) = (Phase::Failed, e),
            }
        });
    });
    (StatusCode::ACCEPTED, Json(json!({ "ok": true, "job": id }))).into_response()
}

/// `GET /v1/nexus/media/flow/jobs/:id`.
pub async fn handle_job(AxPath(id): AxPath<String>) -> Response {
    let Ok(mut jobs) = JOBS.lock() else {
        return refuse(StatusCode::INTERNAL_SERVER_ERROR, "job-list-poisoned");
    };
    match jobs.iter_mut().find(|j| j.id == id) {
        Some(j) => {
            let v = json!({
                "ok": true, "job": j.id, "state": j.phase, "step": j.step, "steps": j.steps, "now": j.now,
                "error": j.error, "results": j.results,
            });
            // SECURITY: results that must not stay here are given once and then forgotten (CWE-200, CWE-400).
            if !j.keep {
                j.results.clear();
            }
            Json(v).into_response()
        }
        None => refuse(StatusCode::NOT_FOUND, "job-unknown"),
    }
}

/// Body of `/v1/nexus/media/flow/cancel`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CancelRequest {
    pub job: String,
}

/// `POST /v1/nexus/media/flow/cancel`.
pub async fn handle_cancel(Json(req): Json<CancelRequest>) -> Response {
    let mut found = false;
    change(&req.job, |j| {
        j.stop.store(true, Ordering::Relaxed);
        found = true;
    });
    if found {
        Json(json!({ "ok": true })).into_response()
    } else {
        refuse(StatusCode::NOT_FOUND, "job-unknown")
    }
}

/// Reads the file of an input. Returns the bytes, their digest and the consent they belong to.
fn read_source(
    models_dir: &Path,
    s: &Source,
    kind: Kind,
) -> Result<(Vec<u8>, String, Option<String>), String> {
    let digest = match s {
        Source::Output(id) => {
            let (rec, bytes) = crate::media_output_registry::read_output(models_dir, id)?;
            return Ok((bytes, rec.output_sha256, rec.consent_id));
        }
        Source::Upload(d) => d.to_ascii_lowercase(),
        Source::Inline(b) => {
            if b.len() > MAX_INLINE / 3 * 4 + 4 {
                return Err("inline-file-too-large".into());
            }
            let b = base64::engine::general_purpose::STANDARD.decode(b);
            let bytes = b.map_err(|_| "inline-file-invalid")?;
            let digest = sha256_hex(&bytes);
            let of = crate::media_output_registry::consent_of_digest(models_dir, &digest)?;
            return Ok((bytes, digest, of));
        }
    };
    let types: &[&str] = if kind == Kind::Picture {
        &["image/png", "image/jpeg"]
    } else {
        &[
            "audio/wav",
            "audio/mpeg",
            "audio/ogg",
            "audio/flac",
            "audio/mp4",
        ]
    };
    let root = models_dir.join(crate::api_surface::MEDIA_ROOT_DIR);
    for t in types {
        // SECURITY: the name is made from the checked digest and stays inside the media folder (CWE-22).
        let rel = crate::api_surface::upload_relative_name(&digest, t)
            .map_err(|_| "upload-digest-invalid")?;
        let Ok(path) = crate::api_surface::contained_media_path(&root, &rel) else {
            continue;
        };
        if std::fs::metadata(&path)
            .map_err(|_| "upload-unreadable")?
            .len()
            > MAX_FILE
        {
            return Err("upload-too-large".into());
        }
        let bytes = std::fs::read(&path).map_err(|_| "upload-unreadable")?;
        // SECURITY: the name holds half of the digest; the whole one is compared here (NIST SI-7).
        if sha256_hex(&bytes) != digest {
            return Err("upload-digest-mismatch".into());
        }
        // A person can save an output and send it back as an upload. It still belongs to its consent (CWE-639).
        let of = crate::media_output_registry::consent_of_digest(models_dir, &digest)?;
        return Ok((bytes, digest, of));
    }
    Err("upload-not-found".into())
}

async fn blocking<T: Send + 'static>(
    f: impl FnOnce() -> Result<T, String> + Send + 'static,
) -> Result<T, String> {
    tokio::task::spawn_blocking(f)
        .await
        .map_err(|_| "tool-task-failed".to_string())?
}

async fn consent_holds(state: &RuntimeAppState, story: &Story) -> Result<(), String> {
    use crate::media_safeguards::ConsentScope::{FaceIdentity, VoiceCloning};
    let Some(c) = &story.consent else {
        return Ok(());
    };
    let ms = state.media_safety.read().await;
    if ms.consents.check(c, VoiceCloning).is_ok() || ms.consents.check(c, FaceIdentity).is_ok() {
        return Ok(());
    }
    Err("the consent for one of the files was taken back or is not known here".into())
}

/// Loads, checks and decodes one input.
async fn load(state: &Arc<RuntimeAppState>, s: &Source, kind: Kind) -> Result<Has, String> {
    let (dir, s) = (state.models_dir.clone(), s.clone());
    let (thing, story) = blocking(move || {
        let (bytes, digest, consent) = read_source(&dir, &s, kind)?;
        let mut story = Story {
            sources: vec![digest],
            consent,
            // SECURITY: also a mark that cannot be checked any more counts as one; editing must not wash it off.
            ai: !matches!(
                media_provenance::read_mark(&bytes),
                Err("no-mark" | "unknown-payload-format" | "no-embedded-mark-for-text")
            ),
            ..Story::default()
        };
        if let Ok(m) = media_provenance::read_mark(&bytes) {
            story.models.push(m.model);
        } else if let Ok(m) = media_provenance::read_edit_mark(&bytes) {
            // An edited file that is edited again keeps its history.
            story.actions = m.actions;
            story.models = m.models;
        }
        let thing = if kind == Kind::Picture {
            Thing::Picture(Arc::new(crate::image_codec::decode_image_rgb(&bytes)?))
        } else {
            Thing::Sound(Arc::new(media_pcm::decode(&bytes)?))
        };
        Ok((thing, story))
    })
    .await?;
    consent_holds(state, &story).await?;
    if let Thing::Picture(p) = &thing {
        let gate = state.content_gate.read().await.clone();
        let rules = state.media_safety.read().await.registry.clone();
        let p = p.clone();
        let d = blocking(move || {
            Ok(gate.check_image_for_prompt(&rules, &p.pixels, p.width, p.height, false, ""))
        })
        .await?;
        if !matches!(d, crate::media_content_gate::GateDecision::Allow { .. }) {
            return Err(crate::media_produce::log_block(&d, "media-flow"));
        }
    }
    Ok((thing, story))
}

/// Runs all steps and stores the outputs.
async fn run(
    state: &Arc<RuntimeAppState>,
    plan: &Plan,
    req: &RunRequest,
    job: &str,
    stop: &Arc<AtomicBool>,
) -> Result<Vec<Value>, String> {
    let mut have: HashMap<From, Has> = HashMap::new();
    for (name, kind) in &plan.inputs {
        let s = req.inputs.get(name).ok_or("an input is missing")?;
        let v = load(state, s, *kind)
            .await
            .map_err(|e| format!("input {name}: {e}"))?;
        have.insert(From::Input(name.clone()), v);
    }
    for (n, step) in plan.steps.iter().enumerate() {
        if stop.load(Ordering::Relaxed) {
            return Err("cancelled".into());
        }
        change(job, |j| (j.step, j.now) = (n + 1, step.tool.label.into()));
        let bad = |e: String| format!("step {}: {e}", step.id);
        let mut story = Story::default();
        let mut takes: HashMap<&'static str, Thing> = HashMap::new();
        for (port, from) in &step.takes {
            let (t, s) = have.get(from).ok_or("a value is missing")?;
            story.join(s).map_err(bad)?;
            takes.insert(port, t.clone());
        }
        // The name of a tool is written down once, also when it ran twice.
        add(&mut story.actions, &[step.tool.id.to_string()]);
        let gives = one(state, step, takes, &mut story, stop)
            .await
            .map_err(bad)?;
        for (port, t) in gives {
            have.insert(From::Step(n, port), (t, story.clone()));
        }
        // SECURITY: what nobody needs any more goes now, and the rest has a limit (CWE-400).
        let needed: HashSet<&From> = plan.steps[n + 1..]
            .iter()
            .flat_map(|s| s.takes.values())
            .chain(plan.outputs.iter().map(|o| &o.1))
            .collect();
        have.retain(|k, _| needed.contains(k));
        if have.values().map(|v| v.0.bytes()).sum::<usize>() > MAX_LIVE {
            return Err(bad(
                "the flow needs too much memory; use shorter or smaller files".into(),
            ));
        }
    }
    let mut out = Vec::new();
    // SECURITY: what waits in memory for one answer has a limit (CWE-400).
    let mut room = MAX_INLINE;
    for (name, from, _) in &plan.outputs {
        if stop.load(Ordering::Relaxed) {
            return Err("cancelled".into());
        }
        let (t, story) = have.get(from).ok_or("a value is missing")?;
        let mut v = keep(state, name, t.clone(), story).await?;
        if !req.keep && v["output"].is_object() {
            let dir = state.models_dir.clone();
            let id = v["output"]["id"].as_str().unwrap_or_default().to_string();
            let bytes =
                blocking(move || crate::media_output_registry::take_output(&dir, &id)).await?;
            room = room
                .checked_sub(bytes.len())
                .ok_or("the results are too large for one answer; use a shorter recording")?;
            v = json!({
                "name": name, "file_name": v["output"]["file_name"], "sha256": sha256_hex(&bytes),
                "data_base64": base64::engine::general_purpose::STANDARD.encode(&bytes),
                "ai_generated": story.ai, "actions": story.actions,
            });
        }
        out.push(v);
    }
    Ok(out)
}

/// Stores a sound or picture with its mark, or puts a text into the answer.
async fn keep(
    state: &Arc<RuntimeAppState>,
    name: &str,
    t: Thing,
    story: &Story,
) -> Result<Value, String> {
    // SECURITY: a consent can be taken back while the job runs (UNX-SEC-18).
    consent_holds(state, story).await?;
    let text = match &t {
        Thing::Text(t) => Some(json!(**t)),
        Thing::Words(w, ms) => Some(json!({ "words": **w, "source_ms": ms })),
        Thing::Cuts(l) => Some(json!(**l)),
        _ => None,
    };
    if let Some(v) = text {
        return Ok(json!({ "name": name, "value": v, "ai_generated": story.ai }));
    }
    let (media, ext, payload) = blocking(move || {
        Ok(match t {
            Thing::Sound(p) => ("speech", "wav", media_pcm::encode_wav(&p)),
            Thing::Cutout(p) => ("image", "png", image_tools::encode_png_rgba(&p)?),
            Thing::Picture(p) => {
                let px = p.pixels.as_chunks::<3>().0.iter();
                let px = px.flat_map(|c| [c[0], c[1], c[2], 255]).collect();
                let p = Rgba {
                    width: p.width,
                    height: p.height,
                    pixels: px,
                };
                ("image", "png", image_tools::encode_png_rgba(&p)?)
            }
            _ => return Err("not a file".into()),
        })
    })
    .await?;
    let model: String = story.models.join(", ").chars().take(200).collect();
    // Only the newest 16 sources and models are named, so the mark always fits.
    let last = |v: &[String]| v[v.len().saturating_sub(16)..].to_vec();
    let edit = (!story.ai).then(|| EditInfo {
        actions: story.actions.clone(),
        models: last(&story.models),
        sources: last(&story.sources),
    });
    let rec = crate::media_produce::finish_output_as(
        state,
        media,
        ext,
        payload,
        &model,
        "",
        "nexus-media-flow",
        story.consent.as_deref(),
        edit,
    )
    .await?;
    // SECURITY: closes the race between the check above and the store, like the voice clone route does.
    if let Err(e) = consent_holds(state, story).await {
        if let Some(c) = &story.consent {
            let day: String = rec.created_utc.chars().take(10).collect();
            let _ = crate::media_produce::quarantine_consent_outputs(state, c, &day).await;
        }
        return Err(e);
    }
    Ok(json!({ "name": name, "output": rec, "ai_generated": story.ai, "actions": story.actions }))
}

/// Typed access to the checked settings and inputs of a step.
struct Args<'a> {
    set: &'a HashMap<&'static str, Value>,
    takes: HashMap<&'static str, Thing>,
}

impl Args<'_> {
    fn num(&self, n: &str) -> f64 {
        self.set.get(n).and_then(Value::as_f64).unwrap_or(0.0)
    }
    fn text(&self, n: &str) -> &str {
        self.set.get(n).and_then(Value::as_str).unwrap_or("")
    }
    fn json<T: serde::de::DeserializeOwned>(&self, n: &str) -> Option<T> {
        serde_json::from_value(self.set.get(n)?.clone()).ok()
    }
    fn sound(&self, n: &str) -> Result<Arc<Pcm>, String> {
        match self.takes.get(n) {
            Some(Thing::Sound(p)) => Ok(p.clone()),
            _ => Err("the sound is missing".into()),
        }
    }
    fn picture(&self, n: &str) -> Result<Arc<Rgb>, String> {
        match self.takes.get(n) {
            Some(Thing::Picture(p)) => Ok(p.clone()),
            _ => Err("the picture is missing".into()),
        }
    }
    fn words(&self) -> Result<(Arc<Vec<Word>>, u64), String> {
        match self.takes.get("words") {
            Some(Thing::Words(w, ms)) => Ok((w.clone(), *ms)),
            _ => Err("the words are missing".into()),
        }
    }
}

fn one_sound(p: Pcm) -> Vec<(&'static str, Thing)> {
    vec![("sound", Thing::Sound(Arc::new(p)))]
}

/// Digest of the sound itself. A cut list between two steps belongs to samples, not to a file.
fn sound_digest(p: &Pcm) -> String {
    let mut b = Vec::with_capacity(p.samples.len() * 4 + 8);
    b.extend_from_slice(&p.rate.to_le_bytes());
    b.extend_from_slice(&(p.channels as u32).to_le_bytes());
    p.samples
        .iter()
        .for_each(|s| b.extend_from_slice(&s.to_le_bytes()));
    sha256_hex(&b)
}

fn length_ms(p: &Pcm) -> u64 {
    p.frames() as u64 * 1000 / p.rate.max(1) as u64
}

/// Runs one step.
async fn one(
    state: &Arc<RuntimeAppState>,
    step: &Ready,
    takes: HashMap<&'static str, Thing>,
    story: &mut Story,
    stop: &Arc<AtomicBool>,
) -> Result<Vec<(&'static str, Thing)>, String> {
    let a = Args {
        set: &step.set,
        takes,
    };
    let halt = stop.clone();
    match step.tool.id {
        "sound.clean" => {
            let (p, db) = (a.sound("sound")?, a.num("strength_db"));
            blocking(move || Ok(one_sound(media_sound::clean(&p, db)?.0))).await
        }
        "sound.level" => {
            let (p, lufs) = (a.sound("sound")?, a.num("lufs"));
            blocking(move || Ok(one_sound(media_sound::level(&p, lufs)?.0))).await
        }
        "sound.speed" => {
            let (p, speed) = (a.sound("sound")?, a.num("speed"));
            blocking(move || Ok(one_sound(media_sound::stretch(&p, 1.0 / speed)?))).await
        }
        "sound.mix" => {
            let (p, over) = (a.sound("sound")?, a.sound("over")?);
            let (at, db) = (a.num("start_ms") as u64, a.num("gain_db"));
            blocking(move || Ok(one_sound(media_sound::mix(&p, &over, at, db)?))).await
        }
        "speech.words" => {
            let p = a.sound("sound")?;
            let heard = listen(state, &p, a.text("language"), false, &halt).await?;
            add(&mut story.models, &[heard.model]);
            Ok(vec![(
                "words",
                Thing::Words(Arc::new(heard.words), length_ms(&p)),
            )])
        }
        "speech.edit" => {
            let (p, (words, _)) = (a.sound("sound")?, a.words()?);
            let wish = media_edit::Wish {
                remove_words: a.json("remove_words").unwrap_or_default(),
                keep_words: a.json("keep_words"),
                remove_fillers: a.json("remove_fillers").unwrap_or(false),
                max_pause_ms: a.json("max_pause_ms"),
            };
            blocking(move || {
                let sha = sound_digest(&p);
                let mut list = media_edit::plan(&words, length_ms(&p), &sha, &wish)?;
                media_edit::settle(&mut list, &p);
                let out = media_edit::render(&list, &p, &sha)?;
                let left = media_edit::retime(&list, &words);
                let ms = length_ms(&out);
                Ok(vec![
                    ("sound", Thing::Sound(Arc::new(out))),
                    ("words", Thing::Words(Arc::new(left), ms)),
                    ("cuts", Thing::Cuts(Arc::new(list))),
                ])
            })
            .await
        }
        "speech.captions" => {
            let cues = media_edit::captions(&a.words()?.0, a.num("line_chars") as usize)?;
            let t = if a.text("format") == "vtt" {
                crate::speech_transcribe::render_vtt(&cues)
            } else {
                crate::speech_transcribe::render_srt(&cues)
            };
            Ok(vec![("text", Thing::Text(Arc::new(t)))])
        }
        "speech.clips" => {
            let find = a.text("find");
            let c = media_edit::clips(
                &a.words()?.0,
                a.num("min_s") as f32,
                a.num("max_s") as f32,
                (!find.trim().is_empty()).then_some(find),
            )?;
            let t = serde_json::to_string(&c).map_err(|_| "clips-failed")?;
            Ok(vec![("text", Thing::Text(Arc::new(t)))])
        }
        "speech.cutlist" => {
            let Some(Thing::Cuts(l)) = a.takes.get("cuts") else {
                return Err("the cut list is missing".into());
            };
            let fps = a.text("fps").parse().unwrap_or(25);
            let t = media_edit::cmx3600(l, a.text("title"), fps)?;
            Ok(vec![("text", Thing::Text(Arc::new(t)))])
        }
        "speech.say" => {
            let (p, model) = say(state, a.text("text"), &halt).await?;
            story.ai = true;
            add(&mut story.models, &[model]);
            Ok(one_sound(p))
        }
        "speech.dub" => dub(state, &a, story, &halt).await,
        "picture.enlarge" => {
            let (p, scale) = (a.picture("picture")?, a.text("scale").parse().unwrap_or(2));
            let file = state.models_dir.join(ENLARGE_MODEL);
            add(&mut story.models, &["realesr-general-x4v3".to_string()]);
            blocking(move || {
                licensed(&file)?;
                let m = image_tools::Upscaler::load(&file)?;
                let big = m.run(&p, scale, &mut || !halt.load(Ordering::Relaxed))?;
                Ok(vec![("picture", Thing::Picture(Arc::new(big)))])
            })
            .await
        }
        "picture.cutout" => {
            let p = a.picture("picture")?;
            let back = a.set.get("background").and_then(media_flow::colour);
            let file = state.models_dir.join(CUTOUT_MODEL);
            add(&mut story.models, &["isnet-general-use".to_string()]);
            blocking(move || {
                licensed(&file)?;
                let mask = image_tools::Cutter::load(&file)?.mask(&p)?;
                let cut = image_tools::cut_out(&p, &mask, back)?;
                let mask = Rgb {
                    width: p.width,
                    height: p.height,
                    pixels: mask.iter().flat_map(|m| [*m; 3]).collect(),
                };
                Ok(vec![
                    ("cutout", Thing::Cutout(Arc::new(cut))),
                    ("mask", Thing::Picture(Arc::new(mask))),
                ])
            })
            .await
        }
        "picture.erase" => {
            let p = a.picture("picture")?;
            let mask = a.picture("mask").ok();
            let boxes: Vec<[u64; 4]> = a.json("boxes").unwrap_or_default();
            let grow = a.num("grow") as usize;
            blocking(move || {
                let hole = hole(&p, mask.as_deref(), &boxes, grow)?;
                let out = image_tools::erase(&p, &hole, &mut || !halt.load(Ordering::Relaxed))?;
                Ok(vec![("picture", Thing::Picture(Arc::new(out)))])
            })
            .await
        }
        _ => Err("unknown tool".into()),
    }
}

/// The pixels to erase: bright parts of the mask and the rectangles, `grow` pixels wider on each side.
fn hole(p: &Rgb, mask: Option<&Rgb>, boxes: &[[u64; 4]], grow: usize) -> Result<Vec<bool>, String> {
    let (w, h) = (p.width as usize, p.height as usize);
    // SECURITY: before the list is made, so that its size is limited too (CWE-400).
    if w * h > image_tools::MAX_ERASE_INPUT {
        return Err(format!(
            "image-too-large:{}-pixels",
            image_tools::MAX_ERASE_INPUT
        ));
    }
    let mut out = vec![false; w * h];
    if let Some(m) = mask {
        if (m.width, m.height) != (p.width, p.height) {
            return Err("mask-size-mismatch".into());
        }
        for (o, c) in out.iter_mut().zip(m.pixels.chunks(3)) {
            *o = c[0] > 40;
        }
    }
    for [x, y, bw, bh] in boxes {
        // All four numbers are at most 2^32, so the sums cannot overflow.
        let (x0, x1) = ((*x as usize).min(w), ((x + bw) as usize).min(w));
        for row in (*y as usize).min(h)..((y + bh) as usize).min(h) {
            out[row * w + x0..row * w + x1].fill(true);
        }
    }
    if grow == 0 {
        return Ok(out);
    }
    // First along the rows, then along the columns.
    let mut wide = vec![false; w * h];
    for y in 0..h {
        for x in (0..w).filter(|x| out[y * w + x]) {
            wide[y * w + x.saturating_sub(grow)..=y * w + (x + grow).min(w - 1)].fill(true);
        }
    }
    let mut last = vec![usize::MAX; w];
    let mut full = wide.clone();
    for y in 0..h {
        for x in 0..w {
            if wide[y * w + x] {
                last[x] = y;
                (y.saturating_sub(grow)..y).for_each(|r| full[r * w + x] = true);
            } else if last[x] != usize::MAX && y - last[x] <= grow {
                full[y * w + x] = true;
            }
        }
    }
    Ok(full)
}

struct Heard {
    words: Vec<Word>,
    lines: Vec<Line>,
    model: String,
}

/// The licence gate's refusal as a sentence; any other message as it is.
fn readable(e: String) -> String {
    crate::licence_gate::media_answer(&e).map_or(e, |(_, refusal)| refusal)
}

/// The operator's licence list comes before the weights of a picture tool, as for every media model (LTX-E34,
/// NIST AC-3, CWE-863).
fn licensed(file: &std::path::Path) -> Result<(), String> {
    crate::licence_gate::enforce_media("picture-tool-model", file, &[]).map_err(readable)
}

/// Writes down a recording: with word times, or (`english`) translated to English in timed lines.
async fn listen(
    state: &Arc<RuntimeAppState>,
    p: &Arc<Pcm>,
    language: &str,
    english: bool,
    stop: &Arc<AtomicBool>,
) -> Result<Heard, String> {
    let dir = crate::speech_transcribe::find_whisper_dir(&state.models_dir, "")
        .ok_or("speech-to-text is not installed")?;
    let key = dir
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    let engine = crate::speech_transcribe::load_asr(state, &dir, &key)
        .await
        .map_err(readable)?;
    let (p, stop) = (p.clone(), stop.clone());
    let lang = (language != "auto" && !language.is_empty()).then(|| language.to_string());
    let (tr, model) = blocking(move || {
        let sound = p.mono_16k();
        let mut g = engine.lock().map_err(|_| "engine-poisoned")?;
        let go_on = &mut |_: &str| !stop.load(Ordering::Relaxed);
        let tr = if english {
            let task = crate::speech_asr_candle::Task::Translate;
            g.run_with(&sound, lang.as_deref(), task, true, go_on)?
        } else {
            g.run_words(&sound, lang.as_deref(), go_on)?
        };
        Ok((tr, g.model_name.clone()))
    })
    .await?;
    // SECURITY: a transcript is an output like any other and passes the same gate (W5-F6).
    if !tr.text.trim().is_empty() {
        gate_text(
            state,
            MediaKind::Voice,
            &tr.text,
            Stage::Output,
            "media-flow",
        )
        .await?;
    }
    let lines = tr.segments.iter().filter(|s| !s.text.trim().is_empty());
    let ms = |s: f32| (s.max(0.0) as f64 * 1000.0) as u64;
    Ok(Heard {
        lines: lines
            .map(|s| Line {
                start_ms: ms(s.start),
                end_ms: ms(s.end),
                text: s.text.trim().to_string(),
            })
            .collect(),
        words: tr.words,
        model,
    })
}

/// Speaks a text with the built-in voice. The text passes the content gate inside.
async fn say(
    state: &Arc<RuntimeAppState>,
    text: &str,
    stop: &Arc<AtomicBool>,
) -> Result<(Pcm, String), String> {
    let (s, _, rate, model, _) =
        crate::ogec_speech::realtime_speak(state, text, stop.clone(), Box::new(|_| true))
            .await
            .map_err(|e| e.1)?;
    if stop.load(Ordering::Relaxed) {
        return Err("cancelled".into());
    }
    let samples = s.iter().map(|v| *v as f32 / 32768.0).collect();
    Ok((
        Pcm {
            samples,
            rate,
            channels: 1,
        },
        model.to_string(),
    ))
}

/// `speech.dub`: English speech at the times of the original.
async fn dub(
    state: &Arc<RuntimeAppState>,
    a: &Args<'_>,
    story: &mut Story,
    stop: &Arc<AtomicBool>,
) -> Result<Vec<(&'static str, Thing)>, String> {
    let base = a.sound("sound")?;
    let total = length_ms(&base);
    let mut lines: Vec<Line> = match a.json("lines") {
        Some(l) => l,
        None => {
            let h = listen(state, &base, a.text("language"), true, stop).await?;
            add(&mut story.models, &[h.model]);
            h.lines
        }
    };
    lines.retain(|l| l.start_ms < total);
    lines.sort_by_key(|l| l.start_ms);
    if lines.is_empty() {
        return Err("nothing is said in this recording".into());
    }
    let mut over: Vec<(u64, Pcm)> = Vec::new();
    let mut free = 0u64; // when the new voice has finished its last line
    for (i, l) in lines.iter().enumerate() {
        let (p, model) = say(state, &l.text, stop).await?;
        add(&mut story.models, &[model]);
        let p = trim(p);
        if p.frames() == 0 {
            continue;
        }
        let start = free.max(l.start_ms);
        // A line may use the time up to the next one. If it is still too long it is spoken faster, up to 1.6 times;
        // after that the next line waits, because two voices at once cannot be understood.
        let end = lines
            .get(i + 1)
            .map_or(total, |n| n.start_ms)
            .max(l.end_ms.min(total));
        let room = end.saturating_sub(start).max(1) as f64;
        let factor = (room / length_ms(&p).max(1) as f64).clamp(1.0 / 1.6, 1.0);
        let p = if factor < 0.99 {
            blocking(move || media_sound::stretch(&p, factor)).await?
        } else {
            p
        };
        free = start + length_ms(&p) + 60;
        over.push((start, p));
    }
    story.ai = true;
    let db = a.num("original_db");
    let sound = blocking(move || {
        let spans: Vec<_> = over.iter().map(|(s, p)| (*s, s + length_ms(p))).collect();
        let mut out = lower(&base, &spans, db);
        for (at, p) in &over {
            out = media_sound::mix(&out, p, *at, 0.0)?;
        }
        Ok(out)
    })
    .await?;
    let text = serde_json::to_string(&lines).map_err(|_| "lines-failed")?;
    Ok(vec![
        ("sound", Thing::Sound(Arc::new(sound))),
        ("text", Thing::Text(Arc::new(text))),
    ])
}

/// Cuts silence off both ends.
fn trim(p: Pcm) -> Pcm {
    let loud = |s: &f32| s.abs() > 0.004;
    let a = p.samples.iter().position(loud).unwrap_or(p.samples.len());
    let b = p.samples.iter().rposition(loud).map_or(a, |i| i + 1);
    Pcm {
        samples: p.samples[a..b].to_vec(),
        ..p
    }
}

/// Makes a recording quieter during the spans (ms), with 80 ms slopes.
fn lower(p: &Pcm, spans: &[(u64, u64)], db: f64) -> Pcm {
    let low = 10f32.powf(db as f32 / 20.0);
    let slope = 80.0 * p.rate as f32 / 1000.0;
    let mut gain = vec![1f32; p.frames()];
    for (s, e) in spans {
        let (s, e) = (p.frame_at_ms(*s) as f32, p.frame_at_ms(*e) as f32);
        let from = (s - slope).max(0.0) as usize;
        let to = ((e + slope) as usize).min(gain.len());
        for (i, g) in gain[from..to].iter_mut().enumerate() {
            let x = (from + i) as f32;
            let away = ((s - x).max(x - e).max(0.0) / slope).min(1.0);
            *g = g.min(low + (1.0 - low) * away);
        }
    }
    let samples = p.samples.chunks(p.channels).zip(gain);
    Pcm {
        samples: samples
            .flat_map(|(f, g)| f.iter().map(move |s| s * g))
            .collect(),
        ..*p
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::server::build_router;
    use axum::{body::Body, http::Request, Router};
    use tower::ServiceExt;

    struct Rig {
        app: Router,
        state: Arc<RuntimeAppState>,
        dir: std::path::PathBuf,
    }

    async fn rig(dir: std::path::PathBuf) -> Rig {
        let state = Arc::new(RuntimeAppState::new(&dir, Some(2048)));
        let app = build_router(Arc::clone(&state));
        Rig { app, state, dir }
    }

    #[test]
    fn a_node_may_only_send_files_along_and_keep_nothing() {
        let req = |keep: bool, source: Value| -> RunRequest {
            let flow = one_step("sound.speed", "sound", "sound", json!({}));
            serde_json::from_value(json!({ "flow": flow, "inputs": { "a": source }, "keep": keep }))
                .unwrap()
        };
        assert!(fit_for_the_profile(&req(
            false,
            json!({ "inline": "AA==" })
        )));
        assert!(!fit_for_the_profile(&req(
            true,
            json!({ "inline": "AA==" })
        )));
        assert!(!fit_for_the_profile(&req(
            false,
            json!({ "output": "out_1" })
        )));
        assert!(!fit_for_the_profile(&req(false, json!({ "upload": "ab" }))));
    }

    fn folder(tag: &str) -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!("nexus_flow_{tag}_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    impl Rig {
        /// Sends one request straight into the router: no socket, so this file stays off the list of network code.
        async fn send(&self, method: &str, path: &str, kind: &str, body: Vec<u8>) -> (u16, Value) {
            let r = Request::builder().method(method).uri(path);
            let r = r.header("host", "localhost").header("content-type", kind);
            let r = r.body(Body::from(body)).unwrap();
            let r = self.app.clone().oneshot(r).await.unwrap();
            let status = r.status().as_u16();
            let b = axum::body::to_bytes(r.into_body(), 64 << 20).await.unwrap();
            (status, serde_json::from_slice(&b).unwrap_or(Value::Null))
        }
        async fn post(&self, path: &str, body: Value) -> (u16, Value) {
            let b = body.to_string().into_bytes();
            self.send("POST", path, "application/json", b).await
        }
        async fn get(&self, path: &str) -> (u16, Value) {
            self.send("GET", path, "application/json", Vec::new()).await
        }
        async fn upload(&self, kind: &str, bytes: Vec<u8>) -> Value {
            let sha = sha256_hex(&bytes);
            let r = self
                .send("POST", "/v1/nexus/media/upload", kind, bytes)
                .await;
            assert_eq!(r.0, 200, "{}", r.1);
            json!({ "upload": sha })
        }
        /// Runs a flow to its end and returns the job.
        async fn run(&self, flow: Value, inputs: Value) -> Value {
            let (s, b) = self
                .post(
                    "/v1/nexus/media/flow/run",
                    json!({ "flow": flow, "inputs": inputs }),
                )
                .await;
            assert_eq!(s, 202, "{b}");
            let at = format!("/v1/nexus/media/flow/jobs/{}", b["job"].as_str().unwrap());
            loop {
                let (_, j) = self.get(&at).await;
                if !matches!(j["state"].as_str(), Some("waiting" | "running")) {
                    return j;
                }
                tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            }
        }
        /// The file of a result.
        fn file(&self, job: &Value, n: usize) -> Vec<u8> {
            let id = job["results"][n]["output"]["id"]
                .as_str()
                .unwrap_or_else(|| panic!("{job}"));
            crate::media_output_registry::read_output(&self.dir, id)
                .unwrap()
                .1
        }
    }

    fn one_step(tool: &str, kind: &str, port: &str, set: Value) -> Value {
        json!({ "format": media_flow::FORMAT, "inputs": { "a": kind },
                "steps": [{ "id": "s", "tool": tool, "in": { port: "input.a" }, "set": set }],
                "outputs": ["s"] })
    }

    fn tone(secs: usize) -> Pcm {
        let samples = (0..16_000 * secs)
            .map(|i| (i as f32 * 0.17).sin() * 0.2)
            .collect();
        Pcm {
            samples,
            rate: 16_000,
            channels: 1,
        }
    }

    #[tokio::test]
    async fn an_edited_sound_says_what_was_done_and_an_ai_mark_stays() {
        let r = rig(folder("marks")).await;
        let plain = media_pcm::encode_wav(&tone(2));
        let flow = one_step("sound.speed", "sound", "sound", json!({ "speed": 2 }));
        let j = r
            .run(
                flow.clone(),
                json!({ "a": r.upload("audio/wav", plain.clone()).await }),
            )
            .await;
        assert_eq!(j["state"], "done", "{j}");
        assert_eq!(j["results"][0]["ai_generated"], json!(false));
        let out = r.file(&j, 0);
        let m = media_provenance::read_edit_mark(&out).unwrap();
        assert_eq!(
            (m.actions, m.sources),
            (vec!["sound.speed".to_string()], vec![sha256_hex(&plain)])
        );
        assert!((media_pcm::decode(&out).unwrap().secs() - 1.0).abs() < 0.05);
        // Edited again: the history goes on.
        let again = one_step("sound.level", "sound", "sound", json!({}));
        let id = j["results"][0]["output"]["id"].clone();
        let j = r.run(again, json!({ "a": { "output": id } })).await;
        let m = media_provenance::read_edit_mark(&r.file(&j, 0)).unwrap();
        assert_eq!(m.actions, ["sound.speed", "sound.level"]);

        // SECURITY: speech that a model made keeps the AI mark, also when it comes back as an upload.
        let ai = crate::media_produce::finish_output(
            &r.state, "speech", "wav", plain, "voice-x", "", "t", None,
        );
        let ai = ai.await.unwrap();
        let (_, bytes) = crate::media_output_registry::read_output(&r.dir, &ai.id).unwrap();
        for a in [
            json!({ "output": ai.id }),
            r.upload("audio/wav", bytes).await,
        ] {
            let j = r.run(flow.clone(), json!({ "a": a })).await;
            assert_eq!(j["results"][0]["ai_generated"], json!(true), "{j}");
            let mark = media_provenance::read_mark(&r.file(&j, 0)).unwrap();
            assert!(mark.model.contains("voice-x"));
        }
        let _ = std::fs::remove_dir_all(&r.dir);
    }

    #[tokio::test]
    async fn a_job_for_somebody_else_leaves_nothing_here() {
        use base64::engine::general_purpose::STANDARD;
        let r = rig(folder("inline")).await;
        // Larger than the usual limit of a request body.
        let wav = media_pcm::encode_wav(&tone(200));
        assert!(wav.len() > 5 << 20);
        let flow = one_step("sound.speed", "sound", "sound", json!({ "speed": 2 }));
        let (s, b) = r
            .post(
                "/v1/nexus/media/flow/run",
                json!({ "flow": flow, "inputs": { "a": { "inline": STANDARD.encode(&wav) } }, "keep": false }),
            )
            .await;
        assert_eq!(s, 202, "{b}");
        let at = format!("/v1/nexus/media/flow/jobs/{}", b["job"].as_str().unwrap());
        let j = loop {
            let (_, j) = r.get(&at).await;
            if j["state"] != "waiting" && j["state"] != "running" {
                break j;
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        };
        assert_eq!(j["state"], "done", "{}", j["error"]);
        let out = STANDARD
            .decode(j["results"][0]["data_base64"].as_str().unwrap())
            .unwrap();
        assert_eq!(j["results"][0]["sha256"], json!(sha256_hex(&out)));
        assert!(media_provenance::read_edit_mark(&out).is_ok());
        assert!(crate::media_output_registry::list_outputs(&r.dir).is_empty());
        assert!(!r.dir.join(crate::api_surface::MEDIA_ROOT_DIR).exists());
        // Given once.
        assert_eq!(r.get(&at).await.1["results"], json!([]));
        let _ = std::fs::remove_dir_all(&r.dir);
    }

    #[tokio::test]
    async fn a_result_belongs_to_the_consent_of_its_source() {
        let r = rig(folder("consent")).await;
        let id = "consent-cccccccccccccccccccccccccccccccc";
        let (_, b) = r
            .post("/v1/nexus/media/consent", json!({
                "id": id, "subject": "A. Person", "purpose": "read text aloud in the user's own voice",
                "scope": "voice-cloning", "granted_date": "2026-12-26", "written": true }))
            .await;
        assert_eq!(b["ok"], json!(true), "{b}");
        let wav = media_pcm::encode_wav(&tone(1));
        let made = crate::media_produce::finish_output(
            &r.state,
            "speech",
            "wav",
            wav,
            "v",
            "",
            "t",
            Some(id),
        );
        let made = made.await.unwrap();
        let (_, bytes) = crate::media_output_registry::read_output(&r.dir, &made.id).unwrap();
        let flow = one_step("sound.speed", "sound", "sound", json!({ "speed": 1.5 }));
        let up = r.upload("audio/wav", bytes).await;
        for a in [json!({ "output": made.id }), up.clone()] {
            let j = r.run(flow.clone(), json!({ "a": a })).await;
            assert_eq!(j["results"][0]["output"]["consent_id"], json!(id), "{j}");
        }
        let (s, b) = r
            .post(
                "/v1/nexus/media/consent/revoke",
                json!({ "id": id, "date": "2026-12-26" }),
            )
            .await;
        assert_eq!(s, 200, "{b}");
        assert!(crate::media_output_registry::list_outputs(&r.dir).is_empty());
        // The uploaded copy cannot be used any more either.
        let j = r.run(flow, json!({ "a": up })).await;
        assert_eq!(
            (j["state"].as_str(), j["error"].as_str()),
            (Some("failed"), Some("input a: output-quarantined"))
        );
        let _ = std::fs::remove_dir_all(&r.dir);
    }

    #[tokio::test]
    async fn hostile_runs_are_refused() {
        let r = rig(folder("hostile")).await;
        let flow = one_step("sound.clean", "sound", "sound", json!({}));
        for a in ["../../etc/passwd", &"a".repeat(64), ""] {
            let j = r.run(flow.clone(), json!({ "a": { "upload": a } })).await;
            assert_eq!(j["state"], "failed", "{j}");
        }
        let j = r
            .run(flow.clone(), json!({ "a": { "output": "../x" } }))
            .await;
        assert_eq!(j["state"], "failed", "{j}");
        // Pictures are refused while nothing can look at them.
        let png = Rgba {
            width: 8,
            height: 8,
            pixels: vec![200; 256],
        };
        let png = r
            .upload("image/png", image_tools::encode_png_rgba(&png).unwrap())
            .await;
        let pic = one_step(
            "picture.erase",
            "picture",
            "picture",
            json!({ "boxes": [[1, 1, 2, 2]] }),
        );
        let j = r.run(pic, json!({ "a": png })).await;
        assert_eq!(j["state"], "failed", "{j}");
        for (body, want) in [
            (json!({ "flow": flow, "inputs": {} }), 400),
            (
                json!({ "flow": flow, "inputs": { "a": { "upload": "x" }, "b": { "upload": "x" } } }),
                400,
            ),
            (
                json!({ "flow": flow, "inputs": { "a": { "path": "/etc/passwd" } } }),
                422,
            ),
            (
                json!({ "flow": one_step("speech.words", "sound", "sound", json!({})), "inputs": { "a": { "upload": "x" } } }),
                503,
            ),
        ] {
            assert_eq!(r.post("/v1/nexus/media/flow/run", body).await.0, want);
        }
        assert_eq!(r.get("/v1/nexus/media/flow/jobs/flow_x").await.0, 404);
        assert_eq!(
            r.post("/v1/nexus/media/flow/cancel", json!({ "job": "flow_x" }))
                .await
                .0,
            404
        );
        let _ = std::fs::remove_dir_all(&r.dir);
    }

    #[test]
    fn places_to_erase_grow_and_stay_inside_the_picture() {
        let p = Rgb {
            width: 10,
            height: 6,
            pixels: vec![0; 180],
        };
        let count =
            |b: &[[u64; 4]], g| hole(&p, None, b, g).unwrap().iter().filter(|x| **x).count();
        assert_eq!(count(&[[4, 2, 1, 1]], 0), 1);
        assert_eq!(count(&[[4, 2, 1, 1]], 2), 25);
        assert_eq!(count(&[[0, 0, 1, 1]], 1), 4);
        assert_eq!(count(&[[9, 5, 1 << 32, 1 << 32]], 0), 1);
        assert_eq!(count(&[[1 << 32, 0, 5, 5]], 3), 0);
        let small = Rgb {
            width: 2,
            height: 2,
            pixels: vec![255; 12],
        };
        assert!(hole(&p, Some(&small), &[], 0).is_err());
    }

    #[test]
    fn the_original_is_only_lower_while_the_new_voice_speaks() {
        let p = Pcm {
            samples: vec![0.5; 2000],
            rate: 1000,
            channels: 1,
        };
        let out = lower(&p, &[(500, 1000)], -20.0);
        assert!((out.samples[100] - 0.5).abs() < 1e-6 && (out.samples[1500] - 0.5).abs() < 1e-6);
        assert!((out.samples[700] - 0.05).abs() < 1e-4);
        assert!(
            out.samples.windows(2).all(|w| (w[0] - w[1]).abs() < 0.02),
            "no clicks"
        );
    }

    /// Everything with the real models: `NEXUS_REAL_MODELS` has the folders of `scripts/real/fetch_models.py`
    /// (whisper-tiny, vits-ljs, distilbert-nsfw-text, vit-nsfw-image, realesr-general-x4v3, isnet-general-use),
    /// `NEXUS_FLOW_PICTURE` is a small picture and `NEXUS_FLOW_SPEECH` the public JFK clip.
    #[tokio::test]
    #[ignore = "needs the real models, a picture and a recording"]
    async fn real_flows_work_from_end_to_end() {
        let from = std::path::PathBuf::from(std::env::var("NEXUS_REAL_MODELS").expect("set it"));
        let dir = folder("real");
        for (name, to) in [
            ("whisper-tiny", "whisper-tiny"),
            ("vits-ljs", "vits-ljs"),
            ("distilbert-nsfw-text", "safety/distilbert-nsfw-text"),
            ("vit-nsfw-image", "safety/vit-nsfw-image"),
            ("realesr-general-x4v3", "realesr-general-x4v3"),
            ("isnet-general-use", "isnet-general-use"),
        ] {
            std::fs::create_dir_all(dir.join(to)).unwrap();
            for f in std::fs::read_dir(from.join(name)).unwrap().flatten() {
                let to = dir.join(to).join(f.file_name());
                if std::fs::hard_link(f.path(), &to).is_err() {
                    std::fs::copy(f.path(), &to).unwrap();
                }
            }
        }
        let r = rig(dir).await;
        let (_, tools) = r.get("/v1/nexus/media/tools").await;
        assert!(
            tools["tools"]
                .as_array()
                .unwrap()
                .iter()
                .all(|t| t["ready"] == json!(true)),
            "{tools}"
        );
        assert_eq!(tools["pictures_ready"], json!(true));
        let clock = |what: &str, t: std::time::Instant| {
            println!("{what}: {:.1} s", t.elapsed().as_secs_f32())
        };

        // 1. Edit by text: "ask not what your country can do for you" stays.
        let speech = std::fs::read(std::env::var("NEXUS_FLOW_SPEECH").expect("set it")).unwrap();
        let rec = r.upload("audio/flac", speech).await;
        let flow = json!({ "format": media_flow::FORMAT, "inputs": { "rec": "sound" }, "steps": [
            { "id": "clean", "tool": "sound.clean", "in": { "sound": "input.rec" } },
            { "id": "text", "tool": "speech.words", "in": { "sound": "clean" }, "set": { "language": "en" } },
            { "id": "cut", "tool": "speech.edit", "in": { "sound": "clean", "words": "text" },
              "set": { "keep_words": [[5, 13]], "max_pause_ms": 300 } },
            { "id": "loud", "tool": "sound.level", "in": { "sound": "cut.sound" } },
            { "id": "subs", "tool": "speech.captions", "in": { "words": "cut.words" } },
            { "id": "edl", "tool": "speech.cutlist", "in": { "cuts": "cut.cuts" } },
            { "id": "hear", "tool": "speech.words", "in": { "sound": "loud" }, "set": { "language": "en" } }
        ], "outputs": ["loud", "subs", "edl", "hear"] });
        let t = std::time::Instant::now();
        let j = r.run(flow, json!({ "rec": rec.clone() })).await;
        clock("edit by text", t);
        assert_eq!(j["state"], "done", "{j}");
        println!(
            "{}\n{}",
            j["results"][1]["value"].as_str().unwrap(),
            j["results"][2]["value"].as_str().unwrap()
        );
        let words = j["results"][3]["value"]["words"].as_array().unwrap();
        let heard: Vec<String> = words
            .iter()
            .map(|w| {
                w["text"]
                    .as_str()
                    .unwrap()
                    .trim_matches([',', '.', '?'])
                    .to_lowercase()
            })
            .collect();
        println!("heard after the cut: {heard:?}");
        assert_eq!(heard.join(" "), "ask not what your country can do for you");
        assert!(media_provenance::read_edit_mark(&r.file(&j, 0)).is_ok());

        // 2. A spoken text is AI-generated, and so is everything made from it.
        let say = json!({ "format": media_flow::FORMAT, "steps": [
            { "id": "say", "tool": "speech.say", "set": { "text": "The weather is nice today. We will go to the river." } },
            { "id": "loud", "tool": "sound.level", "in": { "sound": "say" } },
            { "id": "hear", "tool": "speech.words", "in": { "sound": "loud" } }
        ], "outputs": ["loud", "hear"] });
        let t = std::time::Instant::now();
        let j = r.run(say, json!({})).await;
        clock("speak and listen", t);
        assert_eq!(
            (j["state"].as_str(), &j["results"][0]["ai_generated"]),
            (Some("done"), &json!(true)),
            "{j}"
        );
        assert!(media_provenance::read_mark(&r.file(&j, 0)).is_ok());
        println!(
            "{}",
            j["results"][1]["value"]["words"]
                .as_array()
                .unwrap()
                .iter()
                .map(|w| w["text"].as_str().unwrap())
                .collect::<Vec<_>>()
                .join(" ")
        );

        // 3. Dub with own lines, and listen to the result: the new words are at the asked times.
        let dub = json!({ "format": media_flow::FORMAT, "inputs": { "rec": "sound" }, "steps": [
            { "id": "dub", "tool": "speech.dub", "in": { "sound": "input.rec" }, "set": { "original_db": -60, "lines": [
                { "start_ms": 500, "end_ms": 3000, "text": "Good morning everybody." },
                { "start_ms": 6000, "end_ms": 9000, "text": "Please open the window." } ] } },
            { "id": "hear", "tool": "speech.words", "in": { "sound": "dub.sound" }, "set": { "language": "en" } }
        ], "outputs": ["dub.sound", "dub.text", "hear"] });
        let t = std::time::Instant::now();
        let j = r.run(dub, json!({ "rec": rec.clone() })).await;
        clock("dub two lines", t);
        assert_eq!(j["state"], "done", "{j}");
        let words = j["results"][2]["value"]["words"].as_array().unwrap();
        println!("{}", json!(words));
        let at = |x: &str| {
            let w = words
                .iter()
                .find(|w| w["text"].as_str().unwrap().to_lowercase().starts_with(x));
            w.unwrap_or_else(|| panic!("{x} was not heard"))["start"]
                .as_f64()
                .unwrap()
        };
        assert!((at("good") - 0.5).abs() < 0.5 && (at("please") - 6.0).abs() < 0.5);
        // The automatic translation runs as well (this clip is English already).
        let auto = one_step("speech.dub", "sound", "sound", json!({}));
        let mut auto = auto;
        auto["outputs"] = json!(["s.sound", "s.text"]);
        let j = r.run(auto, json!({ "a": rec })).await;
        assert_eq!(j["state"], "done", "{j}");
        println!("{}", j["results"][1]["value"]);

        // 4. Pictures: remove the background, enlarge, erase what the mask found.
        let pic = std::fs::read(std::env::var("NEXUS_FLOW_PICTURE").expect("set it")).unwrap();
        let pic = r.upload("image/png", pic).await;
        let flow = json!({ "format": media_flow::FORMAT, "inputs": { "p": "picture" }, "steps": [
            { "id": "cut", "tool": "picture.cutout", "in": { "picture": "input.p" } },
            { "id": "gone", "tool": "picture.erase", "in": { "picture": "input.p", "mask": "cut.mask" } },
            { "id": "big", "tool": "picture.enlarge", "in": { "picture": "input.p" } }
        ], "outputs": ["cut.cutout", "gone", "big"] });
        let t = std::time::Instant::now();
        let j = r.run(flow, json!({ "p": pic })).await;
        clock("three picture tools", t);
        assert_eq!(j["state"], "done", "{j}");
        for (n, name) in ["cutout", "gone", "big"].iter().enumerate() {
            let b = r.file(&j, n);
            assert!(media_provenance::read_edit_mark(&b).is_ok());
            if let Ok(to) = std::env::var("NEXUS_FLOW_OUT") {
                std::fs::write(Path::new(&to).join(format!("{name}.png")), b).unwrap();
            }
        }

        // 5. A person reads the consent sentence (here the built-in voice reads it) and it is understood.
        let (_, c) = r
            .post(
                "/v1/nexus/media/consent/spoken/start",
                json!({ "subject": "Anna Miller", "purpose": "reading my own books aloud" }),
            )
            .await;
        println!("{}", c["sentence"]);
        let say = json!({ "format": media_flow::FORMAT, "steps": [
            { "id": "say", "tool": "speech.say", "set": { "text": c["sentence"] } } ], "outputs": ["say"] });
        let j = r.run(say, json!({})).await;
        let wav = r.file(&j, 0);
        let mut body = format!("--b\r\nContent-Disposition: form-data; name=\"id\"\r\n\r\n{}\r\n--b\r\nContent-Disposition: form-data; name=\"file\"; filename=\"a.wav\"\r\n\r\n", c["id"].as_str().unwrap()).into_bytes();
        body.extend_from_slice(&wav);
        body.extend_from_slice(b"\r\n--b--\r\n");
        let at = "/v1/nexus/media/consent/spoken/finish";
        let a = r
            .send("POST", at, "multipart/form-data; boundary=b", body)
            .await;
        println!("consent: {} {}", a.0, a.1);
        let _ = std::fs::remove_dir_all(&r.dir);
    }
}
