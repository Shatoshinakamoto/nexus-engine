//! File: crates/nexus-runtime/src/server/desktop_routes.rs
//!
//! Purpose: HTTP routes that give NEXUS Desktop the native capabilities that were command-line only (owner request
//! 2026-11-30, thread "Bring all new features into the desktop app"):
//!  - `POST /v1/nexus/jobs/lora-train`: native LoRA training of a `.nexus` model as a normal runtime job (progress,
//!    cancel, result, production record), producing a signed `.nxu` update (`lora_job.rs`).
//!  - `GET /v1/nexus/adapters`, `POST /v1/nexus/adapters`: show, install or remove the LoRA adapter (`.nxu`) a loaded
//!    model answers chat with (the same thing `nexus-runtime run --adapter` does for one run).
//!  - `POST /v1/nexus/updates/inspect`: read a `.nxu` update's signed manifest without applying it.
//!  - `POST /v1/nexus/grow/scan`: which local GGUF models can grow together (`grow-scan`).
//!  - `POST /v1/nexus/jobs/grow`: grow a GGUF model (depth, widen, MoE) as a runtime job (`grow`).
//!
//! Inputs: JSON bodies from the desktop (management token required, see `MANAGEMENT_PREFIXES`), local file paths
//! the person chose. Outputs: job records, adapter state, manifests.
//!
//! Security:
//!  - Management routes only (token + local origin), like every other job route (CWE-306, NIST AC-3).
//!  - Models resolve inside the models folder (`resolve_model_path`, CWE-22) or as absolute, non-link `.nexus`
//!    files; data files must be absolute, non-link `.jsonl`; updates absolute, non-link `.nxu`; all size-capped
//!    (CWE-22, CWE-59, CWE-400). The job runner re-validates and re-hashes every input (CWE-345).
//!  - Training needs `confirmed: true` (UNX-SR-24) and passes the growth limits like every training job.
//!  - An adapter is installed only after the full `.nxu` verifier accepts it against the exact base file
//!    (signature, validity window, base digest, norm cap; CWE-345, CWE-347).
//!  - Errors are short fixed texts or the verifier's refusal code, never internals (CWE-209).
//!
//! Dependencies: the parent `server` module (state, job runner, growth limits), `native_work`, `lora_overlay`, `nxu`.

use super::*;

/// `POST /v1/nexus/jobs/lora-train` body.
#[derive(Debug, Deserialize)]
pub(super) struct LoraTrainStartRequest {
    /// A `.nexus` model: a name in the models folder or an absolute path.
    pub model: String,
    /// Absolute path of the JSONL training data (`{"prompt","answer"}` per line).
    pub data: String,
    /// Optional absolute path of held-out JSONL data.
    #[serde(default)]
    pub eval: Option<String>,
    pub output_name: String,
    #[serde(default)]
    pub rank: Option<usize>,
    #[serde(default)]
    pub alpha: Option<f32>,
    #[serde(default)]
    pub lr: Option<f64>,
    #[serde(default)]
    pub steps: Option<usize>,
    #[serde(default)]
    pub batch: Option<usize>,
    #[serde(default)]
    pub roles: Vec<String>,
    #[serde(default)]
    pub seed: Option<u64>,
    #[serde(default)]
    pub sweep: bool,
    #[serde(default)]
    pub max_resident_mb: Option<u64>,
    #[serde(default)]
    pub export_dtype: Option<String>,
    #[serde(default)]
    pub lifetime_hours: Option<i64>,
    /// DP-SGD noise multiplier (0.3..=20); set to train with differential privacy.
    #[serde(default)]
    pub dp_noise: Option<f64>,
    /// DP per-example clip norm (above 0, at most 100; default 1.0). Only with `dp_noise`.
    #[serde(default)]
    pub dp_clip: Option<f64>,
    /// DP delta (above 0, at most 0.001; default 1e-5). Only with `dp_noise`.
    #[serde(default)]
    pub dp_delta: Option<f64>,
    /// Privacy budget of the training data across DP runs (0.1..=100; default 8). Only with `dp_noise`.
    #[serde(default)]
    pub dp_max_epsilon: Option<f64>,
    #[serde(default)]
    pub caps: Option<crate::production_job::ProductionCaps>,
    #[serde(default)]
    pub confirmed: bool,
}

/// Resolves a `.nexus` model reference: a name in the models folder, or an absolute path to a regular `.nexus`
/// file (not a link).
///
/// Security: CWE-22 containment for names; absolute paths go through `validate_input_file` (no `..`, no link,
/// `.nexus` only, size cap).
fn resolve_nexus_model(models_dir: &Path, raw: &str) -> std::result::Result<PathBuf, String> {
    let t = raw.trim();
    if Path::new(t).is_absolute() {
        return crate::native_io::validate_input_file(t, "nexus", 64 * 1024 * 1024 * 1024);
    }
    let p = resolve_model_path(models_dir, t)
        .map_err(|_| "that model is not in the models folder".to_string())?;
    if p.extension()
        .and_then(|e| e.to_str())
        .map(|e| e.eq_ignore_ascii_case("nexus"))
        != Some(true)
    {
        return Err("LoRA training needs a .nexus model (convert it to .nexus first)".into());
    }
    Ok(p)
}

/// Finds the model that an adapter request names: any model the server can load (CSH-60), so a `.nexus`, `.nxm` or
/// `.dbrt` file as well as a GGUF, safetensors, Ollama or LM Studio model.
///
/// Runs on a blocking thread, because the list of directly loadable models reads folders.
///
/// Security: a name only (CWE-22). `ServedModel::find` checks it against the runtime's own list and never joins it
/// into a path; an absolute path is refused.
async fn adapter_model(
    models_dir: &Path,
    raw: &str,
) -> std::result::Result<crate::served_model::ServedModel, String> {
    if Path::new(raw.trim()).is_absolute() {
        return Err("name a model in the models folder".into());
    }
    let (dir, name) = (models_dir.to_path_buf(), raw.trim().to_string());
    tokio::task::spawn_blocking(move || crate::served_model::ServedModel::find(&dir, &name))
        .await
        .map_err(|_| "the list of models could not be read".to_string())?
        .map_err(|_| "that model is not in the models folder".to_string())
}

/// `POST /v1/nexus/jobs/lora-train`: resolve the inputs, digest them, size the caps and submit a native
/// `lora-train` job. Management route.
pub(super) async fn handle_jobs_lora_train_post(
    State(state): State<Arc<RuntimeAppState>>,
    Json(req): Json<LoraTrainStartRequest>,
) -> Response {
    let refuse = |msg: String| {
        (
            StatusCode::UNPROCESSABLE_ENTITY,
            Json(
                serde_json::json!({ "error": format!("the LoRA training job was refused: {msg}") }),
            ),
        )
            .into_response()
    };
    let model = match resolve_nexus_model(&state.models_dir, &req.model) {
        Ok(p) => p,
        Err(e) => return refuse(e),
    };
    let jsonl = |raw: &str| {
        crate::native_io::validate_input_file(raw, "jsonl", crate::train_native::MAX_DATASET_BYTES)
            .map_err(|e| format!("data file: {e}"))
    };
    let data = match jsonl(&req.data) {
        Ok(p) => p,
        Err(e) => return refuse(e),
    };
    let eval = match req.eval.as_deref().filter(|s| !s.trim().is_empty()) {
        Some(e) => match jsonl(e) {
            Ok(p) => Some(p),
            Err(e) => return refuse(e),
        },
        None => None,
    };
    let d = crate::lora_job::LoraJobSettings::default();
    let work = crate::native_work::NativeWork::LoraTrain {
        model_path: model.to_string_lossy().into_owned(),
        dataset_path: data.to_string_lossy().into_owned(),
        eval_path: eval.as_ref().map(|p| p.to_string_lossy().into_owned()),
        rank: req.rank.unwrap_or(d.rank),
        alpha: req.alpha.unwrap_or(d.alpha),
        lr: req.lr.unwrap_or(d.lr),
        steps: req.steps.unwrap_or(d.steps),
        batch: req.batch.unwrap_or(d.batch),
        roles: req.roles.clone(),
        seed: req.seed.unwrap_or(d.seed),
        sweep: req.sweep,
        max_resident_mb: req.max_resident_mb,
        export_dtype: req.export_dtype.clone().unwrap_or(d.export_dtype),
        lifetime_hours: req.lifetime_hours.unwrap_or(d.lifetime_hours),
        dp_noise: req.dp_noise,
        dp_clip: req.dp_clip,
        dp_delta: req.dp_delta,
        dp_max_epsilon: req.dp_max_epsilon,
    };
    // SECURITY: ranges checked before any file is hashed (CWE-20, CWE-400).
    if let Err(e) = work.validate() {
        return refuse(e.to_string());
    }
    let files: Vec<PathBuf> = std::iter::once(model.clone())
        .chain(std::iter::once(data.clone()))
        .chain(eval.clone())
        .collect();
    let measured =
        tokio::task::spawn_blocking(move || -> std::result::Result<(Vec<String>, u64), String> {
            let mut digests = Vec::with_capacity(files.len());
            for f in &files {
                digests.push(crate::native_io::sha256_file(f)?);
            }
            let model_bytes = std::fs::metadata(&files[0]).map(|m| m.len()).unwrap_or(0);
            Ok((digests, model_bytes))
        })
        .await;
    let (digests, model_bytes) = match measured {
        Ok(Ok(v)) => v,
        Ok(Err(e)) => return refuse(e),
        Err(_) => return refuse("the inputs could not be read".into()),
    };
    // Caps: a `.nxu` is small (1 GiB disk is plenty); memory defaults to about four times the model file (the
    // trainer dequantises to f32), which also becomes the trainer's resident budget unless one is given.
    let caps = req
        .caps
        .unwrap_or_else(|| crate::production_job::ProductionCaps {
            disk_mb: 1024,
            memory_mb: (model_bytes.saturating_mul(4) / (1024 * 1024) + 2048)
                .clamp(4096, 1_048_576),
            wall_secs: 86_400, // the production-job maximum (24 h)
            ..Default::default()
        });
    let recipe = serde_json::json!({ "op": "lora-train", "work": work, "inputs": digests });
    let recipe_sha = {
        use sha2::{Digest, Sha256};
        format!(
            "{:x}",
            Sha256::digest(serde_json::to_vec(&recipe).unwrap_or_default())
        )
    };
    let job = crate::native_work::NativeJob {
        work,
        parent_licenses: vec![],
        consent_record_ids: vec![],
    };
    let submit = crate::production_job::ProductionJobSubmitRequest {
        job_kind: job.work.job_kind(),
        tool: crate::native_work::native_tool(),
        recipe_blob_sha256: recipe_sha,
        input_digests: digests,
        output_name: req.output_name,
        resume_from: None,
        caps: Some(caps.clone()),
        device: "cpu".into(),
        confirmed: req.confirmed,
    };
    // SECURITY: training respects the growth storage cap and free-disk floor (owner rule 2026-11-30).
    if let Some(refused) =
        training_growth_refusal(&state, submit.job_kind, submit.caps.as_ref()).await
    {
        return refused;
    }
    let record = match crate::production_job::submit_production_job_with(
        &state.jobs,
        &state.models_dir,
        &submit,
        Some(job),
    ) {
        Ok(r) => r,
        Err(reason) => return refuse(reason.to_string()),
    };
    spawn_job_runner(&state, &record.id);
    (
        StatusCode::ACCEPTED,
        Json(serde_json::json!({
            "job": record,
            "caps": caps,
            "note": "LoRA training runs in-process; poll GET /v1/nexus/jobs/:job_id, read GET /v1/nexus/jobs/:job_id/result, then install the update with POST /v1/nexus/adapters",
        })),
    )
        .into_response()
}

/// `POST /v1/nexus/adapters` body: install (`job_id` or `path`) or remove (neither) a model's chat adapter.
#[derive(Debug, Deserialize)]
pub(super) struct AdapterSetRequest {
    /// A `.nexus` model name in the models folder.
    pub model: String,
    /// A finished `lora-train` job whose `.nxu` output to install.
    #[serde(default)]
    pub job_id: Option<String>,
    /// Or an absolute path to a `.nxu` file.
    #[serde(default)]
    pub path: Option<String>,
}

/// The single `.nxu` output of a finished job, found in its own job folder.
///
/// Security: the job id must have the runtime's own shape (CWE-22); the file must be a regular `.nxu`.
fn job_update_file(models_dir: &Path, job_id: &str) -> std::result::Result<PathBuf, String> {
    if !crate::training_consent_link::is_valid_job_id(job_id) {
        return Err("not a job id".into());
    }
    let folder = crate::production_job::production_job_folder(models_dir, job_id);
    let mut found = None;
    for e in std::fs::read_dir(&folder)
        .map_err(|_| "that job has no output".to_string())?
        .flatten()
    {
        let p = e.path();
        let is_nxu = p
            .extension()
            .and_then(|x| x.to_str())
            .map(|x| x.eq_ignore_ascii_case("nxu"))
            == Some(true);
        if is_nxu && e.file_type().map(|t| t.is_file()).unwrap_or(false) {
            if found.is_some() {
                return Err("that job has more than one update".into());
            }
            found = Some(p);
        }
    }
    found.ok_or_else(|| "that job has no .nxu output (did it finish?)".into())
}

/// `POST /v1/nexus/adapters`: install or remove the adapter of a loaded model. Management route.
///
/// The adapter applies to every chat with that model until it is removed or the runtime restarts (the runtime
/// holds one adapter per loaded model, as `run --adapter` does).
pub(super) async fn handle_adapters_post(
    State(state): State<Arc<RuntimeAppState>>,
    Json(req): Json<AdapterSetRequest>,
) -> Response {
    let refuse = |msg: String| {
        (
            StatusCode::UNPROCESSABLE_ENTITY,
            Json(serde_json::json!({ "error": format!("the adapter was refused: {msg}") })),
        )
            .into_response()
    };
    let served = match adapter_model(&state.models_dir, &req.model).await {
        Ok(m) => m,
        Err(e) => return refuse(e),
    };
    let engine = match state.get_or_load_engine(&req.model).await {
        Ok(e) => e,
        Err(_) => return refuse("the model could not be loaded".into()),
    };
    let update = match (req.job_id.as_deref(), req.path.as_deref()) {
        (None, None) => {
            engine.set_adapter(None);
            return Json(serde_json::json!({ "ok": true, "model": req.model, "adapter": null }))
                .into_response();
        }
        (Some(_), Some(_)) => return refuse("give a job_id or a path, not both".into()),
        (Some(id), None) => match job_update_file(&state.models_dir, id.trim()) {
            Ok(p) => p,
            Err(e) => return refuse(e),
        },
        (None, Some(p)) => match crate::native_io::validate_input_file(
            p,
            "nxu",
            crate::nxu::DEFAULT_MAX_UPDATE_BYTES,
        ) {
            Ok(p) => p,
            Err(e) => return refuse(e),
        },
    };
    let eng = Arc::clone(&engine);
    let models_dir = state.models_dir.clone();
    let installed =
        tokio::task::spawn_blocking(move || -> std::result::Result<serde_json::Value, String> {
            use crate::lora_overlay::{LoraOverlay, NexusBase};
            use crate::nxu;
            let policy = nxu::VerifyPolicy::at(nxu::unix_now());
            let bytes = nxu::read_update_file(&update, policy.max_update_bytes)
                .map_err(|r| r.code().to_string())?;
            let base = NexusBase::new(eng.file(), served.identity(&models_dir)?);
            // SECURITY: full verification against this exact base before the adapter can change any answer (CWE-345).
            let overlay =
                LoraOverlay::from_nxu(&bytes, &base, &policy).map_err(|e| e.to_string())?;
            let summary =
                serde_json::json!({ "update_id": overlay.update_id, "projections": overlay.len() });
            eng.set_adapter(Some(overlay));
            Ok(summary)
        })
        .await;
    match installed {
        Ok(Ok(s)) => Json(serde_json::json!({ "ok": true, "model": req.model, "adapter": s }))
            .into_response(),
        Ok(Err(e)) => refuse(e),
        Err(_) => refuse("the adapter could not be read".into()),
    }
}

/// `GET /v1/nexus/adapters`: the adapter id of each loaded model (null when none).
pub(super) async fn handle_adapters_get(
    State(state): State<Arc<RuntimeAppState>>,
) -> Json<serde_json::Value> {
    let guard = state.engines.read().await;
    let mut models: Vec<serde_json::Value> = guard
        .iter()
        .map(|(name, e)| serde_json::json!({ "model": name, "adapter": e.adapter_id(), "has_adapter": e.has_adapter() }))
        .collect();
    models.sort_by(|a, b| a["model"].as_str().cmp(&b["model"].as_str()));
    Json(serde_json::json!({ "models": models }))
}

/// Loads `model` and verifies a `.nxu` (from a finished job or a path) against that exact base.
///
/// Security: the same checks as `POST /v1/nexus/adapters` (job id shape CWE-22, regular `.nxu` file, size cap,
/// full signature and base-binding verification CWE-345) before an overlay exists.
async fn verified_update_overlay(
    state: &Arc<RuntimeAppState>,
    model: &str,
    job_id: Option<&str>,
    path: Option<&str>,
) -> std::result::Result<(Arc<NexusEngine>, crate::lora_overlay::LoraOverlay), String> {
    let served = adapter_model(&state.models_dir, model).await?;
    let update = match (job_id, path) {
        (Some(id), None) => job_update_file(&state.models_dir, id.trim())?,
        (None, Some(p)) => {
            crate::native_io::validate_input_file(p, "nxu", crate::nxu::DEFAULT_MAX_UPDATE_BYTES)?
        }
        _ => return Err("give a job_id or a path".into()),
    };
    let engine = state
        .get_or_load_engine(model)
        .await
        .map_err(|_| "the model could not be loaded".to_string())?;
    let eng = Arc::clone(&engine);
    let models_dir = state.models_dir.clone();
    let overlay = tokio::task::spawn_blocking(move || -> std::result::Result<_, String> {
        use crate::lora_overlay::{LoraOverlay, NexusBase};
        use crate::nxu;
        let policy = nxu::VerifyPolicy::at(nxu::unix_now());
        let bytes = nxu::read_update_file(&update, policy.max_update_bytes)
            .map_err(|r| r.code().to_string())?;
        let base = NexusBase::new(eng.file(), served.identity(&models_dir)?);
        LoraOverlay::from_nxu(&bytes, &base, &policy).map_err(|e| e.to_string())
    })
    .await
    .map_err(|_| "the adapter could not be read".to_string())??;
    Ok((engine, overlay))
}

/// `POST /v1/nexus/adapters/library` body: add a verified update to a model's adapter library.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct LibraryAddRequest {
    pub model: String,
    #[serde(default)]
    pub job_id: Option<String>,
    #[serde(default)]
    pub path: Option<String>,
}

/// `POST /v1/nexus/adapters/library`: verify a `.nxu` against the model and add it to the model's adapter library,
/// so chat requests can choose it with `nexus_adapter` (RCR-5 part 2). Does not change other requests. Management.
pub(super) async fn handle_adapter_library_post(
    State(state): State<Arc<RuntimeAppState>>,
    Json(req): Json<LibraryAddRequest>,
) -> Response {
    let refuse = |msg: String| {
        (
            StatusCode::UNPROCESSABLE_ENTITY,
            Json(serde_json::json!({ "error": format!("the adapter was refused: {msg}") })),
        )
            .into_response()
    };
    let (engine, overlay) = match verified_update_overlay(
        &state,
        &req.model,
        req.job_id.as_deref(),
        req.path.as_deref(),
    )
    .await
    {
        Ok(v) => v,
        Err(e) => return refuse(e),
    };
    let (projections, bytes) = (overlay.len(), overlay.bytes());
    // The name people know it by: the file, or the output of the training job (UIX-23). Only the name, never the path.
    let file = match (req.job_id.as_deref(), req.path.as_deref()) {
        (Some(id), _) => job_update_file(&state.models_dir, id.trim()).ok(),
        (None, p) => p.map(PathBuf::from),
    };
    let name = file
        .map(|f| crate::adapter_library::shown_name(&f))
        .unwrap_or_default();
    match engine.register_library_adapter(overlay) {
        Ok(id) => {
            engine.name_library_adapter(&id, &name);
            Json(serde_json::json!({
                "ok": true, "model": req.model, "update_id": id, "name": name, "projections": projections, "bytes": bytes
            }))
            .into_response()
        }
        Err(e) => refuse(e.to_string()),
    }
}

/// `POST /v1/nexus/adapters/library/remove` body.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct LibraryRemoveRequest {
    pub model: String,
    pub update_id: String,
}

/// `POST /v1/nexus/adapters/library/remove`: take an adapter out of a loaded model's library. Requests already
/// running with it finish with it. Management route.
pub(super) async fn handle_adapter_library_remove(
    State(state): State<Arc<RuntimeAppState>>,
    Json(req): Json<LibraryRemoveRequest>,
) -> Response {
    let engine = state.engines.read().await.get(req.model.trim()).cloned();
    let removed = engine.is_some_and(|e| e.remove_library_adapter(req.update_id.trim()));
    Json(serde_json::json!({ "ok": removed, "model": req.model, "update_id": req.update_id }))
        .into_response()
}

/// `GET /v1/nexus/adapters/library`: each loaded model's library adapters with their sizes. Management route.
pub(super) async fn handle_adapter_library_get(
    State(state): State<Arc<RuntimeAppState>>,
) -> Json<serde_json::Value> {
    let guard = state.engines.read().await;
    let mut models: Vec<serde_json::Value> = guard
        .iter()
        .map(|(name, e)| {
            let ads: Vec<_> = e
                .library_adapters()
                .into_iter()
                .map(|(id, n, b)| serde_json::json!({ "name": e.library_adapter_name(&id), "update_id": id, "projections": n, "bytes": b }))
                .collect();
            let total: usize = e.library_adapters().iter().map(|a| a.2).sum();
            serde_json::json!({ "model": name, "adapters": ads, "bytes": total })
        })
        .collect();
    models.sort_by(|a, b| a["model"].as_str().cmp(&b["model"].as_str()));
    Json(serde_json::json!({ "models": models }))
}

/// `POST /v1/nexus/adapters/generations` body (NT-05).
///
/// `action` is one of `add` (with `job_id` or `path`, optional `enable`), `enable` / `delete` / `chain` (with
/// `update_id`, the full id or a unique prefix of at least 8 hex) and `disable`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct GenerationsRequest {
    /// The name of a model the server can load.
    pub model: String,
    pub action: String,
    #[serde(default)]
    pub job_id: Option<String>,
    #[serde(default)]
    pub path: Option<String>,
    #[serde(default)]
    pub update_id: Option<String>,
    /// With `add`: make the new generation the enabled one.
    #[serde(default)]
    pub enable: bool,
}

/// `POST /v1/nexus/adapters/generations`: add, enable, disable, delete or trace a model's stored adapter
/// generations (NT-05). Management route.
///
/// Generations persist across restarts; the enabled one is applied every time the model loads. The base file is
/// never written.
///
/// Security: the same input checks as `POST /v1/nexus/adapters` (model name containment, job id shape, regular
/// `.nxu`, size cap; CWE-22, CWE-59, CWE-400), full verification against the exact base before storing and again
/// before applying (CWE-345), the growth storage cap and free-space floor (CWE-400), unknown body keys refused
/// (CWE-20).
pub(super) async fn handle_generations_post(
    State(state): State<Arc<RuntimeAppState>>,
    Json(req): Json<GenerationsRequest>,
) -> Response {
    use crate::adapter_generations::{Source, Store};
    let refuse = |msg: String| {
        (StatusCode::UNPROCESSABLE_ENTITY, Json(serde_json::json!({ "error": format!("the generation request was refused: {msg}") })))
            .into_response()
    };
    if Path::new(req.model.trim()).is_absolute() {
        return refuse("name a model in the models folder".into());
    }
    let name = match crate::server::validate_model_name(&req.model) {
        Ok(n) => n,
        Err(e) => return refuse(e.to_string()),
    };
    // Adding and enabling need the model itself. The other actions only change the store, so they also work for a
    // model that was removed since (its stored adapters could not be deleted otherwise).
    let served = match req.action.as_str() {
        "add" | "enable" => match adapter_model(&state.models_dir, &name).await {
            Ok(m) => Some(m),
            Err(e) => return refuse(e),
        },
        _ => None,
    };
    let store = Store::for_models_dir(&state.models_dir);
    let id = req.update_id.clone();
    let need_id = || id.clone().ok_or_else(|| "give update_id".to_string());
    match (req.action.as_str(), served) {
        ("add", Some(served)) => {
            let update = match (req.job_id.as_deref(), req.path.as_deref()) {
                (Some(j), None) => {
                    job_update_file(&state.models_dir, j.trim()).map(|p| (p, Source::Job))
                }
                (None, Some(p)) => crate::native_io::validate_input_file(
                    p,
                    "nxu",
                    crate::nxu::DEFAULT_MAX_UPDATE_BYTES,
                )
                .map(|p| (p, Source::File)),
                _ => Err("give a job_id or a path".into()),
            };
            let (update, source) = match update {
                Ok(u) => u,
                Err(e) => return refuse(e),
            };
            let limits = match crate::growth_limits::resolve(None, &Default::default()) {
                Ok((l, _)) => l,
                Err(e) => return refuse(e),
            };
            let engine = match state.get_or_load_engine(&name).await {
                Ok(e) => e,
                Err(_) => return refuse("the model could not be loaded".into()),
            };
            let (eng, n2, base_model, enable) = (
                Arc::clone(&engine),
                name.clone(),
                served.clone(),
                req.enable,
            );
            let models_dir = state.models_dir.clone();
            let added = tokio::task::spawn_blocking(move || -> std::result::Result<_, String> {
                use crate::lora_overlay::NexusBase;
                let now = crate::nxu::unix_now();
                let bytes =
                    crate::nxu::read_update_file(&update, crate::nxu::DEFAULT_MAX_UPDATE_BYTES)
                        .map_err(|r| r.code().to_string())?;
                let base = NexusBase::new(eng.file(), base_model.identity(&models_dir)?);
                store.add(&n2, &base, &bytes, source, enable, &limits, now)
            })
            .await
            .unwrap_or_else(|_| Err("the update could not be read".into()));
            match added {
                Ok(g) => {
                    if req.enable {
                        state.apply_enabled_generation(&name, served, &engine).await;
                    }
                    Json(serde_json::json!({ "ok": true, "model": name, "generation": g, "status": generation_status(&state, &name) }))
                        .into_response()
                }
                Err(e) => refuse(e),
            }
        }
        ("enable", Some(served)) => {
            let raw = match need_id() {
                Ok(i) => i,
                Err(e) => return refuse(e),
            };
            if let Err(e) = store.set_active(&name, Some(&raw)) {
                return refuse(e);
            }
            // Loading applies it; an engine already loaded gets it now.
            let engine = match state.get_or_load_engine(&name).await {
                Ok(e) => e,
                Err(_) => return refuse("the model could not be loaded".into()),
            };
            state.apply_enabled_generation(&name, served, &engine).await;
            Json(serde_json::json!({ "ok": true, "model": name, "status": generation_status(&state, &name) })).into_response()
        }
        ("disable", _) => {
            let was = store.load(&name).ok().flatten().and_then(|i| i.active);
            if let Err(e) = store.set_active(&name, None) {
                return refuse(e);
            }
            if let Some(e) = state.engines.read().await.get(&name) {
                // Only take off the adapter this generation put on (not one installed with POST /v1/nexus/adapters).
                if was.is_some() && e.adapter_id() == was {
                    e.set_adapter(None);
                }
            }
            if let Ok(mut m) = state.generation_load.lock() {
                m.remove(&name);
            }
            Json(serde_json::json!({ "ok": true, "model": name })).into_response()
        }
        ("delete", _) => match need_id().and_then(|i| store.delete(&name, &i)) {
            Ok(full) => Json(serde_json::json!({ "ok": true, "model": name, "deleted": full }))
                .into_response(),
            Err(e) => refuse(e),
        },
        ("chain", _) => match need_id().and_then(|i| store.chain(&name, &i)) {
            Ok(c) => {
                Json(serde_json::json!({ "ok": true, "model": name, "chain": c })).into_response()
            }
            Err(e) => refuse(e),
        },
        _ => refuse("action must be add, enable, disable, delete or chain".into()),
    }
}

fn generation_status(state: &RuntimeAppState, model: &str) -> Option<String> {
    state
        .generation_load
        .lock()
        .ok()
        .and_then(|m| m.get(model).cloned())
}

/// `GET /v1/nexus/adapters/generations`: every model's stored generations, which one is enabled, whether each
/// stored parent is present, what happened at the last load, and the adapter the loaded engine uses now (NT-05).
/// Management route.
pub(super) async fn handle_generations_get(
    State(state): State<Arc<RuntimeAppState>>,
) -> Json<serde_json::Value> {
    let store = crate::adapter_generations::Store::for_models_dir(&state.models_dir);
    let indexes = tokio::task::spawn_blocking(move || store.models())
        .await
        .unwrap_or_default();
    let engines = state.engines.read().await;
    let models: Vec<serde_json::Value> = indexes
        .into_iter()
        .map(|idx| {
            let gens: Vec<_> = idx
                .generations
                .iter()
                .map(|g| {
                    let parent_present = g.parent.as_ref().map(|p| idx.get(p).is_some());
                    serde_json::json!({ "generation": g, "parent_present": parent_present,
                        "enabled": idx.active.as_deref() == Some(g.update_id.as_str()) })
                })
                .collect();
            serde_json::json!({
                "model": idx.model,
                "base_sha256": idx.base_sha256,
                "enabled": idx.active,
                "generations": gens,
                "last_load": generation_status(&state, &idx.model),
                "in_use": engines.get(&idx.model).and_then(|e| e.adapter_id()),
            })
        })
        .collect();
    Json(serde_json::json!({ "models": models }))
}

/// `POST /v1/nexus/updates/inspect` body.
#[derive(Debug, Deserialize)]
pub(super) struct UpdateInspectRequest {
    /// Absolute path of a `.nxu` file, or a finished job's id.
    #[serde(default)]
    pub path: Option<String>,
    #[serde(default)]
    pub job_id: Option<String>,
}

/// `POST /v1/nexus/updates/inspect`: the signed manifest of a `.nxu` update (structure, signature, validity and
/// body hash checked; not checked against a base). Read-only. Management route.
pub(super) async fn handle_updates_inspect_post(
    State(state): State<Arc<RuntimeAppState>>,
    Json(req): Json<UpdateInspectRequest>,
) -> Response {
    let refuse = |msg: String| {
        (
            StatusCode::UNPROCESSABLE_ENTITY,
            Json(serde_json::json!({ "ok": false, "error": msg })),
        )
            .into_response()
    };
    let file = match (req.job_id.as_deref(), req.path.as_deref()) {
        (Some(id), None) => job_update_file(&state.models_dir, id.trim()),
        (None, Some(p)) => {
            crate::native_io::validate_input_file(p, "nxu", crate::nxu::DEFAULT_MAX_UPDATE_BYTES)
        }
        _ => Err("give a job_id or a path".into()),
    };
    let file = match file {
        Ok(f) => f,
        Err(e) => return refuse(e),
    };
    let res = tokio::task::spawn_blocking(move || -> std::result::Result<serde_json::Value, String> {
        use crate::nxu;
        let policy = nxu::VerifyPolicy::at(nxu::unix_now());
        let bytes = nxu::read_update_file(&file, policy.max_update_bytes).map_err(|r| r.code().to_string())?;
        let p = nxu::parse_and_authenticate(&bytes, &policy).map_err(|r| r.code().to_string())?;
        let tensors = p.tensors.len();
        Ok(serde_json::json!({
            "ok": true,
            "checked": "structure, manifest, signature, validity and body hash (not checked against a base)",
            "update_id": p.update_id,
            "key_id": p.key_id,
            "manifest": p.manifest,
            "tensors": tensors,
            "bytes": bytes.len(),
        }))
    })
    .await;
    match res {
        Ok(Ok(v)) => Json(v).into_response(),
        Ok(Err(e)) => refuse(e),
        Err(_) => refuse("the update could not be read".into()),
    }
}

/// `POST /v1/nexus/updates/verify` body.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct UpdateVerifyRequest {
    /// The `.nexus` model the update must be for: a name in the models folder or an absolute path.
    pub model: String,
    /// Absolute path of a `.nxu` file, or a finished job's id.
    #[serde(default)]
    pub path: Option<String>,
    #[serde(default)]
    pub job_id: Option<String>,
    /// Cap of `||(alpha/r)·B·A|| / ||W||` per target (default 0.05, at most 1).
    #[serde(default)]
    pub max_rel_norm: Option<f64>,
}

/// `POST /v1/nexus/updates/verify`: every verifier check of a `.nxu` update against a `.nexus` model (structure,
/// signature, validity, body hash, the exact base hash, shapes and the norm cap), without installing it, like
/// `nexus-runtime update verify`. Read-only. Management route.
///
/// Security: the update is untrusted; it is read with the size cap and link refusal (CWE-400, CWE-59) and only the
/// verifier's fixed reason code is returned on refusal (CWE-209).
pub(super) async fn handle_updates_verify_post(
    State(state): State<Arc<RuntimeAppState>>,
    Json(req): Json<UpdateVerifyRequest>,
) -> Response {
    let refuse = |msg: String| {
        (
            StatusCode::UNPROCESSABLE_ENTITY,
            Json(serde_json::json!({ "ok": false, "error": msg })),
        )
            .into_response()
    };
    if let Some(r) = req.max_rel_norm {
        // SECURITY: range check (CWE-20); raising the cap weakens the poisoning bound, so it stays at most 1.
        if !(r.is_finite() && r > 0.0 && r <= 1.0) {
            return refuse("the norm cap must be above 0 and at most 1".into());
        }
    }
    let model = match resolve_nexus_model(&state.models_dir, &req.model) {
        Ok(p) => p,
        Err(e) => return refuse(e),
    };
    let file = match (req.job_id.as_deref(), req.path.as_deref()) {
        (Some(id), None) => job_update_file(&state.models_dir, id.trim()),
        (None, Some(p)) => {
            crate::native_io::validate_input_file(p, "nxu", crate::nxu::DEFAULT_MAX_UPDATE_BYTES)
        }
        _ => Err("give a job_id or a path".into()),
    };
    let file = match file {
        Ok(f) => f,
        Err(e) => return refuse(e),
    };
    let max_rel_norm = req.max_rel_norm;
    let res = tokio::task::spawn_blocking(move || -> std::result::Result<serde_json::Value, String> {
        use crate::lora_overlay::{file_sha256, NexusBase};
        use crate::nxu;
        let mut policy = nxu::VerifyPolicy::at(nxu::unix_now());
        if let Some(r) = max_rel_norm {
            policy.max_rel_norm = r;
        }
        let nf = nexus_ollama::NexusFile::open(&model).map_err(|_| "the model is not a readable .nexus file".to_string())?;
        let base = NexusBase::new(&nf, file_sha256(&model).map_err(|_| "the model could not be read".to_string())?);
        let bytes = nxu::read_update_file(&file, policy.max_update_bytes).map_err(|r| r.code().to_string())?;
        let v = nxu::verify(&bytes, &base, &policy).map_err(|r| r.code().to_string())?;
        Ok(serde_json::json!({
            "ok": true,
            "checked": "structure, manifest, signature, validity, body hash, base hash, shapes and norm cap",
            "base_arch": base.arch_id(),
            "max_rel_norm": policy.max_rel_norm,
            "update": v,
            "bytes": bytes.len(),
        }))
    })
    .await;
    match res {
        Ok(Ok(v)) => Json(v).into_response(),
        Ok(Err(e)) => refuse(format!("the update was refused: {e}")),
        Err(_) => refuse("the update could not be read".into()),
    }
}

/// `POST /v1/nexus/jobs/aggregate` body.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct AggregateStartRequest {
    /// The `.nexus` model every update must be for: a name in the models folder or an absolute path.
    pub model: String,
    /// Absolute paths of `.nxu` files.
    #[serde(default)]
    pub updates: Vec<String>,
    /// An absolute folder whose `*.nxu` files (directly in it) are added.
    #[serde(default)]
    pub inbox: Option<String>,
    /// The node's own trusted `.nxu` (FLTrust weighting).
    #[serde(default)]
    pub reference: Option<String>,
    #[serde(default)]
    pub method: Option<String>,
    #[serde(default)]
    pub trim: Option<f64>,
    #[serde(default)]
    pub krum_f: Option<usize>,
    #[serde(default)]
    pub rank: Option<usize>,
    #[serde(default)]
    pub min_updates: Option<usize>,
    #[serde(default)]
    pub max_rel_norm: Option<f64>,
    pub output_name: String,
    #[serde(default)]
    pub confirmed: bool,
}

/// `POST /v1/nexus/jobs/aggregate`: combine received `.nxu` updates for a `.nexus` model into one signed `.nxu`
/// (the runtime job of `nexus-runtime update aggregate`). Management route; sensitive in the desktop app (it signs
/// with this machine's key).
///
/// Security: every path is absolute, `..`-free, link-free and size-capped (CWE-22, CWE-59, CWE-400); an inbox is
/// read one level deep, regular `*.nxu` files only, at most 256; inputs are digested before the job is queued and
/// the job reads only the digested copies (CWE-367); settings are range-checked (CWE-20).
pub(super) async fn handle_jobs_aggregate_post(
    State(state): State<Arc<RuntimeAppState>>,
    Json(req): Json<AggregateStartRequest>,
) -> Response {
    let refuse = |msg: String| {
        (
            StatusCode::UNPROCESSABLE_ENTITY,
            Json(serde_json::json!({ "error": format!("the aggregate job was refused: {msg}") })),
        )
            .into_response()
    };
    let model = match resolve_nexus_model(&state.models_dir, &req.model) {
        Ok(p) => p,
        Err(e) => return refuse(e),
    };
    let max = crate::native_work::MAX_AGGREGATE_UPDATES;
    if req.updates.len() > max {
        return refuse(format!("at most {max} updates"));
    }
    let mut updates: Vec<PathBuf> = Vec::new();
    for u in &req.updates {
        match crate::native_io::validate_input_file(u, "nxu", crate::nxu::DEFAULT_MAX_UPDATE_BYTES)
        {
            Ok(p) => updates.push(p),
            Err(e) => return refuse(format!("update file: {e}")),
        }
    }
    let mut skipped: Vec<String> = Vec::new();
    if let Some(inbox) = req.inbox.as_deref().filter(|s| !s.trim().is_empty()) {
        let t = inbox.trim();
        let p = Path::new(t);
        // SECURITY: absolute, no `..`, a real folder and not a link (CWE-22, CWE-59).
        if t.len() > 4096
            || !p.is_absolute()
            || p.components()
                .any(|c| matches!(c, std::path::Component::ParentDir))
        {
            return refuse("the inbox must be an absolute folder path without ..".into());
        }
        match std::fs::symlink_metadata(p) {
            Ok(m) if m.is_dir() => {}
            _ => return refuse("the inbox is not a folder".into()),
        }
        let listed = match crate::aggregate_job::inbox_files(p, max) {
            Ok(v) => v,
            Err(e) => return refuse(e),
        };
        for f in listed {
            let name = f
                .file_name()
                .map(|n| n.to_string_lossy().to_string())
                .unwrap_or_default();
            match crate::native_io::validate_input_file(
                &f.to_string_lossy(),
                "nxu",
                crate::nxu::DEFAULT_MAX_UPDATE_BYTES,
            ) {
                Ok(v) if !updates.contains(&v) => updates.push(v),
                Ok(_) => {}
                // Links, folders and oversized files are left out and named in the answer.
                Err(_) => skipped.push(name),
            }
        }
    }
    let reference = match req.reference.as_deref().filter(|s| !s.trim().is_empty()) {
        Some(r) => match crate::native_io::validate_input_file(
            r,
            "nxu",
            crate::nxu::DEFAULT_MAX_UPDATE_BYTES,
        ) {
            Ok(p) => Some(p),
            Err(e) => return refuse(format!("reference update: {e}")),
        },
        None => None,
    };
    let d = crate::aggregate_job::AggregateSettings::default();
    let work = crate::native_work::NativeWork::Aggregate {
        model_path: model.to_string_lossy().into_owned(),
        update_paths: updates
            .iter()
            .map(|p| p.to_string_lossy().into_owned())
            .collect(),
        reference_path: reference.as_ref().map(|p| p.to_string_lossy().into_owned()),
        method: req.method.clone().unwrap_or(d.method),
        trim: req.trim.unwrap_or(d.trim),
        krum_f: req.krum_f.unwrap_or(d.krum_f),
        rank: req.rank.unwrap_or(d.rank),
        min_updates: req.min_updates.unwrap_or(d.min_updates),
        max_rel_norm: req.max_rel_norm,
    };
    // SECURITY: ranges and counts checked before any file is hashed (CWE-20, CWE-400).
    if let Err(e) = work.validate() {
        return refuse(e.to_string());
    }
    let files: Vec<PathBuf> = std::iter::once(model.clone())
        .chain(updates.iter().cloned())
        .chain(reference.clone())
        .collect();
    let measured =
        tokio::task::spawn_blocking(move || -> std::result::Result<(Vec<String>, u64), String> {
            let mut digests = Vec::with_capacity(files.len());
            for f in &files {
                digests.push(crate::native_io::sha256_file(f)?);
            }
            let model_bytes = std::fs::metadata(&files[0]).map(|m| m.len()).unwrap_or(0);
            Ok((digests, model_bytes))
        })
        .await;
    let (digests, model_bytes) = match measured {
        Ok(Ok(v)) => v,
        Ok(Err(e)) => return refuse(e),
        Err(_) => return refuse("the inputs could not be read".into()),
    };
    // Caps: the output is one small `.nxu` (1 GiB disk is plenty); the verifier reads base tensors for norms, so
    // memory follows the model size.
    let caps = crate::production_job::ProductionCaps {
        disk_mb: 1024,
        memory_mb: (model_bytes.saturating_mul(2) / (1024 * 1024) + 2048).clamp(4096, 1_048_576),
        wall_secs: 86_400,
        ..Default::default()
    };
    let recipe = serde_json::json!({ "op": "aggregate", "work": work, "inputs": digests });
    let recipe_sha = {
        use sha2::{Digest, Sha256};
        format!(
            "{:x}",
            Sha256::digest(serde_json::to_vec(&recipe).unwrap_or_default())
        )
    };
    let job = crate::native_work::NativeJob {
        work,
        parent_licenses: vec![],
        consent_record_ids: vec![],
    };
    let submit = crate::production_job::ProductionJobSubmitRequest {
        job_kind: job.work.job_kind(),
        tool: crate::native_work::native_tool(),
        recipe_blob_sha256: recipe_sha,
        input_digests: digests,
        output_name: req.output_name,
        resume_from: None,
        caps: Some(caps.clone()),
        device: "cpu".into(),
        confirmed: req.confirmed,
    };
    let record = match crate::production_job::submit_production_job_with(
        &state.jobs,
        &state.models_dir,
        &submit,
        Some(job),
    ) {
        Ok(r) => r,
        Err(reason) => return refuse(reason.to_string()),
    };
    spawn_job_runner(&state, &record.id);
    (
        StatusCode::ACCEPTED,
        Json(serde_json::json!({
            "job": record,
            "caps": caps,
            "skipped": skipped,
            "note": "poll GET /v1/nexus/jobs/:job_id, read GET /v1/nexus/jobs/:job_id/result, then install the combined update with POST /v1/nexus/adapters",
        })),
    )
        .into_response()
}

/// Most GGUF files one scan reads (each header is opened).
const MAX_SCAN_FILES: usize = 4096;
/// Most folders and files a scan may name.
const MAX_SCAN_PATHS: usize = 64;

/// Adds the GGUF language models (and Ollama blobs) under `p` to `out`, four levels deep, links not followed.
///
/// Security: `symlink_metadata` never follows a link (CWE-59); depth and count are bounded (CWE-400); projector
/// files (`mmproj*`) are not language models and are left out.
fn collect_gguf(p: &Path, depth: usize, out: &mut Vec<PathBuf>) {
    let Ok(md) = std::fs::symlink_metadata(p) else {
        return;
    };
    if md.is_file() {
        let name = p
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        if (name.ends_with(".gguf") && !name.starts_with("mmproj"))
            || crate::fuse_native::is_ollama_blob_name(&name)
        {
            out.push(p.to_path_buf());
        }
    } else if md.is_dir() && depth <= 3 && out.len() < MAX_SCAN_FILES {
        if let Ok(rd) = std::fs::read_dir(p) {
            let mut v: Vec<_> = rd
                .filter_map(|e| e.ok().map(|e| e.path()))
                .take(MAX_SCAN_FILES)
                .collect();
            v.sort();
            for c in v {
                if out.len() >= MAX_SCAN_FILES {
                    break;
                }
                collect_gguf(&c, depth + 1, out);
            }
        }
    }
}

/// `POST /v1/nexus/grow/scan` body (the same as `nexus-runtime grow-scan`).
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct GrowScanRequest {
    /// Absolute GGUF files or folders to scan besides the models folder.
    #[serde(default)]
    pub paths: Vec<String>,
    /// Target size in billions of parameters (0 = none).
    #[serde(default)]
    pub target_b: f64,
    /// Also scan the Ollama models folder.
    #[serde(default)]
    pub ollama: bool,
    /// Also scan the LM Studio models folder.
    #[serde(default)]
    pub lmstudio: bool,
}

/// `POST /v1/nexus/grow/scan`: which local GGUF models can grow together, and how many experts reach a target size.
/// Reads headers only. Management route.
///
/// Security: paths must be absolute and free of `..` (CWE-22); links are not followed (CWE-59); counts bounded
/// (CWE-400); only file names and the caller's own paths are returned.
pub(super) async fn handle_grow_scan_post(
    State(state): State<Arc<RuntimeAppState>>,
    Json(req): Json<GrowScanRequest>,
) -> Response {
    let refuse = |msg: &str| {
        (
            StatusCode::UNPROCESSABLE_ENTITY,
            Json(serde_json::json!({ "ok": false, "error": msg })),
        )
            .into_response()
    };
    if req.paths.len() > MAX_SCAN_PATHS {
        return refuse("at most 64 paths");
    }
    for p in &req.paths {
        let path = Path::new(p.trim());
        // SECURITY: absolute, no parent components, bounded length (CWE-22, CWE-20).
        if !path.is_absolute()
            || p.len() > 4096
            || path
                .components()
                .any(|c| matches!(c, std::path::Component::ParentDir))
        {
            return refuse("paths must be absolute, without '..'");
        }
    }
    if !(req.target_b.is_finite() && (0.0..=100_000.0).contains(&req.target_b)) {
        return refuse("target_b must be 0 to 100000");
    }
    let models_dir = state.models_dir.clone();
    let res = tokio::task::spawn_blocking(move || {
        let mut files = Vec::new();
        collect_gguf(&models_dir, 0, &mut files);
        for p in &req.paths {
            collect_gguf(Path::new(p.trim()), 0, &mut files);
        }
        let mut names: std::collections::HashMap<PathBuf, String> = Default::default();
        let mut skipped: Vec<serde_json::Value> = Vec::new();
        if req.ollama {
            match nexus_ollama::discover_models_dir(None) {
                Some(dir) => {
                    for m in nexus_ollama::list_ollama_models(&dir).unwrap_or_default() {
                        names.insert(m.model_blob_path.clone(), format!("ollama:{}", m.full_ref));
                        files.push(m.model_blob_path);
                    }
                    for u in nexus_ollama::list_unavailable_ollama_models(&dir).unwrap_or_default() {
                        skipped.push(serde_json::json!({ "model": format!("ollama:{}", u.full_ref), "reason": u.reason }));
                    }
                }
                None => skipped.push(serde_json::json!({ "model": "ollama", "reason": "no Ollama models folder found" })),
            }
        }
        if req.lmstudio {
            match nexus_ollama::discover_lmstudio_dir(None) {
                Some(dir) => {
                    for m in nexus_ollama::list_lmstudio_models(&dir).unwrap_or_default() {
                        match m.kind {
                            nexus_ollama::LmStudioKind::Gguf => {
                                names.insert(m.path.clone(), format!("lmstudio:{}", m.id));
                                files.push(m.path);
                            }
                            _ => skipped.push(serde_json::json!({ "model": format!("lmstudio:{}", m.id), "reason": "not a GGUF language model" })),
                        }
                    }
                }
                None => skipped.push(serde_json::json!({ "model": "lmstudio", "reason": "no LM Studio models folder found" })),
            }
        }
        files.sort();
        files.dedup();
        files.truncate(MAX_SCAN_FILES);
        let target = if req.target_b > 0.0 { (req.target_b * 1e9) as u64 } else { 0 };
        let (mut models, groups, unread) = crate::grow_native::plan_groups(&files, target);
        for (path, reason) in unread {
            let shown = names.get(&PathBuf::from(&path)).cloned().unwrap_or(path);
            skipped.push(serde_json::json!({ "model": shown, "reason": reason }));
        }
        for m in &mut models {
            if let Some(n) = names.get(&PathBuf::from(&m.path)) {
                m.source = n.clone();
            }
        }
        serde_json::json!({ "ok": true, "models": models, "groups": groups, "skipped": skipped })
    })
    .await;
    match res {
        Ok(v) => Json(v).into_response(),
        Err(_) => refuse("the scan could not run"),
    }
}

/// `POST /v1/nexus/jobs/grow` body.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct GrowStartRequest {
    /// The grow plan (the `nexus-runtime grow --plan` JSON); model paths are absolute GGUF files.
    pub plan: crate::grow_native::GrowPlan,
    pub output_name: String,
    /// Disk cap for the output in GiB (1..=2048, default 2048 as on the command line).
    #[serde(default)]
    pub max_output_gib: Option<u64>,
    /// Place the grown model in the models folder (default true).
    #[serde(default)]
    pub publish: Option<bool>,
    #[serde(default)]
    pub confirmed: bool,
}

/// `POST /v1/nexus/jobs/grow`: digest the plan's models and submit a native `grow` job. Management route.
///
/// Security: the plan is range-checked first (CWE-20); every model is validated and hashed (CWE-22, CWE-59,
/// CWE-345); `confirmed: true` is required (UNX-SR-24); the output size is capped (CWE-400) and the growth limits
/// apply inside the job.
pub(super) async fn handle_jobs_grow_post(
    State(state): State<Arc<RuntimeAppState>>,
    Json(req): Json<GrowStartRequest>,
) -> Response {
    let refuse = |msg: String| {
        (
            StatusCode::UNPROCESSABLE_ENTITY,
            Json(serde_json::json!({ "error": format!("the grow job was refused: {msg}") })),
        )
            .into_response()
    };
    let gib = req.max_output_gib.unwrap_or(2048);
    if !(1..=2048).contains(&gib) {
        return refuse("max_output_gib must be 1 to 2048".into());
    }
    let work = crate::native_work::NativeWork::Grow {
        plan: req.plan,
        publish: req.publish.unwrap_or(true),
    };
    if let Err(e) = work.validate() {
        return refuse(e.to_string());
    }
    let files: Vec<String> = work
        .input_files()
        .iter()
        .map(|(p, _)| p.to_string())
        .collect();
    let digests =
        tokio::task::spawn_blocking(move || -> std::result::Result<Vec<String>, String> {
            let mut out = Vec::with_capacity(files.len());
            for f in &files {
                // SECURITY: same acceptance as a fuse input: regular GGUF or Ollama blob, no link (CWE-22, CWE-59).
                let (p, fam) = crate::fuse_native::validate_model_path(f)?;
                if !matches!(fam, crate::fuse_native::Family::Gguf) {
                    return Err("grow reads GGUF models only".into());
                }
                out.push(crate::native_io::sha256_file(&p)?);
            }
            Ok(out)
        })
        .await;
    let digests = match digests {
        Ok(Ok(d)) => d,
        Ok(Err(e)) => return refuse(e),
        Err(_) => return refuse("the models could not be read".into()),
    };
    let caps = crate::production_job::ProductionCaps {
        disk_mb: gib.saturating_mul(1024),
        memory_mb: 8192,
        wall_secs: 86_400,
        ..Default::default()
    };
    let recipe = serde_json::json!({ "op": "grow", "work": work, "inputs": digests });
    let recipe_sha = {
        use sha2::{Digest, Sha256};
        format!(
            "{:x}",
            Sha256::digest(serde_json::to_vec(&recipe).unwrap_or_default())
        )
    };
    let job = crate::native_work::NativeJob {
        work,
        parent_licenses: vec![],
        consent_record_ids: vec![],
    };
    let submit = crate::production_job::ProductionJobSubmitRequest {
        job_kind: job.work.job_kind(),
        tool: crate::native_work::native_tool(),
        recipe_blob_sha256: recipe_sha,
        input_digests: digests,
        output_name: req.output_name,
        resume_from: None,
        caps: Some(caps.clone()),
        device: "cpu".into(),
        confirmed: req.confirmed,
    };
    let record = match crate::production_job::submit_production_job_with(
        &state.jobs,
        &state.models_dir,
        &submit,
        Some(job),
    ) {
        Ok(r) => r,
        Err(reason) => return refuse(reason.to_string()),
    };
    spawn_job_runner(&state, &record.id);
    (
        StatusCode::ACCEPTED,
        Json(serde_json::json!({
            "job": record,
            "caps": caps,
            "note": "the grow runs in-process; poll GET /v1/nexus/jobs/:job_id and read GET /v1/nexus/jobs/:job_id/result",
        })),
    )
        .into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn model_references_stay_in_the_models_folder_or_are_real_nexus_files() {
        let dir = std::env::temp_dir().join(format!("desk-routes-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("a.nexus"), b"x").unwrap();
        std::fs::write(dir.join("b.nxm"), b"x").unwrap();
        assert!(resolve_nexus_model(&dir, "a").is_ok());
        assert!(resolve_nexus_model(&dir, "b.nxm")
            .unwrap_err()
            .contains(".nexus"));
        assert!(resolve_nexus_model(&dir, "../a").is_err());
        assert!(resolve_nexus_model(&dir, "/etc/passwd").is_err());
        assert!(resolve_nexus_model(&dir, &dir.join("a.nexus").to_string_lossy()).is_ok());
        assert!(job_update_file(&dir, "../../x").is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
