//! File: crates/nexus-runtime/src/server/desktop_routes.rs
//!
//! Purpose: HTTP routes that give NEXUS Desktop the native capabilities that were command-line only (owner request
//! 2026-11-30, thread "Bring all new features into the desktop app"):
//!  - `POST /v1/nexus/jobs/lora-train`: native LoRA training of a `.nexus` model as a normal runtime job (progress,
//!    cancel, result, production record), producing a signed `.nxu` update (`lora_job.rs`).
//!  - `GET /v1/nexus/adapters`, `POST /v1/nexus/adapters`: show, install or remove the LoRA adapter (`.nxu`) a loaded
//!    model answers chat with (the same thing `nexus-runtime run --adapter` does for one run).
//!  - `POST /v1/nexus/updates/inspect`: read a `.nxu` update's signed manifest without applying it.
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
    let p = resolve_model_path(models_dir, t).map_err(|_| "that model is not in the models folder".to_string())?;
    if p.extension().and_then(|e| e.to_str()).map(|e| e.eq_ignore_ascii_case("nexus")) != Some(true) {
        return Err("LoRA training and adapters need a .nexus model (convert it to .nexus first)".into());
    }
    Ok(p)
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
            Json(serde_json::json!({ "error": format!("the LoRA training job was refused: {msg}") })),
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
    };
    // SECURITY: ranges checked before any file is hashed (CWE-20, CWE-400).
    if let Err(e) = work.validate() {
        return refuse(e.to_string());
    }
    let files: Vec<PathBuf> = std::iter::once(model.clone())
        .chain(std::iter::once(data.clone()))
        .chain(eval.clone())
        .collect();
    let measured = tokio::task::spawn_blocking(move || -> std::result::Result<(Vec<String>, u64), String> {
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
    let caps = req.caps.unwrap_or_else(|| crate::production_job::ProductionCaps {
        disk_mb: 1024,
        memory_mb: (model_bytes.saturating_mul(4) / (1024 * 1024) + 2048).clamp(4096, 1_048_576),
        wall_secs: 86_400, // the production-job maximum (24 h)
        ..Default::default()
    });
    let recipe = serde_json::json!({ "op": "lora-train", "work": work, "inputs": digests });
    let recipe_sha = {
        use sha2::{Digest, Sha256};
        format!("{:x}", Sha256::digest(serde_json::to_vec(&recipe).unwrap_or_default()))
    };
    let job = crate::native_work::NativeJob { work, parent_licenses: vec![], consent_record_ids: vec![] };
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
    if let Some(refused) = training_growth_refusal(&state, submit.job_kind, submit.caps.as_ref()).await {
        return refused;
    }
    let record = match crate::production_job::submit_production_job_with(&state.jobs, &state.models_dir, &submit, Some(job)) {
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
    for e in std::fs::read_dir(&folder).map_err(|_| "that job has no output".to_string())?.flatten() {
        let p = e.path();
        let is_nxu = p.extension().and_then(|x| x.to_str()).map(|x| x.eq_ignore_ascii_case("nxu")) == Some(true);
        if is_nxu && e.file_type().map(|t| t.is_file()).unwrap_or(false) {
            if found.is_some() {
                return Err("that job has more than one update".into());
            }
            found = Some(p);
        }
    }
    found.ok_or_else(|| "that job has no .nxu output (did it finish?)".into())
}

/// `POST /v1/nexus/adapters`: install or remove the adapter of a loaded `.nexus` model. Management route.
///
/// The adapter applies to every chat with that model until it is removed or the runtime restarts (the runtime
/// holds one adapter per loaded model, as `run --adapter` does).
pub(super) async fn handle_adapters_post(
    State(state): State<Arc<RuntimeAppState>>,
    Json(req): Json<AdapterSetRequest>,
) -> Response {
    let refuse = |msg: String| {
        (StatusCode::UNPROCESSABLE_ENTITY, Json(serde_json::json!({ "error": format!("the adapter was refused: {msg}") })))
            .into_response()
    };
    let model_path = match resolve_nexus_model(&state.models_dir, &req.model) {
        Ok(p) => p,
        Err(e) => return refuse(e),
    };
    if Path::new(req.model.trim()).is_absolute() {
        return refuse("name a model in the models folder".into());
    }
    let engine = match state.get_or_load_engine(&req.model).await {
        Ok(e) => e,
        Err(_) => return refuse("the model could not be loaded".into()),
    };
    let update = match (req.job_id.as_deref(), req.path.as_deref()) {
        (None, None) => {
            engine.set_adapter(None);
            return Json(serde_json::json!({ "ok": true, "model": req.model, "adapter": null })).into_response();
        }
        (Some(_), Some(_)) => return refuse("give a job_id or a path, not both".into()),
        (Some(id), None) => match job_update_file(&state.models_dir, id.trim()) {
            Ok(p) => p,
            Err(e) => return refuse(e),
        },
        (None, Some(p)) => match crate::native_io::validate_input_file(p, "nxu", crate::nxu::DEFAULT_MAX_UPDATE_BYTES) {
            Ok(p) => p,
            Err(e) => return refuse(e),
        },
    };
    let eng = Arc::clone(&engine);
    let installed = tokio::task::spawn_blocking(move || -> std::result::Result<serde_json::Value, String> {
        use crate::lora_overlay::{file_sha256, LoraOverlay, NexusBase};
        use crate::nxu;
        let policy = nxu::VerifyPolicy::at(nxu::unix_now());
        let bytes = nxu::read_update_file(&update, policy.max_update_bytes).map_err(|r| r.code().to_string())?;
        let base = NexusBase::new(eng.file(), file_sha256(&model_path).map_err(|_| "the model could not be read".to_string())?);
        // SECURITY: full verification against this exact base before the adapter can change any answer (CWE-345).
        let overlay = LoraOverlay::from_nxu(&bytes, &base, &policy).map_err(|e| e.to_string())?;
        let summary = serde_json::json!({ "update_id": overlay.update_id, "projections": overlay.len() });
        eng.set_adapter(Some(overlay));
        Ok(summary)
    })
    .await;
    match installed {
        Ok(Ok(s)) => Json(serde_json::json!({ "ok": true, "model": req.model, "adapter": s })).into_response(),
        Ok(Err(e)) => refuse(e),
        Err(_) => refuse("the adapter could not be read".into()),
    }
}

/// `GET /v1/nexus/adapters`: the adapter id of each loaded model (null when none).
pub(super) async fn handle_adapters_get(State(state): State<Arc<RuntimeAppState>>) -> Json<serde_json::Value> {
    let guard = state.engines.read().await;
    let mut models: Vec<serde_json::Value> = guard
        .iter()
        .map(|(name, e)| serde_json::json!({ "model": name, "adapter": e.adapter_id(), "has_adapter": e.has_adapter() }))
        .collect();
    models.sort_by(|a, b| a["model"].as_str().cmp(&b["model"].as_str()));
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
        (StatusCode::UNPROCESSABLE_ENTITY, Json(serde_json::json!({ "ok": false, "error": msg }))).into_response()
    };
    let file = match (req.job_id.as_deref(), req.path.as_deref()) {
        (Some(id), None) => job_update_file(&state.models_dir, id.trim()),
        (None, Some(p)) => crate::native_io::validate_input_file(p, "nxu", crate::nxu::DEFAULT_MAX_UPDATE_BYTES),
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
        assert!(resolve_nexus_model(&dir, "b.nxm").unwrap_err().contains(".nexus"));
        assert!(resolve_nexus_model(&dir, "../a").is_err());
        assert!(resolve_nexus_model(&dir, "/etc/passwd").is_err());
        assert!(resolve_nexus_model(&dir, &dir.join("a.nexus").to_string_lossy()).is_ok());
        assert!(job_update_file(&dir, "../../x").is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
