//! @security NIST SP 800-53 SI-10 / SC-5, OWASP ASVS L2 V5.1, CWE-20, CWE-400.
//! File: crates/nexus-runtime/src/server/desktop_task_routes.rs
//!
//! Purpose: HTTP routes that bring the remaining command-line-only tools into NEXUS Desktop (owner request
//! 2026-12-01, thread "Bring command-line-only tools into the desktop app"). Long work runs as a desktop task
//! (`desktop_tasks.rs`) the app polls for progress, results and streamed audio, and can cancel.
//!
//! Routes (all management routes: token + local origin):
//!  - `POST /v1/nexus/slices/plan`: forward-order slice plan of a GGUF model (single or split), as
//!    `nexus-ollama slice-plan`.
//!  - `POST /v1/nexus/tasks/slice-run`: load every slice under a RAM budget and measure it (`slice-run`).
//!  - `POST /v1/nexus/tasks/slice-fuse`: stream a linear or SLERP merge of two GGUF shard sets into a new folder in
//!    the models folder (`slice-fuse`).
//!  - `POST /v1/nexus/tasks/gpu-check`: list GPU adapters and run the strict GPU parity check (`gpu-test`).
//!  - `GET /v1/nexus/gpu/adapters`: list GPU adapters without running anything on them (GPU safety).
//!  - `POST /v1/nexus/gpu/tensors`: the Q8_0 matrices of a `.nexus` model that can be offloaded.
//!  - `POST /v1/nexus/tasks/gpu-bench`: answer one prompt on the CPU, then with one Q8_0 tensor on a GPU, and compare
//!    the tokens and speed (`bench --gpu-q8-tensor`).
//!  - `POST /v1/nexus/tasks/nxu-sign`: sign a LoRA adapter for a safetensors base into a new `.nxu`
//!    (`update sign`).
//!  - `POST /v1/nexus/updates/pack`, `POST /v1/nexus/updates/unpack`: `.nxu` <-> `.nxz` (`update pack/unpack`).
//!  - `POST /v1/nexus/tasks/music`, `POST /v1/nexus/tasks/speech`: the OGEC music and speech streams, collected as
//!    task chunks so the desktop can play audio while it is still being generated.
//!  - `POST /v1/nexus/tasks/image` (OGEC-14): one SD-Turbo picture, full quality or quick preview decode.
//!  - `GET /v1/nexus/tasks`, `GET /v1/nexus/tasks/:id?from=N`, `POST /v1/nexus/tasks/:id/cancel`.
//!
//! Inputs: JSON bodies from the desktop (untrusted: typed, `deny_unknown_fields`, every number range-checked);
//! absolute local paths the person chose. Outputs: task ids and views, plans, reports, written file paths.
//!
//! Security:
//!  - CWE-306 / NIST AC-3: every route is under a management prefix (see `MANAGEMENT_PREFIXES` /
//!    `MANAGEMENT_READ_PREFIXES`).
//!  - CWE-22 / CWE-59: input files must be absolute, `..`-free, regular (no link) files of the expected type
//!    (`fuse_native::validate_model_path`, `native_io::validate_input_file`); outputs go only into the models folder
//!    (`<models>/<name>/` for fuses, `<models>/updates/` for `.nxu`/`.nxz`) under an allow-listed name, and are
//!    never overwritten (`create_new` / new folder only, CWE-73).
//!  - UNX-SR-24: work that writes a model or signs an update needs `confirmed: true` (the desktop's native
//!    confirmation dialog sets it).
//!  - CWE-400 / CWE-770: ranges on workers, budgets, tokens, seconds; the task registry caps concurrency and chunks.
//!  - The signing key is the runtime's own per-user key (never a request value, NIST SC-12); music and speech go
//!    through the very same checks as their public routes (limits, consent, content gate, AI-generated label).
//!  - Errors are short texts or reason codes (CWE-209); security-relevant actions are recorded (NIST AU-2).
//!
//! Dependencies: the parent `server` module, `desktop_tasks`, nexus-ollama `big_model`, `nxu`, `nxu_wire`,
//! `gpu_diagnostic`, `audio_produce`, `ogec_speech`.

use super::*;
use crate::desktop_tasks as tasks;

/// Largest model file the desktop tools accept (a 671B model shard set is checked per shard by the reader).
const MAX_NEXUS_BYTES: u64 = 1 << 40;

/// Builds a JSON refusal with a short reason.
fn refuse(code: StatusCode, msg: impl Into<String>) -> Response {
    (
        code,
        Json(serde_json::json!({ "ok": false, "error": msg.into() })),
    )
        .into_response()
}

/// An output name: starts with a letter or digit, then letters, digits, `.`, `_`, `-`; 1..=100 chars; no `..`.
///
/// Security: the name becomes one path segment inside the models folder (CWE-22).
fn valid_output_name(name: &str) -> bool {
    let b = name.as_bytes();
    !b.is_empty()
        && b.len() <= 100
        && b[0].is_ascii_alphanumeric()
        && b.iter()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'-'))
        && !name.contains("..")
}

/// A GGUF model path (single file, first shard of a split set, or Ollama blob) after the fuse input checks.
fn gguf_input(raw: &str) -> std::result::Result<PathBuf, String> {
    let (p, fam) = crate::fuse_native::validate_model_path(raw)?;
    if !matches!(fam, crate::fuse_native::Family::Gguf) {
        return Err("the big-model tools read GGUF models only".into());
    }
    Ok(p)
}

/// The `<models>/updates` folder, created on first use (not a link).
fn updates_dir(models_dir: &Path) -> std::result::Result<PathBuf, String> {
    let d = models_dir.join("updates");
    match std::fs::symlink_metadata(&d) {
        Ok(m) if m.file_type().is_symlink() || !m.is_dir() => {
            Err("the updates folder is not a plain folder".into())
        }
        Ok(_) => Ok(d),
        Err(_) => std::fs::create_dir_all(&d)
            .map(|_| d)
            .map_err(|_| "the updates folder could not be created".into()),
    }
}

/// Task id from the path, checked before any lookup (CWE-20).
fn task_id(raw: &str) -> Option<&str> {
    tasks::valid_id(raw).then_some(raw)
}

/// `202 Accepted` with the new task id, or a refusal.
fn started(r: std::result::Result<String, String>) -> Response {
    match r {
        Ok(id) => (
            StatusCode::ACCEPTED,
            Json(serde_json::json!({ "ok": true, "task": id })),
        )
            .into_response(),
        Err(e) => refuse(StatusCode::CONFLICT, e),
    }
}

// ---------------------------------------------------------------------------------------------------------------
// Tasks: list, view, cancel
// ---------------------------------------------------------------------------------------------------------------

/// `GET /v1/nexus/tasks`.
pub(super) async fn handle_tasks_list() -> Json<serde_json::Value> {
    Json(serde_json::json!({ "tasks": tasks::list() }))
}

/// `?from=N` on a task view: the first streamed chunk wanted.
#[derive(Debug, Deserialize)]
pub(super) struct TaskQuery {
    #[serde(default)]
    from: Option<usize>,
}

/// `GET /v1/nexus/tasks/:id?from=N`.
pub(super) async fn handle_task_get(
    axum::extract::Path(id): axum::extract::Path<String>,
    axum::extract::Query(q): axum::extract::Query<TaskQuery>,
) -> Response {
    let Some(id) = task_id(&id) else {
        return refuse(StatusCode::BAD_REQUEST, "bad task id");
    };
    match tasks::view(id, q.from.unwrap_or(0)) {
        Some(v) => Json(v).into_response(),
        None => refuse(StatusCode::NOT_FOUND, "no such task"),
    }
}

/// `POST /v1/nexus/tasks/:id/cancel`.
pub(super) async fn handle_task_cancel(
    axum::extract::Path(id): axum::extract::Path<String>,
) -> Response {
    let Some(id) = task_id(&id) else {
        return refuse(StatusCode::BAD_REQUEST, "bad task id");
    };
    if tasks::cancel(id) {
        Json(serde_json::json!({ "ok": true })).into_response()
    } else {
        refuse(StatusCode::NOT_FOUND, "no such task")
    }
}

// ---------------------------------------------------------------------------------------------------------------
// Big models: slice plan, slice run, slice fuse
// ---------------------------------------------------------------------------------------------------------------

/// `POST /v1/nexus/slices/plan` body.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct SlicePlanRequest {
    /// Absolute path of a `.gguf` (single file or the first shard of a split set) or an Ollama GGUF blob.
    model: String,
    /// Slice cap in MiB (16..=65536, default 2048 as on the command line).
    #[serde(default)]
    max_slice_mib: Option<u64>,
}

/// `POST /v1/nexus/slices/plan`: plan only (reads headers, never weights).
pub(super) async fn handle_slices_plan(Json(req): Json<SlicePlanRequest>) -> Response {
    let mib = req.max_slice_mib.unwrap_or(2048);
    if !(16..=65_536).contains(&mib) {
        return refuse(
            StatusCode::UNPROCESSABLE_ENTITY,
            "max_slice_mib must be 16 to 65536",
        );
    }
    let res =
        tokio::task::spawn_blocking(move || -> std::result::Result<serde_json::Value, String> {
            let path = gguf_input(&req.model)?;
            let set = nexus_ollama::big_model::ShardSet::open(&path)
                .map_err(|e| short(&e.to_string()))?;
            let plan = nexus_ollama::big_model::plan_slices(&set, mib << 20)
                .map_err(|e| short(&e.to_string()))?;
            let experts = plan
                .slices
                .iter()
                .filter(|s| s.group.contains("experts["))
                .count();
            // CWE-400: the full plan of a 671B model has thousands of slices; the desktop shows the first 500.
            let shown: Vec<serde_json::Value> = plan
                .slices
                .iter()
                .take(500)
                .map(|s| serde_json::json!({ "group": s.group, "bytes": s.bytes }))
                .collect();
            Ok(serde_json::json!({
                "ok": true,
                "architecture": plan.architecture,
                "shards": plan.shards,
                "tensors": plan.tensors,
                "layers": plan.layers,
                "total_params": plan.total_params,
                "total_tensor_bytes": plan.total_tensor_bytes,
                "max_slice_bytes": plan.max_slice_bytes,
                "slices": plan.slices.len(),
                "expert_group_slices": experts,
                "largest_slice_bytes": plan.slices.iter().map(|s| s.bytes).max(),
                "first_slices": shown,
            }))
        })
        .await;
    match res {
        Ok(Ok(v)) => Json(v).into_response(),
        Ok(Err(e)) => refuse(StatusCode::UNPROCESSABLE_ENTITY, e),
        Err(_) => refuse(
            StatusCode::INTERNAL_SERVER_ERROR,
            "the plan could not be made",
        ),
    }
}

/// Library errors are already short reason strings; cap them anyway (CWE-209).
fn short(s: &str) -> String {
    s.chars().take(300).collect()
}

/// `POST /v1/nexus/tasks/slice-run` body.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct SliceRunRequest {
    model: String,
    /// RAM budget in MiB (64..=1048576); absent means a fraction of measured free RAM.
    #[serde(default)]
    budget_mib: Option<u64>,
    /// Fraction of free RAM for the automatic budget (0.01..=0.95, default 0.5).
    #[serde(default)]
    auto_fraction: Option<f64>,
    /// Concurrent slice workers (1..=16, default 4).
    #[serde(default)]
    workers: Option<usize>,
    /// Sweeps (1..=4, default 2; two or more check determinism).
    #[serde(default)]
    sweeps: Option<usize>,
    /// RAM kept free in MiB (default 4096).
    #[serde(default)]
    min_free_mib: Option<u64>,
    /// Elements decoded per tensor part (0 = every weight; default 65536).
    #[serde(default)]
    spot_elements: Option<usize>,
    /// Stop each sweep after N slices (quick checks).
    #[serde(default)]
    limit_slices: Option<usize>,
    /// Read-rate cap in MiB/s used when the `storage_read_rate_cap` safeguard is on (1..=65536, default 1024).
    #[serde(default)]
    read_rate_mib: Option<u64>,
}

/// Default read-rate cap of the `storage_read_rate_cap` safeguard (1 GiB/s).
const DEFAULT_READ_RATE_MIB: u64 = 1024;
/// Read volume of one run after which `storage_read_volume_budget` records a warning (2 TiB).
const READ_VOLUME_WARN_BYTES: u64 = 2 << 40;

/// Builds the drive-safeguard settings (DRV-1..DRV-4) from the switches on the Safeguards page.
///
/// Security: the switches come from the runtime's own registry (never from the request); the request may only
/// choose the cap's rate, range-checked by the caller and again by `StorageGuardConfig::validate` (CWE-20).
fn storage_config(
    reg: &crate::fourth_mode_safeguards::SafeguardPolicyRegistry,
    read_rate_mib: u64,
) -> nexus_ollama::storage_guard::StorageGuardConfig {
    nexus_ollama::storage_guard::StorageGuardConfig {
        read_rate_cap: reg
            .is_enabled("storage_read_rate_cap")
            .then(|| read_rate_mib.saturating_mul(1 << 20)),
        slowdown_cooldown: reg.is_enabled("storage_slowdown_cooldown"),
        read_volume_warn: reg
            .is_enabled("storage_read_volume_budget")
            .then_some(READ_VOLUME_WARN_BYTES),
        hdd_single_reader: reg.is_enabled("storage_hdd_single_reader"),
        auto_throttle: nexus_ollama::auto_throttle::AutoThrottleConfig {
            enabled: reg.is_enabled("storage_auto_throttle"),
            ..Default::default()
        },
        resource: reg.resource_guard_config(),
        drive_health: nexus_ollama::drive_health::DriveHealthConfig {
            enabled: reg.is_enabled("storage_drive_health"),
            ..Default::default()
        },
        ..Default::default()
    }
}

/// `POST /v1/nexus/tasks/slice-run`: reads (never writes) the model under a RAM budget, applying the drive
/// safeguards that are switched on (`storage_*` on the Safeguards page).
pub(super) async fn handle_task_slice_run(
    State(state): State<Arc<RuntimeAppState>>,
    Json(req): Json<SliceRunRequest>,
) -> Response {
    let workers = req.workers.unwrap_or(4);
    let sweeps = req.sweeps.unwrap_or(2);
    let fraction = req.auto_fraction.unwrap_or(0.5);
    if !(1..=16).contains(&workers)
        || !(1..=4).contains(&sweeps)
        || !(0.01..=0.95).contains(&fraction)
    {
        return refuse(
            StatusCode::UNPROCESSABLE_ENTITY,
            "workers 1-16, sweeps 1-4, auto_fraction 0.01-0.95",
        );
    }
    if req
        .budget_mib
        .is_some_and(|b| !(64..=1_048_576).contains(&b))
    {
        return refuse(
            StatusCode::UNPROCESSABLE_ENTITY,
            "budget_mib must be 64 to 1048576",
        );
    }
    let read_rate_mib = req.read_rate_mib.unwrap_or(DEFAULT_READ_RATE_MIB);
    if !(1..=65_536).contains(&read_rate_mib) {
        return refuse(
            StatusCode::UNPROCESSABLE_ENTITY,
            "read_rate_mib must be 1 to 65536",
        );
    }
    let storage_cfg = storage_config(&*state.safeguards.read().await, read_rate_mib);
    // DRV-10: the integrity ledger lives next to the runtime's state file (switch `storage_integrity_watch`, off).
    let integrity_ledger = state
        .safeguards
        .read()
        .await
        .is_enabled("storage_integrity_watch")
        .then(|| {
            state
                .state_file
                .as_ref()
                .and_then(|p| p.parent())
                .map(|d| d.join(nexus_ollama::integrity_watch::LEDGER_FILE))
        });
    let path = match gguf_input(&req.model) {
        Ok(p) => p,
        Err(e) => return refuse(StatusCode::UNPROCESSABLE_ENTITY, e),
    };
    started(tasks::start_blocking("slice-run", move |ctx| {
        use nexus_ollama::big_model as bm;
        let set = bm::ShardSet::open(&path).map_err(|e| short(&e.to_string()))?;
        // DRV-10: re-check the model files before reading them (only while the switch is on).
        if let Some(ledger_path) = &integrity_ledger {
            check_integrity(&set.paths, ledger_path.as_deref(), &ctx)?;
        }
        let storage = if storage_cfg.any_on() {
            let kind = nexus_ollama::storage_guard::drive_kind(&path);
            Some(Arc::new(
                nexus_ollama::storage_guard::StorageGuard::new(storage_cfg, kind)
                    .map_err(|e| short(&e.to_string()))?
                    .watch_drive(&path),
            ))
        } else {
            None
        };
        let budget = match req.budget_mib {
            Some(m) => bm::BudgetMode::Fixed(m << 20),
            None => bm::BudgetMode::Auto {
                fraction,
                cap: None,
            },
        };
        let opts = bm::RunOptions {
            budget,
            workers,
            sweeps,
            min_free_bytes: req.min_free_mib.unwrap_or(4096).min(1 << 20) << 20,
            spot_elements: match req.spot_elements.unwrap_or(65_536) {
                0 => None,
                n => Some(n.min(1 << 30)),
            },
            max_slice_bytes: None,
            limit_slices: req.limit_slices,
            pressure_wait: std::time::Duration::from_secs(30),
            control: bm::RunControl {
                stop: Some(ctx.stop_flag()),
                done: Some(ctx.done_counter()),
            },
            storage,
        };
        ctx.set_total(None, "slices loaded");
        let rep = bm::run_slices(&set, &opts).map_err(|e| short(&e.to_string()))?;
        // DRV-11: remember the drive report for the Safeguards page's drive-health card.
        if let Some(sr) = rep.storage.clone() {
            crate::storage_reports::remember_read(sr);
        }
        // DIAG-6: numbers only, for the public diagnostics report when the person shares one.
        crate::storage_reports::remember_slice_run(
            crate::storage_reports::SliceRunFacts::from_report(&rep),
        );
        let ok = rep.budget_never_exceeded
            && rep.determinism_mismatched == 0
            && rep
                .sweeps
                .iter()
                .all(|s| s.full_coverage || req.limit_slices.is_some())
            && rep.sweeps.iter().all(|s| s.non_finite_slices == 0);
        let mut v = serde_json::to_value(&rep).map_err(|_| "report error".to_string())?;
        if let Some(o) = v.as_object_mut() {
            o.remove("slices");
            o.insert("checks_passed".into(), serde_json::json!(ok));
        }
        Ok(v)
    }))
}

/// Re-check age for DRV-10: a file hashed within the last 7 days is not read again.
const INTEGRITY_MAX_AGE_S: u64 = 7 * 24 * 3600;

/// DRV-10: hashes each model file whose last check is older than 7 days against the local ledger (in memory when
/// the runtime has no state file) and remembers the outcomes for the Safeguards page. A file changed on the drive
/// stops the run; a read that differed once is a warning only (the file itself matched on the second read).
///
/// Security: file names only leave this function (CWE-200); the ledger is local; hashing stops with the task.
fn check_integrity(
    paths: &[std::path::PathBuf],
    ledger_path: Option<&std::path::Path>,
    ctx: &tasks::TaskCtx,
) -> std::result::Result<(), String> {
    use nexus_ollama::integrity_watch::{Ledger, Outcome};
    let mut ledger = match ledger_path {
        Some(p) => Ledger::load(p)?,
        None => Ledger {
            schema: 1,
            entries: Vec::new(),
        },
    };
    ctx.set_total(Some(paths.len() as u64), "model files checked");
    let stop = ctx.stop_flag();
    let mut items = Vec::with_capacity(paths.len());
    let mut changed = Vec::new();
    for p in paths {
        let outcome = ledger.check_file(p, INTEGRITY_MAX_AGE_S, Some(stop.as_ref()))?;
        let file = p
            .file_name()
            .map(|n| n.to_string_lossy().chars().take(120).collect::<String>())
            .unwrap_or_default();
        if matches!(outcome, Outcome::Changed { .. }) {
            changed.push(file.clone());
        }
        items.push(crate::storage_reports::IntegrityItem { file, outcome });
        ctx.done_counter()
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }
    if let Some(p) = ledger_path {
        ledger.save(p)?;
    }
    // The slice run that follows counts its own progress from zero.
    ctx.done_counter()
        .store(0, std::sync::atomic::Ordering::Relaxed);
    crate::storage_reports::remember_integrity(items);
    if changed.is_empty() {
        Ok(())
    } else {
        Err(format!(
            "{} changed on the drive without being written (SHA-256 differs from the first check). Copy the model again \
             from its source, and check the drive (Windows: chkdsk; the drive maker's tool) before the next long run.",
            changed.join(", ")
        ))
    }
}

/// `POST /v1/nexus/tasks/slice-fuse` body.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct SliceFuseRequest {
    /// Model A (first shard or single `.gguf`); its metadata and shard layout are kept.
    a: String,
    /// Model B; must match A tensor for tensor.
    b: String,
    /// New folder name inside the models folder.
    output_name: String,
    /// `linear` (default) or `slerp`.
    #[serde(default)]
    method: Option<String>,
    /// Weight toward B (0..=1, default 0.5).
    #[serde(default)]
    t: Option<f32>,
    /// `q8_0` (default), `q4_0` or `f16`.
    #[serde(default)]
    out_type: Option<String>,
    /// Worker threads (1..=16, default 4).
    #[serde(default)]
    workers: Option<usize>,
    #[serde(default)]
    confirmed: bool,
}

/// `POST /v1/nexus/tasks/slice-fuse`: writes a new model folder; needs `confirmed`.
pub(super) async fn handle_task_slice_fuse(
    State(state): State<Arc<RuntimeAppState>>,
    Json(req): Json<SliceFuseRequest>,
) -> Response {
    use nexus_ollama::big_model as bm;
    if !req.confirmed {
        return refuse(
            StatusCode::PRECONDITION_REQUIRED,
            "confirm the fuse first (confirmed: true)",
        );
    }
    let t = req.t.unwrap_or(0.5);
    if !(0.0..=1.0).contains(&t) {
        return refuse(StatusCode::UNPROCESSABLE_ENTITY, "t must be 0 to 1");
    }
    let method = match req.method.as_deref().unwrap_or("linear") {
        "linear" => bm::FuseMethod::Linear { t },
        "slerp" => bm::FuseMethod::Slerp { t },
        _ => {
            return refuse(
                StatusCode::UNPROCESSABLE_ENTITY,
                "method must be linear or slerp",
            )
        }
    };
    let out_type = match req.out_type.as_deref().unwrap_or("q8_0") {
        "q8_0" => nexus_ollama::quant::GgmlType::Q8_0,
        "q4_0" => nexus_ollama::quant::GgmlType::Q4_0,
        "f16" => nexus_ollama::quant::GgmlType::F16,
        _ => {
            return refuse(
                StatusCode::UNPROCESSABLE_ENTITY,
                "out_type must be q8_0, q4_0 or f16",
            )
        }
    };
    let workers = req.workers.unwrap_or(4);
    if !(1..=16).contains(&workers) {
        return refuse(StatusCode::UNPROCESSABLE_ENTITY, "workers must be 1 to 16");
    }
    if !valid_output_name(&req.output_name) {
        return refuse(
            StatusCode::UNPROCESSABLE_ENTITY,
            "the output name may use letters, digits, '.', '_' and '-'",
        );
    }
    let (a, b) = match (gguf_input(&req.a), gguf_input(&req.b)) {
        (Ok(a), Ok(b)) => (a, b),
        (Err(e), _) | (_, Err(e)) => return refuse(StatusCode::UNPROCESSABLE_ENTITY, e),
    };
    // SECURITY: a new folder inside the models folder only; the library refuses an existing one (CWE-73).
    let out_dir = state.models_dir.join(&req.output_name);
    if std::fs::symlink_metadata(&out_dir).is_ok() {
        return refuse(
            StatusCode::CONFLICT,
            "that output name already exists in the models folder",
        );
    }
    // DRV-7: the write safeguards come only from the runtime's audited registry, never from the request.
    let write_cfg = state.safeguards.read().await.drive_write_config();
    let growth_limits = state.growth_limits.read().await.clone();
    let models_dir = state.models_dir.clone();
    crate::security_events::record(
        crate::security_events::EventKind::ExposureChange,
        "desktop-tasks",
        "slice-fuse-started",
        "a slice fuse was confirmed",
    );
    started(tasks::start_blocking("slice-fuse", move |ctx| {
        let sa = bm::ShardSet::open(&a).map_err(|e| short(&e.to_string()))?;
        let sb = bm::ShardSet::open(&b).map_err(|e| short(&e.to_string()))?;
        // SECURITY: the person's growth limits (parameter cap, storage cap, free-disk floor) are checked before
        // the output folder is created (CWE-770, NIST SC-5).
        let size = bm::planned_fuse_size(&sa, out_type).map_err(|e| short(&e.to_string()))?;
        crate::native_work::check_merge_limits(size, &growth_limits, &models_dir)?;
        ctx.set_total(Some(sa.order.len() as u64), "tensors fused");
        // The guard always runs so the report has write speeds; it only acts on the switches that are on.
        let write_guard = Some(Arc::new(
            nexus_ollama::write_guard::WriteGuard::new(write_cfg)
                .map_err(|e| short(&e.to_string()))?,
        ));
        let rep = bm::fuse_shard_sets(
            &sa,
            &sb,
            &out_dir,
            &bm::FuseOptions {
                method,
                out_type,
                workers,
                chunk_elements: 4 << 20,
                limit_tensors: None,
                resume: false,
                control: bm::RunControl {
                    stop: Some(ctx.stop_flag()),
                    done: Some(ctx.done_counter()),
                },
                write_guard,
            },
        )
        .map_err(|e| short(&e.to_string()))?;
        // DRV-11: remember the write report for the Safeguards page's drive-health card.
        if let Some(wr) = rep.storage_write.clone() {
            crate::storage_reports::remember_write(wr);
        }
        let mut v = serde_json::to_value(&rep).map_err(|_| "report error".to_string())?;
        if let Some(o) = v.as_object_mut() {
            o.remove("per_tensor");
            o.insert(
                "output_folder".into(),
                serde_json::json!(out_dir.display().to_string()),
            );
        }
        Ok(v)
    }))
}

// ---------------------------------------------------------------------------------------------------------------
// GPU: adapter check, offloadable tensors, single-tensor benchmark
// ---------------------------------------------------------------------------------------------------------------

/// `GET /v1/nexus/gpu/adapters`: lists the GPU adapters without creating a device or running anything on any GPU
/// (GPU safety GS-1; the page uses it before the person decides to test).
pub(super) async fn handle_gpu_adapters() -> Response {
    match tokio::task::spawn_blocking(|| crate::gpu_diagnostic::run_gpu_diagnostic(false)).await {
        Ok(Ok(r)) => (
            StatusCode::OK,
            Json(serde_json::to_value(&r).unwrap_or_default()),
        )
            .into_response(),
        Ok(Err(e)) => refuse(StatusCode::SERVICE_UNAVAILABLE, short(&e)),
        Err(_) => refuse(
            StatusCode::INTERNAL_SERVER_ERROR,
            "the adapter list stopped unexpectedly",
        ),
    }
}

/// `GET /v1/nexus/gpu/inventory`: MDC-6 — every compiled-in backend, every
/// adapter it sees (no device created), and the CPU baseline row. No consent
/// gate: listing only, no kernel runs.
///
/// SECURITY (MDC-SR-1, NIST AC-3): this route is read-only; the wgpu
/// enumeration and any CUDA/HIP name lookups never create a device or
/// submit work. The optional `?backend=` query parameter is allow-listed —
/// a value that does not match a compiled-in backend name is ignored, not
/// a 404, so the desktop's Hardware page degrades gracefully when a backend
/// is not in this build.
/// `GET /v1/nexus/gpu/placement`: advisory N-device placement routing report for
/// loaded engines (planning-only).
///
/// Surfaces the `PlacementRoutingReport` already carried by each mounted engine's
/// `TierPlan`. No device is created, no GPU work runs, and legacy
/// `tier_plan.assignments` remain authoritative (MDC-9 / MDC-SR-4, NIST AC-3).
pub(super) async fn handle_gpu_placement(
    State(state): State<Arc<RuntimeAppState>>,
) -> std::result::Result<Json<serde_json::Value>, ApiError> {
    // SECURITY (MDC-SR-1, AC-3): read-only. Uses plans already computed at load
    // time (no device creation) and the read-only device inventory.
    let inventory = serde_json::to_value(
        crate::device_inventory::inventory_body(None).unwrap_or(serde_json::Value::Null),
    )
    .unwrap_or(serde_json::Value::Null);
    // SECURITY: the engines map is private and guarded; clone the Arc handles
    // (cheap) and hold the read guard only while serializing the cheap plan.
    let engines = state.engines.read().await;
    let mut models = Vec::new();
    for (name, arc) in engines.iter() {
        let tier = arc.tier_plan();
        let routing = crate::placement::PlacementRoutingReport::from_plan(tier.placement.as_ref());
        let routing_val = serde_json::to_value(&routing).unwrap_or(serde_json::Value::Null);
        // MDC-9 scaffolding: advisory per-layer routing decision under the default
        // closed gate (no owner consent, no parity proof, per-device safety not
        // approved). This never creates a device and never consumes execution.
        let exec_plan = crate::placement_executor::ExecutionRoutingPlan::from_plan(
            tier.placement.as_ref(),
            crate::placement_executor::ExecutionGate::default(),
        );
        let exec_val = serde_json::to_value(&exec_plan).unwrap_or(serde_json::Value::Null);
        // SECURITY: only advisory routing fields are serialized; no paths/secrets.
        models.push(serde_json::json!({
            "model": name,
            "placement_routing": routing_val,
            "placement_execution": exec_val,
            "tier_plan_is_advisory": true,
        }));
    }
    models.sort_by(|a, b| a["model"].as_str().cmp(&b["model"].as_str()));
    Ok(Json(serde_json::json!({
        "execution_consumed": false,
        "note": "advisory: planning-only; legacy tier assignments and single-tensor gpu_q8 remain authoritative until a parity-gated, owner-consented multi-device executor consumes this plan",
        "inventory": inventory,
        "models": models,
    })))
}

pub(super) async fn handle_gpu_inventory(
    axum::extract::Query(params): axum::extract::Query<std::collections::BTreeMap<String, String>>,
) -> Response {
    // Clone the filter value before the closure so `spawn_blocking`'s
    // `'static` bound is satisfied; the map is dropped right after this
    // line, and the closure owns its own copy.
    let backend: Option<String> = params.get("backend").cloned();
    let job = move || match crate::device_inventory::inventory_body(backend.as_deref()) {
        Ok(v) => Ok(v),
        Err(e) => Err(e.to_string()),
    };
    match tokio::task::spawn_blocking(job).await {
        Ok(Ok(v)) => (StatusCode::OK, Json(v)).into_response(),
        Ok(Err(e)) => refuse(StatusCode::SERVICE_UNAVAILABLE, short(&e)),
        Err(_) => refuse(
            StatusCode::INTERNAL_SERVER_ERROR,
            "the device inventory stopped unexpectedly",
        ),
    }
}

/// `POST /v1/nexus/tasks/gpu-check` body.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct GpuCheckRequest {
    /// Must be true: the test kernels run on every hardware GPU, one of which may draw the screen.
    #[serde(default)]
    confirmed: bool,
}

/// `POST /v1/nexus/tasks/gpu-check`: runs the strict tiny parity kernels on each hardware adapter; needs `confirmed`.
pub(super) async fn handle_task_gpu_check(Json(req): Json<GpuCheckRequest>) -> Response {
    // SECURITY (GPU safety): GPU work only after the person agreed in the native confirmation (NIST AC-3).
    if !req.confirmed {
        return refuse(
            StatusCode::PRECONDITION_REQUIRED,
            "confirm the GPU test first (confirmed: true)",
        );
    }
    started(tasks::start_blocking("gpu-check", |_ctx| {
        let r = crate::gpu_diagnostic::run_gpu_diagnostic(true)?;
        serde_json::to_value(&r).map_err(|_| "report error".to_string())
    }))
}

/// A `.nexus` model: a name in the models folder or an absolute path to a regular `.nexus` file.
fn nexus_model(models_dir: &Path, raw: &str) -> std::result::Result<PathBuf, String> {
    let t = raw.trim();
    if Path::new(t).is_absolute() {
        return crate::native_io::validate_input_file(t, "nexus", MAX_NEXUS_BYTES);
    }
    let p = resolve_model_path(models_dir, t)
        .map_err(|_| "that model is not in the models folder".to_string())?;
    let p = if p.extension().is_none() {
        p.with_extension("nexus")
    } else {
        p
    };
    if p.extension().and_then(|e| e.to_str()) != Some("nexus") || !p.is_file() {
        return Err("GPU offload needs a .nexus model".into());
    }
    Ok(p)
}

/// `POST /v1/nexus/gpu/tensors` body.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct GpuTensorsRequest {
    model: String,
}

/// `POST /v1/nexus/gpu/tensors`: the two-dimensional Q8_0 matrices of a `.nexus` model, largest first.
pub(super) async fn handle_gpu_tensors(
    State(state): State<Arc<RuntimeAppState>>,
    Json(req): Json<GpuTensorsRequest>,
) -> Response {
    let models_dir = state.models_dir.clone();
    let res = tokio::task::spawn_blocking(move || -> std::result::Result<serde_json::Value, String> {
        let path = nexus_model(&models_dir, &req.model)?;
        let file = nexus_ollama::NexusFile::open(&path).map_err(|_| "the model is not a readable .nexus file".to_string())?;
        let mut list: Vec<(String, Vec<usize>, u64)> = file
            .manifest()
            .tensors
            .iter()
            .filter(|e| e.dtype == nexus_ollama::NexusTensorDtype::Q8_0 && e.shape.len() == 2)
            .map(|e| (e.name.clone(), e.shape.clone(), e.byte_len))
            .collect();
        list.sort_by_key(|x| std::cmp::Reverse(x.2));
        list.truncate(200);
        Ok(serde_json::json!({
            "ok": true,
            "tensors": list.iter().map(|(n, s, b)| serde_json::json!({"name": n, "shape": s, "bytes": b})).collect::<Vec<_>>(),
        }))
    })
    .await;
    match res {
        Ok(Ok(v)) => Json(v).into_response(),
        Ok(Err(e)) => refuse(StatusCode::UNPROCESSABLE_ENTITY, e),
        Err(_) => refuse(
            StatusCode::INTERNAL_SERVER_ERROR,
            "the model could not be read",
        ),
    }
}

/// `POST /v1/nexus/tasks/gpu-bench` body.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct GpuBenchRequest {
    model: String,
    /// Canonical name of a two-dimensional Q8_0 tensor (see `/v1/nexus/gpu/tensors`).
    tensor: String,
    /// Adapter index from the GPU check (0..=63).
    adapter: usize,
    /// GPU buffer budget for that tensor in MiB (1..=65536).
    buffer_mb: u64,
    /// Tokens to generate (1..=128, default 32).
    #[serde(default)]
    tokens: Option<usize>,
    /// Prompt (1..=2000 characters, default "NEXUS engine benchmark").
    #[serde(default)]
    prompt: Option<String>,
    /// Must be true: the benchmark runs work on the chosen GPU, which may draw the screen (GPU safety).
    #[serde(default)]
    confirmed: bool,
}

/// One greedy run of the benchmark prompt; returns (token ids, tokens/s, ms, gpu matvecs, device).
///
/// SECURITY: `gate` checks the answer, because its token numbers can be turned back into text (CWE-693).
fn bench_once(
    engine: &crate::engine::NexusEngine,
    prompt: &str,
    tokens: usize,
    gate: &crate::media_stream_gate::StreamGate,
    ctx: &tasks::TaskCtx,
) -> std::result::Result<serde_json::Value, String> {
    let params = crate::sampler::GenParams {
        max_tokens: tokens,
        temperature: 0.0,
        top_k: 40,
        top_p: 0.9,
        repetition_penalty: 1.0,
        seed: 42,
        stop_sequences: Vec::new(),
    };
    // The callback stops generation when the person cancels.
    let res = engine
        .generate(prompt, &params, |_, _| !ctx.cancelled())
        .map_err(|e| short(&e.to_string()))?;
    if ctx.cancelled() {
        return Err("cancelled".into());
    }
    gate.check_full(&res.text)?;
    Ok(serde_json::json!({
        "token_ids": res.token_ids,
        "generated_tokens": res.generated_tokens,
        "ttft_ms": res.ttft_ms,
        "total_ms": res.total_ms,
        "tokens_per_sec": res.tokens_per_sec,
        "gpu_q8_matvecs": res.gpu_q8_matvecs,
        "cpu_matvecs": res.cpu_matvecs,
        "gpu_q8_device": res.gpu_q8_device,
    }))
}

/// `POST /v1/nexus/tasks/gpu-bench`: CPU run, then the same prompt with one tensor on the GPU; same tokens expected.
pub(super) async fn handle_task_gpu_bench(
    State(state): State<Arc<RuntimeAppState>>,
    Json(req): Json<GpuBenchRequest>,
) -> Response {
    // SECURITY (GPU safety): GPU work only after the person agreed in the native confirmation (NIST AC-3).
    if !req.confirmed {
        return refuse(
            StatusCode::PRECONDITION_REQUIRED,
            "confirm the GPU benchmark first (confirmed: true)",
        );
    }
    let tokens = req.tokens.unwrap_or(32);
    let prompt = req
        .prompt
        .clone()
        .unwrap_or_else(|| "NEXUS engine benchmark".into());
    if !(1..=128).contains(&tokens)
        || prompt.is_empty()
        || prompt.chars().count() > 2000
        || req.adapter > 63
        || !(1..=65_536).contains(&req.buffer_mb)
        || req.tensor.is_empty()
        || req.tensor.len() > 256
        || req.tensor.chars().any(|c| c.is_control())
    {
        return refuse(
            StatusCode::UNPROCESSABLE_ENTITY,
            "tokens 1-128, prompt 1-2000 characters, adapter 0-63, buffer_mb 1-65536, a tensor name",
        );
    }
    let path = match nexus_model(&state.models_dir, &req.model) {
        Ok(p) => p,
        Err(e) => return refuse(StatusCode::UNPROCESSABLE_ENTITY, e),
    };
    // SECURITY: the same check as a chat prompt, before anything is loaded (CWE-693).
    if let Err(e) =
        super::gate_chat_text(&state, &prompt, crate::media_content_gate::Stage::Prompt).await
    {
        return e.into_response();
    }
    let gate = crate::media_stream_gate::StreamGate::new(&state, "gpu-bench").await;
    started(tasks::start_blocking("gpu-bench", move |ctx| {
        use crate::engine::NexusEngine;
        ctx.set_total(Some(2), "runs finished (CPU, then GPU)");
        let cpu_engine = NexusEngine::load(&path, None).map_err(|e| short(&e.to_string()))?;
        let cpu = bench_once(&cpu_engine, &prompt, tokens, &gate, &ctx)?;
        drop(cpu_engine);
        ctx.done_counter()
            .store(1, std::sync::atomic::Ordering::Relaxed);
        let gpu_engine = NexusEngine::load(&path, None)
            .and_then(|e| {
                e.with_gpu_q8(crate::gpu_inference::GpuQ8Options {
                    tensor: req.tensor.clone(),
                    adapter_index: req.adapter,
                    buffer_budget_bytes: req.buffer_mb << 20,
                })
            })
            .map_err(|e| short(&e.to_string()))?;
        let gpu = bench_once(&gpu_engine, &prompt, tokens, &gate, &ctx)?;
        ctx.done_counter()
            .store(2, std::sync::atomic::Ordering::Relaxed);
        let same = cpu["token_ids"] == gpu["token_ids"];
        Ok(serde_json::json!({
            "tensor": req.tensor,
            "adapter": req.adapter,
            "cpu": cpu,
            "gpu": gpu,
            "same_tokens": same,
            "note": "experimental: one Q8_0 matrix runs on the GPU, everything else on the CPU",
        }))
    }))
}

// ---------------------------------------------------------------------------------------------------------------
// `.nxu` updates: sign, pack, unpack
// ---------------------------------------------------------------------------------------------------------------

/// `POST /v1/nexus/tasks/nxu-sign` body.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct NxuSignRequest {
    /// Absolute path of the adapter `.safetensors` (`<target>.lora_A.weight` / `.lora_B.weight`, PEFT names ok).
    adapter: String,
    /// Absolute path of the base model `.safetensors` the adapter was trained on.
    base: String,
    /// Base family id ([a-z0-9._-], 1-32 chars).
    arch: String,
    /// LoRA alpha (above 0, at most 1000).
    alpha: f64,
    #[serde(default)]
    rows: u64,
    #[serde(default)]
    steps: u64,
    /// Validity in days (1..=30, default 30).
    #[serde(default)]
    lifetime_days: Option<i64>,
    /// New file name (without `.nxu`) in `<models>/updates`.
    output_name: String,
    #[serde(default)]
    confirmed: bool,
}

/// `POST /v1/nexus/tasks/nxu-sign`: signs with the runtime's own key; the signer verifies its own output first.
pub(super) async fn handle_task_nxu_sign(
    State(state): State<Arc<RuntimeAppState>>,
    Json(req): Json<NxuSignRequest>,
) -> Response {
    use crate::nxu;
    if !req.confirmed {
        return refuse(
            StatusCode::PRECONDITION_REQUIRED,
            "confirm the signing first (confirmed: true)",
        );
    }
    let days = req.lifetime_days.unwrap_or(30);
    let arch_ok = (1..=32).contains(&req.arch.len())
        && req.arch.bytes().all(|c| {
            c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, b'.' | b'_' | b'-')
        });
    if !arch_ok
        || !(req.alpha.is_finite() && req.alpha > 0.0 && req.alpha <= 1000.0)
        || !(1..=30).contains(&days)
        || req.rows > 1 << 40
        || req.steps > 1 << 40
        || !valid_output_name(&req.output_name)
    {
        return refuse(
            StatusCode::UNPROCESSABLE_ENTITY,
            "arch [a-z0-9._-] 1-32, alpha above 0 up to 1000, lifetime 1-30 days, a plain output name",
        );
    }
    let adapter = match crate::native_io::validate_input_file(&req.adapter, "safetensors", 4 << 30)
    {
        Ok(p) => p,
        Err(e) => return refuse(StatusCode::UNPROCESSABLE_ENTITY, format!("adapter: {e}")),
    };
    let base =
        match crate::native_io::validate_input_file(&req.base, "safetensors", MAX_NEXUS_BYTES) {
            Ok(p) => p,
            Err(e) => return refuse(StatusCode::UNPROCESSABLE_ENTITY, format!("base: {e}")),
        };
    let dir = match updates_dir(&state.models_dir) {
        Ok(d) => d,
        Err(e) => return refuse(StatusCode::INTERNAL_SERVER_ERROR, e),
    };
    let out = dir.join(format!("{}.nxu", req.output_name));
    let write_cfg = state.safeguards.read().await.drive_write_config();
    started(tasks::start_blocking("nxu-sign", move |ctx| {
        // DRV-15: the drive write safeguards from the Safeguards page apply to this .nxu write.
        // SECURITY: a refused guard setting stops the task (fail closed, CWE-636).
        let _write_scope = nexus_ollama::write_guard::enter_scope(Arc::new(
            nexus_ollama::write_guard::WriteGuard::new(write_cfg).map_err(|e| e.to_string())?,
        ));
        use nxu::BaseView;
        ctx.set_total(None, "hashing the base and signing");
        let st = nxu::SafetensorsBase::open(&base, None, Some(req.arch.clone()))
            .map_err(|e| e.to_string())?;
        let tensors = nxu::read_adapter(&adapter)?;
        // SECURITY: the runtime's own per-user keys (owner-only files), never a path from the request (NIST SC-12).
        // Ed25519 and ML-DSA-65 together, as `update sign` does by default (format v2, FIPS 204).
        let key = nxu::default_key_path().ok_or("no signing key location on this machine")?;
        let signing = nxu::load_update_key(&key)
            .map_err(|_| "the signing key could not be loaded or created".to_string())?;
        let sreq = nxu::SignRequest {
            base: nxu::BaseRef {
                sha256: st.sha256().to_string(),
                arch: req.arch.clone(),
                params: st.params().unwrap_or(0),
            },
            alpha_milli: (req.alpha * 1000.0).round() as u64,
            parent: None,
            stats: nxu::Stats {
                rows: req.rows,
                steps: req.steps,
                dp_epsilon_milli: None,
                clip_norm_milli: 0,
            },
            issued_at: nxu::unix_now(),
            lifetime_s: days * 86_400,
        };
        let bytes = nxu::build_update(&signing, &tensors, &sreq)?;
        // The signer checks its own output against the base before writing (fail closed).
        let verified = nxu::verify(&bytes, &st, &nxu::VerifyPolicy::at(nxu::unix_now()))
            .map_err(|e| e.to_string())?;
        if ctx.cancelled() {
            return Err("cancelled".into());
        }
        nxu::write_update_file(&out, &bytes)?;
        crate::security_events::record(
            crate::security_events::EventKind::ExposureChange,
            "desktop-tasks",
            "nxu-signed",
            "a .nxu update was signed with this machine's key",
        );
        Ok(
            serde_json::json!({ "written": out.display().to_string(), "bytes": bytes.len(), "update": verified }),
        )
    }))
}

/// `POST /v1/nexus/updates/pack` body.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct NxuPackRequest {
    /// Absolute path of the signed `.nxu`.
    file: String,
    /// Previous `.nxu` (same signer, earlier round) for a round delta.
    #[serde(default)]
    against: Option<String>,
    /// Shuffle stride: 2 (BF16/F16, default), 4 (F32) or 1 (none).
    #[serde(default)]
    stride: Option<u8>,
    /// New file name (without `.nxz`) in `<models>/updates`.
    output_name: String,
}

/// Largest `.nxu`/`.nxz` handled (the command line's default cap).
const MAX_UPDATE_BYTES: u64 = 256 << 20;

/// `POST /v1/nexus/updates/pack`: `.nxu` -> `.nxz` (signature checked before packing).
pub(super) async fn handle_updates_pack(
    State(state): State<Arc<RuntimeAppState>>,
    Json(req): Json<NxuPackRequest>,
) -> Response {
    use crate::{nxu, nxu_wire as wire};
    let stride = req.stride.unwrap_or(2);
    if !matches!(stride, 1 | 2 | 4) || !valid_output_name(&req.output_name) {
        return refuse(
            StatusCode::UNPROCESSABLE_ENTITY,
            "stride 1, 2 or 4 and a plain output name",
        );
    }
    let models_dir = state.models_dir.clone();
    let write_cfg = state.safeguards.read().await.drive_write_config();
    let res =
        tokio::task::spawn_blocking(move || -> std::result::Result<serde_json::Value, String> {
            // DRV-15: the drive write safeguards from the Safeguards page apply to this .nxu write.
            // SECURITY: a refused guard setting stops the task (fail closed, CWE-636).
            let _write_scope = nexus_ollama::write_guard::enter_scope(Arc::new(
                nexus_ollama::write_guard::WriteGuard::new(write_cfg).map_err(|e| e.to_string())?,
            ));
            let file = crate::native_io::validate_input_file(&req.file, "nxu", MAX_UPDATE_BYTES)?;
            let against = req
                .against
                .as_deref()
                .map(|a| crate::native_io::validate_input_file(a, "nxu", MAX_UPDATE_BYTES))
                .transpose()?;
            let out = updates_dir(&models_dir)?.join(format!("{}.nxz", req.output_name));
            let policy = nxu::VerifyPolicy {
                max_update_bytes: MAX_UPDATE_BYTES,
                ..nxu::VerifyPolicy::at(nxu::unix_now())
            };
            let bytes =
                nxu::read_update_file(&file, MAX_UPDATE_BYTES).map_err(|e| e.to_string())?;
            // SECURITY: only a well-formed, correctly signed update is packed (NIST SI-7).
            let parsed = nxu::parse_and_authenticate(&bytes, &policy).map_err(|e| e.to_string())?;
            let prev = against
                .map(|p| nxu::read_update_file(&p, MAX_UPDATE_BYTES).map_err(|e| e.to_string()))
                .transpose()?;
            let codec = if prev.is_some() {
                wire::Codec::DeltaShuffle { stride }
            } else {
                wire::Codec::Shuffle { stride }
            };
            let packed = wire::pack(&bytes, codec, prev.as_deref())?;
            nxu::write_update_file(&out, &packed)?;
            Ok(serde_json::json!({
                "ok": true,
                "written": out.display().to_string(),
                "update_id": parsed.update_id,
                "codec": if prev.is_some() { "delta_shuffle_deflate" } else { "shuffle_deflate" },
                "nxu_bytes": bytes.len(),
                "nxz_bytes": packed.len(),
                "ratio": bytes.len() as f64 / packed.len().max(1) as f64,
            }))
        })
        .await;
    match res {
        Ok(Ok(v)) => Json(v).into_response(),
        Ok(Err(e)) => refuse(StatusCode::UNPROCESSABLE_ENTITY, short(&e)),
        Err(_) => refuse(
            StatusCode::INTERNAL_SERVER_ERROR,
            "the update could not be packed",
        ),
    }
}

/// `POST /v1/nexus/updates/unpack` body.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct NxuUnpackRequest {
    /// Absolute path of the received `.nxz` (untrusted).
    file: String,
    /// The previous `.nxu` a round delta refers to.
    #[serde(default)]
    against: Option<String>,
    /// New file name (without `.nxu`) in `<models>/updates`.
    output_name: String,
}

/// `POST /v1/nexus/updates/unpack`: `.nxz` -> `.nxu`; size cap before decoding, SHA-256 and signature after.
pub(super) async fn handle_updates_unpack(
    State(state): State<Arc<RuntimeAppState>>,
    Json(req): Json<NxuUnpackRequest>,
) -> Response {
    use crate::{nxu, nxu_wire as wire};
    if !valid_output_name(&req.output_name) {
        return refuse(StatusCode::UNPROCESSABLE_ENTITY, "a plain output name");
    }
    let models_dir = state.models_dir.clone();
    let write_cfg = state.safeguards.read().await.drive_write_config();
    let res = tokio::task::spawn_blocking(move || -> std::result::Result<serde_json::Value, String> {
        // DRV-15: the drive write safeguards from the Safeguards page apply to this .nxu write.
        // SECURITY: a refused guard setting stops the task (fail closed, CWE-636).
        let _write_scope = nexus_ollama::write_guard::enter_scope(Arc::new(
            nexus_ollama::write_guard::WriteGuard::new(write_cfg).map_err(|e| e.to_string())?,
        ));
        let file = crate::native_io::validate_input_file(&req.file, "nxz", MAX_UPDATE_BYTES)?;
        let prev = req
            .against
            .as_deref()
            .map(|a| crate::native_io::validate_input_file(a, "nxu", MAX_UPDATE_BYTES))
            .transpose()?
            .map(|p| nxu::read_update_file(&p, MAX_UPDATE_BYTES).map_err(|e| e.to_string()))
            .transpose()?;
        let out = updates_dir(&models_dir)?.join(format!("{}.nxu", req.output_name));
        let policy = nxu::VerifyPolicy { max_update_bytes: MAX_UPDATE_BYTES, ..nxu::VerifyPolicy::at(nxu::unix_now()) };
        let z = nxu::read_update_file(&file, MAX_UPDATE_BYTES).map_err(|_| wire::WireRefusal::Malformed.to_string())?;
        // SECURITY: declared size capped before decoding (CWE-409), SHA-256 must match (CWE-345), then the
        // decoded bytes are still untrusted until structure and signature pass (NIST SI-7).
        let bytes = wire::unpack(&z, MAX_UPDATE_BYTES, |_| prev.clone()).map_err(|r| r.to_string())?;
        let parsed = nxu::parse_and_authenticate(&bytes, &policy).map_err(|e| e.to_string())?;
        nxu::write_update_file(&out, &bytes)?;
        Ok(serde_json::json!({
            "ok": true,
            "written": out.display().to_string(),
            "update_id": parsed.update_id,
            "nxu_bytes": bytes.len(),
            "checked": "size cap, exact decoded length, SHA-256, structure, signature (not yet checked against a base: use Verify)",
        }))
    })
    .await;
    match res {
        Ok(Ok(v)) => Json(v).into_response(),
        Ok(Err(e)) => refuse(StatusCode::UNPROCESSABLE_ENTITY, short(&e)),
        Err(_) => refuse(
            StatusCode::INTERNAL_SERVER_ERROR,
            "the update could not be unpacked",
        ),
    }
}

// ---------------------------------------------------------------------------------------------------------------
// Music and speech streams (OGEC-3 / OGEC-6) as tasks
// ---------------------------------------------------------------------------------------------------------------

/// Reads NDJSON lines from a generation stream into task chunks; the `done` line becomes the result.
/// Dropping the receiver (on cancel) stops the generator, as closing the HTTP stream does.
async fn collect_stream(
    ctx: tasks::TaskCtx,
    mut rx: tokio::sync::mpsc::Receiver<std::result::Result<String, std::convert::Infallible>>,
) -> std::result::Result<serde_json::Value, String> {
    loop {
        let next = tokio::select! {
            l = rx.recv() => l,
            _ = tokio::time::sleep(std::time::Duration::from_millis(250)) => {
                if ctx.cancelled() {
                    return Err("cancelled".into());
                }
                continue;
            }
        };
        let Some(Ok(line)) = next else {
            return Err("the stream ended without a result".into());
        };
        let v: serde_json::Value =
            serde_json::from_str(line.trim()).map_err(|_| "bad stream line".to_string())?;
        match v["type"].as_str() {
            Some("done") => {
                ctx.push_chunk(v.clone(), line.len())?;
                return Ok(v);
            }
            Some("error") => {
                return Err(v["error"]
                    .as_str()
                    .unwrap_or("generation failed")
                    .to_string())
            }
            _ => ctx.push_chunk(v, line.len())?,
        }
        if ctx.cancelled() {
            return Err("cancelled".into());
        }
    }
}

/// `POST /v1/nexus/tasks/music` body (the public music route's fields).
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct MusicTaskRequest {
    prompt: String,
    #[serde(default)]
    duration_secs: Option<f64>,
    #[serde(default)]
    seed: Option<u64>,
    #[serde(default)]
    temperature: Option<f64>,
    #[serde(default)]
    top_k: Option<u32>,
    #[serde(default)]
    consent_id: Option<String>,
}

/// `POST /v1/nexus/tasks/music`: MusicGen streamed (OGEC-4) with every check of `/v1/nexus/audio/generate/stream`.
pub(super) async fn handle_task_music(
    State(state): State<Arc<RuntimeAppState>>,
    Json(req): Json<MusicTaskRequest>,
) -> Response {
    let media = MediaGenerationRequest {
        task: Some("text-to-audio".into()),
        prompt: Some(req.prompt.clone()),
        negative_prompt: None,
        width: None,
        height: None,
        frames: None,
        fps: None,
        motion_bucket_id: None,
        noise_aug_strength: None,
        steps: None,
        cfg_scale: None,
        seed: req.seed,
        duration_secs: req.duration_secs,
        temperature: req.temperature,
        top_k: req.top_k,
        model: None,
        init_image_handle: None,
        consent_id: req.consent_id.clone(),
        strength: None,
        // Mid-music injection (MPI) needs a live HTTP stream; desktop tasks collect the stream, so it stays off.
        nexus_inject: false,
    };
    // SECURITY: the same request validation as the public route (ranges, task, prompt length).
    if let Err(ApiError(e)) = media_generation_refusal_response(media) {
        return refuse(StatusCode::UNPROCESSABLE_ENTITY, short(&e.to_string()));
    }
    if !crate::audio_produce::backend_installed(&state) {
        return refuse(
            StatusCode::SERVICE_UNAVAILABLE,
            "backend-unavailable: install musicgen-small with scripts/real/fetch_models.py",
        );
    }
    let areq = crate::audio_produce::AudioRequest {
        prompt: req.prompt,
        seconds: req.duration_secs.unwrap_or(10.0),
        seed: req.seed,
        temperature: req.temperature.unwrap_or(1.0) as f32,
        top_k: req.top_k.unwrap_or(250) as usize,
        consent_id: req.consent_id,
        nexus_inject: false,
    };
    // Limits, consent and the prompt gate run here, before any task exists (same as the public route).
    match crate::audio_produce::produce_audio_stream(&state, areq).await {
        Some(Ok(rx)) => started(tasks::start_async("music", move |ctx| {
            collect_stream(ctx, rx)
        })),
        Some(Err((code, reason))) => refuse(code, reason),
        None => refuse(
            StatusCode::SERVICE_UNAVAILABLE,
            "backend-unavailable: install musicgen-small with scripts/real/fetch_models.py",
        ),
    }
}

/// `POST /v1/nexus/tasks/speech`: native text to speech streamed (OGEC-6), same checks as the public route.
pub(super) async fn handle_task_speech(
    State(state): State<Arc<RuntimeAppState>>,
    Json(req): Json<crate::ogec_speech::SpeechRequest>,
) -> Response {
    match crate::ogec_speech::speech_stream(&state, req).await {
        Some(Ok(rx)) => started(tasks::start_async("speech", move |ctx| {
            collect_stream(ctx, rx)
        })),
        Some(Err((code, reason))) => refuse(code, reason),
        None => refuse(
            StatusCode::SERVICE_UNAVAILABLE,
            "backend-unavailable: install parler-tts-tiny with scripts/real/fetch_models.py",
        ),
    }
}

/// One adapter of an image task: its name in `<models>/image-adapters/` and how strongly it works.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ImageTaskAdapter {
    name: String,
    #[serde(default)]
    weight: Option<f64>,
}

/// `POST /v1/nexus/tasks/image` body (OGEC-14, UIX-14): the pictures of Studio's Image card.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ImageTaskRequest {
    prompt: String,
    /// `create` (the default), `change` (start from a picture) or `instruct` (say what to change).
    #[serde(default)]
    task: Option<String>,
    #[serde(default)]
    width: Option<u32>,
    #[serde(default)]
    height: Option<u32>,
    #[serde(default)]
    steps: Option<u32>,
    #[serde(default)]
    seed: Option<u64>,
    /// `"preview"` (TAESD tiny decoder) or `"full"` (the engine's decoder, the default).
    #[serde(default)]
    decode: Option<String>,
    /// The picture to start from: one of this runtime's own outputs (`out_...`). A picture from outside needs a consent
    /// record and stays with `POST /v1/nexus/image/generate`.
    #[serde(default)]
    init_output_id: Option<String>,
    /// `change`: 0.05 (almost the same) to 1.0 (almost new).
    #[serde(default)]
    strength: Option<f64>,
    /// What to avoid (multi-step model).
    #[serde(default)]
    negative_prompt: Option<String>,
    /// How closely the words are followed (multi-step model and `instruct`).
    #[serde(default)]
    guidance: Option<f64>,
    /// `instruct`: how much of the picture is kept, 1.0 to 5.0.
    #[serde(default)]
    picture_guidance: Option<f64>,
    #[serde(default)]
    sampler: Option<String>,
    #[serde(default)]
    adapters: Vec<ImageTaskAdapter>,
}

/// Samplers the native backends have; any other name is refused instead of silently running UniPC.
const IMAGE_SAMPLERS: [&str; 2] = ["DDIM", "UniPC"];

/// Turns an image task into the request of `image_produce`, or a named refusal.
///
/// Security: every choice is an allow-list and a field that the chosen task cannot use is refused by name, so nothing a
/// person set is dropped without a word (CWE-20). Sizes, steps, guidance, prompt length and adapter files are checked by
/// `image_produce` for the model that will run.
fn image_request(
    req: ImageTaskRequest,
) -> std::result::Result<crate::image_produce::ImageRequest, String> {
    use crate::image_produce::{ImageRequest, InitSource};
    let preview = image_decode_choice(req.decode.as_deref())
        .ok_or("decode-invalid: use \"preview\" or \"full\"")?;
    let task = req.task.as_deref().unwrap_or("create");
    if !matches!(task, "create" | "change" | "instruct") {
        return Err("task-invalid: use \"create\", \"change\" or \"instruct\"".into());
    }
    let init = match (task, req.init_output_id) {
        ("create", None) => None,
        ("create", Some(_)) => return Err("a new picture does not start from another one".into()),
        (_, None) => return Err("choose the picture to change".into()),
        (_, Some(id)) if crate::media_output_registry::is_valid_output_id(&id) => {
            Some(InitSource::Output(id))
        }
        _ => return Err("output-id-invalid".into()),
    };
    // SECURITY: only the plain text-to-image path has a tiny decoder, adapters, a sampler and an avoid text (CWE-20).
    if task != "create" && !req.adapters.is_empty() {
        return Err("adapters-need-multistep-text-to-image".into());
    }
    if task == "change"
        && (req.negative_prompt.is_some() || req.guidance.is_some() || req.sampler.is_some())
    {
        return Err("changing a picture takes no avoid text, guidance or sampler".into());
    }
    if task == "instruct" && preview {
        return Err("preview-needs-sd-turbo".into());
    }
    if task != "instruct" && req.picture_guidance.is_some() {
        return Err("picture_guidance is for instructions only".into());
    }
    if task != "change" && req.strength.is_some() {
        return Err("strength is for changing a picture only".into());
    }
    if req
        .sampler
        .as_deref()
        .is_some_and(|s| !IMAGE_SAMPLERS.contains(&s))
    {
        return Err("sampler-invalid: use \"DDIM\" or \"UniPC\"".into());
    }
    if req.adapters.len() > crate::image_lora::MAX_ADAPTERS {
        return Err("adapters-cap-hit".into());
    }
    Ok(ImageRequest {
        prompt: req.prompt,
        width: req.width.unwrap_or(512),
        height: req.height.unwrap_or(512),
        steps: req.steps,
        seed: req.seed,
        consent_id: None,
        engine: None,
        init,
        strength: req.strength.unwrap_or(0.6),
        negative: req.negative_prompt.filter(|n| !n.trim().is_empty()),
        guidance: req.guidance,
        sampler: req.sampler,
        preview,
        instruct: (task == "instruct").then(|| {
            req.picture_guidance
                .unwrap_or(crate::image_instruct_edit::DEFAULT_IMAGE_GUIDANCE)
        }),
        adapters: req
            .adapters
            .into_iter()
            .map(|a| (a.name, a.weight.unwrap_or(1.0)))
            .collect(),
    })
}

/// `GET /v1/nexus/image/options` (UIX-14): what the picture card can offer on this computer: which models are
/// installed, the adapters, and the limits, so the window shows choices instead of asking a person to know names.
///
/// Security: names and sizes only, never a path (CWE-200); in `MANAGEMENT_READ_EXACT` like the other lists of files.
pub(super) async fn handle_image_options(State(state): State<Arc<RuntimeAppState>>) -> Response {
    let dir = state.models_dir.clone();
    let checked = state.content_gate.read().await.has_image_classifier();
    let v = tokio::task::spawn_blocking(move || {
        use crate::{
            image_diffusion_candle as turbo, image_diffusion_sd as multi,
            image_instruct_edit as edit,
        };
        let t = turbo::find_sd_dir(&dir);
        serde_json::json!({
            "ok": true,
            "models": {
                "turbo": t.is_some(),
                "preview": t.as_deref().is_some_and(|sd| turbo::find_tiny_decoder(sd).is_ok()),
                "multistep": multi::find_sd2_multistep_dir(&dir).is_some(),
                "instruct": edit::find_dir(&dir).is_some(),
                "sdxl": crate::image_produce::sdxl_enabled()
                    && crate::image_diffusion_sdxl::find_sdxl_dir(&dir).is_some(),
                "safety_check": checked,
            },
            "adapters": crate::image_lora::list_installed(&dir)
                .into_iter()
                .map(|(name, bytes)| serde_json::json!({ "name": name, "bytes": bytes }))
                .collect::<Vec<_>>(),
            "samplers": IMAGE_SAMPLERS,
            "limits": {
                "min_side": turbo::MIN_SIDE, "max_side": turbo::MAX_SIDE,
                "turbo_steps": turbo::MAX_STEPS, "steps": multi::MAX_SD_STEPS,
                "guidance": multi::MAX_GUIDANCE, "picture_guidance": edit::MAX_IMAGE_GUIDANCE,
                "adapters": crate::image_lora::MAX_ADAPTERS,
            },
        })
    })
    .await;
    match v {
        Ok(v) => Json(v).into_response(),
        Err(_) => refuse(
            StatusCode::INTERNAL_SERVER_ERROR,
            "the picture options could not be read",
        ),
    }
}

// ---------------------------------------------------------------------------------------------------------------
// Gallery (UIX-15): what this computer made
// ---------------------------------------------------------------------------------------------------------------

/// Most records one gallery answer lists (newest first); `total` says how many there are.
const MAX_GALLERY: usize = 200;
/// Largest file the gallery hands to the window: base64 of it stays below the shell's 8 MiB answer cap.
const MAX_GALLERY_BYTES: usize = 5 * 1024 * 1024;

/// `GET /v1/nexus/gallery`: the live outputs, newest first, and how many are locked away after a revoked consent.
///
/// Security: records only (ids, digests, model names); a prompt was never stored (UNX-SR-22, CWE-200).
pub(super) async fn handle_gallery(State(state): State<Arc<RuntimeAppState>>) -> Response {
    let dir = state.models_dir.clone();
    let v = tokio::task::spawn_blocking(move || {
        let mut live = crate::media_output_registry::list_outputs(&dir);
        let total = live.len();
        live.reverse();
        live.truncate(MAX_GALLERY);
        serde_json::json!({
            "ok": true,
            "outputs": live,
            "total": total,
            "quarantined": crate::media_output_registry::list_quarantined(&dir).len(),
        })
    })
    .await;
    match v {
        Ok(v) => Json(v).into_response(),
        Err(_) => refuse(
            StatusCode::INTERNAL_SERVER_ERROR,
            "the gallery could not be read",
        ),
    }
}

/// `GET /v1/nexus/gallery/:id`: one output with its bytes in base64 (the window speaks JSON only).
///
/// Security: the registry checks the id (CWE-22) and the stored digest (NIST SI-7); the media type comes from the
/// file name this program wrote, never from a client (CWE-79); the size is capped (CWE-400).
pub(super) async fn handle_gallery_item(
    State(state): State<Arc<RuntimeAppState>>,
    axum::extract::Path(id): axum::extract::Path<String>,
) -> Response {
    let dir = state.models_dir.clone();
    let r =
        tokio::task::spawn_blocking(move || crate::media_output_registry::read_output(&dir, &id))
            .await;
    match r {
        Ok(Ok((_, bytes))) if bytes.len() > MAX_GALLERY_BYTES => {
            refuse(StatusCode::PAYLOAD_TOO_LARGE, "output-too-large-to-show")
        }
        Ok(Ok((rec, bytes))) => {
            let mime = match rec.file_name.rsplit('.').next() {
                Some("png") => "image/png",
                Some("gif") => "image/gif",
                Some("wav") => "audio/wav",
                _ => "text/plain",
            };
            Json(serde_json::json!({
                "ok": true, "output": rec, "mime": mime,
                "base64": crate::image_produce::base64_encode(&bytes),
            }))
            .into_response()
        }
        Ok(Err(e)) => gallery_refusal(&e),
        Err(_) => refuse(StatusCode::INTERNAL_SERVER_ERROR, "read-task-failed"),
    }
}

/// `POST /v1/nexus/gallery/remove` body.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct GalleryRemove {
    id: String,
}

/// `POST /v1/nexus/gallery/remove`: deletes one output for good. The desktop asks in a native dialog first.
///
/// Security: a management route (CWE-306); `remove_output` refuses links and quarantined outputs; every delete is
/// recorded with the id only (NIST AU-2, CWE-532).
pub(super) async fn handle_gallery_remove(
    State(state): State<Arc<RuntimeAppState>>,
    Json(req): Json<GalleryRemove>,
) -> Response {
    let dir = state.models_dir.clone();
    let r = tokio::task::spawn_blocking(move || {
        crate::media_output_registry::remove_output(&dir, &req.id)
    })
    .await;
    match r {
        Ok(Ok(rec)) => {
            crate::security_events::record(
                crate::security_events::EventKind::ExposureChange,
                "gallery",
                "output-deleted",
                &rec.id,
            );
            Json(serde_json::json!({ "ok": true, "removed": rec.id })).into_response()
        }
        Ok(Err(e)) => gallery_refusal(&e),
        Err(_) => refuse(StatusCode::INTERNAL_SERVER_ERROR, "delete-task-failed"),
    }
}

/// The status of a registry refusal; the texts are fixed codes (CWE-209).
fn gallery_refusal(e: &str) -> Response {
    let code = match e {
        "output-id-invalid" => StatusCode::BAD_REQUEST,
        "output-quarantined" => StatusCode::GONE,
        "output-not-found" | "output-file-missing" => StatusCode::NOT_FOUND,
        _ => StatusCode::CONFLICT,
    };
    refuse(code, e)
}

/// OGEC-14: maps the `decode` field to "preview?" with an allow-list; `None` for anything else.
///
/// Security: CWE-20, only the two documented values are accepted.
pub(super) fn image_decode_choice(raw: Option<&str>) -> Option<bool> {
    match raw {
        None | Some("full") => Some(false),
        Some("preview") => Some(true),
        Some(_) => None,
    }
}

/// `POST /v1/nexus/tasks/image` (OGEC-14, UIX-14): one picture as a desktop task (a new one, a changed one or an edit in words), so Studio shows progress and the
/// person can choose the quick preview decoder. The picture goes through `image_produce::produce_image`, the same
/// path as `POST /v1/nexus/image/generate` (limits, prompt gate, output gate, mark, stored output). The task's one
/// chunk holds the stored output record and the marked PNG as base64 (a 512 px PNG is well under the poll cap).
/// Cancel takes effect when the current picture is done (SD-Turbo runs 1-4 steps); a cancelled task returns nothing.
pub(super) async fn handle_task_image(
    State(state): State<Arc<RuntimeAppState>>,
    Json(req): Json<ImageTaskRequest>,
) -> Response {
    let ireq = match image_request(req) {
        Ok(r) => r,
        Err(e) => return refuse(StatusCode::BAD_REQUEST, e),
    };
    // SECURITY: the limits of the model that will run, checked before a task exists (CWE-20, CWE-400).
    let backend = match crate::image_produce::pick_backend(&state.models_dir, &ireq) {
        Some(b) => b,
        None => {
            return refuse(
                StatusCode::SERVICE_UNAVAILABLE,
                "backend-unavailable: the model for this kind of picture is not installed",
            )
        }
    };
    if let Err((code, r)) = crate::image_produce::check_request(&backend, &ireq) {
        return refuse(code, r);
    }
    // The fast model has no avoid text, guidance or sampler; say so instead of leaving them out (CWE-20).
    if matches!(backend, crate::image_produce::Backend::Turbo(_))
        && crate::image_produce::wants_multistep(&ireq)
    {
        return refuse(
            StatusCode::BAD_REQUEST,
            "these settings need the detailed picture model, which is not installed",
        );
    }
    let preview = ireq.preview;
    let st = state.clone();
    started(tasks::start_async("image", move |ctx| async move {
        ctx.set_total(
            Some(1),
            if preview {
                "quick preview"
            } else {
                "full quality"
            },
        );
        let out = match crate::image_produce::produce_image(&st, ireq).await {
            Some(Ok(o)) => o,
            Some(Err((_, reason))) => return Err(short(&reason)),
            None => return Err("backend-unavailable".into()),
        };
        if ctx.cancelled() {
            return Err("cancelled".into());
        }
        let b64 = crate::image_produce::base64_encode(&out.png);
        let summary = serde_json::json!({
            "type": "done",
            "output": out.record,
            "seed": out.seed,
            "decode": if preview { "preview" } else { "full" },
            "adapters": out.adapters.iter().map(|(n, sha, w)| serde_json::json!({ "name": n, "sha256": sha, "weight": w })).collect::<Vec<_>>(),
            "gate": { "checked_by": out.checked_by, "stages": ["prompt", "output"] },
        });
        let mut chunk = summary.clone();
        chunk["image_base64"] = serde_json::Value::String(b64.clone());
        ctx.push_chunk(chunk, b64.len() + 512)?;
        Ok(summary)
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn output_names_are_one_plain_segment() {
        for ok in ["fused-70b", "a", "Model_1.q8"] {
            assert!(valid_output_name(ok), "{ok}");
        }
        for bad in [
            "",
            ".hidden",
            "-x",
            "a/b",
            "a\\b",
            "a..b",
            "x y",
            &"a".repeat(101),
            "../up",
        ] {
            assert!(!valid_output_name(bad), "{bad}");
        }
    }

    #[test]
    fn image_decode_choice_is_an_allow_list() {
        assert_eq!(image_decode_choice(None), Some(false));
        assert_eq!(image_decode_choice(Some("full")), Some(false));
        assert_eq!(image_decode_choice(Some("preview")), Some(true));
        for bad in ["", "tiny", "Preview", "full ", "../x"] {
            assert_eq!(image_decode_choice(Some(bad)), None, "{bad}");
        }
    }

    #[test]
    fn an_image_task_maps_to_one_request_and_refuses_what_it_cannot_use() {
        let ask = |v: serde_json::Value| {
            image_request(serde_json::from_value::<ImageTaskRequest>(v).map_err(|e| e.to_string())?)
        };
        let id = "out_0123456789abcdef";
        let r = ask(serde_json::json!({ "prompt": "a", "negative_prompt": " ", "adapters": [{ "name": "ink" }] })).unwrap();
        assert!(r.init.is_none() && r.instruct.is_none() && r.negative.is_none());
        assert_eq!(r.adapters, vec![("ink".to_string(), 1.0)]);
        let r = ask(serde_json::json!({ "prompt": "a", "task": "change", "init_output_id": id, "strength": 0.3 })).unwrap();
        assert!(r.init.is_some() && r.instruct.is_none() && r.strength == 0.3);
        let r = ask(serde_json::json!({ "prompt": "make it winter", "task": "instruct", "init_output_id": id })).unwrap();
        assert_eq!(
            r.instruct,
            Some(crate::image_instruct_edit::DEFAULT_IMAGE_GUIDANCE)
        );
        for bad in [
            serde_json::json!({ "prompt": "a", "task": "upscale" }),
            serde_json::json!({ "prompt": "a", "task": "change" }),
            serde_json::json!({ "prompt": "a", "init_output_id": id }),
            serde_json::json!({ "prompt": "a", "task": "change", "init_output_id": "../../etc" }),
            serde_json::json!({ "prompt": "a", "task": "change", "init_output_id": id, "adapters": [{ "name": "ink" }] }),
            serde_json::json!({ "prompt": "a", "task": "change", "init_output_id": id, "guidance": 7.5 }),
            serde_json::json!({ "prompt": "a", "task": "instruct", "init_output_id": id, "decode": "preview" }),
            serde_json::json!({ "prompt": "a", "strength": 0.5 }),
            serde_json::json!({ "prompt": "a", "picture_guidance": 1.5 }),
            serde_json::json!({ "prompt": "a", "sampler": "Euler a" }),
            serde_json::json!({ "prompt": "a", "init_image_base64": "iVBOR" }),
            serde_json::json!({ "prompt": "a", "adapters": vec![serde_json::json!({ "name": "x" }); 9] }),
        ] {
            assert!(ask(bad.clone()).is_err(), "{bad}");
        }
    }

    #[test]
    fn task_ids_are_checked() {
        assert!(task_id("task_0123456789abcdef01234567").is_some());
        assert!(task_id("task_x").is_none());
        assert!(task_id("../etc").is_none());
    }

    #[test]
    fn updates_dir_refuses_a_link() {
        let d = std::env::temp_dir().join(format!("dtr-upd-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        assert!(updates_dir(&d).unwrap().is_dir());
        #[cfg(unix)]
        {
            let e = d.join("e");
            std::fs::create_dir_all(&e).unwrap();
            let m = d.join("m");
            std::fs::create_dir_all(&m).unwrap();
            std::os::unix::fs::symlink(&e, m.join("updates")).unwrap();
            assert!(updates_dir(&m).is_err());
        }
        let _ = std::fs::remove_dir_all(&d);
    }
}
