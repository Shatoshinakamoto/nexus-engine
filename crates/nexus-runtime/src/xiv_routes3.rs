//! Domain XIV grid endpoints, batch 3 (2026-12-08): latent registers and idle suspension.
//!
//! # Purpose
//! `POST /v1/nexus/state/registers` reads or writes the 8 cross-turn latent scratchpad slots of the cognitive git
//! (CAP-429 engine); `POST /v1/nexus/state/suspend-idle` releases the file-backed weight pages of every loaded
//! model now (CAP-421 engine) while the small cognitive state stays in memory.
//!
//! # Trust boundaries / security
//! Both are management routes (token required, CWE-306). Slot index, width and finiteness are validated by the
//! engine (CWE-20, CWE-682); at most 8 writes per call (CWE-400). Suspension only drops clean mmap pages, so it
//! cannot lose data. No prompt text appears in any answer.
//!
//! # Dependencies
//! axum, serde_json (already used by the crate).

use std::sync::Arc;

use axum::extract::State;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde::Deserialize;

use crate::server::RuntimeAppState;

fn err(status: StatusCode, msg: &str) -> Response {
    (
        status,
        Json(serde_json::json!({"error": {"code": "invalid_request", "message": msg}})),
    )
        .into_response()
}

/// One register write.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RegisterWrite {
    /// Slot 0..=7.
    pub slot: usize,
    /// Finite values; length must equal the register width.
    pub values: Vec<f32>,
}

/// Body of `POST /v1/nexus/state/registers`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RegistersRequest {
    /// Commit to read (default HEAD). Ignored when `writes` is present.
    #[serde(default)]
    pub commit_id: Option<String>,
    /// When present, writes the slots as one new commit and returns it.
    #[serde(default)]
    pub writes: Option<Vec<RegisterWrite>>,
}

/// `POST /v1/nexus/state/registers`.
pub async fn handle_registers(
    State(state): State<Arc<RuntimeAppState>>,
    Json(req): Json<RegistersRequest>,
) -> Response {
    let mut git = state.cognitive_git.write().await;
    let res = match &req.writes {
        Some(w) => {
            let writes: Vec<(usize, Vec<f32>)> =
                w.iter().map(|x| (x.slot, x.values.clone())).collect();
            git.write_scratchpad(&writes).map(|id| (id, true))
        }
        None => Ok((
            req.commit_id
                .clone()
                .unwrap_or_else(|| git.head_commit_id.clone()),
            false,
        )),
    };
    let (commit, wrote) = match res {
        Ok(x) => x,
        Err(e) => return err(StatusCode::BAD_REQUEST, &e.to_string()),
    };
    let regs = match git.scratchpad(&commit) {
        Ok(r) => r.to_vec(),
        Err(e) => return err(StatusCode::NOT_FOUND, &e.to_string()),
    };
    drop(git);
    if wrote {
        let _ = state.persist_fourth_mode_state().await;
    }
    Json(serde_json::json!({"commit_id": commit, "wrote": wrote, "slots": regs.len(), "width": regs.first().map_or(0, |r| r.len()), "registers": regs})).into_response()
}

/// `POST /v1/nexus/state/suspend-idle`: releases weight pages of every loaded model now.
pub async fn handle_suspend_idle(State(state): State<Arc<RuntimeAppState>>) -> Response {
    let engines = state.loaded_engines();
    let reports: Vec<_> = engines
        .iter()
        .map(|e| {
            let r = crate::idle_suspend::suspend_engine(e);
            serde_json::json!({"tensors": r.tensors, "file_backed_bytes": r.file_backed_bytes, "released_bytes": r.released_bytes, "resident_before": r.resident_before, "resident_after": r.resident_after})
        })
        .collect();
    Json(serde_json::json!({"models_suspended": reports.len(), "reports": reports})).into_response()
}

// ----------------------------------------------------------------------------- skills/compose

/// One skill in `POST /v1/nexus/skills/compose`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SkillTerm {
    /// The skill's tensor (same length as `base`).
    pub theta: Vec<f32>,
    /// Coefficient (finite; negative subtracts the skill).
    pub lambda: f32,
}

/// Body of `POST /v1/nexus/skills/compose`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ComposeRequest {
    /// Base tensor (1..=1,048,576 finite values).
    pub base: Vec<f32>,
    /// 1..=16 skills.
    pub skills: Vec<SkillTerm>,
}

/// `POST /v1/nexus/skills/compose`: task-vector algebra `theta = base + sum lambda_i * (theta_i - base)` (CAP-145).
/// Shapes and finiteness are checked; the result carries its SHA-256 so a caller can pin it.
pub async fn handle_skills_compose(Json(req): Json<ComposeRequest>) -> Response {
    use sha2::{Digest, Sha256};
    if req.base.is_empty()
        || req.base.len() > 1 << 20
        || req.skills.is_empty()
        || req.skills.len() > 16
    {
        return err(
            StatusCode::BAD_REQUEST,
            "base 1..=1048576 values and 1..=16 skills",
        );
    }
    if req.base.iter().any(|v| !v.is_finite())
        || req
            .skills
            .iter()
            .any(|s| s.theta.iter().any(|v| !v.is_finite()))
    {
        return err(StatusCode::BAD_REQUEST, "all values must be finite");
    }
    let mut taus = Vec::new();
    for s in &req.skills {
        match crate::fourth_mode_growth::task_vector(&req.base, &s.theta) {
            Ok(t) => taus.push((t, s.lambda)),
            Err(e) => return err(StatusCode::BAD_REQUEST, &e.to_string()),
        }
    }
    let refs: Vec<(&[f32], f32)> = taus.iter().map(|(t, l)| (t.as_slice(), *l)).collect();
    match crate::fourth_mode_growth::compose_skills(&req.base, &refs) {
        Ok(out) => {
            let mut h = Sha256::new();
            for v in &out {
                h.update(v.to_le_bytes());
            }
            Json(serde_json::json!({"theta": out, "sha256": hex::encode(h.finalize()), "skills": req.skills.len()})).into_response()
        }
        Err(e) => err(StatusCode::BAD_REQUEST, &e.to_string()),
    }
}

// ----------------------------------------------------------------------------- slices/telemetry

/// `GET /v1/nexus/slices/telemetry`: live memory numbers: per loaded model the resident weight bytes (page-cache
/// residency of its mapped tensors), plus this process's private and peak memory and the host's available RAM.
pub async fn handle_slices_telemetry(State(state): State<Arc<RuntimeAppState>>) -> Response {
    let s = nexus_ollama::big_model::mem_sample();
    let engines = state.engines.read().await;
    let models: Vec<_> = engines
        .iter()
        .map(|(name, e)| serde_json::json!({"model": name, "resident_weight_bytes": crate::idle_suspend::resident_weight_bytes(e)}))
        .collect();
    drop(engines);
    Json(serde_json::json!({"models": models, "process_private_bytes": s.process_private, "process_peak_bytes": s.process_private_peak, "host_available_bytes": s.avail_phys, "host_total_bytes": s.total_phys, "suspensions": crate::idle_suspend::snapshot(std::time::Duration::from_secs(1)).suspensions})).into_response()
}

// ----------------------------------------------------------------------------- datasets/export-eval, compact

/// Body of `POST /v1/nexus/datasets/export-eval`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExportEvalRequest {
    /// Only rows carrying this domain tag.
    #[serde(default)]
    pub domain: Option<String>,
    /// row_id -> prompt text (rows store a problem hash, not the problem).
    #[serde(default)]
    pub inputs: std::collections::BTreeMap<String, String>,
}

/// `POST /v1/nexus/datasets/export-eval`: packages the ledger's failure clusters (rows that carry a failed attempt)
/// as an eval suite: cases grouped by domain, each with the SHA-256 of the verified answer (never the answer text).
/// Rows that look like they hold a secret are refused and counted (`UNX-SR-16`, CWE-200).
pub async fn handle_export_eval(
    State(state): State<Arc<RuntimeAppState>>,
    Json(req): Json<ExportEvalRequest>,
) -> Response {
    use sha2::{Digest, Sha256};
    if req.inputs.len() > 4096 || req.inputs.values().any(|t| t.len() > 16 * 1024) {
        return err(StatusCode::BAD_REQUEST, "at most 4096 inputs of <= 16 KiB");
    }
    let ledger = state.dataset_ledger.read().await;
    let mut clusters: std::collections::BTreeMap<String, Vec<serde_json::Value>> =
        Default::default();
    let mut skipped_secret = 0usize;
    for r in ledger.rows.values() {
        if r.failed_attempt_dpo_negative.is_none()
            || req
                .domain
                .as_ref()
                .is_some_and(|d| !r.domain_tags.contains(d))
        {
            continue;
        }
        if crate::dataset_ledger_export::row_has_likely_secret(r)
            || req.inputs.get(&r.row_id).is_some_and(|t| {
                crate::mesh_egress::guard_text(crate::mesh_egress::EgressPath::LedgerExport, t)
                    .is_err()
            })
        {
            skipped_secret += 1;
            continue;
        }
        let dom = r
            .domain_tags
            .first()
            .cloned()
            .unwrap_or_else(|| "untagged".into());
        clusters.entry(dom).or_default().push(serde_json::json!({
            "case_id": r.row_id, "problem_ast_hash": r.problem_ast_hash,
            "prompt": req.inputs.get(&r.row_id), "expect_sha256": hex::encode(Sha256::digest(r.verified_solution_dpo_positive.as_bytes())),
            "spdx_license": r.spdx_license,
        }));
    }
    let cases: usize = clusters.values().map(Vec::len).sum();
    let body = serde_json::json!({"format": "nexus-eval-suite/v1", "clusters": clusters, "cases": cases, "skipped_secret_rows": skipped_secret});
    let digest = hex::encode(Sha256::digest(body.to_string().as_bytes()));
    Json(serde_json::json!({"suite": body, "suite_sha256": digest})).into_response()
}

/// Body of `POST /v1/nexus/datasets/compact`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CompactRequest {
    /// Keep at most this many rows (>= 2); the rest (lowest surprise first) are distilled into cells.
    pub max_rows: usize,
    /// row_id -> prompt text for the distilled rows.
    #[serde(default)]
    pub inputs: std::collections::BTreeMap<String, String>,
}

/// `POST /v1/nexus/datasets/compact`: storage-quota distillation. Rows above `max_rows` (lowest surprise first) are
/// trained into micro-cells through the canary-gated consolidation path; they leave the ledger only when the cells
/// were hot-swapped in, so a failed canary loses no data.
pub async fn handle_compact(
    State(state): State<Arc<RuntimeAppState>>,
    Json(req): Json<CompactRequest>,
) -> Response {
    if req.max_rows < 2 || req.max_rows > 1_000_000 {
        return err(StatusCode::BAD_REQUEST, "max_rows must be 2..=1000000");
    }
    let mut rows: Vec<_> = state
        .dataset_ledger
        .read()
        .await
        .rows
        .values()
        .cloned()
        .collect();
    if rows.len() <= req.max_rows {
        return Json(
            serde_json::json!({"compacted": 0, "rows_left": rows.len(), "reason": "within quota"}),
        )
        .into_response();
    }
    rows.sort_by(|a, b| {
        a.surprise_score
            .partial_cmp(&b.surprise_score)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then_with(|| a.row_id.cmp(&b.row_id))
    });
    let take = (rows.len() - req.max_rows).min(4096);
    if take < 2 {
        return err(
            StatusCode::CONFLICT,
            "fewer than 2 rows above the quota: nothing worth distilling yet",
        );
    }
    let chosen: Vec<_> = rows.into_iter().take(take).collect();
    let ids: Vec<String> = chosen.iter().map(|r| r.row_id.clone()).collect();
    let creq: crate::xiv_growth::ConsolidateRequest =
        match serde_json::from_value(serde_json::json!({"inputs": req.inputs})) {
            Ok(r) => r,
            Err(_) => return err(StatusCode::BAD_REQUEST, "bad inputs"),
        };
    let dir = state.models_dir.clone();
    let out = match tokio::task::spawn_blocking(move || {
        crate::xiv_growth::consolidate(&dir, chosen, &creq)
    })
    .await
    {
        Ok(Ok(v)) => v,
        Ok(Err(e)) => return crate::server::api_error_response(e),
        Err(_) => {
            return err(
                StatusCode::INTERNAL_SERVER_ERROR,
                "distillation task failed",
            )
        }
    };
    if out["hot_swapped"] != true {
        return (StatusCode::CONFLICT, Json(serde_json::json!({"compacted": 0, "reason": "canary gate refused the distilled cells; ledger unchanged", "canary": out["canary"]}))).into_response();
    }
    let mut ledger = state.dataset_ledger.write().await;
    for id in &ids {
        ledger.rows.remove(id);
    }
    let left = ledger.rows.len();
    drop(ledger);
    let _ = state.persist_fourth_mode_state().await;
    Json(serde_json::json!({"compacted": ids.len(), "rows_left": left, "cells_added": out["cells_added"], "canary": out["canary"]})).into_response()
}

// ----------------------------------------------------------------------------- chimera/align-vocab

/// Body of `POST /v1/nexus/chimera/align-vocab`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AlignVocabRequest {
    /// Source tokenizer's tokens (1..=2048).
    pub source: Vec<String>,
    /// Target tokenizer's tokens (1..=2048).
    pub target: Vec<String>,
    /// Entropic regularisation (0.01..=1, default 0.1).
    pub epsilon: Option<f32>,
}

/// `POST /v1/nexus/chimera/align-vocab`: Sinkhorn optimal-transport projection of one vocabulary onto another.
/// Cost = 1 - cosine of character-trigram features; uniform marginals; 200 Sinkhorn sweeps. Returns, per source
/// token, the target token that receives most of its mass, and how much.
pub async fn handle_align_vocab(Json(req): Json<AlignVocabRequest>) -> Response {
    let (n, m) = (req.source.len(), req.target.len());
    let eps = req.epsilon.unwrap_or(0.1);
    if n == 0
        || m == 0
        || n > 2048
        || m > 2048
        || !(0.01..=1.0).contains(&eps)
        || req.source.iter().chain(&req.target).any(|t| t.len() > 256)
    {
        return err(
            StatusCode::BAD_REQUEST,
            "1..=2048 tokens per side of <= 256 bytes, epsilon 0.01..=1",
        );
    }
    let f = |t: &String| crate::fourth_mode_growth::trigram_features(t, 64);
    let (fs, ft): (Vec<_>, Vec<_>) = (
        req.source.iter().map(f).collect(),
        req.target.iter().map(f).collect(),
    );
    let cosv = |a: &[f32], b: &[f32]| {
        let (d, na, nb) = a
            .iter()
            .zip(b)
            .fold((0f32, 0f32, 0f32), |(d, na, nb), (x, y)| {
                (d + x * y, na + x * x, nb + y * y)
            });
        if na > 0.0 && nb > 0.0 {
            d / (na.sqrt() * nb.sqrt())
        } else {
            0.0
        }
    };
    // Gibbs kernel K = exp(-C / eps) with C = 1 - cos (in [0, 2]).
    let k: Vec<Vec<f64>> = fs
        .iter()
        .map(|a| {
            ft.iter()
                .map(|b| {
                    (-((1.0 - cosv(a, b)) as f64) / eps as f64)
                        .exp()
                        .max(1e-300)
                })
                .collect()
        })
        .collect();
    let (a, b) = (1.0 / n as f64, 1.0 / m as f64);
    let (mut u, mut v) = (vec![1.0f64; n], vec![1.0f64; m]);
    for _ in 0..200 {
        for i in 0..n {
            let s: f64 = (0..m).map(|j| k[i][j] * v[j]).sum();
            u[i] = a / s.max(1e-300);
        }
        for j in 0..m {
            let s: f64 = (0..n).map(|i| k[i][j] * u[i]).sum();
            v[j] = b / s.max(1e-300);
        }
    }
    let mut map = Vec::with_capacity(n);
    let mut max_row_err = 0f64;
    for i in 0..n {
        let row: Vec<f64> = (0..m).map(|j| u[i] * k[i][j] * v[j]).collect();
        let total: f64 = row.iter().sum();
        max_row_err = max_row_err.max((total - a).abs() / a);
        let (best, mass) =
            row.iter().enumerate().fold(
                (0, 0f64),
                |acc, (j, x)| if *x > acc.1 { (j, *x) } else { acc },
            );
        map.push(serde_json::json!({"source": req.source[i], "target": req.target[best], "confidence": mass / total.max(1e-300)}));
    }
    Json(serde_json::json!({"mapping": map, "marginal_relative_error": max_row_err, "sweeps": 200}))
        .into_response()
}
