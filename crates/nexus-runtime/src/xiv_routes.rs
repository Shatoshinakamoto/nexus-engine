// =============================================================================
// File: crates/nexus-runtime/src/xiv_routes.rs
// Purpose: Fourth mode Domain XIV developer API services (2026-12-08, lead thread):
//   - CAP-549 `GET /v1/nexus/epistemic/calibration` (+ `POST /v1/nexus/epistemic/observe`):
//     live calibration telemetry per workspace: expected calibration error (10 bins), Brier
//     score, the reliability curve, abstention precision / recall, per-domain verifier pass
//     rates and the fitted temperature (CAP-380 ledger maths).
//   - CAP-551 `POST /v1/nexus/eval/canary`: runs a sealed canary suite (CAP-133 `CanarySuite`)
//     in-process on a model from the models folder, every prompt twice with the same seed,
//     and returns the pass rate and regression gate, bit-exact reproducibility, latency
//     quantiles (ttft_ms, tok/s p50/p95), peak resident memory and watt-hours (RAPL when the
//     counters are readable, otherwise null with the reason).
// Inputs:  JSON bodies / query strings from HTTP clients (untrusted).
// Outputs: JSON reports. No prompt text is echoed back by the calibration routes.
// Trust boundary: HTTP client -> runtime. All three paths are management routes (token when
//          one is configured): they expose evaluation data and spend compute (CWE-306).
// Security controls:
//   - CWE-20: workspace / domain names allow-listed `[a-z0-9_.-]{1,64}`; probabilities must be
//     finite and in [0, 1]; suites 1..=256 prompts of <= 4 KiB; max_tokens 1..=256.
//   - CWE-400: <= 64 workspaces x 100,000 observations (oldest dropped); generation runs on a
//     blocking thread; body size limited by the api_surface rows.
//   - CWE-345: a caller-supplied `sealed_sha256` must match the suite (tamper evidence).
//   - CWE-200: answers carry counts, rates and timings only.
// Dependencies: crate::fourth_mode_provenance (CalibrationLedger), crate::fourth_mode_growth
//          (CanarySuite), crate::energy_task (RaplMeter). No new crate.
// =============================================================================

use std::collections::{BTreeMap, VecDeque};
use std::sync::{Arc, Mutex, OnceLock};

use axum::extract::{Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde::Deserialize;
use serde_json::json;

use crate::fourth_mode_provenance::CalibrationLedger;
use crate::server::RuntimeAppState;
use crate::GenParams;

const MAX_WORKSPACES: usize = 64;
const MAX_OBS: usize = 100_000;

fn refuse(status: StatusCode, msg: &str) -> Response {
    (
        status,
        Json(json!({"error": {"message": msg, "type": "invalid_request_error"}})),
    )
        .into_response()
}

/// `[a-z0-9_.-]{1,64}`.
pub fn valid_name(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.bytes().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b'.' | b'-')
        })
}

/// One verifier observation.
#[derive(Debug, Clone, PartialEq)]
pub struct Observation {
    pub domain: String,
    pub confidence: f64,
    pub verified: bool,
    pub abstained: bool,
}

/// Per-workspace calibration report.
pub fn calibration_report(obs: &VecDeque<Observation>, bins: usize) -> serde_json::Value {
    let answered: Vec<&Observation> = obs.iter().filter(|o| !o.abstained).collect();
    let mut ledger = CalibrationLedger::default();
    for o in &answered {
        let _ = ledger.record(o.confidence, o.verified);
    }
    let bins = bins.clamp(2, 50);
    let mut curve = Vec::with_capacity(bins);
    for b in 0..bins {
        let lo = b as f64 / bins as f64;
        let hi = (b + 1) as f64 / bins as f64;
        let inb: Vec<&&Observation> = answered
            .iter()
            .filter(|o| {
                o.confidence >= lo && (o.confidence < hi || (b + 1 == bins && o.confidence <= hi))
            })
            .collect();
        let n = inb.len();
        curve.push(json!({
            "lo": lo, "hi": hi, "count": n,
            "mean_confidence": if n > 0 { inb.iter().map(|o| o.confidence).sum::<f64>() / n as f64 } else { 0.0 },
            "accuracy": if n > 0 { inb.iter().filter(|o| o.verified).count() as f64 / n as f64 } else { 0.0 },
        }));
    }
    // Abstention as a detector of wrong answers: TP = abstained & would-be-wrong.
    let abst: Vec<&Observation> = obs.iter().filter(|o| o.abstained).collect();
    let tp = abst.iter().filter(|o| !o.verified).count();
    let wrong_total = obs.iter().filter(|o| !o.verified).count();
    let precision = if abst.is_empty() {
        None
    } else {
        Some(tp as f64 / abst.len() as f64)
    };
    let recall = if wrong_total == 0 {
        None
    } else {
        Some(tp as f64 / wrong_total as f64)
    };
    let mut per: BTreeMap<&str, (usize, usize)> = BTreeMap::new();
    for o in &answered {
        let e = per.entry(o.domain.as_str()).or_default();
        e.0 += 1;
        e.1 += o.verified as usize;
    }
    let per_domain: serde_json::Map<String, serde_json::Value> = per
        .into_iter()
        .map(|(d, (n, ok))| {
            (
                d.to_string(),
                json!({"answered": n, "verifier_pass_rate": ok as f64 / n as f64}),
            )
        })
        .collect();
    let t = if answered.len() >= 10 {
        ledger.fit_temperature()
    } else {
        1.0
    };
    json!({
        "observations": obs.len(),
        "answered": answered.len(),
        "abstained": abst.len(),
        "ece": ledger.ece(bins, 1.0),
        "brier": ledger.brier(),
        "reliability_curve": curve,
        "abstention": {"precision": precision, "recall": recall},
        "per_domain": per_domain,
        "fitted_temperature": t,
        "ece_after_temperature": ledger.ece(bins, t),
    })
}

fn ledgers() -> &'static Mutex<BTreeMap<String, VecDeque<Observation>>> {
    static L: OnceLock<Mutex<BTreeMap<String, VecDeque<Observation>>>> = OnceLock::new();
    L.get_or_init(|| Mutex::new(BTreeMap::new()))
}

/// Body of `POST /v1/nexus/epistemic/observe`.
#[derive(Debug, Deserialize)]
pub struct ObserveRequest {
    #[serde(default = "default_ws")]
    pub workspace: String,
    pub domain: String,
    pub confidence: f64,
    pub verified: bool,
    #[serde(default)]
    pub abstained: bool,
}

fn default_ws() -> String {
    "default".into()
}

/// `POST /v1/nexus/epistemic/observe`: records one verifier outcome.
pub async fn handle_epistemic_observe(Json(req): Json<ObserveRequest>) -> Response {
    if !valid_name(&req.workspace) || !valid_name(&req.domain) {
        return refuse(
            StatusCode::BAD_REQUEST,
            "workspace and domain must be [a-z0-9_.-]{1,64}",
        );
    }
    if !req.confidence.is_finite() || !(0.0..=1.0).contains(&req.confidence) {
        return refuse(StatusCode::BAD_REQUEST, "confidence must be in [0, 1]");
    }
    let mut l = ledgers().lock().unwrap_or_else(|p| p.into_inner());
    if !l.contains_key(&req.workspace) && l.len() >= MAX_WORKSPACES {
        return refuse(
            StatusCode::TOO_MANY_REQUESTS,
            "too many workspaces (max 64)",
        );
    }
    let q = l.entry(req.workspace.clone()).or_default();
    if q.len() >= MAX_OBS {
        q.pop_front();
    }
    q.push_back(Observation {
        domain: req.domain,
        confidence: req.confidence,
        verified: req.verified,
        abstained: req.abstained,
    });
    let n = q.len();
    drop(l);
    crate::telemetry_bus::publish(
        "epistemic.observe",
        &crate::telemetry_bus::id_of(&req.workspace),
        crate::telemetry_bus::TelemetryKind::Epistemic,
        req.confidence,
        None,
        false,
    );
    Json(json!({"workspace": req.workspace, "observations": n})).into_response()
}

/// Query of `GET /v1/nexus/epistemic/calibration`.
#[derive(Debug, Deserialize)]
pub struct CalibrationQuery {
    pub workspace: Option<String>,
    pub bins: Option<usize>,
}

/// `GET /v1/nexus/epistemic/calibration?workspace=&bins=`.
pub async fn handle_epistemic_calibration(
    q: Result<Query<CalibrationQuery>, axum::extract::rejection::QueryRejection>,
) -> Response {
    let Ok(Query(q)) = q else {
        return refuse(StatusCode::BAD_REQUEST, "invalid query");
    };
    let ws = q.workspace.unwrap_or_else(default_ws);
    if !valid_name(&ws) {
        return refuse(
            StatusCode::BAD_REQUEST,
            "workspace must be [a-z0-9_.-]{1,64}",
        );
    }
    let l = ledgers().lock().unwrap_or_else(|p| p.into_inner());
    let empty = VecDeque::new();
    let obs = l.get(&ws).unwrap_or(&empty);
    let mut rep = calibration_report(obs, q.bins.unwrap_or(10));
    rep["workspace"] = json!(ws);
    Json(rep).into_response()
}

/// One canary prompt.
#[derive(Debug, Clone, Deserialize)]
pub struct CanaryItem {
    pub prompt: String,
    pub expect: String,
}

/// Body of `POST /v1/nexus/eval/canary`.
#[derive(Debug, Deserialize)]
pub struct CanaryRequest {
    pub model: String,
    pub suite: Vec<CanaryItem>,
    /// When given, the suite must hash to this value (sealed at build time).
    pub sealed_sha256: Option<String>,
    /// Baseline pass rate for the regression gate (default: no gate).
    pub baseline_pass_rate: Option<f32>,
    #[serde(default)]
    pub tolerance: f32,
    pub max_tokens: Option<usize>,
    pub seed: Option<u64>,
}

fn quantile(v: &[f64], q: f64) -> f64 {
    if v.is_empty() {
        return 0.0;
    }
    let mut s = v.to_vec();
    s.sort_by(f64::total_cmp);
    s[((s.len() - 1) as f64 * q).round() as usize]
}

/// Peak resident set (VmHWM) of this process in KiB (Linux), else None.
pub fn peak_rss_kib() -> Option<u64> {
    let s = std::fs::read_to_string("/proc/self/status").ok()?;
    s.lines()
        .find(|l| l.starts_with("VmHWM:"))?
        .split_whitespace()
        .nth(1)?
        .parse()
        .ok()
}

/// `POST /v1/nexus/eval/canary`.
pub async fn handle_eval_canary(
    State(state): State<Arc<RuntimeAppState>>,
    Json(req): Json<CanaryRequest>,
) -> Response {
    if req.suite.is_empty()
        || req.suite.len() > 256
        || req
            .suite
            .iter()
            .any(|c| c.prompt.is_empty() || c.prompt.len() > 4096 || c.expect.len() > 4096)
    {
        return refuse(
            StatusCode::BAD_REQUEST,
            "suite must have 1..=256 prompts of 1..=4096 bytes",
        );
    }
    let max_tokens = req.max_tokens.unwrap_or(16);
    if !(1..=256).contains(&max_tokens)
        || !req.tolerance.is_finite()
        || !(0.0..=1.0).contains(&req.tolerance)
    {
        return refuse(
            StatusCode::BAD_REQUEST,
            "max_tokens 1..=256, tolerance 0..=1",
        );
    }
    if let Some(b) = req.baseline_pass_rate {
        if !(0.0..=1.0).contains(&b) {
            return refuse(
                StatusCode::BAD_REQUEST,
                "baseline_pass_rate must be in [0, 1]",
            );
        }
    }
    let prompts: Vec<(String, String)> = req
        .suite
        .iter()
        .map(|c| (c.prompt.clone(), c.expect.clone()))
        .collect();
    let suite = match crate::fourth_mode_growth::CanarySuite::seal(
        prompts,
        req.baseline_pass_rate.unwrap_or(0.0),
    ) {
        Ok(s) => s,
        Err(e) => return crate::server::api_error_response(e),
    };
    // SECURITY: tamper evidence against the hash sealed at build time (CWE-345).
    if let Some(h) = &req.sealed_sha256 {
        if !h.eq_ignore_ascii_case(&suite.sealed_sha256) {
            return refuse(
                StatusCode::UNPROCESSABLE_ENTITY,
                "canary suite does not match its sealed hash",
            );
        }
    }
    // SECURITY: model resolved strictly inside the models folder (CWE-22).
    if let Err(e) = crate::server::resolve_model_path(&state.models_dir, &req.model) {
        return crate::server::api_error_response(e);
    }
    let engine = match state.get_or_load_engine(&req.model).await {
        Ok(e) => e,
        Err(e) => return crate::server::api_error_response(e),
    };
    let params = GenParams {
        max_tokens,
        temperature: 0.0,
        top_k: 0,
        top_p: 1.0,
        seed: req.seed.unwrap_or(0),
        ..GenParams::default()
    };
    let gate_tol = req.tolerance;
    let gated = req.baseline_pass_rate.is_some();
    let ran = tokio::task::spawn_blocking(move || -> crate::Result<serde_json::Value> {
        let meter = crate::energy_task::RaplMeter::live();
        let e0 = if meter.available() { meter.read().ok() } else { None };
        let mut ttft = Vec::new();
        let mut tps = Vec::new();
        let mut bit_exact = true;
        let mut outputs: BTreeMap<String, String> = BTreeMap::new();
        let mut gen_tokens = 0usize;
        for (p, _) in &suite.prompts {
            let a = engine.generate(p, &params, |_, _| true)?;
            let b = engine.generate(p, &params, |_, _| true)?;
            bit_exact &= a.token_ids == b.token_ids;
            ttft.push(a.ttft_ms);
            ttft.push(b.ttft_ms);
            tps.push(a.tokens_per_sec);
            tps.push(b.tokens_per_sec);
            gen_tokens += a.generated_tokens + b.generated_tokens;
            outputs.insert(p.clone(), a.text);
        }
        let (passed, rate) = suite.gate(gate_tol, |p| outputs.get(p).cloned().unwrap_or_default())?;
        let watt_hours = match (e0, meter.available().then(|| meter.read().ok()).flatten()) {
            (Some(a), Some(b)) => meter.joules_between(&a, &b).ok().map(|j| j / 3600.0),
            _ => None,
        };
        Ok(json!({
            "prompts": suite.prompts.len(),
            "sealed_sha256": suite.sealed_sha256,
            "pass_rate": rate,
            "gate": if gated { json!({"passed": passed, "baseline": suite.baseline_pass_rate, "tolerance": gate_tol}) } else { serde_json::Value::Null },
            "bit_exact_reproducible": bit_exact,
            "runs_per_prompt": 2,
            "generated_tokens": gen_tokens,
            "latency": {
                "ttft_ms_p50": quantile(&ttft, 0.5), "ttft_ms_p95": quantile(&ttft, 0.95),
                "tok_per_sec_p50": quantile(&tps, 0.5), "tok_per_sec_p95": quantile(&tps, 0.95),
            },
            "peak_rss_kib": peak_rss_kib(),
            "peak_vram_bytes": serde_json::Value::Null,
            "watt_hours": watt_hours,
            "energy_note": if watt_hours.is_none() { "RAPL energy counters are not readable on this machine" } else { "RAPL package + DRAM zones" },
        }))
    })
    .await;
    match ran {
        Ok(Ok(v)) => {
            crate::telemetry_bus::publish(
                "eval.canary",
                "suite",
                crate::telemetry_bus::TelemetryKind::Coverage,
                v["pass_rate"].as_f64().unwrap_or(0.0),
                Some(1.0),
                true,
            );
            Json(v).into_response()
        }
        Ok(Err(e)) => crate::server::api_error_response(e),
        Err(_) => refuse(StatusCode::INTERNAL_SERVER_ERROR, "canary run failed"),
    }
}
