//! Per-request `sla_contract` envelope (fourth mode Domain XIV, `CAP-545`; opt-in per request, 2026-12-07).
//!
//! Security references in this file: CWE-20, ASVS V5.1, CWE-400, NIST SI-10, NIST SI-7, CWE-532 (cited in the comments below).
//!
//! # Purpose
//! Any JSON `POST` to the runtime (chat, completions, Ollama-shaped generate, embeddings, audit and
//! fourth mode routes) may carry a top-level `"sla_contract"` object:
//!
//! ```json
//! {"sla_contract": {"max_ram_mb": 512, "target_tok_per_sec": 45, "max_latency_ms": 2000,
//!                   "min_epistemic_confidence": 0.85, "require_proof_receipt": true,
//!                   "power_profile": "battery_saver"}}
//! ```
//!
//! One middleware ([`sla_contract_middleware`]) reads it before the route sees the request, strips it
//! from the body, and enforces it around the handler:
//!
//! | Field | Enforcement |
//! |---|---|
//! | `max_ram_mb` | refused up front (`503 sla_ram_exceeded`) when this process already uses more; re-measured after the call and reported (`violated` when exceeded). `battery_saver` halves the cap. |
//! | `max_latency_ms` | the handler is cancelled at the deadline (`504 sla_latency_exceeded`). |
//! | `target_tok_per_sec` | measured from `usage.completion_tokens` (or Ollama `eval_count`) over wall time; `violated` when below. |
//! | `min_epistemic_confidence` | the answer's `confidence.mean_top1` must reach it; otherwise the answer is withheld (`422 sla_confidence_below_minimum` / `sla_confidence_unavailable`), i.e. the runtime abstains. |
//! | `require_proof_receipt` | `x-nexus-sla-receipt: nxsla_<sha256>` binds request body, response body and the SLA report. |
//! | `power_profile` | `performance`, `balanced` or `battery_saver` (allow-list). |
//!
//! Every answer that carried a contract gets `x-nexus-sla-verdict: met|violated` and
//! `x-nexus-sla-report` (compact JSON with the measured values).
//!
//! # Trust boundaries
//! The contract is caller input (untrusted). The middleware runs after the management guard, body
//! limits and the P2P profile gate, so it never widens access.
//!
//! # Security controls
//! - `deny_unknown_fields` + numeric ranges + an enum for `power_profile` (CWE-20, ASVS V5.1).
//! - Request and response buffering is capped at 64 MiB (CWE-400); bodies without the
//!   `sla_contract` key pass through unchanged after a byte search (no JSON parse).
//! - Fail closed: a contract that cannot be checked (memory unmeasurable on this OS, confidence
//!   missing, streaming answers) is refused rather than silently ignored (NIST SI-10, SC-5).
//! - The receipt is a SHA-256 integrity binding, not a signature: it proves which bytes the report
//!   describes, not who produced them (NIST SI-7, AU-10 partial).
//! - Reports hold numbers only; no prompt or answer text reaches headers or logs (CWE-532).
//!
//! # Dependencies
//! `axum`, `serde_json`, `sha2`, `tokio` (all already used by the runtime); memory readings come from
//! `nexus_ollama::big_model::mem_sample` (Linux `/proc/self/status`, Windows `K32GetProcessMemoryInfo`).

use std::time::{Duration, Instant};

use axum::body::{to_bytes, Body};
use axum::extract::Request;
use axum::http::{header, HeaderValue, Method, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Top-level body key that carries the contract.
pub const SLA_KEY: &str = "sla_contract";
/// Largest request or response body buffered for SLA checks (64 MiB, CWE-400).
pub const MAX_SLA_BUFFER_BYTES: usize = 64 * 1024 * 1024;
/// Routes whose own body uses an `sla_contract` field with another meaning (the tuner).
const EXEMPT_PATHS: &[&str] = &["/v1/nexus/tuner/sla"];

/// Power profile allow-list.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PowerProfile {
    /// No derating.
    Performance,
    /// No derating (default).
    Balanced,
    /// Halves the RAM cap (same derating the hardware governor applies when hot).
    BatterySaver,
}

/// The per-request contract.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SlaEnvelope {
    /// Process memory cap in MiB (16..=1,048,576).
    #[serde(default)]
    pub max_ram_mb: Option<u64>,
    /// Decode speed target in tokens per second (0 < x <= 100,000).
    #[serde(default)]
    pub target_tok_per_sec: Option<f64>,
    /// Wall-clock deadline in milliseconds (1..=3,600,000).
    #[serde(default)]
    pub max_latency_ms: Option<u64>,
    /// Lowest acceptable answer confidence (0..=1).
    #[serde(default)]
    pub min_epistemic_confidence: Option<f64>,
    /// Attach an `nxsla_` receipt header.
    #[serde(default)]
    pub require_proof_receipt: bool,
    /// Power profile.
    #[serde(default)]
    pub power_profile: Option<PowerProfile>,
}

impl SlaEnvelope {
    /// Range checks (CWE-20).
    pub fn validate(&self) -> Result<(), String> {
        if let Some(m) = self.max_ram_mb {
            if !(16..=1_048_576).contains(&m) {
                return Err("max_ram_mb must be 16..=1048576".into());
            }
        }
        if let Some(t) = self.target_tok_per_sec {
            if !t.is_finite() || t <= 0.0 || t > 100_000.0 {
                return Err("target_tok_per_sec must be > 0 and <= 100000".into());
            }
        }
        if let Some(l) = self.max_latency_ms {
            if !(1..=3_600_000).contains(&l) {
                return Err("max_latency_ms must be 1..=3600000".into());
            }
        }
        if let Some(c) = self.min_epistemic_confidence {
            if !c.is_finite() || !(0.0..=1.0).contains(&c) {
                return Err("min_epistemic_confidence must be in 0..=1".into());
            }
        }
        Ok(())
    }

    /// RAM cap in bytes after the power profile's derating.
    pub fn effective_ram_cap_bytes(&self) -> Option<u64> {
        self.max_ram_mb.map(|mb| {
            let mb = if self.power_profile == Some(PowerProfile::BatterySaver) {
                mb / 2
            } else {
                mb
            };
            mb.saturating_mul(1024 * 1024)
        })
    }

    /// True when the answer body must be read (speed, confidence or receipt).
    pub fn needs_response_body(&self) -> bool {
        self.target_tok_per_sec.is_some()
            || self.min_epistemic_confidence.is_some()
            || self.require_proof_receipt
    }
}

/// Measured values for one request.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct SlaReport {
    /// `met` or `violated`.
    pub verdict: String,
    /// Wall time of the handler in milliseconds.
    pub latency_ms: u64,
    /// Measured decode speed, when the answer reports a token count.
    pub tok_per_sec: Option<f64>,
    /// Answer confidence (`mean_top1`), when the answer reports one.
    pub confidence: Option<f64>,
    /// Process memory after the call, MiB.
    pub ram_mb_after: Option<u64>,
    /// Names of the clauses that were violated.
    pub violations: Vec<String>,
}

/// Finds the contract in a JSON body, validates it and returns the body without it.
///
/// Returns `Ok(None)` when the body has no top-level `sla_contract` (the body is then left untouched).
pub fn extract(body: &[u8]) -> Result<Option<(SlaEnvelope, Vec<u8>)>, String> {
    // Cheap byte search first: most requests carry no contract and are never parsed here.
    let needle = b"\"sla_contract\"";
    if !body.windows(needle.len()).any(|w| w == needle) {
        return Ok(None);
    }
    let mut v: serde_json::Value =
        serde_json::from_slice(body).map_err(|_| "body is not valid JSON".to_string())?;
    let Some(obj) = v.as_object_mut() else {
        return Ok(None);
    };
    let Some(raw) = obj.remove(SLA_KEY) else {
        return Ok(None);
    };
    let env: SlaEnvelope = serde_json::from_value(raw).map_err(|e| format!("sla_contract: {e}"))?;
    env.validate()?;
    let stream = obj.get("stream").and_then(|s| s.as_bool()).unwrap_or(false);
    // SECURITY: a streamed answer cannot be checked for confidence/speed or bound into a receipt
    // before it reaches the caller, so such contracts are refused instead of being ignored.
    if stream && env.needs_response_body() {
        return Err("sla_contract with target_tok_per_sec, min_epistemic_confidence or require_proof_receipt needs \"stream\": false".into());
    }
    let out = serde_json::to_vec(&v).map_err(|_| "could not re-encode body".to_string())?;
    Ok(Some((env, out)))
}

/// Pulls `(completion tokens, confidence)` out of an answer: OpenAI `usage.completion_tokens`,
/// Ollama `eval_count`; `nexus_telemetry.confidence.mean_top1` or `confidence.mean_top1`.
pub fn answer_metrics(body: &[u8]) -> (Option<u64>, Option<f64>) {
    let Ok(v) = serde_json::from_slice::<serde_json::Value>(body) else {
        return (None, None);
    };
    let tokens = v
        .pointer("/usage/completion_tokens")
        .or_else(|| v.get("eval_count"))
        .and_then(|t| t.as_u64());
    let conf = v
        .pointer("/nexus_telemetry/confidence/mean_top1")
        .or_else(|| v.pointer("/confidence/mean_top1"))
        .and_then(|c| c.as_f64())
        .filter(|c| c.is_finite());
    (tokens, conf)
}

/// `nxsla_` + SHA-256 over a domain tag, the request body (without the contract), the response
/// body and the exact `x-nexus-sla-report` header bytes, each length-prefixed.
///
/// The report is hashed as the header text, not re-encoded, so a verifier needs no float
/// re-formatting to reproduce the receipt.
pub fn receipt(request_body: &[u8], response_body: &[u8], report_json: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(b"NXSLA_RECEIPT_V1:");
    for part in [request_body, response_body, report_json] {
        h.update((part.len() as u64).to_le_bytes());
        h.update(part);
    }
    format!("nxsla_{}", hex::encode(h.finalize()))
}

fn process_ram_bytes() -> Option<u64> {
    let s = nexus_ollama::big_model::mem_sample();
    (s.process_private > 0).then_some(s.process_private)
}

fn refuse(status: StatusCode, code: &str, message: &str, report: Option<&SlaReport>) -> Response {
    let mut body =
        serde_json::json!({"error": {"code": code, "message": message, "type": "sla_contract"}});
    if let Some(r) = report {
        body["sla_report"] = serde_json::to_value(r).unwrap_or_default();
    }
    let mut resp = (status, axum::Json(body)).into_response();
    resp.headers_mut()
        .insert("x-nexus-sla-verdict", HeaderValue::from_static("violated"));
    resp
}

fn is_json(ct: Option<&HeaderValue>) -> bool {
    ct.and_then(|v| v.to_str().ok())
        .map(|v| {
            v.split(';')
                .next()
                .unwrap_or("")
                .trim()
                .eq_ignore_ascii_case("application/json")
        })
        .unwrap_or(false)
}

/// Axum middleware that enforces a request's `sla_contract` (see the module docs).
///
/// Requests without a contract pass through unchanged (their body is buffered only for JSON POSTs).
pub async fn sla_contract_middleware(request: Request, next: Next) -> Response {
    if request.method() != Method::POST
        || EXEMPT_PATHS.contains(&request.uri().path())
        || !is_json(request.headers().get(header::CONTENT_TYPE))
    {
        return next.run(request).await;
    }
    let (mut parts, body) = request.into_parts();
    // SECURITY: bounded buffering (CWE-400); outer layers already applied the per-route caps.
    let Ok(bytes) = to_bytes(body, MAX_SLA_BUFFER_BYTES).await else {
        return refuse(
            StatusCode::PAYLOAD_TOO_LARGE,
            "sla_body_too_large",
            "request body exceeds 64 MiB",
            None,
        );
    };
    let (env, new_body) = match extract(&bytes) {
        Ok(None) => {
            return next
                .run(Request::from_parts(parts, Body::from(bytes)))
                .await
        }
        Ok(Some(x)) => x,
        Err(msg) => return refuse(StatusCode::BAD_REQUEST, "sla_contract_invalid", &msg, None),
    };
    parts.headers.remove(header::CONTENT_LENGTH);
    let cap = env.effective_ram_cap_bytes();
    if let Some(cap) = cap {
        match process_ram_bytes() {
            // SECURITY: fail closed when the cap cannot be checked on this platform.
            None => {
                return refuse(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "sla_ram_unmeasurable",
                    "process memory cannot be measured here",
                    None,
                )
            }
            Some(now) if now > cap => {
                let r = SlaReport {
                    verdict: "violated".into(),
                    ram_mb_after: Some(now / (1024 * 1024)),
                    violations: vec!["max_ram_mb".into()],
                    ..SlaReport::default()
                };
                return refuse(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "sla_ram_exceeded",
                    "process memory is already above max_ram_mb",
                    Some(&r),
                );
            }
            Some(_) => {}
        }
    }
    let started = Instant::now();
    let fut = next.run(Request::from_parts(parts, Body::from(new_body.clone())));
    let resp = match env.max_latency_ms {
        Some(ms) => match tokio::time::timeout(Duration::from_millis(ms), fut).await {
            Ok(r) => r,
            Err(_) => {
                // Dropping the handler future cancels it at its next await point.
                let r = SlaReport {
                    verdict: "violated".into(),
                    latency_ms: started.elapsed().as_millis() as u64,
                    violations: vec!["max_latency_ms".into()],
                    ..SlaReport::default()
                };
                return refuse(
                    StatusCode::GATEWAY_TIMEOUT,
                    "sla_latency_exceeded",
                    "the request did not finish within max_latency_ms",
                    Some(&r),
                );
            }
        },
        None => fut.await,
    };
    let elapsed = started.elapsed();
    let mut report = SlaReport {
        latency_ms: elapsed.as_millis() as u64,
        ..SlaReport::default()
    };
    if cap.is_some() {
        let after = process_ram_bytes();
        report.ram_mb_after = after.map(|b| b / (1024 * 1024));
        if let (Some(cap), Some(after)) = (cap, after) {
            if after > cap {
                report.violations.push("max_ram_mb".into());
            }
        }
    }
    let (mut rparts, rbody) = resp.into_parts();
    let mut rbody = Some(rbody);
    let mut out_body: Option<axum::body::Bytes> = None;
    if env.needs_response_body() {
        let success = rparts.status.is_success();
        if !is_json(rparts.headers.get(header::CONTENT_TYPE)) && success {
            return refuse(
                StatusCode::UNPROCESSABLE_ENTITY,
                "sla_unmeasurable_response",
                "this route's answer is not JSON, so the contract cannot be checked",
                None,
            );
        }
        let Ok(b) = to_bytes(rbody.take().unwrap_or_default(), MAX_SLA_BUFFER_BYTES).await else {
            return refuse(
                StatusCode::INTERNAL_SERVER_ERROR,
                "sla_body_too_large",
                "response body exceeds 64 MiB",
                None,
            );
        };
        let (tokens, conf) = answer_metrics(&b);
        report.confidence = conf;
        if let Some(t) = tokens {
            let secs = elapsed.as_secs_f64().max(1e-6);
            report.tok_per_sec = Some(t as f64 / secs);
        }
        if let (Some(target), Some(got)) = (env.target_tok_per_sec, report.tok_per_sec) {
            if got < target {
                report.violations.push("target_tok_per_sec".into());
            }
        }
        if success {
            if let Some(min) = env.min_epistemic_confidence {
                match conf {
                    None => {
                        report.verdict = "violated".into();
                        report.violations.push("min_epistemic_confidence".into());
                        return refuse(StatusCode::UNPROCESSABLE_ENTITY, "sla_confidence_unavailable", "the answer carries no confidence, so min_epistemic_confidence cannot be honoured", Some(&report));
                    }
                    Some(c) if c < min => {
                        report.verdict = "violated".into();
                        report.violations.push("min_epistemic_confidence".into());
                        // SECURITY: abstain: the low-confidence answer text is withheld (CAP-362 behaviour).
                        return refuse(StatusCode::UNPROCESSABLE_ENTITY, "sla_confidence_below_minimum", "answer confidence is below min_epistemic_confidence; the runtime abstains", Some(&report));
                    }
                    Some(_) => {}
                }
            }
        }
        out_body = Some(b);
    }
    report.verdict = if report.violations.is_empty() {
        "met"
    } else {
        "violated"
    }
    .into();
    let h = &mut rparts.headers;
    h.insert(
        "x-nexus-sla-verdict",
        HeaderValue::from_static(if report.violations.is_empty() {
            "met"
        } else {
            "violated"
        }),
    );
    let report_json = serde_json::to_string(&report).unwrap_or_default();
    if let Ok(v) = HeaderValue::from_str(&report_json) {
        h.insert("x-nexus-sla-report", v);
    }
    if let Some(p) = env.power_profile {
        let name = match p {
            PowerProfile::Performance => "performance",
            PowerProfile::Balanced => "balanced",
            PowerProfile::BatterySaver => "battery_saver",
        };
        h.insert("x-nexus-sla-power-profile", HeaderValue::from_static(name));
    }
    match out_body {
        Some(b) => {
            if env.require_proof_receipt {
                if let Ok(v) =
                    HeaderValue::from_str(&receipt(&new_body, &b, report_json.as_bytes()))
                {
                    rparts.headers.insert("x-nexus-sla-receipt", v);
                }
            }
            rparts.headers.remove(header::CONTENT_LENGTH);
            Response::from_parts(rparts, Body::from(b))
        }
        None => Response::from_parts(rparts, rbody.unwrap_or_default()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extract_strips_and_validates() {
        let (env, body) = extract(br#"{"model":"m","sla_contract":{"max_latency_ms":5}}"#)
            .unwrap()
            .unwrap();
        assert_eq!(env.max_latency_ms, Some(5));
        assert_eq!(body, br#"{"model":"m"}"#.to_vec());
        assert!(extract(br#"{"model":"m"}"#).unwrap().is_none());
        assert!(extract(br#"{"sla_contract":{"max_latency_ms":0}}"#).is_err());
        assert!(extract(br#"{"sla_contract":{"bogus":1}}"#).is_err());
        assert!(extract(br#"{"sla_contract":{"power_profile":"turbo"}}"#).is_err());
        assert!(
            extract(br#"{"stream":true,"sla_contract":{"require_proof_receipt":true}}"#).is_err()
        );
        assert!(extract(br#"{"stream":true,"sla_contract":{"max_latency_ms":10}}"#).is_ok());
    }

    #[test]
    fn battery_saver_halves_ram_cap() {
        let e = SlaEnvelope {
            max_ram_mb: Some(512),
            target_tok_per_sec: None,
            max_latency_ms: None,
            min_epistemic_confidence: None,
            require_proof_receipt: false,
            power_profile: Some(PowerProfile::BatterySaver),
        };
        assert_eq!(e.effective_ram_cap_bytes(), Some(256 * 1024 * 1024));
    }
}
