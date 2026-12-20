// =============================================================================
// File: crates/nexus-runtime/src/p2p_split.rs
// Purpose: Owner-local read-only status of the gateway's "Split a big model across my GPUs" setup, for the NEXUS
//          Desktop "P2P-AI Network" Split page (roadmap E6). It reports what P2P-AI's own desktop app reports
//          (P2P-AI-Desktop/core/src/split.rs `info`, split sessions doc "From the desktop app"): which model, where
//          it is split, which GPUs, the engine and the last log lines. It does NOT start or stop the split helper.
// Route (behind --enable-p2p-control, management-guarded by the `/v1/nexus/p2p/control` prefix):
//   GET /v1/nexus/p2p/control/split   {configured, helper_found, model_name, arch, layers, split, backend, head_gpu,
//                                      tail_gpu, model_bytes, engine, last_engine, last_engine_reason, *_log[]}
// Inputs:  the gateway's setup folder (`NEXUS_P2P_GATEWAY_SETUP_DIR`, never a request value) and the files
//          `split/state.json`, `split/run.json`, `split/logs/*.log` below it (untrusted text: any program that can
//          write the folder could change them).
// Outputs: JSON with only known fields, strings cleaned and cut, at most 12 log lines per program.
// Security controls:
//   - Deny by default (NIST AC-3, CM-7): off unless --enable-p2p-control, never on the volunteer profile; 409 when
//     no setup folder is configured.
//   - No request input at all: no path, id or body is read from the caller (CWE-22, CWE-73).
//   - Bounded reads (CWE-400): state 64 KiB, run.json 4 KiB, log tails 256 KiB; only regular files, never a link
//     (CWE-59: `symlink_metadata`); only known fields; engine words allow-listed (CWE-20).
//   - Log lines cleaned of control characters and cut to 300 characters (CWE-117); rendered as React text (CWE-79).
//   - Read-only: starting the helper fills both GPUs and is GPU work, which needs the person's yes on the owner's PC
//     (owner GPU rule 2026-12-01, docs/security/gpu-safety-rules.md). Start and Stop are therefore NOT served here.
// Dependencies: nexus-p2p-core (`observe::clean`), serde_json, axum (all already in use).
// =============================================================================

//! Read-only split-model status for the owner's own gateway setup.

use std::io::{Read, Seek, SeekFrom};
use std::path::Path;

use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use nexus_p2p_core::observe::clean;
use serde::Serialize;
use serde_json::{json, Value};

/// Largest state file read.
const MAX_STATE: u64 = 64 * 1024;
/// Largest `run.json` read.
const MAX_RUN: u64 = 4096;
/// Largest log tail read.
const MAX_LOG: u64 = 256 * 1024;
/// Log lines returned per program.
const LOG_LINES: usize = 12;

/// What the Split page shows (the same fields as P2P-AI's `SplitInfo`).
#[derive(Debug, Clone, Default, PartialEq, Serialize)]
pub struct SplitInfo {
    pub configured: bool,
    pub helper_found: bool,
    pub model_name: String,
    pub arch: String,
    pub layers: u64,
    pub split: u64,
    pub backend: String,
    pub head_gpu: u64,
    pub tail_gpu: u64,
    pub model_bytes: u64,
    pub engine: String,
    pub last_engine: String,
    pub last_engine_reason: String,
    pub helper_log: Vec<String>,
    pub tail_log: Vec<String>,
    pub head_log: Vec<String>,
}

/// Reads a regular file (not a link) of at most `max` bytes as text; `None` otherwise.
fn read_small(p: &Path, max: u64) -> Option<String> {
    // SECURITY: `symlink_metadata` does not follow a link planted in the setup folder (CWE-59).
    let m = std::fs::symlink_metadata(p).ok()?;
    if !m.file_type().is_file() || m.len() > max {
        return None;
    }
    std::fs::read_to_string(p).ok()
}

/// Reads at most `max` bytes from the end of a regular file (not a link).
fn read_tail(p: &Path, max: u64) -> Option<String> {
    let m = std::fs::symlink_metadata(p).ok()?;
    if !m.file_type().is_file() {
        return None;
    }
    let mut f = std::fs::File::open(p).ok()?;
    let len = m.len();
    if len > max {
        f.seek(SeekFrom::Start(len - max)).ok()?;
    }
    let mut buf = Vec::new();
    f.take(max).read_to_end(&mut buf).ok()?;
    Some(String::from_utf8_lossy(&buf).into_owned())
}

/// The last [`LOG_LINES`] non-empty lines, each cleaned and cut to 300 characters.
pub fn log_lines(text: &str) -> Vec<String> {
    let lines: Vec<String> = text
        .lines()
        .map(|l| clean(l.trim(), 300))
        .filter(|l| !l.is_empty())
        .collect();
    lines[lines.len().saturating_sub(LOG_LINES)..].to_vec()
}

fn num(v: &Value, k: &str) -> u64 {
    v.get(k).and_then(Value::as_u64).unwrap_or(0)
}

fn text(v: &Value, k: &str, n: usize) -> String {
    v.get(k)
        .and_then(Value::as_str)
        .map(|s| clean(s, n))
        .unwrap_or_default()
}

/// What the split setup below `setup` is. Never fails: a missing or damaged state is `configured: false`.
///
/// # Security
/// `setup` is the operator's folder (environment), not a request value. Every file is read with a size bound and
/// without following links; unknown fields are ignored; the engine words come from a closed list.
pub fn info(setup: &Path) -> SplitInfo {
    let helper = if cfg!(windows) {
        "p2psplit.exe"
    } else {
        "p2psplit"
    };
    let mut out = SplitInfo {
        helper_found: std::fs::symlink_metadata(setup.join("split-bin").join(helper))
            .map(|m| m.file_type().is_file())
            .unwrap_or(false),
        ..Default::default()
    };
    let Some(v) = read_small(&setup.join("split").join("state.json"), MAX_STATE)
        .and_then(|r| serde_json::from_str::<Value>(&r).ok())
    else {
        return out;
    };
    if v.get("schema").and_then(Value::as_str) != Some("p2p-split-local/1") {
        return out;
    }
    out.configured = true;
    out.model_name = text(&v, "model_name", 256);
    out.arch = text(&v, "arch", 64);
    out.backend = text(&v, "backend", 16);
    out.layers = num(&v, "layers");
    out.split = num(&v, "split");
    out.head_gpu = num(&v, "head_gpu");
    out.tail_gpu = num(&v, "tail_gpu");
    out.model_bytes = num(&v, "model_bytes");
    // SECURITY: closed allow-list for the engine word (CWE-20); anything else shows as the default.
    out.engine = match text(&v, "engine", 8).as_str() {
        e @ ("cpp" | "nexus") => e.to_string(),
        _ => "auto".to_string(),
    };
    if let Some(r) = read_small(&setup.join("split").join("run.json"), MAX_RUN)
        .and_then(|raw| serde_json::from_str::<Value>(&raw).ok())
    {
        if let e @ ("cpp" | "nexus") = text(&r, "engine", 8).as_str() {
            out.last_engine = e.to_string();
            out.last_engine_reason = text(&r, "reason", 160);
        }
    }
    let logs = setup.join("split").join("logs");
    let lines = |name: &str| {
        read_tail(&logs.join(name), MAX_LOG)
            .map(|t| log_lines(&t))
            .unwrap_or_default()
    };
    out.helper_log = lines("helper.log");
    out.tail_log = lines("tail.log");
    out.head_log = lines("p2pshard.log");
    out
}

/// `GET /v1/nexus/p2p/control/split`: the split model of the owner's gateway setup (read-only).
pub async fn handle_status() -> Response {
    if !crate::p2p_control::enabled() {
        return (StatusCode::NOT_FOUND, Json(json!({ "error": "P2P control is off; start the runtime with --enable-p2p-control", "code": "p2p_control_off" }))).into_response();
    }
    let Some(dir) = crate::p2p_gateway_admin::setup_dir() else {
        return (
            StatusCode::CONFLICT,
            Json(json!({ "error": "set NEXUS_P2P_GATEWAY_SETUP_DIR to the absolute deploy/volunteer folder of your gateway", "code": "gateway_not_configured" })),
        )
            .into_response();
    };
    // SECURITY: file reads run off the async workers (a slow disk must not stall other routes, CWE-400).
    match tokio::task::spawn_blocking(move || info(&dir)).await {
        Ok(i) => Json(i).into_response(),
        Err(_) => (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({ "error": "the split status read stopped unexpectedly", "code": "internal" }))).into_response(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn log_lines_keep_the_last_twelve_clean_lines() {
        let t: String = (0..30)
            .map(|i| format!("line {i}\u{1b}[31m\n"))
            .collect::<String>()
            + "\n\n";
        let l = log_lines(&t);
        assert_eq!(l.len(), 12);
        assert_eq!(l[11], "line 29[31m");
        assert!(l.iter().all(|s| !s.chars().any(char::is_control)));
        assert!(log_lines(&"x".repeat(900))[0].chars().count() == 300);
    }

    #[test]
    fn missing_or_foreign_state_is_not_configured() {
        let d = std::env::temp_dir().join(format!("nexus-split-unit-{}", std::process::id()));
        std::fs::create_dir_all(d.join("split")).unwrap();
        assert!(!info(&d).configured);
        std::fs::write(
            d.join("split/state.json"),
            r#"{"schema":"other/1","model_name":"m"}"#,
        )
        .unwrap();
        assert!(!info(&d).configured);
        let _ = std::fs::remove_dir_all(&d);
    }
}
