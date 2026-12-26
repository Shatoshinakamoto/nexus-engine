// =============================================================================
// File: crates/nexus-runtime/src/xiv_pin.rs
// Purpose: Fourth mode Domain XIV grid endpoint 3, `POST /v1/nexus/slices/pin` (2026-12-12):
//   permanent DRAM pinning of selected domain Micro-Cell clusters of a model file. A cluster is a
//   run of 4 KiB cells (the `.nxm` cell-major tile size) of a file in the models folder; pinning maps
//   the cells read-only and locks them in RAM (mlock on Unix, VirtualLock on Windows; see xiv_pin_os.rs), so the
//   OS can neither page them out nor drop
//   them under memory pressure. Pins stay until `action: "unpin"` or process exit.
//   Residency is measured after locking (mincore / QueryWorkingSetEx), and the SHA-256 of the pinned bytes is returned
//   so a caller can check that the pinned cells are the ones it meant.
// Inputs:  JSON body (untrusted): action pin|unpin|list, pin_id, file, domain, cells [[first, last]], tier.
// Outputs: JSON report (pins, bytes locked, resident pages, limits).
// Trust boundary: HTTP client -> runtime. Management route (token when configured; CWE-306).
// Security controls:
//   - CWE-22 / CWE-59: `file` is `[A-Za-z0-9._-]{1,128}`, no leading dot, canonicalised strictly inside
//     the models folder; symlinks that leave it are refused.
//   - CWE-400 / NIST SC-5: at most 64 clusters per request, 256 pins, and a global byte cap
//     (`NEXUS_PIN_MAX_BYTES`, default 256 MiB, max 16 GiB). mlock beyond RLIMIT_MEMLOCK fails closed
//     and a Windows working-set quota refusal
//     (after one bounded raise) both fail closed (507 `pin_limit`, nothing kept), so one caller cannot exhaust physical memory.
//   - CWE-129: cell ranges are checked against the file length with checked arithmetic.
//   - The map is read-only (PROT_READ): a pin can never write to the model file.
//   - GPU rule (docs/security/gpu-safety-rules.md): `tier: "vram"` is refused (501); no GPU device is
//     created here.
// Dependencies: memmap2 (workspace, already used); OS calls live in xiv_pin_os.rs (libc / windows-sys). No new crate.
// =============================================================================

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use axum::extract::State;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use crate::server::RuntimeAppState;

/// Size of one Micro-Cell (the `.nxm` cell-major tile size).
pub const CELL_BYTES: u64 = 4096;
/// Default global cap on pinned bytes.
pub const DEFAULT_PIN_MAX_BYTES: u64 = 256 << 20;
const MAX_CLUSTERS: usize = 64;
const MAX_PINS: usize = 256;

/// Body of `POST /v1/nexus/slices/pin`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PinRequest {
    /// `pin` (default), `unpin` or `list`.
    #[serde(default)]
    pub action: Option<String>,
    /// Caller-chosen pin id, `[A-Za-z0-9_-]{1,64}` (needed for pin and unpin).
    #[serde(default)]
    pub pin_id: Option<String>,
    /// Model file name in the models folder (pin).
    #[serde(default)]
    pub file: Option<String>,
    /// Domain label of the clusters (free text, at most 64 bytes; echoed, never interpreted).
    #[serde(default)]
    pub domain: Option<String>,
    /// Inclusive 4 KiB cell index ranges `[first, last]` (pin).
    #[serde(default)]
    pub cells: Vec<[u64; 2]>,
    /// `dram` (default). `vram` is refused: GPU work needs the owner's yes and a PC pass.
    #[serde(default)]
    pub tier: Option<String>,
}

/// One live pin: the locked read-only maps of its clusters.
struct Pin {
    file: String,
    domain: String,
    cells: Vec<[u64; 2]>,
    bytes: u64,
    sha256: String,
    pinned_at_ms: u64,
    // Kept alive on purpose: dropping a LockedMap unlocks it (and undoes any Windows working-set raise).
    maps: Vec<crate::xiv_pin_os::LockedMap>,
}

impl Pin {
    fn report(&self, id: &str) -> Value {
        let resident: u64 = self.maps.iter().map(|m| m.resident_bytes()).sum();
        json!({"pin_id": id, "file": self.file, "domain": self.domain, "cells": self.cells, "bytes": self.bytes,
               "resident_bytes": resident, "sha256": self.sha256, "pinned_at_ms": self.pinned_at_ms, "tier": "dram"})
    }
}

/// Process-wide pin table.
#[derive(Default)]
pub struct PinRegistry {
    pins: Mutex<BTreeMap<String, Pin>>,
}

/// Global pin table (one per process: locked memory is a process resource).
pub fn registry() -> &'static PinRegistry {
    static R: std::sync::OnceLock<PinRegistry> = std::sync::OnceLock::new();
    R.get_or_init(PinRegistry::default)
}

/// Byte cap: `NEXUS_PIN_MAX_BYTES` (4096 ..= 16 GiB), else 256 MiB. Out-of-range values are ignored (cap can't be lifted).
pub fn max_pin_bytes() -> u64 {
    std::env::var("NEXUS_PIN_MAX_BYTES")
        .ok()
        // A bare number is bytes; `512MiB` works too (OMS-E4).
        .and_then(|v| nexus_sheet::quantity::whole(&v, "B", "B", CELL_BYTES, 16 << 30).ok())
        .unwrap_or(DEFAULT_PIN_MAX_BYTES)
}

fn err(status: StatusCode, code: &str, msg: &str) -> Response {
    (
        status,
        Json(json!({"error": {"code": code, "message": msg}})),
    )
        .into_response()
}

fn valid_id(s: &str) -> bool {
    (1..=64).contains(&s.len())
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

/// Resolves `name` strictly inside `models_dir` (CWE-22 / CWE-59); the file must exist.
fn inside(models_dir: &Path, name: &str) -> Option<PathBuf> {
    let ok = (1..=128).contains(&name.len())
        && !name.starts_with('.')
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b));
    if !ok {
        return None;
    }
    let root = models_dir.canonicalize().ok()?;
    let c = root.join(name).canonicalize().ok()?;
    // SECURITY: a symlink inside the folder that points outside it is refused (CWE-59).
    (c.starts_with(&root) && c.is_file()).then_some(c)
}

fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// Pins the clusters of `req` (synchronous; call on a blocking thread).
pub fn pin(
    models_dir: &Path,
    req: &PinRequest,
) -> Result<Value, (StatusCode, &'static str, String)> {
    let bad = |m: &str| (StatusCode::BAD_REQUEST, "invalid_request", m.to_string());
    let id = req
        .pin_id
        .as_deref()
        .filter(|s| valid_id(s))
        .ok_or_else(|| bad("pin_id must be 1..=64 chars of [A-Za-z0-9_-]"))?;
    match req.tier.as_deref().unwrap_or("dram") {
        "dram" => {}
        // SECURITY: no GPU device is created without the owner's yes (GPU safety rule 2026-12-01).
        "vram" => {
            return Err((
                StatusCode::NOT_IMPLEMENTED,
                "tier_unavailable",
                "VRAM pinning needs a GPU pass on the owner's PC; use tier dram".into(),
            ))
        }
        _ => return Err(bad("tier must be dram or vram")),
    }
    let domain = req.domain.clone().unwrap_or_default();
    if domain.len() > 64 || domain.chars().any(char::is_control) {
        return Err(bad("domain is at most 64 bytes without control characters"));
    }
    if req.cells.is_empty() || req.cells.len() > MAX_CLUSTERS {
        return Err(bad("cells: 1..=64 inclusive ranges [first, last]"));
    }
    let name = req.file.as_deref().ok_or_else(|| bad("file is required"))?;
    let path = inside(models_dir, name).ok_or((
        StatusCode::NOT_FOUND,
        "not_found",
        "file not found in the models folder".to_string(),
    ))?;
    let file = std::fs::File::open(&path).map_err(|_| {
        (
            StatusCode::NOT_FOUND,
            "not_found",
            "file cannot be opened".to_string(),
        )
    })?;
    let flen = file.metadata().map(|m| m.len()).unwrap_or(0);
    // Validate every range before touching memory (CWE-129, checked arithmetic).
    let mut spans = Vec::with_capacity(req.cells.len());
    let mut total = 0u64;
    for [first, last] in &req.cells {
        if last < first {
            return Err(bad("a range has last < first"));
        }
        let off = first
            .checked_mul(CELL_BYTES)
            .ok_or_else(|| bad("cell index overflow"))?;
        let end = last
            .checked_add(1)
            .and_then(|l| l.checked_mul(CELL_BYTES))
            .ok_or_else(|| bad("cell index overflow"))?
            .min(flen);
        if off >= flen || end <= off {
            return Err(bad("a range lies past the end of the file"));
        }
        total = total
            .checked_add(end - off)
            .ok_or_else(|| bad("size overflow"))?;
        spans.push((off, end - off));
    }
    let mut pins = registry().pins.lock().unwrap_or_else(|p| p.into_inner());
    if pins.contains_key(id) {
        return Err((
            StatusCode::CONFLICT,
            "pin_exists",
            "pin_id is already pinned; unpin it first".into(),
        ));
    }
    if pins.len() >= MAX_PINS {
        return Err((
            StatusCode::INSUFFICIENT_STORAGE,
            "pin_limit",
            "too many pins".into(),
        ));
    }
    let used: u64 = pins.values().map(|p| p.bytes).sum();
    let cap = max_pin_bytes();
    if used + total > cap {
        return Err((
            StatusCode::INSUFFICIENT_STORAGE,
            "pin_limit",
            format!("pinning {total} bytes would exceed the {cap}-byte cap ({used} in use)"),
        ));
    }
    let mut maps = Vec::with_capacity(spans.len());
    let mut h = Sha256::new();
    for (off, len) in spans {
        // SAFETY: read-only private map of a regular file; the bytes are only read. A concurrent truncation by another
        // process could fault (SIGBUS), the usual mmap caveat; model files are written once and not truncated in place.
        let m = unsafe {
            memmap2::MmapOptions::new()
                .offset(off)
                .len(len as usize)
                .map(&file)
        }
        .map_err(|_| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                "map_failed",
                "cannot map the cells".to_string(),
            )
        })?;
        // SECURITY: fail closed: nothing stays pinned when the OS refuses the lock (RLIMIT_MEMLOCK on Unix,
        // working-set quota on Windows); maps locked earlier in this request are released as `maps` drops.
        let m = crate::xiv_pin_os::LockedMap::lock(m).map_err(|why| {
            (
                StatusCode::INSUFFICIENT_STORAGE,
                "pin_limit",
                format!("the OS refused to lock {len} bytes: {why}"),
            )
        })?;
        h.update(m.bytes());
        maps.push(m);
    }
    let p = Pin {
        file: name.to_string(),
        domain,
        cells: req.cells.clone(),
        bytes: total,
        sha256: hex::encode(h.finalize()),
        pinned_at_ms: now_ms(),
        maps,
    };
    let rep = p.report(id);
    pins.insert(id.to_string(), p);
    let used_now = used + total;
    Ok(json!({"pinned": true, "pin": rep, "pinned_bytes_total": used_now, "cap_bytes": cap}))
}

fn list() -> Value {
    let pins = registry().pins.lock().unwrap_or_else(|p| p.into_inner());
    let all: Vec<Value> = pins.iter().map(|(k, p)| p.report(k)).collect();
    json!({"pins": all, "pinned_bytes_total": pins.values().map(|p| p.bytes).sum::<u64>(), "cap_bytes": max_pin_bytes()})
}

/// `POST /v1/nexus/slices/pin`: pin, unpin or list DRAM-pinned Micro-Cell clusters.
pub async fn handle_slices_pin(
    State(state): State<Arc<RuntimeAppState>>,
    Json(req): Json<PinRequest>,
) -> Response {
    match req.action.as_deref().unwrap_or("pin") {
        "list" => Json(list()).into_response(),
        "unpin" => {
            let Some(id) = req.pin_id.as_deref().filter(|s| valid_id(s)) else {
                return err(
                    StatusCode::BAD_REQUEST,
                    "invalid_request",
                    "pin_id must be 1..=64 chars of [A-Za-z0-9_-]",
                );
            };
            // Dropping the maps unmaps them, which releases the locks.
            let removed = registry()
                .pins
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .remove(id);
            match removed {
                Some(p) => {
                    Json(json!({"unpinned": true, "pin_id": id, "bytes": p.bytes})).into_response()
                }
                None => err(StatusCode::NOT_FOUND, "not_found", "no such pin"),
            }
        }
        "pin" => {
            let dir = state.models_dir.clone();
            match tokio::task::spawn_blocking(move || pin(&dir, &req)).await {
                Ok(Ok(v)) => Json(v).into_response(),
                Ok(Err((s, c, m))) => err(s, c, &m),
                Err(_) => err(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "pin_failed",
                    "pin task failed",
                ),
            }
        }
        _ => err(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "action must be pin, unpin or list",
        ),
    }
}
