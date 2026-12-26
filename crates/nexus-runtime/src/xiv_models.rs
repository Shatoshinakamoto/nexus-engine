// =============================================================================
// Security references in this file: CWE-306, CWE-22, CWE-59, CWE-345, NIST SI-7, CWE-400, CWE-73, CWE-639 (cited in the comments below).
//
// File: crates/nexus-runtime/src/xiv_models.rs
// Purpose: Fourth mode Domain XIV model-assembly developer API (2026-12-08, lead thread):
//   - CAP-534 `POST /v1/nexus/convert/stream`: converts an Ollama store model (`ollama:<name:tag>`), a
//     GGUF file or a HuggingFace safetensors folder from the models folder into an `.nxm` v2 container
//     (SEG 2 = SafeTensors-NX wire) and streams Server-Sent Events while it runs: source resolution,
//     a streamed SHA-256 pass over the source with byte progress (Ollama blobs must match their
//     digest), compile, read-back verification, and a fidelity scorecard (per-tensor cosine / MSE,
//     worst tensors) plus the measured peak RSS growth against the 512 MiB ceiling.
//   - CAP-536 `POST /v1/nexus/chimera/graft`: builds a chimera from a base HF folder and donor folders:
//     each planned tensor is taken from its donor; with `align` the donor's residual-stream basis is
//     mapped onto the base's through the CAP-405 universal anchor subspace (orthogonal Procrustes on
//     shared-vocabulary embedding rows), rotating exactly the hidden axes each tensor kind carries;
//     the result is packaged as one `.nxm` v2 container with a provenance sidecar.
// Inputs:  JSON bodies (untrusted); model files under the models folder; the Ollama store named by
//          NEXUS_OLLAMA_MODELS (default `<models>/ollama`).
// Outputs: `.nxm` files and `<out>.chimera.json` in the models folder; SSE events / JSON reports.
// Trust boundary: HTTP client -> runtime. Management routes (token when configured; CWE-306).
// Security controls:
//   - CWE-22 / CWE-59: every source and output name is `[A-Za-z0-9._-]{1,128}` (no separators, no
//     leading dot) and is canonicalised under the models folder; Ollama blobs come from the manifest
//     parser that already refuses unsafe digests.
//   - CWE-345 / NIST SI-7: Ollama blobs are re-hashed and must match their digest before compiling;
//     outputs are verified (preimage SHA-256) after writing.
//   - CWE-400: output size cap (default 2 GiB, max 64 GiB); chimera tensors capped at 512 Mi values;
//     at most 8 donors and 4096 plan rows; one conversion at a time per process.
//   - CWE-73: output may not alias the source (checked by the compiler); output extension `.nxm`.
// Dependencies: nexus-ollama (compile_*_to_nxm_v2, SafetensorsModel, Ollama manifests),
//   crate::anchor_subspace (AnchorMap, translate), crate::fourth_mode_assimilation (export_safetensors).
//   No new crate.
// =============================================================================

use std::collections::BTreeMap;
use std::convert::Infallible;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Instant;

use axum::extract::State;
use axum::http::StatusCode;
use axum::response::sse::{Event, Sse};
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde::Deserialize;
use serde_json::json;
use sha2::{Digest, Sha256};

use crate::server::RuntimeAppState;

/// RAM ceiling CAP-534 promises for a conversion (measured as peak RSS growth).
pub const CONVERT_RAM_CEILING_BYTES: u64 = 512 * 1024 * 1024;
const MAX_CHIMERA_VALUES: usize = 512 * 1024 * 1024 / 4;

fn refuse(status: StatusCode, msg: &str) -> Response {
    (
        status,
        Json(json!({"error": {"message": msg, "type": "invalid_request_error"}})),
    )
        .into_response()
}

fn valid_file_name(s: &str) -> bool {
    (1..=128).contains(&s.len())
        && !s.starts_with('.')
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
}

/// Resolves `name` strictly inside `models_dir` (CWE-22 / CWE-59).
fn inside(models_dir: &Path, name: &str) -> Result<PathBuf, &'static str> {
    if !valid_file_name(name) {
        return Err("names are [A-Za-z0-9._-]{1,128} without a leading dot");
    }
    let root = models_dir
        .canonicalize()
        .map_err(|_| "models folder missing")?;
    let p = root.join(name);
    if let Ok(c) = p.canonicalize() {
        if !c.starts_with(&root) {
            return Err("path leaves the models folder");
        }
        return Ok(c);
    }
    Ok(p)
}

/// Peak resident set (VmHWM) in bytes, Linux only.
fn vm_hwm_bytes() -> Option<u64> {
    let s = std::fs::read_to_string("/proc/self/status").ok()?;
    let line = s.lines().find(|l| l.starts_with("VmHWM:"))?;
    line.split_whitespace()
        .nth(1)?
        .parse::<u64>()
        .ok()
        .map(|k| k * 1024)
}

/// Current resident set (VmRSS) in bytes, Linux only.
fn vm_rss_bytes() -> Option<u64> {
    let s = std::fs::read_to_string("/proc/self/status").ok()?;
    let line = s.lines().find(|l| l.starts_with("VmRSS:"))?;
    line.split_whitespace()
        .nth(1)?
        .parse::<u64>()
        .ok()
        .map(|k| k * 1024)
}

fn policy(name: Option<&str>) -> Option<nexus_ollama::QuantPolicy> {
    use nexus_ollama::QuantPolicy as Q;
    Some(match name.unwrap_or("q8_0") {
        "q8_0" => Q::Q8_0,
        "q4_0" => Q::Q4_0,
        "f16" => Q::F16,
        "ternary_hybrid" => Q::TernaryHybrid,
        "ternary_all" => Q::TernaryAll,
        _ => return None,
    })
}

fn scorecard(r: &nexus_ollama::NxMCompileReport) -> serde_json::Value {
    let mut worst: Vec<&nexus_ollama::FidelityEntry> = r.fidelity_report.iter().collect();
    worst.sort_by(|a, b| {
        a.cosine_similarity
            .partial_cmp(&b.cosine_similarity)
            .unwrap_or(std::cmp::Ordering::Equal)
    });
    json!({
        "tensors": r.fidelity_report.len(),
        "mean_cosine": r.mean_cosine_similarity,
        "mean_mse": r.mean_mse,
        "min_cosine": worst.first().map(|w| w.cosine_similarity),
        "worst": worst.iter().take(5).map(|w| json!({"name": w.name, "cosine": w.cosine_similarity, "mse": w.mse, "target_dtype": w.target_dtype})).collect::<Vec<_>>(),
        "file_sha256": r.file_sha256,
        "file_size_bytes": r.file_size_bytes,
    })
}

// ----------------------------------------------------------------------------- CAP-534

/// Body of `POST /v1/nexus/convert/stream`.
#[derive(Debug, Deserialize)]
pub struct ConvertStream {
    /// `ollama:<name:tag>`, a `.gguf` file name or a safetensors folder name in the models folder.
    pub source: String,
    /// Output `.nxm` file name in the models folder.
    pub out: String,
    /// `q8_0` (default), `q4_0`, `f16`, `ternary_hybrid`, `ternary_all`.
    pub policy: Option<String>,
    pub group_size: Option<usize>,
    pub max_bytes: Option<u64>,
}

enum Src {
    Gguf(PathBuf),
    Hf(PathBuf),
}

fn ollama_root(models_dir: &Path) -> PathBuf {
    std::env::var_os("NEXUS_OLLAMA_MODELS")
        .map(PathBuf::from)
        .unwrap_or_else(|| models_dir.join("ollama"))
}

/// One conversion at a time per process (CWE-400).
fn convert_gate() -> &'static tokio::sync::Semaphore {
    static G: std::sync::OnceLock<tokio::sync::Semaphore> = std::sync::OnceLock::new();
    G.get_or_init(|| tokio::sync::Semaphore::new(1))
}

/// `POST /v1/nexus/convert/stream`: SSE progress of a streaming conversion.
pub async fn handle_convert_stream(
    State(state): State<Arc<RuntimeAppState>>,
    scope: Option<axum::Extension<crate::xiv_layer::TenantScope>>,
    Json(req): Json<ConvertStream>,
) -> Response {
    // Profile row 1837: a tenant converts only inside its own model folder; its job id is registered under its prefix.
    let scope = scope.map(|axum::Extension(t)| t);
    let mdir = match crate::xiv_tenant_models::models_dir_for(&state.models_dir, scope.as_ref()) {
        Ok(d) => d,
        Err(e) => return refuse(StatusCode::INTERNAL_SERVER_ERROR, e),
    };
    let job_prefix = scope.as_ref().map(|t| t.0.clone()).unwrap_or_default();
    let Some(pol) = policy(req.policy.as_deref()) else {
        return refuse(
            StatusCode::BAD_REQUEST,
            "policy is q8_0, q4_0, f16, ternary_hybrid or ternary_all",
        );
    };
    let group_size = req.group_size.unwrap_or(32);
    let max_bytes = req.max_bytes.unwrap_or(2 << 30);
    if !(group_size == 32 || group_size == 64 || group_size == 128)
        || !(1 << 20..=64 << 30).contains(&max_bytes)
    {
        return refuse(
            StatusCode::BAD_REQUEST,
            "group_size 32/64/128, max_bytes 1 MiB..=64 GiB",
        );
    }
    if !req.out.ends_with(".nxm") {
        return refuse(StatusCode::BAD_REQUEST, "out must end with .nxm");
    }
    let out = match inside(&mdir, &req.out) {
        Ok(p) => p,
        Err(e) => return refuse(StatusCode::BAD_REQUEST, e),
    };
    // Resolve the source before any event is sent, so bad requests get a plain 4xx.
    let (src, expect_digest, label) = if let Some(r) = req.source.strip_prefix("ollama:") {
        // SECURITY: the Ollama store is shared by every caller; a tenant-scoped call reads only its own folder (CWE-639).
        if scope.is_some() {
            return refuse(
                StatusCode::FORBIDDEN,
                "with a tenant scope the source must be a file in the tenant's own model folder",
            );
        }
        let root = ollama_root(&state.models_dir);
        let list = match nexus_ollama::ollama::list_ollama_models(&root) {
            Ok(l) => l,
            Err(_) => {
                return refuse(
                    StatusCode::NOT_FOUND,
                    "no Ollama store (set NEXUS_OLLAMA_MODELS)",
                )
            }
        };
        match list
            .into_iter()
            .find(|m| m.full_ref == r || m.full_ref == format!("{r}:latest"))
        {
            Some(m) => (
                Src::Gguf(m.model_blob_path.clone()),
                Some(m.model_digest.clone()),
                format!("ollama:{}", m.full_ref),
            ),
            None => return refuse(StatusCode::NOT_FOUND, "no such Ollama model"),
        }
    } else {
        let p = match inside(&mdir, &req.source) {
            Ok(p) => p,
            Err(e) => return refuse(StatusCode::BAD_REQUEST, e),
        };
        if p.is_dir() {
            (Src::Hf(p), None, req.source.clone())
        } else if p.is_file() && req.source.ends_with(".gguf") {
            (Src::Gguf(p), None, req.source.clone())
        } else {
            return refuse(
                StatusCode::NOT_FOUND,
                "source is not a .gguf file or safetensors folder in the models folder",
            );
        }
    };
    let Ok(permit) = convert_gate().try_acquire() else {
        return refuse(
            StatusCode::TOO_MANY_REQUESTS,
            "a conversion is already running",
        );
    };
    drop(permit);
    let (tx, rx) = tokio::sync::mpsc::channel::<serde_json::Value>(64);
    let opts = nexus_ollama::CompileOptions {
        policy: pol,
        group_size,
        verify_digest: false,
    };
    tokio::spawn(async move {
        let Ok(_permit) = convert_gate().acquire().await else {
            return;
        };
        let tx2 = tx.clone();
        let job_id = format!(
            "job_{}",
            &hex::encode(Sha256::digest(
                format!(
                    "{label}|{:?}|{}",
                    std::time::SystemTime::now(),
                    std::process::id()
                )
                .as_bytes()
            ))[..16]
        );
        let jid = job_id.clone();
        let res = tokio::task::spawn_blocking(move || -> Result<serde_json::Value, String> {
            let send = |v: serde_json::Value| {
                let _ = tx2.blocking_send(v);
            };
            let t0 = Instant::now();
            let rss0 = vm_rss_bytes().unwrap_or(0);
            let hwm0 = vm_hwm_bytes().unwrap_or(0);
            send(json!({"phase": "resolve", "job_id": jid, "source": label, "kind": match &src { Src::Gguf(_) => "gguf", Src::Hf(_) => "safetensors" }}));
            // Streamed SHA-256 pass with byte progress (4 MiB buffer, never the whole file).
            let files: Vec<PathBuf> = match &src {
                Src::Gguf(p) => vec![p.clone()],
                Src::Hf(d) => {
                    let mut v: Vec<PathBuf> = std::fs::read_dir(d).map_err(|_| "cannot list source folder")?.filter_map(|e| e.ok().map(|e| e.path())).filter(|p| p.is_file() && p.extension().is_some_and(|x| x == "safetensors")).collect();
                    v.sort();
                    v
                }
            };
            let total: u64 = files.iter().filter_map(|f| f.metadata().ok()).map(|m| m.len()).sum();
            let mut done = 0u64;
            let mut digest = String::new();
            // CAP-195: one identity for the whole source: its own SHA-256 for one file, the SHA-256 over the
            // per-file digests (in name order) for a folder of shards.
            let mut folder_id = Sha256::new();
            for f in &files {
                use std::io::Read;
                let mut h = Sha256::new();
                let mut file = std::fs::File::open(f).map_err(|_| "cannot open source")?;
                let mut buf = vec![0u8; 4 << 20];
                let mut last = Instant::now();
                loop {
                    let k = file.read(&mut buf).map_err(|_| "read failed")?;
                    if k == 0 {
                        break;
                    }
                    h.update(&buf[..k]);
                    done += k as u64;
                    if last.elapsed().as_millis() >= 100 {
                        send(json!({"phase": "hash", "bytes_done": done, "bytes_total": total}));
                        last = Instant::now();
                    }
                }
                digest = format!("sha256:{}", hex::encode(h.finalize()));
                folder_id.update(digest.as_bytes());
            }
            let source_id = if files.len() == 1 {
                digest.trim_start_matches("sha256:").to_string()
            } else {
                hex::encode(folder_id.finalize())
            };
            send(json!({"phase": "hash", "bytes_done": done, "bytes_total": total, "sha256": digest}));
            // SECURITY: an Ollama blob must hash to its manifest digest (CWE-345).
            if let Some(want) = &expect_digest {
                if want != &digest {
                    return Err("Ollama blob does not match its manifest digest".into());
                }
            }
            send(json!({"phase": "compile", "policy": format!("{:?}", opts.policy), "group_size": opts.group_size}));
            let report = match &src {
                Src::Gguf(p) => nexus_ollama::compile_gguf_to_nxm_v2(p, &out, &opts, max_bytes),
                Src::Hf(d) => nexus_ollama::compile_safetensors_to_nxm_v2(d, &out, &opts, max_bytes),
            }
            .map_err(|e| format!("compile failed: {e}"))?;
            let bytes = std::fs::read(&out).map_err(|_| "cannot read output back")?;
            let verified = nexus_ollama::verify_nxm_v2_preimage_sha256(&bytes).unwrap_or(false) && hex::encode(Sha256::digest(&bytes)) == report.file_sha256;
            drop(bytes);
            send(json!({"phase": "verify", "preimage_ok": verified}));
            if !verified {
                let _ = std::fs::remove_file(&out);
                return Err("output failed read-back verification".into());
            }
            // Peak RSS growth during this conversion (VmHWM is a process-wide high-water mark, so
            // the growth is an upper bound only when nothing else ran; reported, not enforced).
            let hwm1 = vm_hwm_bytes().unwrap_or(0);
            let growth = hwm1.saturating_sub(hwm0.max(rss0));
            let card = scorecard(&report);
            register_scorecard(&format!("{job_prefix}{jid}"), card.clone());
            // CAP-195: a signed statement "this source became this output with this recipe". The key is this
            // runtime's own Ed25519 key (new at every start); `POST /v1/nexus/convert/verify-provenance` checks it.
            let recipe = format!("nexus-convert policy={:?} group_size={}", opts.policy, opts.group_size);
            let provenance = crate::fourth_mode_assimilation::sign_conversion_digests(&source_id, &recipe, &report.file_sha256, crate::fourth_mode_api::runtime_key())
                .map_err(|_| "could not sign the conversion statement")?;
            Ok(json!({"phase": "done", "job_id": jid, "provenance": provenance, "out": out.file_name().map(|f| f.to_string_lossy().to_string()), "scorecard": card, "peak_rss_growth_bytes": growth, "ram_ceiling_bytes": CONVERT_RAM_CEILING_BYTES, "within_ram_ceiling": growth <= CONVERT_RAM_CEILING_BYTES, "elapsed_ms": t0.elapsed().as_secs_f64() * 1e3}))
        })
        .await;
        let last = match res {
            Ok(Ok(v)) => v,
            Ok(Err(e)) => json!({"phase": "error", "message": e}),
            Err(_) => json!({"phase": "error", "message": "conversion task failed"}),
        };
        let _ = tx.send(last).await;
    });
    let stream = futures_util::stream::unfold(rx, |mut rx| async move {
        rx.recv().await.map(|v| {
            (
                Ok::<Event, Infallible>(
                    Event::default()
                        .event(v["phase"].as_str().unwrap_or("progress"))
                        .data(v.to_string()),
                ),
                rx,
            )
        })
    });
    Sse::new(stream).into_response()
}

// ----------------------------------------------------------------------------- CAP-536

#[derive(Debug, Clone, Deserialize)]
pub struct GraftRow {
    /// Tensor name in the base model.
    pub target: String,
    /// Donor folder name (must be listed in `donors`).
    pub donor: String,
    /// Tensor name in the donor (defaults to `target`).
    pub tensor: Option<String>,
}

/// Body of `POST /v1/nexus/chimera/graft`.
#[derive(Debug, Deserialize)]
pub struct GraftRequest {
    pub base: String,
    pub donors: Vec<String>,
    pub plan: Vec<GraftRow>,
    /// Align donors to the base through the anchor subspace (default true).
    pub align: Option<bool>,
    /// Shared-vocabulary embedding rows used as anchors (default 128, >= hidden size).
    pub anchor_rows: Option<usize>,
    pub out: String,
    pub policy: Option<String>,
}

/// Which axes of a tensor are residual-stream (hidden) vectors, by tensor kind (Llama/Qwen naming):
/// rows of embeddings, lm_head and every projection that READS the residual stream; columns of
/// projections that WRITE it (o_proj, down_proj). Anything else is not rotation-covariant.
fn hidden_axes(name: &str, shape: &[usize], d: usize) -> (bool, bool) {
    if shape.len() != 2 {
        return (false, false);
    }
    let writes = name.contains("o_proj") || name.contains("down_proj");
    if writes {
        return (false, shape[0] == d);
    }
    let reads = name.contains("embed_tokens")
        || name.contains("lm_head")
        || name.contains("q_proj")
        || name.contains("k_proj")
        || name.contains("v_proj")
        || name.contains("gate_proj")
        || name.contains("up_proj")
        || name.ends_with("mlp.gate.weight")
        || name.contains("router");
    (reads && shape[1] == d, false)
}

fn cosf(a: &[f32], b: &[f32]) -> f64 {
    let (mut d, mut na, mut nb) = (0f64, 0f64, 0f64);
    for (x, y) in a.iter().zip(b) {
        d += *x as f64 * *y as f64;
        na += (*x as f64).powi(2);
        nb += (*y as f64).powi(2);
    }
    if na == 0.0 || nb == 0.0 {
        0.0
    } else {
        d / (na.sqrt() * nb.sqrt())
    }
}

fn embed_name(m: &nexus_ollama::SafetensorsModel) -> Option<(String, usize, usize)> {
    m.tensors
        .iter()
        .find(|t| t.name.ends_with("embed_tokens.weight") && t.shape.len() == 2)
        .map(|t| (t.name.clone(), t.shape[0], t.shape[1]))
}

/// Builds the chimera; synchronous (call on a blocking thread).
pub fn graft(
    models_dir: &Path,
    req: &GraftRequest,
) -> Result<serde_json::Value, (StatusCode, String)> {
    let e400 = |m: &str| (StatusCode::BAD_REQUEST, m.to_string());
    let t0 = Instant::now();
    if req.donors.is_empty()
        || req.donors.len() > 8
        || req.plan.is_empty()
        || req.plan.len() > 4096
        || !req.out.ends_with(".nxm")
    {
        return Err(e400("1..=8 donors, 1..=4096 plan rows, out ends with .nxm"));
    }
    if req.plan.iter().any(|r| {
        r.target.is_empty()
            || r.target.len() > 256
            || r.tensor
                .as_ref()
                .is_some_and(|t| t.is_empty() || t.len() > 256)
            || !req.donors.contains(&r.donor)
    }) {
        return Err(e400(
            "plan rows need a target <= 256 bytes and a donor listed in donors",
        ));
    }
    let pol = policy(req.policy.as_deref()).ok_or_else(|| e400("bad policy"))?;
    let base_dir = inside(models_dir, &req.base).map_err(&e400)?;
    let out = inside(models_dir, &req.out).map_err(&e400)?;
    let open = |p: &Path| {
        nexus_ollama::SafetensorsModel::open(p).map_err(|_| {
            (
                StatusCode::NOT_FOUND,
                "model folder missing or not safetensors".to_string(),
            )
        })
    };
    let base = open(&base_dir)?;
    let (b_embed, vocab, d) =
        embed_name(&base).ok_or_else(|| e400("base has no embed_tokens tensor"))?;
    let n_anchor = req.anchor_rows.unwrap_or(128).min(vocab);
    if n_anchor < d || d > crate::anchor_subspace::D_ANCHOR {
        return Err(e400("anchor rows must be >= hidden size and hidden <= 512"));
    }
    let base_e = base
        .read_tensor_f32(&b_embed)
        .map_err(|_| e400("cannot read base embedding"))?;
    let to_mat = |e: &[f32]| {
        crate::anchor_subspace::Mat::new(
            n_anchor,
            d,
            e[..n_anchor * d].iter().map(|v| *v as f64).collect(),
        )
    };
    let base_x = to_mat(&base_e).map_err(|_| e400("anchor matrix"))?;
    let base_map = crate::anchor_subspace::AnchorMap::fit(&req.base, &base_x, &base_x)
        .map_err(|_| e400("base anchor fit failed"))?;
    let align = req.align.unwrap_or(true);

    // Start from every base tensor (as f32), then apply the plan.
    let mut values = 0usize;
    let mut tensors: BTreeMap<String, (Vec<usize>, Vec<f32>)> = BTreeMap::new();
    for t in &base.tensors {
        values += t.shape.iter().product::<usize>();
        if values > MAX_CHIMERA_VALUES {
            return Err((
                StatusCode::PAYLOAD_TOO_LARGE,
                "chimera above 512 Mi values".into(),
            ));
        }
        tensors.insert(
            t.name.clone(),
            (
                t.shape.clone(),
                base.read_tensor_f32(&t.name)
                    .map_err(|_| e400("cannot read a base tensor"))?,
            ),
        );
    }
    let mut provenance: BTreeMap<String, String> = tensors
        .keys()
        .map(|k| (k.clone(), format!("{}:{}", req.base, k)))
        .collect();
    let mut donors_report = Vec::new();
    let mut targets_report = Vec::new();
    for dname in &req.donors {
        let ddir = inside(models_dir, dname).map_err(&e400)?;
        let donor = open(&ddir)?;
        let (d_embed, d_vocab, dd) =
            embed_name(&donor).ok_or_else(|| e400("donor has no embed_tokens tensor"))?;
        if dd != d || d_vocab < n_anchor {
            return Err(e400("donor hidden size differs from the base (a projection bridge is needed) or its vocabulary is too small"));
        }
        let de = donor
            .read_tensor_f32(&d_embed)
            .map_err(|_| e400("cannot read donor embedding"))?;
        let dmap = crate::anchor_subspace::AnchorMap::fit(
            dname,
            &to_mat(&de).map_err(|_| e400("anchor matrix"))?,
            &base_x,
        )
        .map_err(|_| e400("donor anchor fit failed"))?;
        let rot = |h: &[f32]| crate::anchor_subspace::translate(&dmap, &base_map, h);
        // Alignment quality on the anchors themselves: cos(R e_donor, e_base), before and after.
        let (mut before, mut after) = (0f64, 0f64);
        for i in 0..n_anchor {
            let (eb, ed) = (&base_e[i * d..(i + 1) * d], &de[i * d..(i + 1) * d]);
            before += cosf(ed, eb);
            after += cosf(&rot(ed).map_err(|_| e400("translate"))?, eb);
        }
        donors_report.push(json!({"donor": dname, "anchor_cosine_before": before / n_anchor as f64, "anchor_cosine_after": after / n_anchor as f64, "anchor_rows": n_anchor}));
        for row in req.plan.iter().filter(|r| &r.donor == dname) {
            let src = row.tensor.clone().unwrap_or_else(|| row.target.clone());
            let info = donor
                .tensors
                .iter()
                .find(|t| t.name == src)
                .ok_or_else(|| e400("plan names a tensor the donor does not have"))?;
            let tmpl = tensors
                .get(&row.target)
                .ok_or_else(|| e400("plan target is not a base tensor"))?;
            if tmpl.0 != info.shape {
                return Err(e400("donor tensor shape differs from the base template"));
            }
            let mut v = donor
                .read_tensor_f32(&src)
                .map_err(|_| e400("cannot read a donor tensor"))?;
            let (rows_hidden, cols_hidden) = hidden_axes(&row.target, &info.shape, d);
            let mut rotated = "none";
            if align && (rows_hidden || cols_hidden) {
                let (r, c) = (info.shape[0], info.shape[1]);
                if rows_hidden {
                    for i in 0..r {
                        let nv = rot(&v[i * c..(i + 1) * c]).map_err(|_| e400("translate"))?;
                        v[i * c..(i + 1) * c].copy_from_slice(&nv);
                    }
                    rotated = "rows";
                } else {
                    for j in 0..c {
                        let col: Vec<f32> = (0..r).map(|i| v[i * c + j]).collect();
                        let nv = rot(&col).map_err(|_| e400("translate"))?;
                        for i in 0..r {
                            v[i * c + j] = nv[i];
                        }
                    }
                    rotated = "columns";
                }
            }
            let cos_base = cosf(&v, &tmpl.1);
            tensors.insert(row.target.clone(), (info.shape.clone(), v));
            provenance.insert(row.target.clone(), format!("{dname}:{src}"));
            targets_report.push(json!({"target": row.target, "donor": dname, "tensor": src, "rotated": rotated, "cosine_to_base_tensor": cos_base}));
        }
    }
    // Stage an HF folder (grafted weights + the base's config/tokenizer), compile it to .nxm v2.
    let stage = models_dir.join(format!(
        ".chimera-stage-{}",
        &hex::encode(Sha256::digest(
            format!("{}{:?}", req.out, std::time::SystemTime::now()).as_bytes()
        ))[..12]
    ));
    let cleanup = |p: &Path| {
        let _ = std::fs::remove_dir_all(p);
    };
    std::fs::create_dir_all(&stage).map_err(|_| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            "staging failed".to_string(),
        )
    })?;
    let res = (|| -> Result<nexus_ollama::NxMCompileReport, String> {
        let meta: BTreeMap<String, String> =
            [("nexus.chimera".to_string(), "1".to_string())].into();
        crate::fourth_mode_assimilation::export_safetensors(
            &stage.join("model.safetensors"),
            &tensors,
            &meta,
        )
        .map_err(|e| e.to_string())?;
        for f in [
            "config.json",
            "tokenizer.json",
            "tokenizer_config.json",
            "tokenizer.model",
            "generation_config.json",
        ] {
            let p = base_dir.join(f);
            if p.is_file() {
                std::fs::copy(&p, stage.join(f)).map_err(|e| e.to_string())?;
            }
        }
        nexus_ollama::compile_safetensors_to_nxm_v2(
            &stage,
            &out,
            &nexus_ollama::CompileOptions {
                policy: pol,
                group_size: 32,
                verify_digest: false,
            },
            64 << 30,
        )
        .map_err(|e| e.to_string())
    })();
    cleanup(&stage);
    let report = res.map_err(|e| {
        (
            StatusCode::UNPROCESSABLE_ENTITY,
            format!("chimera compile failed: {e}"),
        )
    })?;
    let side = json!({"format": "nexus-chimera/v1", "base": req.base, "donors": donors_report, "aligned": align, "provenance": provenance, "nxm_sha256": report.file_sha256});
    let side_path = out.with_extension("nxm.chimera.json");
    std::fs::write(
        &side_path,
        serde_json::to_vec_pretty(&side).unwrap_or_default(),
    )
    .map_err(|_| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            "sidecar write failed".to_string(),
        )
    })?;
    Ok(json!({
        "out": req.out,
        "aligned": align,
        "donors": donors_report,
        "targets": targets_report,
        "tensors_total": tensors.len(),
        "scorecard": scorecard(&report),
        "provenance_sidecar": side_path.file_name().map(|f| f.to_string_lossy().to_string()),
        "elapsed_ms": t0.elapsed().as_secs_f64() * 1e3,
    }))
}

/// `POST /v1/nexus/chimera/graft`.
pub async fn handle_graft(
    State(state): State<Arc<RuntimeAppState>>,
    scope: Option<axum::Extension<crate::xiv_layer::TenantScope>>,
    Json(req): Json<GraftRequest>,
) -> Response {
    // Profile row 1837: base, donors, staging, output and sidecar all live in the tenant's own folder.
    let dir = match crate::xiv_tenant_models::models_dir_for(
        &state.models_dir,
        scope.as_ref().map(|axum::Extension(t)| t),
    ) {
        Ok(d) => d,
        Err(e) => return refuse(StatusCode::INTERNAL_SERVER_ERROR, e),
    };
    match tokio::task::spawn_blocking(move || graft(&dir, &req)).await {
        Ok(Ok(v)) => Json(v).into_response(),
        Ok(Err((s, m))) => refuse(s, &m),
        Err(_) => refuse(StatusCode::INTERNAL_SERVER_ERROR, "graft task failed"),
    }
}

// ----------------------------------------------------------------------------- Domain XIV grid: scorecard lookup

fn scorecards() -> &'static std::sync::Mutex<std::collections::VecDeque<(String, serde_json::Value)>>
{
    static S: std::sync::OnceLock<
        std::sync::Mutex<std::collections::VecDeque<(String, serde_json::Value)>>,
    > = std::sync::OnceLock::new();
    S.get_or_init(|| std::sync::Mutex::new(std::collections::VecDeque::new()))
}

/// Remembers the scorecard of a finished conversion (newest 64; CWE-400).
fn register_scorecard(job_id: &str, card: serde_json::Value) {
    let mut q = scorecards().lock().unwrap_or_else(|p| p.into_inner());
    if q.len() >= 64 {
        q.pop_front();
    }
    q.push_back((job_id.to_string(), card));
}

/// `GET /v1/nexus/convert/:job_id/scorecard`: the fidelity scorecard of a finished `convert/stream` job.
pub async fn handle_convert_scorecard(
    axum::extract::Path(job_id): axum::extract::Path<String>,
    scope: Option<axum::Extension<crate::xiv_layer::TenantScope>>,
) -> Response {
    // SECURITY: ids are caller input: fixed shape only (CWE-20).
    if !(job_id.starts_with("job_")
        && job_id.len() == 20
        && job_id.bytes().skip(4).all(|b| b.is_ascii_hexdigit()))
    {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"error": {"code": "invalid_request", "message": "bad job id"}})),
        )
            .into_response();
    }
    // Profile row 1837: a tenant sees only jobs registered under its prefix; an unscoped caller only unprefixed ones.
    let key = match &scope {
        Some(axum::Extension(t)) => t.scope(&job_id),
        None => job_id.clone(),
    };
    let q = scorecards().lock().unwrap_or_else(|p| p.into_inner());
    match q.iter().find(|(id, _)| *id == key) {
        Some((_, card)) => Json(json!({"job_id": job_id, "scorecard": card})).into_response(),
        None => (
            StatusCode::NOT_FOUND,
            Json(json!({"error": {"code": "not_found", "message": "unknown job"}})),
        )
            .into_response(),
    }
}

// ----------------------------------------------------------------------------- convert/export-legacy

/// Body of `POST /v1/nexus/convert/export-legacy`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExportLegacyRequest {
    /// `.nxm` v2 file in the models folder.
    pub source: String,
    /// Output file name in the models folder (`.safetensors`).
    pub out: String,
    /// `safetensors` (default). `gguf` is not supported and is refused.
    pub format: Option<String>,
}

/// `POST /v1/nexus/convert/export-legacy`: reverse export of an `.nxm` v2 container's weight segment to a plain
/// F32 `.safetensors` file readable by any Hugging Face tool. Names and sizes are bounded; the source is verified by
/// the container parser (preimage digest) before anything is written; existing outputs are never overwritten.
pub async fn handle_export_legacy(
    State(state): State<Arc<RuntimeAppState>>,
    Json(req): Json<ExportLegacyRequest>,
) -> Response {
    if req.format.as_deref().unwrap_or("safetensors") != "safetensors" {
        return refuse(
            StatusCode::BAD_REQUEST,
            "only format \"safetensors\" is supported",
        );
    }
    if !req.out.ends_with(".safetensors") {
        return refuse(StatusCode::BAD_REQUEST, "out must end in .safetensors");
    }
    let src = match inside(&state.models_dir, &req.source) {
        Ok(p) => p,
        Err(m) => return refuse(StatusCode::BAD_REQUEST, m),
    };
    let out = match inside(&state.models_dir, &req.out) {
        Ok(p) => p,
        Err(m) => return refuse(StatusCode::BAD_REQUEST, m),
    };
    if out.exists() {
        return refuse(StatusCode::CONFLICT, "out already exists");
    }
    let res = tokio::task::spawn_blocking(move || -> Result<serde_json::Value, (StatusCode, String)> {
        let bad = |m: &str| (StatusCode::BAD_REQUEST, m.to_string());
        let meta = std::fs::metadata(&src).map_err(|_| (StatusCode::NOT_FOUND, "source not found".to_string()))?;
        // SECURITY: the whole container is read into memory, so its size is capped (CWE-400).
        if meta.len() > 1 << 30 {
            return Err(bad("source above 1 GiB"));
        }
        let bytes = std::fs::read(&src).map_err(|_| bad("source unreadable"))?;
        let c = nexus_ollama::parse_nxm_v2(&bytes).map_err(|_| bad("source is not a valid .nxm v2 container"))?;
        let tmp = out.with_extension("seg2.tmp");
        std::fs::write(&tmp, &c.seg2_tiled_weights).map_err(|_| bad("scratch write failed"))?;
        let st = nexus_ollama::SafetensorsModel::open(&tmp);
        let result = (|| -> Result<serde_json::Value, (StatusCode, String)> {
            let st = st.map_err(|_| bad("weight segment is not a safetensors table"))?;
            let mut tensors = std::collections::BTreeMap::new();
            for t in &st.tensors {
                let vals = st.read_tensor_f32(&t.name).map_err(|_| bad("a tensor could not be decoded to f32"))?;
                let name = t.name.strip_suffix(".f16").unwrap_or(&t.name).to_string();
                tensors.insert(name, (t.shape.clone(), vals));
            }
            if tensors.is_empty() {
                return Err(bad("no tensors in the weight segment"));
            }
            let mut meta = std::collections::BTreeMap::new();
            meta.insert("format".to_string(), "pt".to_string());
            meta.insert("exported_by".to_string(), "nexus convert/export-legacy".to_string());
            let digest = crate::fourth_mode_assimilation::export_safetensors(&out, &tensors, &meta).map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
            let values: usize = tensors.values().map(|(_, v)| v.len()).sum();
            Ok(json!({"out": out.file_name().map(|n| n.to_string_lossy().to_string()), "tensors": tensors.len(), "values": values, "export_sha": digest,
                "file_sha256": hex::encode(Sha256::digest(std::fs::read(&out).unwrap_or_default()))}))
        })();
        let _ = std::fs::remove_file(&tmp);
        result
    })
    .await;
    match res {
        Ok(Ok(v)) => Json(v).into_response(),
        Ok(Err((s, m))) => refuse(s, &m),
        Err(_) => refuse(StatusCode::INTERNAL_SERVER_ERROR, "export task failed"),
    }
}

// ----------------------------------------------------------------------------- CAP-195 provenance check

/// Body of `POST /v1/nexus/convert/verify-provenance`.
#[derive(Debug, Deserialize)]
pub struct VerifyProvenance {
    /// The `.nxm` file in the models folder that the statement is about.
    pub out: String,
    /// The `provenance` object from the `done` event of `convert/stream` (a chain of one or more statements).
    pub chain: Vec<crate::fourth_mode_assimilation::ProvenanceStatement>,
}

/// `POST /v1/nexus/convert/verify-provenance`: hashes the output file (streamed, 4 MiB at a time) and checks the
/// signed chain against it: every signature, every link between steps, the signer (this runtime, or a key listed
/// in `NEXUS_SWEEP_TRUSTED_KEYS`) and the final output digest.
///
/// Security: the file name is confined to the models folder (CWE-22), the chain is bounded to 16 statements
/// (CWE-400), a bad chain is a 422 with no detail about which byte differed (CWE-209), and nothing is written.
pub async fn handle_verify_provenance(
    State(state): State<Arc<RuntimeAppState>>,
    Json(req): Json<VerifyProvenance>,
) -> Response {
    if req.chain.is_empty() || req.chain.len() > 16 {
        return refuse(StatusCode::BAD_REQUEST, "chain holds 1..=16 statements");
    }
    let path = match inside(&state.models_dir, &req.out) {
        Ok(p) => p,
        Err(e) => return refuse(StatusCode::BAD_REQUEST, e),
    };
    if !path.is_file() {
        return refuse(StatusCode::NOT_FOUND, "no such file in the models folder");
    }
    let res = tokio::task::spawn_blocking(move || -> Result<String, &'static str> {
        use std::io::Read;
        let mut f = std::fs::File::open(&path).map_err(|_| "cannot open the file")?;
        let mut h = Sha256::new();
        let mut buf = vec![0u8; 4 << 20];
        loop {
            let k = f.read(&mut buf).map_err(|_| "read failed")?;
            if k == 0 {
                break;
            }
            h.update(&buf[..k]);
        }
        Ok(hex::encode(h.finalize()))
    })
    .await;
    let out_sha = match res {
        Ok(Ok(d)) => d,
        Ok(Err(e)) => return refuse(StatusCode::INTERNAL_SERVER_ERROR, e),
        Err(_) => return refuse(StatusCode::INTERNAL_SERVER_ERROR, "hash task failed"),
    };
    let trusted = crate::fourth_mode_api::trusted_keys();
    let trusted_ref: Vec<&str> = trusted.iter().map(String::as_str).collect();
    let first_source = req.chain[0].source_sha256.clone();
    match crate::fourth_mode_assimilation::verify_conversion_chain_digests(
        &req.chain,
        &first_source,
        &out_sha,
        &trusted_ref,
    ) {
        Ok(()) => Json(json!({"verified": true, "output_sha256": out_sha, "source_sha256": first_source, "steps": req.chain.len()})).into_response(),
        Err(_) => (
            StatusCode::UNPROCESSABLE_ENTITY,
            Json(json!({"verified": false, "output_sha256": out_sha, "error": {"code": "provenance_mismatch", "message": "the chain does not match this file, is unsigned, or is signed by an untrusted key"}})),
        )
            .into_response(),
    }
}

// ----------------------------------------------------------------------------- CAP-197 tokenizer scan

/// Body of `POST /v1/nexus/convert/tokenizer-scan`.
#[derive(Debug, Deserialize)]
pub struct TokenizerScan {
    /// A `.gguf` file in the models folder.
    pub source: String,
}

/// `POST /v1/nexus/convert/tokenizer-scan`: lists the tokens of a model's vocabulary that contain control or
/// invisible bidirectional characters (the usual way to hide text from a reader or to smuggle an instruction past
/// a filter). This is the static part of the check only: embedding-norm and corpus-frequency checks need the
/// embedding matrix and a reference corpus, so they are not run here and the answer says so.
///
/// Security: the file name is confined to the models folder (CWE-22); only the vocabulary metadata is read, never
/// a tensor; at most 1,000 flagged tokens are listed (CWE-400); token text is returned escaped as `{:?}` so it
/// cannot reach a terminal as a control sequence (CWE-150).
pub async fn handle_tokenizer_scan(
    State(state): State<Arc<RuntimeAppState>>,
    Json(req): Json<TokenizerScan>,
) -> Response {
    if !req.source.ends_with(".gguf") {
        return refuse(StatusCode::BAD_REQUEST, "source must be a .gguf file");
    }
    let path = match inside(&state.models_dir, &req.source) {
        Ok(p) => p,
        Err(e) => return refuse(StatusCode::BAD_REQUEST, e),
    };
    if !path.is_file() {
        return refuse(StatusCode::NOT_FOUND, "no such file in the models folder");
    }
    let res = tokio::task::spawn_blocking(move || -> Result<serde_json::Value, String> {
        let g = nexus_ollama::gguf::GgufFile::open(&path).map_err(|e| format!("not a readable GGUF: {e}"))?;
        let toks = g
            .get_meta("tokenizer.ggml.tokens")
            .and_then(|v| v.as_string_array())
            .ok_or("the model has no embedded vocabulary")?;
        let vocab: Vec<Vec<u8>> = toks.iter().map(|t| t.as_bytes().to_vec()).collect();
        let n = vocab.len();
        // Neutral values for the checks that need data we do not have: equal norms, one sighting each.
        let found = crate::fourth_mode_assimilation::find_glitch_tokens(
            &vocab,
            &std::collections::BTreeSet::new(),
            &vec![1.0f32; n],
            &vec![1u64; n],
            4.0,
        )
        .map_err(|e| e.to_string())?;
        let flagged: Vec<serde_json::Value> = found
            .iter()
            .take(1000)
            .map(|(i, why)| json!({"token_id": i, "text": format!("{:?}", toks[*i]), "reasons": why}))
            .collect();
        Ok(json!({"vocab_size": n, "flagged_count": found.len(), "flagged": flagged, "checks_run": ["invalid_utf8", "control_or_invisible"], "checks_not_run": ["embedding_norm_outlier", "never_seen_in_corpus"]}))
    })
    .await;
    match res {
        Ok(Ok(v)) => Json(v).into_response(),
        Ok(Err(m)) => refuse(StatusCode::UNPROCESSABLE_ENTITY, &m),
        Err(_) => refuse(StatusCode::INTERNAL_SERVER_ERROR, "scan task failed"),
    }
}
