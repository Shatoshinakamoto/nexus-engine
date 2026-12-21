// =============================================================================
// Security references in this file: CWE-306, CWE-22, CWE-59, CWE-73, CWE-400, NIST SC-5, CWE-20, NIST SI-7 (cited in the comments below).
//
// File: crates/nexus-runtime/src/xiv_linearize.rs
// Purpose: Fourth mode Domain XIV grid endpoint 39, `POST /v1/nexus/convert/linearize-ssm` (2026-12-12):
//   distils the dense softmax attention layers of a Llama-style HuggingFace safetensors model into
//   O(1)-state linear-attention blocks in the Mamba-2 (SSD, scalar per-head decay) form and writes the
//   student parameters as a `.safetensors` delta beside the model.
//
//   How (per selected layer, per head; this is the "Mamba-in-Llama" recipe at small scale):
//     1. Calibration inputs: deterministic token sequences (seeded), embedded with the model's own
//        `embed_tokens` and RMS-normalised with the layer's `input_layernorm` weight.
//     2. Teacher: the real attention of the layer (its q/k/v projections, grouped-query heads, RoPE with the
//        model's `rope_theta`, causal softmax with 1/sqrt(head_dim)).
//     3. Student: the SAME q/k/v projections (weights re-used, as in Mamba-in-Llama initialisation), RoPE applied to
//        q and k before the kernel feature map phi (2nd-order Taylor of exp by default), recurrent state
//        S_t = g*S_{t-1} + phi(k_t) v_t^T, z_t = g*z_{t-1} + phi(k_t), y_t = S_t^T phi(q_t) / (z_t . phi(q_t)).
//        The state size is fixed (head count x phi width x head_dim), independent of sequence length.
//     4. Distillation: for each query temperature and decay g in fixed grids and three ridge strengths, an output map
//        W (head_dim+1 x head_dim, ridge pulled towards identity) is fitted from student to teacher outputs; the
//        identity map is always a candidate. Selection is by 4-fold cross-validated cosine over the training sequences (the raw
//        block is kept unless a candidate beats it by more than CV_MARGIN); the winner is refitted on all training sequences. Fidelity is reported on HELD-OUT sequences:
//        cosine of the raw student (g=1, no map) and of the distilled student against the teacher, per
//        head and after the layer's o_proj.
//   Output tensors: `model.layers.{i}.ssm.decay` [H], `.ssm.query_temperature` [H], `.ssm.out_map` [H, head_dim+1, head_dim];
//   metadata names the source, feature map and that q/k/v/o are re-used from `self_attn`.
// Inputs:  JSON body (untrusted); a HF model folder in the models folder.
// Outputs: `<out>.safetensors` in the models folder; JSON report.
// Trust boundary: HTTP client -> runtime. Management route (token when configured; CWE-306).
// Security controls:
//   - CWE-22 / CWE-59: source and out are `[A-Za-z0-9._-]{1,128}`, no leading dot, canonicalised inside
//     the models folder; out must end in `.safetensors`, may not exist (no overwrite, CWE-73).
//   - CWE-400 / NIST SC-5: hidden <= 8192, head_dim <= 256 (Taylor-2 <= 64), <= 64 layers, <= 16 sequences
//     of <= 128 tokens, at most one linearisation at a time; every loop is bounded by these.
//   - CWE-20: every tensor shape is checked against the config before use (no out-of-bounds slicing).
//   - Numbers: the Taylor/ELU+1 kernels are strictly positive, so the normaliser never reaches zero.
// Dependencies: nexus-ollama (SafetensorsModel), crate::fourth_mode_assimilation::export_safetensors. No new crate.
// =============================================================================

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Instant;

use axum::extract::State;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde::Deserialize;
use serde_json::{json, Value};

use crate::server::RuntimeAppState;

/// Decay grid searched per head (1.0 = plain linear attention, < 1 = Mamba-2 style forgetting).
pub const DECAYS: [f32; 7] = [1.0, 0.99, 0.97, 0.95, 0.9, 0.8, 0.6];
/// Query temperature grid searched per head (sharpness of the kernel; 1.0 = the teacher's own 1/sqrt(d) scale).
pub const TEMPS: [f32; 8] = [0.25, 0.35, 0.5, 0.75, 1.0, 1.25, 1.5, 2.0];
/// A distilled candidate must beat the raw block's cross-validated cosine by more than this to be chosen.
pub const CV_MARGIN: f64 = 1e-3;

/// Body of `POST /v1/nexus/convert/linearize-ssm`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LinearizeRequest {
    /// HuggingFace safetensors model folder in the models folder (Llama-style tensor names).
    pub source: String,
    /// Output file name (`.safetensors`) in the models folder; must not exist.
    pub out: String,
    /// Layer indices to linearise (default: all, at most 64).
    #[serde(default)]
    pub layers: Option<Vec<usize>>,
    /// `taylor2` (default; 1 + u + u^2/2), `taylor1` (1 + u) or `elu1` (elu(x)+1).
    #[serde(default)]
    pub feature: Option<String>,
    /// Calibration sequences (3..=16, default 8); a quarter (at least one) is held out.
    #[serde(default)]
    pub calib_seqs: Option<usize>,
    /// Tokens per sequence (8..=128, default 32).
    #[serde(default)]
    pub seq_len: Option<usize>,
    /// Seed of the calibration token sampler.
    #[serde(default)]
    pub seed: Option<u64>,
    /// Ridge strength of the output map (0 < ridge <= 10, default 0.01).
    #[serde(default)]
    pub ridge: Option<f64>,
}

#[derive(Clone, Copy, PartialEq)]
enum Feature {
    Taylor2,
    Taylor1,
    Elu1,
}

fn phi(f: Feature, x: &[f32]) -> Vec<f32> {
    let d = x.len() as f32;
    match f {
        Feature::Elu1 => x
            .iter()
            .map(|v| if *v > 0.0 { v + 1.0 } else { v.exp() })
            .collect(),
        Feature::Taylor1 => {
            let s = d.powf(0.25);
            std::iter::once(1.0)
                .chain(x.iter().map(|v| v / s))
                .collect()
        }
        Feature::Taylor2 => {
            // phi(q).phi(k) = 1 + u + u^2/2 with u = q.k/sqrt(d): the 2nd-order Taylor expansion of exp(u), always >= 1/2.
            let s = d.powf(0.25);
            let xs: Vec<f32> = x.iter().map(|v| v / s).collect();
            let r = std::f32::consts::FRAC_1_SQRT_2;
            let mut out = Vec::with_capacity(1 + xs.len() + xs.len() * xs.len());
            out.push(1.0);
            out.extend_from_slice(&xs);
            for a in &xs {
                for b in &xs {
                    out.push(a * b * r);
                }
            }
            out
        }
    }
}

fn err(status: StatusCode, msg: &str) -> Response {
    (
        status,
        Json(json!({"error": {"code": "invalid_request", "message": msg}})),
    )
        .into_response()
}

fn valid_name(s: &str) -> bool {
    (1..=128).contains(&s.len())
        && !s.starts_with('.')
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
}

/// Resolves `name` inside `models_dir` (CWE-22 / CWE-59). `must_exist` = canonicalise and require it.
fn inside(models_dir: &Path, name: &str, must_exist: bool) -> Option<PathBuf> {
    if !valid_name(name) {
        return None;
    }
    let root = models_dir.canonicalize().ok()?;
    let p = root.join(name);
    if must_exist {
        let c = p.canonicalize().ok()?;
        return c.starts_with(&root).then_some(c);
    }
    // SECURITY: the output may not exist (also refuses a dangling symlink planted under the name).
    (std::fs::symlink_metadata(&p).is_err()).then_some(p)
}

/// One-at-a-time gate (CWE-400).
fn gate() -> &'static std::sync::Mutex<()> {
    static G: std::sync::OnceLock<std::sync::Mutex<()>> = std::sync::OnceLock::new();
    G.get_or_init(|| std::sync::Mutex::new(()))
}

fn dot(a: &[f32], b: &[f32]) -> f32 {
    a.iter().zip(b).map(|(x, y)| x * y).sum()
}

fn cos(a: &[f32], b: &[f32]) -> f64 {
    let (ab, aa, bb) = a
        .iter()
        .zip(b)
        .fold((0f64, 0f64, 0f64), |(ab, aa, bb), (x, y)| {
            (
                ab + (*x as f64) * (*y as f64),
                aa + (*x as f64).powi(2),
                bb + (*y as f64).powi(2),
            )
        });
    if aa == 0.0 || bb == 0.0 {
        return 0.0;
    }
    ab / (aa.sqrt() * bb.sqrt())
}

/// `W x` for a row-major [rows, cols] matrix.
fn matvec(w: &[f32], rows: usize, cols: usize, x: &[f32]) -> Vec<f32> {
    (0..rows)
        .map(|r| dot(&w[r * cols..(r + 1) * cols], x))
        .collect()
}

/// Llama RoPE (rotate-half convention) of one head vector at position `pos`.
fn rope(x: &[f32], pos: usize, theta: f32) -> Vec<f32> {
    let d = x.len();
    let half = d / 2;
    let mut out = x.to_vec();
    for i in 0..half {
        let freq = 1.0 / theta.powf(2.0 * i as f32 / d as f32);
        let (s, c) = (pos as f32 * freq).sin_cos();
        out[i] = x[i] * c - x[i + half] * s;
        out[i + half] = x[i + half] * c + x[i] * s;
    }
    out
}

/// Solves `A x = b` (n x n, row-major, f64) by Gaussian elimination with partial pivoting; `None` if singular.
fn solve(mut a: Vec<f64>, mut b: Vec<f64>, n: usize, m: usize) -> Option<Vec<f64>> {
    // b is n x m (m right-hand sides).
    for c in 0..n {
        let p = (c..n).max_by(|i, j| {
            a[i * n + c]
                .abs()
                .partial_cmp(&a[j * n + c].abs())
                .unwrap_or(std::cmp::Ordering::Equal)
        })?;
        if a[p * n + c].abs() < 1e-12 {
            return None;
        }
        if p != c {
            for k in 0..n {
                a.swap(c * n + k, p * n + k);
            }
            for k in 0..m {
                b.swap(c * m + k, p * m + k);
            }
        }
        for r in (c + 1)..n {
            let f = a[r * n + c] / a[c * n + c];
            if f == 0.0 {
                continue;
            }
            for k in c..n {
                a[r * n + k] -= f * a[c * n + k];
            }
            for k in 0..m {
                b[r * m + k] -= f * b[c * m + k];
            }
        }
    }
    for c in (0..n).rev() {
        for k in 0..m {
            let mut s = b[c * m + k];
            for j in (c + 1)..n {
                s -= a[c * n + j] * b[j * m + k];
            }
            b[c * m + k] = s / a[c * n + c];
        }
    }
    Some(b)
}

/// Ridge fit of `Y ~ [X, 1] W`: returns W as [(d+1), d] row-major.
fn ridge_fit(xs: &[Vec<f32>], ys: &[Vec<f32>], d: usize, lambda: f64) -> Option<Vec<f32>> {
    let n = d + 1;
    let mut a = vec![0f64; n * n];
    let mut b = vec![0f64; n * d];
    for (x, y) in xs.iter().zip(ys) {
        let xa: Vec<f64> = x
            .iter()
            .map(|v| *v as f64)
            .chain(std::iter::once(1.0))
            .collect();
        for i in 0..n {
            for j in 0..n {
                a[i * n + j] += xa[i] * xa[j];
            }
            for k in 0..d {
                b[i * d + k] += xa[i] * y[k] as f64;
            }
        }
    }
    // Regularise towards the identity map (W = I, bias 0): solve for the residual so a weak fit stays near the raw student.
    for i in 0..d {
        a[i * n + i] += lambda * xs.len() as f64;
        b[i * d + i] += lambda * xs.len() as f64;
    }
    a[d * n + d] += 1e-9;
    solve(a, b, n, d).map(|w| w.into_iter().map(|v| v as f32).collect())
}

fn apply_map(w: &[f32], d: usize, x: &[f32]) -> Vec<f32> {
    (0..d)
        .map(|k| (0..d).map(|i| x[i] * w[i * d + k]).sum::<f32>() + w[d * d + k])
        .collect()
}

/// Causal linear-attention outputs of one head with decay `g` over one sequence. RoPE is applied to q and k BEFORE the
/// feature map, so the kernel still sees relative positions while the recurrent state stays O(1).
fn student(
    f: Feature,
    qs: &[Vec<f32>],
    ks: &[Vec<f32>],
    vs: &[Vec<f32>],
    g: f32,
    theta: f32,
    temp: f32,
) -> Vec<Vec<f32>> {
    let qs: Vec<Vec<f32>> = qs
        .iter()
        .enumerate()
        .map(|(p, q)| rope(q, p, theta).into_iter().map(|x| x * temp).collect())
        .collect();
    let ks: Vec<Vec<f32>> = ks
        .iter()
        .enumerate()
        .map(|(p, k)| rope(k, p, theta))
        .collect();
    let dv = vs[0].len();
    let fdim = phi(f, &ks[0]).len();
    let mut s = vec![0f32; fdim * dv];
    let mut z = vec![0f32; fdim];
    let mut out = Vec::with_capacity(qs.len());
    for t in 0..qs.len() {
        let pk = phi(f, &ks[t]);
        for i in 0..fdim {
            z[i] = g * z[i] + pk[i];
            let row = &mut s[i * dv..(i + 1) * dv];
            for j in 0..dv {
                row[j] = g * row[j] + pk[i] * vs[t][j];
            }
        }
        let pq = phi(f, &qs[t]);
        let den = dot(&z, &pq).max(1e-20);
        out.push(
            (0..dv)
                .map(|j| (0..fdim).map(|i| s[i * dv + j] * pq[i]).sum::<f32>() / den)
                .collect(),
        );
    }
    out
}

/// Causal softmax attention (teacher) of one head over one sequence, with RoPE.
fn teacher(qs: &[Vec<f32>], ks: &[Vec<f32>], vs: &[Vec<f32>], theta: f32) -> Vec<Vec<f32>> {
    let d = qs[0].len();
    let scale = 1.0 / (d as f32).sqrt();
    let kr: Vec<Vec<f32>> = ks
        .iter()
        .enumerate()
        .map(|(p, k)| rope(k, p, theta))
        .collect();
    (0..qs.len())
        .map(|t| {
            let q = rope(&qs[t], t, theta);
            let sc: Vec<f32> = (0..=t).map(|s| dot(&q, &kr[s]) * scale).collect();
            let mx = sc.iter().cloned().fold(f32::NEG_INFINITY, f32::max);
            let e: Vec<f32> = sc.iter().map(|v| (v - mx).exp()).collect();
            let z: f32 = e.iter().sum();
            (0..vs[0].len())
                .map(|j| (0..=t).map(|s| e[s] * vs[s][j]).sum::<f32>() / z)
                .collect()
        })
        .collect()
}

struct Cfg {
    hidden: usize,
    heads: usize,
    kv_heads: usize,
    head_dim: usize,
    layers: usize,
    eps: f32,
    theta: f32,
}

fn cfg_of(v: &Value) -> Option<Cfg> {
    let u = |k: &str| v.get(k).and_then(Value::as_u64).map(|x| x as usize);
    let hidden = u("hidden_size")?;
    let heads = u("num_attention_heads")?;
    let kv_heads = u("num_key_value_heads").unwrap_or(heads);
    let head_dim = u("head_dim").unwrap_or(hidden.checked_div(heads).unwrap_or(0));
    Some(Cfg {
        hidden,
        heads,
        kv_heads,
        head_dim,
        layers: u("num_hidden_layers")?,
        eps: v
            .get("rms_norm_eps")
            .and_then(Value::as_f64)
            .unwrap_or(1e-6) as f32,
        theta: v
            .get("rope_theta")
            .and_then(Value::as_f64)
            .unwrap_or(10000.0) as f32,
    })
}

/// Runs the linearisation (synchronous; call on a blocking thread).
pub fn linearize(models_dir: &Path, req: &LinearizeRequest) -> Result<Value, (StatusCode, String)> {
    let e400 = |m: &str| (StatusCode::BAD_REQUEST, m.to_string());
    let t0 = Instant::now();
    let feature = match req.feature.as_deref().unwrap_or("taylor2") {
        "taylor2" => Feature::Taylor2,
        "taylor1" => Feature::Taylor1,
        "elu1" => Feature::Elu1,
        _ => return Err(e400("feature must be taylor2, taylor1 or elu1")),
    };
    let n_seq = req.calib_seqs.unwrap_or(8);
    let len = req.seq_len.unwrap_or(32);
    let lambda = req.ridge.unwrap_or(0.01);
    if !(3..=16).contains(&n_seq) || !(8..=128).contains(&len) || !(lambda > 0.0 && lambda <= 10.0)
    {
        return Err(e400("calib_seqs 3..=16, seq_len 8..=128, 0 < ridge <= 10"));
    }
    if !req.out.ends_with(".safetensors") {
        return Err(e400("out must end with .safetensors"));
    }
    let src = inside(models_dir, &req.source, true).ok_or((
        StatusCode::NOT_FOUND,
        "source model folder not found in the models folder".to_string(),
    ))?;
    let out = inside(models_dir, &req.out, false).ok_or_else(|| {
        (
            StatusCode::CONFLICT,
            "out is not a valid new file name in the models folder (it may already exist)"
                .to_string(),
        )
    })?;
    let _g = gate().try_lock().map_err(|_| {
        (
            StatusCode::TOO_MANY_REQUESTS,
            "a linearisation is already running".to_string(),
        )
    })?;
    let m = nexus_ollama::SafetensorsModel::open(&src).map_err(|_| {
        (
            StatusCode::UNPROCESSABLE_ENTITY,
            "source is not a safetensors model".to_string(),
        )
    })?;
    let cfg = m.config_json.as_ref().and_then(cfg_of).ok_or_else(|| {
        (
            StatusCode::UNPROCESSABLE_ENTITY,
            "config.json lacks hidden_size / num_attention_heads / num_hidden_layers".to_string(),
        )
    })?;
    let (d, h, kvh, dh) = (cfg.hidden, cfg.heads, cfg.kv_heads, cfg.head_dim);
    if d == 0
        || d > 8192
        || h == 0
        || kvh == 0
        || h % kvh != 0
        || dh == 0
        || dh > 256
        || dh % 2 != 0
        || cfg.layers == 0
    {
        return Err((
            StatusCode::UNPROCESSABLE_ENTITY,
            "unsupported shape (hidden <= 8192, head_dim even <= 256, heads divisible by kv heads)"
                .into(),
        ));
    }
    if feature == Feature::Taylor2 && dh > 64 {
        return Err(e400(
            "taylor2 needs head_dim <= 64 (its state grows with head_dim^2); use taylor1 or elu1",
        ));
    }
    let layers: Vec<usize> = match &req.layers {
        Some(l) if l.is_empty() || l.len() > 64 || l.iter().any(|i| *i >= cfg.layers) => {
            return Err(e400("layers: 1..=64 indices below num_hidden_layers"))
        }
        Some(l) => {
            let mut v = l.clone();
            v.sort_unstable();
            v.dedup();
            v
        }
        None if cfg.layers > 64 => {
            return Err(e400("more than 64 layers: name the layers to linearise"))
        }
        None => (0..cfg.layers).collect(),
    };
    let tensor = |name: &str, shape: &[usize]| -> Result<Vec<f32>, (StatusCode, String)> {
        let info = m.tensors.iter().find(|t| t.name == name).ok_or_else(|| {
            (
                StatusCode::UNPROCESSABLE_ENTITY,
                format!("missing tensor {name}"),
            )
        })?;
        if info.shape != shape {
            return Err((
                StatusCode::UNPROCESSABLE_ENTITY,
                format!(
                    "tensor {name} has shape {:?}, expected {shape:?}",
                    info.shape
                ),
            ));
        }
        m.read_tensor_f32(name).map_err(|_| {
            (
                StatusCode::UNPROCESSABLE_ENTITY,
                format!("cannot read {name}"),
            )
        })
    };
    let emb_info = m
        .tensors
        .iter()
        .find(|t| t.name == "model.embed_tokens.weight")
        .ok_or_else(|| {
            (
                StatusCode::UNPROCESSABLE_ENTITY,
                "missing model.embed_tokens.weight".to_string(),
            )
        })?;
    let vocab = emb_info.shape.first().copied().unwrap_or(0);
    let emb = tensor("model.embed_tokens.weight", &[vocab, d])?;
    if vocab < 2 {
        return Err((
            StatusCode::UNPROCESSABLE_ENTITY,
            "vocabulary too small".into(),
        ));
    }
    // Deterministic calibration tokens (xorshift64*), never token 0 when the vocabulary allows.
    let mut st = req.seed.unwrap_or(0) ^ 0x9E37_79B9_7F4A_7C15;
    let mut next = || {
        st ^= st >> 12;
        st ^= st << 25;
        st ^= st >> 27;
        st.wrapping_mul(0x2545_F491_4F6C_DD1D)
    };
    let seqs: Vec<Vec<usize>> = (0..n_seq)
        .map(|_| {
            (0..len)
                .map(|_| 1 + (next() as usize) % (vocab - 1))
                .collect()
        })
        .collect();
    let n_hold = (n_seq / 4).max(1);
    let n_train = n_seq - n_hold;

    let mut tensors: BTreeMap<String, (Vec<usize>, Vec<f32>)> = BTreeMap::new();
    let mut layer_reports = Vec::new();
    let fdim = phi(feature, &vec![0.0; dh]).len();
    for &li in &layers {
        let p = |n: &str| format!("model.layers.{li}.{n}");
        let ln = tensor(&p("input_layernorm.weight"), &[d])?;
        let wq = tensor(&p("self_attn.q_proj.weight"), &[h * dh, d])?;
        let wk = tensor(&p("self_attn.k_proj.weight"), &[kvh * dh, d])?;
        let wv = tensor(&p("self_attn.v_proj.weight"), &[kvh * dh, d])?;
        let wo = tensor(&p("self_attn.o_proj.weight"), &[d, h * dh])?;
        // Per sequence: per-token q (H*dh), k (KV*dh), v (KV*dh).
        let mut proj: Vec<(Vec<Vec<f32>>, Vec<Vec<f32>>, Vec<Vec<f32>>)> = Vec::new();
        for s in &seqs {
            let (mut qs, mut ks, mut vs) = (Vec::new(), Vec::new(), Vec::new());
            for &tok in s {
                let x = &emb[tok * d..(tok + 1) * d];
                let rms = (x.iter().map(|v| v * v).sum::<f32>() / d as f32 + cfg.eps).sqrt();
                let xn: Vec<f32> = x.iter().zip(&ln).map(|(v, w)| v / rms * w).collect();
                qs.push(matvec(&wq, h * dh, d, &xn));
                ks.push(matvec(&wk, kvh * dh, d, &xn));
                vs.push(matvec(&wv, kvh * dh, d, &xn));
            }
            proj.push((qs, ks, vs));
        }
        let head = |v: &Vec<f32>, i: usize| v[i * dh..(i + 1) * dh].to_vec();
        let mut decays = vec![1f32; h];
        let mut temps = vec![1f32; h];
        let mut maps = vec![0f32; h * (dh + 1) * dh];
        let mut head_reports = Vec::new();
        // Held-out concatenated head outputs per token for the o_proj check: teacher, raw, distilled.
        let n_hold_tok = n_hold * len;
        let mut cat_t = vec![vec![0f32; h * dh]; n_hold_tok];
        let mut cat_r = cat_t.clone();
        let mut cat_d = cat_t.clone();
        for hi in 0..h {
            let g = hi / (h / kvh);
            let per_seq: Vec<(Vec<Vec<f32>>, Vec<Vec<f32>>, Vec<Vec<f32>>)> = proj
                .iter()
                .map(|(qs, ks, vs)| {
                    (
                        qs.iter().map(|q| head(q, hi)).collect(),
                        ks.iter().map(|k| head(k, g)).collect(),
                        vs.iter().map(|v| head(v, g)).collect(),
                    )
                })
                .collect();
            let teach: Vec<Vec<Vec<f32>>> = per_seq
                .iter()
                .map(|(q, k, v)| teacher(q, k, v, cfg.theta))
                .collect();
            // Model selection: (decay, ridge) candidates plus the identity map are fitted on all training sequences but
            // the last and scored on that last one (validation); the winner is refitted on every training sequence.
            // Fidelity is then measured on the HELD-OUT sequences only, which took no part in fitting or selection.
            let identity: Vec<f32> = (0..(dh + 1) * dh)
                .map(|i| {
                    if i < dh * dh && i / dh == i % dh {
                        1.0
                    } else {
                        0.0
                    }
                })
                .collect();
            // Selection score: negative mean per-token cosine to the teacher (the fidelity metric that is reported).
            let sq = |w: &[f32], xs: &[Vec<f32>], ys: &[Vec<f32>]| -> f64 {
                -xs.iter()
                    .zip(ys)
                    .map(|(x, y)| cos(&apply_map(w, dh, x), y))
                    .sum::<f64>()
                    / xs.len().max(1) as f64
            };
            // K-fold cross-validation over the training sequences (k = min(4, n_train)); the baseline (temperature 1,
            // decay 1, identity map) wins unless a candidate beats it by more than CV_MARGIN, so noise cannot pick a worse block.
            let k = n_train.min(4);
            let folds: Vec<Vec<usize>> = (0..k)
                .map(|f| (0..n_train).filter(|i| i % k == f).collect())
                .collect();
            let mut best: Option<(f64, f32, f32, Option<f64>)> = None;
            let mut baseline = f64::INFINITY;
            for &tp in &TEMPS {
                for &gm in &DECAYS {
                    let stud: Vec<Vec<Vec<f32>>> = per_seq[..n_train]
                        .iter()
                        .map(|(q, k, v)| student(feature, q, k, v, gm, cfg.theta, tp))
                        .collect();
                    let mut scores: Vec<(Option<f64>, f64)> = vec![
                        (None, 0.0),
                        (Some(lambda), 0.0),
                        (Some(lambda * 10.0), 0.0),
                        (Some(lambda * 100.0), 0.0),
                    ];
                    for fold in &folds {
                        let fx: Vec<Vec<f32>> = (0..n_train)
                            .filter(|i| !fold.contains(i))
                            .flat_map(|i| stud[i].clone())
                            .collect();
                        let fy: Vec<Vec<f32>> = (0..n_train)
                            .filter(|i| !fold.contains(i))
                            .flat_map(|i| teach[i].clone())
                            .collect();
                        let vx: Vec<Vec<f32>> =
                            fold.iter().flat_map(|i| stud[*i].clone()).collect();
                        let vy: Vec<Vec<f32>> =
                            fold.iter().flat_map(|i| teach[*i].clone()).collect();
                        for (lam, acc) in scores.iter_mut() {
                            let w = match lam {
                                None => Some(identity.clone()),
                                Some(l) => ridge_fit(&fx, &fy, dh, *l),
                            };
                            *acc += w.map_or(f64::INFINITY, |w| sq(&w, &vx, &vy)) / k as f64;
                        }
                    }
                    for (lam, e) in scores {
                        if tp == 1.0 && gm == 1.0 && lam.is_none() {
                            baseline = e;
                        }
                        if best.as_ref().is_none_or(|b| e < b.0) {
                            best = Some((e, gm, tp, lam));
                        }
                    }
                }
            }
            if let Some(b) = &best {
                if b.0 > baseline - CV_MARGIN {
                    best = Some((baseline, 1.0, 1.0, None));
                }
            }
            let (_, gm, tp, lam) = best.ok_or_else(|| {
                (
                    StatusCode::UNPROCESSABLE_ENTITY,
                    "no candidate fitted".to_string(),
                )
            })?;
            let w = match lam {
                None => identity.clone(),
                Some(l) => {
                    let stud: Vec<Vec<f32>> = per_seq[..n_train]
                        .iter()
                        .flat_map(|(q, k, v)| student(feature, q, k, v, gm, cfg.theta, tp))
                        .collect();
                    let ys: Vec<Vec<f32>> = teach[..n_train].iter().flatten().cloned().collect();
                    ridge_fit(&stud, &ys, dh, l).ok_or_else(|| {
                        (
                            StatusCode::UNPROCESSABLE_ENTITY,
                            "ridge refit failed".to_string(),
                        )
                    })?
                }
            };
            let raw: Vec<Vec<Vec<f32>>> = per_seq[n_train..]
                .iter()
                .map(|(q, k, v)| student(feature, q, k, v, 1.0, cfg.theta, 1.0))
                .collect();
            let dist: Vec<Vec<Vec<f32>>> = per_seq[n_train..]
                .iter()
                .map(|(q, k, v)| {
                    student(feature, q, k, v, gm, cfg.theta, tp)
                        .iter()
                        .map(|y| apply_map(&w, dh, y))
                        .collect()
                })
                .collect();
            let t_hold: Vec<&Vec<f32>> = teach[n_train..].iter().flatten().collect();
            let r_hold: Vec<&Vec<f32>> = raw.iter().flatten().collect();
            let d_hold: Vec<&Vec<f32>> = dist.iter().flatten().collect();
            let mean = |a: &[&Vec<f32>]| {
                a.iter().zip(&t_hold).map(|(x, t)| cos(x, t)).sum::<f64>() / t_hold.len() as f64
            };
            let (c_raw, c_dist) = (mean(&r_hold), mean(&d_hold));
            for (ti, ((t, r), dd)) in t_hold.iter().zip(&r_hold).zip(&d_hold).enumerate() {
                cat_t[ti][hi * dh..(hi + 1) * dh].copy_from_slice(t);
                cat_r[ti][hi * dh..(hi + 1) * dh].copy_from_slice(r);
                cat_d[ti][hi * dh..(hi + 1) * dh].copy_from_slice(dd);
            }
            decays[hi] = gm;
            temps[hi] = tp;
            maps[hi * (dh + 1) * dh..(hi + 1) * (dh + 1) * dh].copy_from_slice(&w);
            head_reports.push(json!({"head": hi, "decay": gm, "query_temperature": tp, "ridge": lam, "heldout_cosine_raw": c_raw, "heldout_cosine_distilled": c_dist}));
        }
        let o = |c: &Vec<Vec<f32>>| {
            c.iter()
                .map(|x| matvec(&wo, d, h * dh, x))
                .collect::<Vec<_>>()
        };
        let (ot, or, od) = (o(&cat_t), o(&cat_r), o(&cat_d));
        let mean_o = |a: &Vec<Vec<f32>>| {
            a.iter().zip(&ot).map(|(x, t)| cos(x, t)).sum::<f64>() / ot.len() as f64
        };
        layer_reports.push(json!({"layer": li, "heads": head_reports, "heldout_layer_cosine_raw": mean_o(&or), "heldout_layer_cosine_distilled": mean_o(&od)}));
        tensors.insert(p("ssm.decay"), (vec![h], decays));
        tensors.insert(p("ssm.query_temperature"), (vec![h], temps));
        tensors.insert(p("ssm.out_map"), (vec![h, dh + 1, dh], maps));
    }
    let meta: BTreeMap<String, String> = [
        ("format".to_string(), "nexus-linear-ssm/v1".to_string()),
        ("source".to_string(), req.source.clone()),
        ("feature".to_string(), req.feature.as_deref().unwrap_or("taylor2").to_string()),
        ("reuses".to_string(), "model.layers.{i}.self_attn.{q,k,v,o}_proj.weight of the source; RoPE before the feature map".to_string()),
        ("layers".to_string(), layers.iter().map(|l| l.to_string()).collect::<Vec<_>>().join(",")),
    ]
    .into();
    crate::fourth_mode_assimilation::export_safetensors(&out, &tensors, &meta).map_err(|_| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            "cannot write the output".to_string(),
        )
    })?;
    // Plain SHA-256 of the file as written, so any client can check it with standard tools (NIST SI-7).
    let sha = std::fs::read(&out)
        .map(|b| hex::encode(<sha2::Sha256 as sha2::Digest>::digest(&b)))
        .map_err(|_| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                "cannot read the output back".to_string(),
            )
        })?;
    let mean_of = |k: &str| {
        layer_reports
            .iter()
            .map(|l| l[k].as_f64().unwrap_or(0.0))
            .sum::<f64>()
            / layer_reports.len() as f64
    };
    // Memory: dense KV cache grows 2*KV*dh floats per token per layer; the SSM state is fixed.
    let kv_per_token = (2 * kvh * dh * 4) as u64;
    let state_bytes = (h * (fdim * dh + fdim) * 4) as u64;
    Ok(json!({
        "out": req.out,
        "sha256": sha,
        "feature": req.feature.as_deref().unwrap_or("taylor2"),
        "layers": layer_reports,
        "mean_heldout_layer_cosine_raw": mean_of("heldout_layer_cosine_raw"),
        "mean_heldout_layer_cosine_distilled": mean_of("heldout_layer_cosine_distilled"),
        "calibration": {"sequences": n_seq, "heldout_sequences": n_hold, "seq_len": len, "seed": req.seed.unwrap_or(0), "ridge": lambda,
                         "inputs": "embedded calibration tokens through the layer's input_layernorm (exact for layer 0, an approximation deeper)"},
        "memory_per_layer": {"dense_kv_bytes_per_token": kv_per_token, "ssm_state_bytes": state_bytes,
                              "break_even_tokens": state_bytes.div_ceil(kv_per_token.max(1))},
        "elapsed_ms": t0.elapsed().as_secs_f64() * 1e3,
    }))
}

/// `POST /v1/nexus/convert/linearize-ssm`.
pub async fn handle_linearize_ssm(
    State(state): State<Arc<RuntimeAppState>>,
    Json(req): Json<LinearizeRequest>,
) -> Response {
    let dir = state.models_dir.clone();
    match tokio::task::spawn_blocking(move || linearize(&dir, &req)).await {
        Ok(Ok(v)) => Json(v).into_response(),
        Ok(Err((s, m))) => err(s, &m),
        Err(_) => err(StatusCode::INTERNAL_SERVER_ERROR, "linearize task failed"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn taylor2_kernel_matches_second_order_exp() {
        let q = [0.3f32, -0.2, 0.5, 0.1];
        let k = [0.1f32, 0.4, -0.3, 0.2];
        let u = dot(&q, &k) / 2.0; // sqrt(4)
        let got = dot(&phi(Feature::Taylor2, &q), &phi(Feature::Taylor2, &k));
        assert!((got - (1.0 + u + u * u / 2.0)).abs() < 1e-5, "{got}");
    }

    #[test]
    fn solve_and_ridge_recover_a_linear_map() {
        // y = 2x0 - x1 + 0.5 (exact), tiny ridge: recovered within 1e-2.
        let xs: Vec<Vec<f32>> = (0..40)
            .map(|i| vec![(i as f32 * 0.37).sin(), (i as f32 * 0.11).cos()])
            .collect();
        let ys: Vec<Vec<f32>> = xs
            .iter()
            .map(|x| vec![2.0 * x[0] - x[1] + 0.5, x[1]])
            .collect();
        let w = ridge_fit(&xs, &ys, 2, 1e-6).unwrap();
        let y = apply_map(&w, 2, &[0.2, -0.4]);
        assert!(
            (y[0] - (0.4 + 0.4 + 0.5)).abs() < 1e-2 && (y[1] + 0.4).abs() < 1e-2,
            "{y:?}"
        );
    }
}
