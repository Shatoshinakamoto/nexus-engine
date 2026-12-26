// =============================================================================
// @security NIST SP 800-53 SI-10 / SC-5, OWASP ASVS L2 V5.1, CWE-20, CWE-400.
// File: crates/nexus-runtime/src/fuse_native.rs
// Purpose: The real model-fuse backend behind the desktop Model Workshop's
//          "Fuse & merge" step (mock audit MA-05 / MA-11). It extends the
//          two-model native merger (`merge_native.rs`) to:
//            * 2..=8 models for linear, TIES and DARE (SLERP stays two-model),
//              with an explicit weight per model;
//            * GGUF inputs (any GGML type the bundled dequantiser supports,
//              e.g. Ollama blobs, Q4_K_M, Q8_0, F16) as well as single-file
//              and sharded (`*.safetensors.index.json`) safetensors;
//            * output in the input family: safetensors in -> safetensors out
//              (dtypes kept), GGUF in -> GGUF out (metadata and tokenizer of
//              the first model kept; matrices F16, vectors F32). A GGUF output
//              can then be converted to `.nxm` by the normal convert job.
//          With exactly two models the per-tensor arithmetic is delegated to
//          `merge_native::merge_tensor`, so a two-model fuse is identical to
//          the verified merger (and to the NumPy reference).
// Inputs:  validated absolute model paths (2..=8 plus an optional base),
//          bounded parameters, an output path inside the job folder.
// Outputs: the fused model file and a `FuseReport` of MEASURED numbers (mean
//          cosine of the written weights to every parent, worst cosine,
//          non-finite count, output digest).
// Trust boundary: model files are untrusted bytes. They are only read through
//          the bounds-checked `nexus_ollama` readers (`SafetensorsModel`,
//          `GgufFile`); nothing is executed and no pickle is ever parsed.
// Security controls:
//   - CWE-20: method, model count, weights, density, drop and output family
//     are range-checked by `FuseParams::validate`; all inputs must have the
//     same tensor names and shapes (and dtypes for safetensors) or the fuse
//     refuses before writing.
//   - CWE-22 / CWE-59: `validate_model_path` accepts only absolute, `..`-free,
//     non-symlink regular files with an allowed suffix.
//   - CWE-345 / UNX-QA-10: the report carries measured values only; the
//     caller's fidelity gate decides; a non-finite output is held.
//   - CWE-400: the output size is computed up front and checked against the
//     disk cap; one tensor (times the model count) is resident at a time; the
//     stop callback (cancel, wall time) is polled between tensors.
//   - CWE-190: all sizes and offsets use checked arithmetic.
//   - CWE-338 note: DARE masks use the deterministic PCG64 stream of
//     `merge_native` seeded from the operator's seed; not a secret.
//   - CWE-209: errors are fixed, path-free strings.
// Dependencies: `nexus_ollama` (readers, dequantiser, f16 conversion),
//          `merge_native` and `native_io` (kernels, streaming writer), `sha2`.
// =============================================================================

use std::io::Write;
use std::path::{Component, Path, PathBuf};

use sha2::{Digest, Sha256};

use crate::merge_native::{dare_entropy, merge_tensor, MergeParams, NativeMergeMethod, NumpyPcg64};
use crate::native_io::{cosine, decode, encode, write_streaming, Dt, NResult, PlannedTensor};

/// Most models one fuse accepts (bounded work, `CWE-400`).
pub const MAX_FUSE_MODELS: usize = 8;

/// Largest single model a fuse accepts (sum of shards), 1 TiB.
pub const MAX_FUSE_MODEL_BYTES: u64 = 1024 * 1024 * 1024 * 1024;

/// The file family of a fuse (all inputs and the output share it).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Family {
    Safetensors,
    Gguf,
}

impl Family {
    /// Output file extension.
    pub fn ext(self) -> &'static str {
        match self {
            Family::Safetensors => "safetensors",
            Family::Gguf => "gguf",
        }
    }
}

/// Validates one model path and returns its family.
///
/// Accepts an absolute path to a regular, non-symlinked `.safetensors`,
/// `.gguf` or `*.safetensors.index.json` file (`CWE-22`, `CWE-59`). Ollama
/// blobs have no extension; link or copy them to a `.gguf` name first (the
/// desktop does this through the model scan, which reports the blob path).
pub fn validate_model_path(path: &str) -> NResult<(PathBuf, Family)> {
    let t = path.trim();
    if t.is_empty() || t.len() > 4096 || t.contains('\0') {
        return Err("model path refused".into());
    }
    let p = Path::new(t);
    if !p.is_absolute() || p.components().any(|c| matches!(c, Component::ParentDir)) {
        return Err("model path must be absolute and free of '..'".into());
    }
    let name = p
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    // SECURITY: symlink_metadata does not follow a final symlink (CWE-59).
    let md = std::fs::symlink_metadata(p).map_err(|_| "model file not found".to_string())?;
    if md.file_type().is_symlink() || !md.is_file() {
        return Err("a fuse input must be a regular file".into());
    }
    let family = if name.ends_with(".gguf") {
        Family::Gguf
    } else if name.ends_with(".safetensors") || name.ends_with(".safetensors.index.json") {
        Family::Safetensors
    } else if is_ollama_blob_name(&name) && has_gguf_magic(p) {
        // Ollama stores model weights as extensionless `sha256-<hex>` GGUF blobs.
        Family::Gguf
    } else {
        return Err(
            "a fuse input must be a .safetensors, .safetensors.index.json, .gguf file or an Ollama GGUF blob"
                .into(),
        );
    };
    Ok((p.to_path_buf(), family))
}

/// True for an Ollama blob file name: `sha256-` followed by 64 lower-case hex digits.
pub fn is_ollama_blob_name(name: &str) -> bool {
    name.strip_prefix("sha256-")
        .map(|h| h.len() == 64 && h.bytes().all(|c| c.is_ascii_hexdigit()))
        .unwrap_or(false)
}

fn has_gguf_magic(p: &Path) -> bool {
    use std::io::Read;
    let mut m = [0u8; 4];
    std::fs::File::open(p)
        .and_then(|mut f| f.read_exact(&mut m))
        .map(|_| &m == b"GGUF")
        .unwrap_or(false)
}

/// The content digest a fuse binds an input to (`CWE-345`).
///
/// A single file is its SHA-256. A sharded safetensors model is the SHA-256
/// of `"<index sha256>\n<shard 1 sha256>\n..."` in index order, so every
/// shard byte is bound, not only the small index file.
pub fn model_digest(path: &Path) -> NResult<String> {
    let file_sha = |p: &Path| -> NResult<String> {
        let mut f =
            std::fs::File::open(p).map_err(|_| "model file could not be read".to_string())?;
        let mut h = Sha256::new();
        std::io::copy(&mut f, &mut h).map_err(|_| "model file could not be read".to_string())?;
        Ok(format!("{:x}", h.finalize()))
    };
    let lower = path.to_string_lossy().to_ascii_lowercase();
    if !lower.ends_with(".index.json") {
        return file_sha(path);
    }
    let paths = nexus_ollama::SafetensorsModel::resolve_shards(path)
        .map_err(|_| "sharded model index could not be read".to_string())?;
    let mut shards: Vec<String> = Vec::new();
    for s in &paths {
        shards.push(file_sha(s)?);
    }
    let mut h = Sha256::new();
    h.update(file_sha(path)?.as_bytes());
    for s in shards {
        h.update(b"\n");
        h.update(s.as_bytes());
    }
    Ok(format!("{:x}", h.finalize()))
}

/// Total bytes of a model (all shards).
pub fn model_bytes(path: &Path) -> NResult<u64> {
    let lower = path.to_string_lossy().to_ascii_lowercase();
    if lower.ends_with(".index.json") {
        let m = nexus_ollama::SafetensorsModel::open(path)
            .map_err(|_| "sharded model index could not be read".to_string())?;
        return Ok(m.total_file_bytes);
    }
    std::fs::metadata(path)
        .map(|m| m.len())
        .map_err(|_| "model file could not be read".to_string())
}

/// One opened input.
enum Src {
    St(nexus_ollama::SafetensorsModel),
    Gguf(nexus_ollama::GgufFile),
}

impl Src {
    fn open(path: &Path, family: Family) -> NResult<Src> {
        Ok(match family {
            Family::Safetensors => Src::St(
                nexus_ollama::SafetensorsModel::open(path)
                    .map_err(|_| "input is not a valid safetensors model".to_string())?,
            ),
            Family::Gguf => Src::Gguf(
                nexus_ollama::GgufFile::open(path)
                    .map_err(|_| "input is not a valid GGUF model".to_string())?,
            ),
        })
    }

    /// Names in file order (safetensors: by shard then offset, GGUF: header order).
    fn names(&self) -> Vec<String> {
        match self {
            Src::St(m) => {
                let mut v: Vec<&nexus_ollama::SafetensorsTensorInfo> = m.tensors.iter().collect();
                v.sort_by_key(|t| (t.shard_idx, t.abs_offset));
                v.into_iter().map(|t| t.name.clone()).collect()
            }
            Src::Gguf(g) => g.tensors.iter().map(|t| t.name.clone()).collect(),
        }
    }

    /// Row-major shape plus a layout key that must match across inputs.
    fn layout(&self, name: &str) -> NResult<(Vec<usize>, String)> {
        match self {
            Src::St(m) => {
                let i = m.tensor_info(name).ok_or("tensor missing")?;
                Ok((i.shape.clone(), i.dtype.clone()))
            }
            Src::Gguf(g) => {
                let i = g.tensor_info(name).ok_or("tensor missing")?;
                // GGUF inputs may use different quantisations of one
                // architecture; only the shape must match.
                Ok((i.row_major_shape.clone(), String::new()))
            }
        }
    }

    fn elements(&self, name: &str) -> NResult<usize> {
        match self {
            Src::St(m) => Ok(m.tensor_info(name).ok_or("tensor missing")?.num_elements),
            Src::Gguf(g) => Ok(g.tensor_info(name).ok_or("tensor missing")?.num_elements),
        }
    }

    /// Decodes / dequantises one tensor to f32.
    fn read(&self, name: &str) -> NResult<Vec<f32>> {
        match self {
            Src::St(m) => {
                let info = m.tensor_info(name).ok_or("tensor missing")?;
                let dt = Dt::parse(&info.dtype).ok_or_else(|| {
                    "a safetensors tensor has a dtype the fuser does not round-trip (F32, F16, BF16)"
                        .to_string()
                })?;
                let raw = m
                    .tensor_bytes(info)
                    .map_err(|_| "tensor out of bounds".to_string())?;
                if raw.len() != info.num_elements * dt.bytes() {
                    return Err("tensor byte length does not match its shape".into());
                }
                Ok(decode(dt, raw))
            }
            Src::Gguf(g) => {
                let info = g.tensor_info(name).ok_or("tensor missing")?;
                let ty = info
                    .ggml_type()
                    .map_err(|_| "unknown GGML type".to_string())?;
                if !ty.can_dequantize() {
                    return Err(format!(
                        "GGML type {} cannot be dequantised by the bundled backend",
                        ty.name()
                    ));
                }
                g.read_tensor_f32_by_info(info)
                    .map_err(|_| "a GGUF tensor could not be dequantised".to_string())
            }
        }
    }
}

/// Bounded fuse parameters.
#[derive(Debug, Clone)]
pub struct FuseParams {
    pub method: NativeMergeMethod,
    /// One weight per model, each in `0..=1`, summing to 1 (within 1e-6).
    pub weights: Vec<f64>,
    /// TIES density `(0, 1]`.
    pub density: f64,
    /// DARE drop `[0, 1)`.
    pub drop: f64,
    pub seed: u64,
}

impl FuseParams {
    /// Range checks (`CWE-20`); `NaN` fails every range.
    pub fn validate(&self, has_base: bool) -> Result<(), &'static str> {
        let n = self.weights.len();
        if !(2..=MAX_FUSE_MODELS).contains(&n) {
            return Err("fuse needs 2 to 8 models");
        }
        if self.method == NativeMergeMethod::Slerp && n != 2 {
            return Err("slerp fuses exactly two models");
        }
        if self.weights.iter().any(|w| !(0.0..=1.0).contains(w)) {
            return Err("each fuse weight must be within 0..=1");
        }
        let sum: f64 = self.weights.iter().sum();
        if (sum - 1.0).abs() > 1e-6 {
            return Err("fuse weights must add up to 1");
        }
        if !(self.density > 0.0 && self.density <= 1.0) {
            return Err("ties density must be within (0, 1]");
        }
        if !(0.0..1.0).contains(&self.drop) {
            return Err("dare drop must be within [0, 1)");
        }
        if self.method.needs_base() != has_base {
            return Err(if has_base {
                "only ties and dare take a base model"
            } else {
                "ties and dare need a base model"
            });
        }
        Ok(())
    }
}

/// What a fuse measured.
#[derive(Debug, Clone)]
pub struct FuseReport {
    pub method: &'static str,
    pub family: Family,
    pub models: usize,
    pub tensors: usize,
    pub parameters: u64,
    /// Mean cosine of the written weights to each parent, over >=2-D tensors.
    pub mean_cosine_to_parents: Vec<f64>,
    pub worst_cosine: f64,
    pub non_finite: u64,
    pub output_sha256: String,
    pub output_bytes: u64,
}

fn sgn(x: f32) -> f32 {
    if x > 0.0 {
        1.0
    } else if x < 0.0 {
        -1.0
    } else {
        x
    }
}

/// N-way TIES: trim each task vector to its top-`density` magnitudes, elect
/// the sign by summed weighted mass, average the agreeing entries. The same
/// rules as the two-model kernel in `merge_native`.
fn ties_n(base: &[f32], xs: &[Vec<f32>], w: &[f64], density: f64) -> Vec<f32> {
    let n = base.len();
    let mut tv: Vec<Vec<f32>> = Vec::with_capacity(xs.len());
    for x in xs {
        let d: Vec<f32> = x.iter().zip(base).map(|(p, q)| p - q).collect();
        if d.is_empty() {
            tv.push(d);
            continue;
        }
        let kk = ((density * d.len() as f64).round_ties_even() as usize).clamp(1, d.len());
        let mut mags: Vec<f32> = d.iter().map(|v| v.abs()).collect();
        let idx = d.len() - kk;
        mags.select_nth_unstable_by(idx, |p, q| p.total_cmp(q));
        let thr = mags[idx];
        tv.push(
            d.iter()
                .map(|v| if v.abs() >= thr { *v } else { 0.0 })
                .collect(),
        );
    }
    let wf: Vec<f32> = w.iter().map(|v| *v as f32).collect();
    let mut out = Vec::with_capacity(n);
    let mut s = vec![0f32; xs.len()];
    for i in 0..n {
        let mut total = 0f32;
        for k in 0..xs.len() {
            s[k] = tv[k][i] * wf[k];
            total += s[k];
        }
        let sign = sgn(total);
        let (mut num, mut den) = (0f32, 0f32);
        for k in 0..xs.len() {
            if s[k] != 0.0 && sgn(s[k]) == sign {
                num += s[k];
                den += wf[k].abs();
            }
        }
        out.push(base[i] + if den > 0.0 { num / den.max(1e-12) } else { 0.0 });
    }
    out
}

/// N-way DARE-linear: drop a fraction of each task vector, rescale the rest by
/// `1/(1-drop)`, add the weighted sum onto the base. One PCG64 stream per
/// tensor; model k draws its mask after model k-1 (as the two-model kernel).
fn dare_n(base: &[f32], xs: &[Vec<f32>], w: &[f64], drop: f64, seed: u64, name: &str) -> Vec<f32> {
    let mut rng = NumpyPcg64::from_entropy(dare_entropy(seed, name));
    let scale = (1.0 - drop) as f32;
    let mut out: Vec<f32> = base.to_vec();
    for (k, x) in xs.iter().enumerate() {
        let c = w[k] as f32;
        for (i, (xi, bi)) in x.iter().zip(base).enumerate() {
            if rng.next_f64() >= drop {
                out[i] += c * ((xi - bi) / scale);
            }
        }
    }
    out
}

/// Weighted N-way linear average.
fn linear_n(xs: &[Vec<f32>], w: &[f64]) -> Vec<f32> {
    let mut out = vec![0f32; xs[0].len()];
    for (x, wk) in xs.iter().zip(w) {
        let c = *wk as f32;
        for (o, v) in out.iter_mut().zip(x) {
            *o += c * v;
        }
    }
    out
}

/// Fuses one tensor.
fn fuse_tensor(
    p: &FuseParams,
    name: &str,
    ndim: usize,
    xs: &[Vec<f32>],
    base: Option<&[f32]>,
) -> NResult<Vec<f32>> {
    if xs.len() == 2 {
        // Exactly the verified two-model kernels (t = weight of the second model).
        let mp = MergeParams {
            method: p.method,
            t: p.weights[1],
            density: p.density,
            drop: p.drop,
            seed: p.seed,
        };
        return merge_tensor(&mp, name, ndim, &xs[0], &xs[1], base);
    }
    Ok(match p.method {
        NativeMergeMethod::Linear => linear_n(xs, &p.weights),
        NativeMergeMethod::Ties => ties_n(
            base.ok_or("ties needs a base model")?,
            xs,
            &p.weights,
            p.density,
        ),
        NativeMergeMethod::Dare => dare_n(
            base.ok_or("dare needs a base model")?,
            xs,
            &p.weights,
            p.drop,
            p.seed,
            name,
        ),
        NativeMergeMethod::Slerp => return Err("slerp fuses exactly two models".into()),
    })
}

/// Checks that every source has the same tensor names and layouts as the first.
fn check_layouts(srcs: &[Src]) -> NResult<Vec<String>> {
    let names = srcs[0].names();
    let mut sorted = names.clone();
    sorted.sort();
    for s in &srcs[1..] {
        let mut other = s.names();
        other.sort();
        if other != sorted {
            return Err("tensor name sets differ: refusing to fuse unlike architectures".into());
        }
        for n in &names {
            if s.layout(n)? != srcs[0].layout(n)? {
                return Err("a tensor shape or dtype differs between the models".into());
            }
        }
    }
    Ok(names)
}

/// Largest tensor, in elements, across the inputs (for the memory estimate).
pub fn max_tensor_elements(paths: &[(PathBuf, Family)]) -> NResult<usize> {
    let (p, f) = paths.first().ok_or("no inputs")?;
    let s = Src::open(p, *f)?;
    let mut best = 0usize;
    for n in s.names() {
        best = best.max(s.elements(&n)?);
    }
    Ok(best)
}

/// Size of the merged model, read from one input's tensor table before any
/// weight is read: `(parameters, tensor bytes)`. Every input of a merge has
/// the same tensors, so the first one is enough.
///
/// * `path`, `family` - an input that passed [`validate_model_path`].
///
/// A safetensors result keeps its dtypes, so its tensors take as many bytes as
/// the input's. A GGUF result holds matrices as F16 and vectors as F32, the
/// rule of `write_gguf`. The file header is not counted.
pub fn planned_size(path: &Path, family: Family) -> NResult<(u64, u64)> {
    let sizes: Vec<(u64, u64)> = match Src::open(path, family)? {
        Src::St(m) => m
            .tensors
            .iter()
            .map(|t| (t.num_elements as u64, t.byte_len as u64))
            .collect(),
        Src::Gguf(g) => g
            .tensors
            .iter()
            .map(|t| {
                let n = t.num_elements as u64;
                let width = if t.ggml_dims.len() >= 2 { 2 } else { 4 };
                (n, n.saturating_mul(width))
            })
            .collect(),
    };
    // SECURITY: saturating sums, so a hostile header cannot wrap the total below a cap (CWE-190).
    Ok(sizes.iter().fold((0u64, 0u64), |(p, b), (n, len)| {
        (p.saturating_add(*n), b.saturating_add(*len))
    }))
}

/// Runs a whole fuse.
///
/// * `inputs` - validated model paths (2..=8), all one family.
/// * `base` - the base model for TIES/DARE (same family).
/// * `out` - output path (the extension must be the family's).
/// * `max_bytes` - disk cap for the output (`CWE-400`).
/// * `stop` - polled between tensors; `Some(cause)` aborts and removes the
///   partial output.
pub fn run_fuse(
    inputs: &[(PathBuf, Family)],
    base: Option<&(PathBuf, Family)>,
    params: &FuseParams,
    out: &Path,
    max_bytes: u64,
    stop: &dyn Fn() -> Option<&'static str>,
) -> NResult<FuseReport> {
    params.validate(base.is_some()).map_err(|e| e.to_string())?;
    if inputs.len() != params.weights.len() {
        return Err("one weight per model is required".into());
    }
    let family = inputs[0].1;
    if inputs.iter().any(|(_, f)| *f != family) || base.map(|b| b.1 != family).unwrap_or(false) {
        return Err(
            "all fuse inputs must be the same file family (all safetensors or all GGUF)".into(),
        );
    }
    let mut srcs: Vec<Src> = Vec::with_capacity(inputs.len() + 1);
    for (p, f) in inputs {
        srcs.push(Src::open(p, *f)?);
    }
    let base_src = match base {
        Some((p, f)) => Some(Src::open(p, *f)?),
        None => None,
    };
    let names = {
        let mut all: Vec<Src> = Vec::new();
        std::mem::swap(&mut all, &mut srcs);
        if let Some(b) = base_src {
            all.push(b);
        }
        let names = check_layouts(&all)?;
        let base_src = if base.is_some() { all.pop() } else { None };
        srcs = all;
        (names, base_src)
    };
    let (names, base_src) = names;

    let mut parameters = 0u64;
    for n in &names {
        parameters = parameters.saturating_add(srcs[0].elements(n)? as u64);
    }
    let k = srcs.len();
    let mut cos_sum = vec![0f64; k];
    let mut counted = 0u64;
    let mut worst = 1f64;
    let mut non_finite = 0u64;
    let mut stopped: Option<&'static str> = None;

    // Produces the f32 result of tensor `name`, measuring it against the parents
    // after it has been rounded to `dt` (what is actually written).
    let mut produce =
        |name: &str, ndim: usize, round: &dyn Fn(&[f32]) -> Vec<f32>| -> NResult<Vec<f32>> {
            if let Some(cause) = stop() {
                stopped = Some(cause);
                return Err("fuse stopped".into());
            }
            let mut xs = Vec::with_capacity(k);
            for s in &srcs {
                xs.push(s.read(name)?);
            }
            let b = match &base_src {
                Some(s) => Some(s.read(name)?),
                None => None,
            };
            let merged = fuse_tensor(params, name, ndim, &xs, b.as_deref())?;
            let written = round(&merged);
            non_finite += written.iter().filter(|v| !v.is_finite()).count() as u64;
            if ndim >= 2 {
                counted += 1;
                for (i, x) in xs.iter().enumerate() {
                    let c = cosine(&written, x);
                    cos_sum[i] += c;
                    worst = worst.min(c);
                }
            }
            Ok(written)
        };

    let (sha, bytes) = match (&srcs[0], family) {
        (Src::St(m), Family::Safetensors) => {
            let mut plan = Vec::with_capacity(names.len());
            for n in &names {
                let info = m.tensor_info(n).ok_or("tensor missing")?;
                let dt = Dt::parse(&info.dtype).ok_or_else(|| {
                    "a safetensors tensor has a dtype the fuser does not round-trip (F32, F16, BF16)"
                        .to_string()
                })?;
                plan.push(PlannedTensor {
                    name: n.clone(),
                    dtype: dt,
                    shape: info.shape.clone(),
                });
            }
            let sha = write_streaming(
                out,
                &[
                    ("format", "pt".to_string()),
                    ("fuse_method", params.method.as_str().to_string()),
                ],
                &plan,
                max_bytes,
                |_, t| {
                    let dt = t.dtype;
                    let w = produce(&t.name, t.shape.len(), &|v| decode(dt, &encode(dt, v)))?;
                    Ok(encode(dt, &w))
                },
            );
            (sha, None)
        }
        (Src::Gguf(g), Family::Gguf) => {
            let r = write_gguf(
                out,
                g,
                &names,
                params.method.as_str(),
                max_bytes,
                &mut |name, ndim, f16| {
                    if f16 {
                        produce(name, ndim, &|v| {
                            v.iter()
                                .map(|x| {
                                    nexus_ollama::quant::f16_to_f32(
                                        nexus_ollama::quant::f32_to_f16(*x),
                                    )
                                })
                                .collect()
                        })
                    } else {
                        produce(name, ndim, &|v| v.to_vec())
                    }
                },
            );
            match r {
                Ok((s, b)) => (Ok(s), Some(b)),
                Err(e) => (Err(e), None),
            }
        }
        _ => return Err("internal family mismatch".into()),
    };
    if let Some(cause) = stopped {
        return Err(cause.to_string());
    }
    let sha = sha?;
    let output_bytes = match bytes {
        Some(b) => b,
        None => std::fs::metadata(out).map(|m| m.len()).unwrap_or(0),
    };
    let denom = counted.max(1) as f64;
    Ok(FuseReport {
        method: params.method.as_str(),
        family,
        models: k,
        tensors: names.len(),
        parameters,
        mean_cosine_to_parents: cos_sum
            .iter()
            .map(|c| if counted == 0 { f64::NAN } else { c / denom })
            .collect(),
        worst_cosine: worst,
        non_finite,
        output_sha256: sha,
        output_bytes,
    })
}

// -----------------------------------------------------------------------------
// GGUF v3 writer (metadata copied from the first input, tensors F16/F32).
// Format reference: ggml docs/gguf.md (public specification).
// -----------------------------------------------------------------------------

const GGUF_TYPE_UINT8: u32 = 0;
const GGUF_TYPE_INT8: u32 = 1;
const GGUF_TYPE_UINT16: u32 = 2;
const GGUF_TYPE_INT16: u32 = 3;
const GGUF_TYPE_UINT32: u32 = 4;
const GGUF_TYPE_INT32: u32 = 5;
const GGUF_TYPE_FLOAT32: u32 = 6;
const GGUF_TYPE_BOOL: u32 = 7;
const GGUF_TYPE_STRING: u32 = 8;
const GGUF_TYPE_ARRAY: u32 = 9;
const GGUF_TYPE_UINT64: u32 = 10;
const GGUF_TYPE_INT64: u32 = 11;
const GGUF_TYPE_FLOAT64: u32 = 12;
/// GGML tensor type ids used by the writer.
const GGML_F32: u32 = 0;
const GGML_F16: u32 = 1;
/// `general.file_type` value "mostly F16" (llama.cpp `LLAMA_FTYPE_MOSTLY_F16`).
const FTYPE_MOSTLY_F16: u32 = 1;

fn gguf_type(v: &nexus_ollama::GgufValue) -> u32 {
    use nexus_ollama::GgufValue as V;
    match v {
        V::U8(_) => GGUF_TYPE_UINT8,
        V::I8(_) => GGUF_TYPE_INT8,
        V::U16(_) => GGUF_TYPE_UINT16,
        V::I16(_) => GGUF_TYPE_INT16,
        V::U32(_) => GGUF_TYPE_UINT32,
        V::I32(_) => GGUF_TYPE_INT32,
        V::F32(_) => GGUF_TYPE_FLOAT32,
        V::Bool(_) => GGUF_TYPE_BOOL,
        V::String(_) => GGUF_TYPE_STRING,
        V::Array(_) => GGUF_TYPE_ARRAY,
        V::U64(_) => GGUF_TYPE_UINT64,
        V::I64(_) => GGUF_TYPE_INT64,
        V::F64(_) => GGUF_TYPE_FLOAT64,
    }
}

fn put_str(buf: &mut Vec<u8>, s: &str) {
    buf.extend_from_slice(&(s.len() as u64).to_le_bytes());
    buf.extend_from_slice(s.as_bytes());
}

fn put_value(buf: &mut Vec<u8>, v: &nexus_ollama::GgufValue) -> NResult<()> {
    use nexus_ollama::GgufValue as V;
    match v {
        V::U8(x) => buf.push(*x),
        V::I8(x) => buf.push(*x as u8),
        V::U16(x) => buf.extend_from_slice(&x.to_le_bytes()),
        V::I16(x) => buf.extend_from_slice(&x.to_le_bytes()),
        V::U32(x) => buf.extend_from_slice(&x.to_le_bytes()),
        V::I32(x) => buf.extend_from_slice(&x.to_le_bytes()),
        V::F32(x) => buf.extend_from_slice(&x.to_le_bytes()),
        V::Bool(x) => buf.push(u8::from(*x)),
        V::String(s) => put_str(buf, s),
        V::U64(x) => buf.extend_from_slice(&x.to_le_bytes()),
        V::I64(x) => buf.extend_from_slice(&x.to_le_bytes()),
        V::F64(x) => buf.extend_from_slice(&x.to_le_bytes()),
        V::Array(items) => {
            // The element type comes from the first element; an empty array is
            // written as a zero-length uint8 array. Mixed arrays are refused
            // (GGUF arrays are homogeneous).
            let et = items.first().map(gguf_type).unwrap_or(GGUF_TYPE_UINT8);
            if items.iter().any(|i| gguf_type(i) != et) {
                return Err("a GGUF metadata array mixes element types".into());
            }
            buf.extend_from_slice(&et.to_le_bytes());
            buf.extend_from_slice(&(items.len() as u64).to_le_bytes());
            for i in items {
                put_value(buf, i)?;
            }
        }
    }
    Ok(())
}

fn align_up(x: u64, a: u64) -> NResult<u64> {
    let r = x % a;
    if r == 0 {
        Ok(x)
    } else {
        x.checked_add(a - r)
            .ok_or_else(|| "output size overflows".to_string())
    }
}

/// Yields one fused tensor: (name, element count, is-matrix) -> f32 values.
type TensorProducer<'a> = dyn FnMut(&str, usize, bool) -> NResult<Vec<f32>> + 'a;

/// Streams a GGUF v3 file: header from `src`'s metadata (with
/// `general.file_type` set to mostly-F16 and a `nexus.fuse.method` key),
/// tensor infos in `names` order, then each tensor's data from `produce`.
/// Matrices (>= 2-D) are written F16, vectors F32. Written to `<out>.part`
/// with `create_new` and renamed on success (`CWE-59`). Returns (sha256, bytes).
fn write_gguf(
    out: &Path,
    src: &nexus_ollama::GgufFile,
    names: &[String],
    method: &str,
    max_bytes: u64,
    produce: &mut TensorProducer<'_>,
) -> NResult<(String, u64)> {
    let alignment = src.alignment.max(1) as u64;
    let mut meta: Vec<(String, nexus_ollama::GgufValue)> = src
        .metadata
        .iter()
        .filter(|(k, _)| k.as_str() != "general.file_type" && k.as_str() != "nexus.fuse.method")
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect();
    meta.push((
        "general.file_type".into(),
        nexus_ollama::GgufValue::U32(FTYPE_MOSTLY_F16),
    ));
    meta.push((
        "nexus.fuse.method".into(),
        nexus_ollama::GgufValue::String(method.to_string()),
    ));

    let mut header = Vec::new();
    header.extend_from_slice(b"GGUF");
    header.extend_from_slice(&3u32.to_le_bytes());
    header.extend_from_slice(&(names.len() as u64).to_le_bytes());
    header.extend_from_slice(&(meta.len() as u64).to_le_bytes());
    for (k, v) in &meta {
        put_str(&mut header, k);
        header.extend_from_slice(&gguf_type(v).to_le_bytes());
        put_value(&mut header, v)?;
    }
    // Plan: type and offset of every tensor.
    let mut plan: Vec<(String, usize, bool, u64)> = Vec::with_capacity(names.len());
    let mut offset = 0u64;
    for n in names {
        let info = src.tensor_info(n).ok_or("tensor missing")?;
        let ndim = info.ggml_dims.len();
        let f16 = ndim >= 2;
        put_str(&mut header, n);
        header.extend_from_slice(&(ndim as u32).to_le_bytes());
        for d in &info.ggml_dims {
            header.extend_from_slice(&(*d as u64).to_le_bytes());
        }
        header.extend_from_slice(&(if f16 { GGML_F16 } else { GGML_F32 }).to_le_bytes());
        offset = align_up(offset, alignment)?;
        header.extend_from_slice(&offset.to_le_bytes());
        let len = (info.num_elements as u64)
            .checked_mul(if f16 { 2 } else { 4 })
            .ok_or_else(|| "tensor size overflows".to_string())?;
        plan.push((n.clone(), ndim, f16, offset));
        offset = offset
            .checked_add(len)
            .ok_or_else(|| "output size overflows".to_string())?;
    }
    let data_start = align_up(header.len() as u64, alignment)?;
    let total = data_start
        .checked_add(offset)
        .ok_or_else(|| "output size overflows".to_string())?;
    if total > max_bytes {
        return Err("output would exceed the disk cap".into());
    }
    header.resize(data_start as usize, 0);

    let part = PathBuf::from(format!("{}.part", out.display()));
    let result = (|| -> NResult<(String, u64)> {
        // SECURITY: create_new = O_EXCL; never reuse or follow an existing entry (CWE-59).
        let f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&part)
            .map_err(|_| "output could not be created".to_string())?;
        // DRV-15: the drive write guard of the current job (free-space floor, slowdown pause, automatic
        // throttle) when its caller entered one; a plain pass-through otherwise. It never changes the bytes.
        let dir = out
            .parent()
            .map(Path::to_path_buf)
            .unwrap_or_else(|| PathBuf::from("."));
        if let Some(g) = nexus_ollama::write_guard::current() {
            g.check_free(&dir, total)
                .map_err(|e| crate::grow_native::guarded_write_err(&e))?;
        }
        let mut f = std::io::BufWriter::with_capacity(
            1 << 20,
            nexus_ollama::write_guard::GuardedWrite::new(f, Some(&dir)),
        );
        let mut h = Sha256::new();
        f.write_all(&header)
            .map_err(|e| crate::grow_native::guarded_write_err(&e))?;
        h.update(&header);
        let mut pos = 0u64;
        for (name, ndim, f16, off) in &plan {
            if *off > pos {
                let pad = vec![0u8; (*off - pos) as usize];
                f.write_all(&pad)
                    .map_err(|e| crate::grow_native::guarded_write_err(&e))?;
                h.update(&pad);
                pos = *off;
            }
            let vals = produce(name, *ndim, *f16)?;
            let bytes: Vec<u8> = if *f16 {
                let mut b = Vec::with_capacity(vals.len() * 2);
                for v in &vals {
                    b.extend_from_slice(&nexus_ollama::quant::f32_to_f16(*v).to_le_bytes());
                }
                b
            } else {
                let mut b = Vec::with_capacity(vals.len() * 4);
                for v in &vals {
                    b.extend_from_slice(&v.to_le_bytes());
                }
                b
            };
            f.write_all(&bytes)
                .map_err(|e| crate::grow_native::guarded_write_err(&e))?;
            h.update(&bytes);
            pos += bytes.len() as u64;
        }
        f.flush()
            .map_err(|e| crate::grow_native::guarded_write_err(&e))?;
        drop(f);
        std::fs::rename(&part, out).map_err(|_| "output could not be finalised".to_string())?;
        Ok((format!("{:x}", h.finalize()), total))
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&part);
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(m: NativeMergeMethod, w: Vec<f64>) -> FuseParams {
        FuseParams {
            method: m,
            weights: w,
            density: 0.5,
            drop: 0.3,
            seed: 7,
        }
    }

    #[test]
    fn params_are_range_checked() {
        assert!(p(NativeMergeMethod::Linear, vec![0.5, 0.5])
            .validate(false)
            .is_ok());
        assert!(p(NativeMergeMethod::Linear, vec![0.5, 0.4])
            .validate(false)
            .is_err());
        assert!(p(NativeMergeMethod::Linear, vec![1.0])
            .validate(false)
            .is_err());
        assert!(p(NativeMergeMethod::Linear, vec![0.1; 10])
            .validate(false)
            .is_err());
        assert!(p(NativeMergeMethod::Slerp, vec![0.2, 0.3, 0.5])
            .validate(false)
            .is_err());
        assert!(p(NativeMergeMethod::Ties, vec![0.5, 0.5])
            .validate(false)
            .is_err());
        assert!(p(NativeMergeMethod::Ties, vec![0.5, 0.5])
            .validate(true)
            .is_ok());
        assert!(p(NativeMergeMethod::Linear, vec![f64::NAN, 0.5])
            .validate(false)
            .is_err());
    }

    #[test]
    fn three_way_linear_is_the_weighted_mean() {
        let xs = vec![vec![1.0f32, 2.0], vec![3.0, 4.0], vec![5.0, 6.0]];
        let out = fuse_tensor(
            &p(NativeMergeMethod::Linear, vec![0.5, 0.25, 0.25]),
            "t",
            2,
            &xs,
            None,
        )
        .unwrap();
        assert_eq!(out, vec![0.5 + 0.75 + 1.25, 1.0 + 1.0 + 1.5]);
    }

    #[test]
    fn two_way_fuse_equals_the_verified_merger() {
        let xs = vec![vec![0.1f32, -0.4, 0.9, 0.3], vec![0.2, 0.5, -0.7, 0.1]];
        let base = vec![0.0f32, 0.1, 0.1, 0.0];
        for m in [
            NativeMergeMethod::Linear,
            NativeMergeMethod::Slerp,
            NativeMergeMethod::Ties,
            NativeMergeMethod::Dare,
        ] {
            let fp = p(m, vec![0.7, 0.3]);
            let b = if m.needs_base() {
                Some(base.as_slice())
            } else {
                None
            };
            let got = fuse_tensor(&fp, "x", 2, &xs, b).unwrap();
            let mp = MergeParams {
                method: m,
                t: 0.3,
                density: 0.5,
                drop: 0.3,
                seed: 7,
            };
            let want = merge_tensor(&mp, "x", 2, &xs[0], &xs[1], b).unwrap();
            assert_eq!(got, want, "{m:?}");
        }
    }

    #[test]
    fn ties_three_way_keeps_the_majority_sign() {
        let base = vec![0.0f32; 2];
        let xs = vec![vec![1.0f32, -1.0], vec![1.0, -1.0], vec![-1.0, 1.0]];
        let w = vec![1.0 / 3.0; 3];
        let out = ties_n(&base, &xs, &w, 1.0);
        assert!(out[0] > 0.0 && out[1] < 0.0);
    }

    #[test]
    fn paths_are_validated() {
        assert!(validate_model_path("relative.gguf").is_err());
        assert!(validate_model_path("/a/../b.gguf").is_err());
        assert!(validate_model_path("/tmp/x.bin").is_err());
        assert!(validate_model_path("/definitely/missing.gguf").is_err());
    }
}
