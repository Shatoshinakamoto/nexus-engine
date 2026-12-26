//! LoRA adapters applied at inference by the native engine (`NRT-9`).
//!
//! Purpose: a trained adapter (from [`crate::lora_train`] or a verified `.nxu` update) is added on top of the frozen
//! base inside `NexusEngine::linear`: `y = W x + (alpha / r) · B (A x)`. The base `.nexus` file is never modified, so
//! removing the overlay restores the base exactly.
//!
//! Inputs: `.nxu` bytes (untrusted until verified) or in-process adapter tensors. Outputs: per-projection low-rank
//! corrections.
//!
//! Security controls:
//! - A `.nxu` file goes through the full fail-closed verifier ([`crate::nxu::parse_and_authenticate`] +
//!   [`crate::nxu::check_against_base`]: signature, validity window, base digest, exact tensor set, allowed targets,
//!   shapes, finite and bounded values, relative-norm cap) before a single value is used (CWE-345, CWE-347, CWE-20).
//! - Every adapter's shapes are checked against the base tensor it targets (CWE-125, CWE-787).
//! - Total adapter size is capped before allocation (CWE-400).
//! - Adapters are data only (safetensors bytes); nothing is executed (CWE-502).
//!
//! Dependencies: none beyond the crate (`nxu`, `native_io`).

use crate::error::{Result, RuntimeError};
use crate::native_io::decode;
use crate::nxu::{self, AdapterTensor, BaseView, VerifyPolicy};
use nexus_ollama::NexusFile;
use std::collections::HashMap;

/// Largest total number of adapter values an overlay may hold (256 Mi floats = 1 GiB).
pub const MAX_OVERLAY_VALUES: usize = 256 * 1024 * 1024;

/// One adapted projection.
#[derive(Debug, Clone)]
struct Pair {
    /// `[r, in]` row-major.
    a: Vec<f32>,
    /// `[out, r]` row-major.
    b: Vec<f32>,
    r: usize,
    inp: usize,
    out: usize,
}

/// A set of LoRA corrections keyed by base tensor name.
#[derive(Debug, Clone)]
pub struct LoraOverlay {
    pairs: HashMap<String, Pair>,
    scale: f32,
    /// Content address of the `.nxu` it came from, when it came from one.
    pub update_id: Option<String>,
}

impl LoraOverlay {
    /// Builds an overlay from adapter tensors (`<stem>.lora_A.weight` / `<stem>.lora_B.weight`) and `alpha`, checking
    /// every shape against the base file.
    ///
    /// # Errors
    /// Unpaired or unknown tensors, mismatched ranks or shapes, non-finite values, or more than
    /// [`MAX_OVERLAY_VALUES`] values.
    pub fn from_tensors(file: &NexusFile, tensors: &[AdapterTensor], alpha: f32) -> Result<Self> {
        let mut by_name: HashMap<&str, &AdapterTensor> = HashMap::new();
        for t in tensors {
            by_name.insert(t.name.as_str(), t);
        }
        let mut pairs = HashMap::new();
        let mut total: usize = 0;
        let mut rank = None;
        for t in tensors {
            let Some(stem) = t.name.strip_suffix(".lora_A.weight") else {
                if t.name.ends_with(".lora_B.weight") {
                    continue;
                }
                return Err(RuntimeError::InvalidInput(
                    "adapter holds a tensor that is not a LoRA factor".into(),
                ));
            };
            let target = format!("{stem}.weight");
            // SECURITY: the same allow-list as the .nxu verifier: only attention / MLP projections (CWE-20).
            if !nxu::is_allowed_target(&target) {
                return Err(RuntimeError::InvalidInput(
                    "adapter targets a tensor adapters may not change".into(),
                ));
            }
            let b = by_name
                .get(format!("{stem}.lora_B.weight").as_str())
                .ok_or_else(|| {
                    RuntimeError::InvalidInput("adapter has lora_A without lora_B".into())
                })?;
            let entry = file.tensor_entry(&target).ok_or_else(|| {
                RuntimeError::InvalidInput("adapter targets a tensor the base does not have".into())
            })?;
            if entry.shape.len() != 2 || t.shape.len() != 2 || b.shape.len() != 2 {
                return Err(RuntimeError::InvalidInput(
                    "adapter tensors must be 2-D".into(),
                ));
            }
            let (out, inp) = (entry.shape[0], entry.shape[1]);
            let r = t.shape[0];
            if t.shape[1] != inp || b.shape != [out, r] || r == 0 || rank.is_some_and(|x| x != r) {
                return Err(RuntimeError::InvalidInput(
                    "adapter shape does not match the base tensor".into(),
                ));
            }
            rank = Some(r);
            total = total
                .checked_add(r * (inp + out))
                .filter(|n| *n <= MAX_OVERLAY_VALUES)
                .ok_or_else(|| RuntimeError::Security("adapter is too large".into()))?;
            let a = decode_checked(t)?;
            let bv = decode_checked(b)?;
            if a.len() != r * inp || bv.len() != out * r {
                return Err(RuntimeError::InvalidInput(
                    "adapter byte length does not match its shape".into(),
                ));
            }
            pairs.insert(
                target,
                Pair {
                    a,
                    b: bv,
                    r,
                    inp,
                    out,
                },
            );
        }
        let r =
            rank.ok_or_else(|| RuntimeError::InvalidInput("adapter has no LoRA pairs".into()))?;
        if !(alpha.is_finite() && alpha > 0.0) {
            return Err(RuntimeError::InvalidInput(
                "LoRA alpha must be positive".into(),
            ));
        }
        Ok(Self {
            pairs,
            scale: alpha / r as f32,
            update_id: None,
        })
    }

    /// An overlay that subtracts `strength * D^T a` from each named matrix (ABLT-06): the in-memory form of removing the
    /// residual-stream directions `D` (orthonormal rows). `items` holds `(tensor name, a)` with `a = D W`, one row of
    /// input width per direction.
    ///
    /// Security: built by the runtime itself from the loaded model, never from a file, so the `.nxu` target
    /// allow-list does not apply; [`Self::apply`] still checks every length (CWE-787). Size-capped (CWE-400).
    pub(crate) fn from_directions(
        directions: &[Vec<f32>],
        strength: f32,
        items: &[(String, Vec<f32>)],
    ) -> Result<Self> {
        let r = directions.len();
        let out = directions.first().map_or(0, Vec::len);
        let total: usize = items.iter().map(|(_, a)| a.len() + r * out).sum();
        if total > MAX_OVERLAY_VALUES {
            return Err(RuntimeError::Security("adapter is too large".into()));
        }
        if out == 0
            || directions.iter().any(|d| d.len() != out)
            || items.iter().any(|(_, a)| a.is_empty() || a.len() % r != 0)
        {
            return Err(RuntimeError::InvalidInput(
                "adapter tensor has a wrong shape".into(),
            ));
        }
        // `b` is `[out, r]` row by row.
        let b: Vec<f32> = (0..out)
            .flat_map(|o| directions.iter().map(move |d| -strength * d[o]))
            .collect();
        let pair = |a: &Vec<f32>| Pair {
            a: a.clone(),
            b: b.clone(),
            r,
            inp: a.len() / r,
            out,
        };
        Ok(Self {
            pairs: items.iter().map(|(n, a)| (n.clone(), pair(a))).collect(),
            scale: 1.0,
            update_id: None,
        })
    }

    /// Verifies a `.nxu` update against the loaded base and builds its overlay.
    ///
    /// # Errors
    /// Any verifier refusal (by its code), or a shape problem found by [`Self::from_tensors`].
    pub fn from_nxu(bytes: &[u8], base: &NexusBase<'_>, policy: &VerifyPolicy) -> Result<Self> {
        let parsed = nxu::parse_and_authenticate(bytes, policy)
            .map_err(|r| RuntimeError::Security(format!("adapter update refused: {}", r.code())))?;
        let verified = nxu::check_against_base(bytes, &parsed, base, policy)
            .map_err(|r| RuntimeError::Security(format!("adapter update refused: {}", r.code())))?;
        // The data section starts after the 8-byte header length and the header (safetensors layout); the parser
        // has already checked that every tensor range lies inside it.
        let hlen = bytes
            .get(..8)
            .and_then(|b| <[u8; 8]>::try_from(b).ok())
            .map(u64::from_le_bytes)
            .ok_or_else(|| RuntimeError::Format("truncated update".into()))?
            as usize;
        let data = bytes
            .get(8usize.saturating_add(hlen)..)
            .ok_or_else(|| RuntimeError::Format("truncated update".into()))?;
        let mut tensors = Vec::with_capacity(parsed.tensors.len());
        for (name, t) in &parsed.tensors {
            let raw = data.get(t.start..t.end).ok_or_else(|| {
                RuntimeError::Format("update tensor outside its data section".into())
            })?;
            tensors.push(AdapterTensor {
                name: name.clone(),
                dtype: t.dtype,
                shape: t.shape.clone(),
                data: raw.to_vec(),
            });
        }
        let alpha = verified.manifest.alpha_milli as f32 / 1000.0;
        let mut overlay = Self::from_tensors(base.file, &tensors, alpha)?;
        overlay.update_id = Some(verified.update_id);
        Ok(overlay)
    }

    /// Number of adapted projections.
    pub fn len(&self) -> usize {
        self.pairs.len()
    }

    /// True when no projection is adapted.
    /// Bytes held by the factors (f32), for the adapter library's memory cap and listing (RCR-5).
    pub fn bytes(&self) -> usize {
        self.pairs
            .values()
            .map(|p| (p.a.len() + p.b.len()) * std::mem::size_of::<f32>())
            .sum()
    }

    pub fn is_empty(&self) -> bool {
        self.pairs.is_empty()
    }

    /// Whether `name` is adapted.
    pub fn covers(&self, name: &str) -> bool {
        self.pairs.contains_key(name)
    }

    /// The full correction `scale * B * A` (`[out, in]`, row-major) for projection `name`, or `None` when the adapter
    /// does not cover it. Used where the engine needs the corrected matrix itself instead of a product with one input
    /// (the absorbed MLA `kv_b_proj`, NRT-3).
    ///
    /// # Security
    /// Bounded by the overlay's value cap on `out * in` checked at construction (CWE-400).
    pub fn delta_matrix(&self, name: &str) -> Result<Option<Vec<f32>>> {
        let Some(p) = self.pairs.get(name) else {
            return Ok(None);
        };
        let total = p
            .out
            .checked_mul(p.inp)
            .filter(|&t| t <= MAX_OVERLAY_VALUES)
            .ok_or_else(|| {
                RuntimeError::Format("adapter correction is too large to expand".into())
            })?;
        let mut d = vec![0f32; total];
        for o in 0..p.out {
            let brow = &p.b[o * p.r..(o + 1) * p.r];
            let drow = &mut d[o * p.inp..(o + 1) * p.inp];
            for (k, &bk) in brow.iter().enumerate() {
                let coef = bk * self.scale;
                if coef == 0.0 {
                    continue;
                }
                for (dv, &av) in drow.iter_mut().zip(&p.a[k * p.inp..(k + 1) * p.inp]) {
                    *dv += coef * av;
                }
            }
        }
        Ok(Some(d))
    }

    /// `out += scale · B (A x)` when `name` is adapted; a no-op otherwise.
    ///
    /// # Errors
    /// `x` or `out` lengths differ from the adapted tensor's shape (CWE-787).
    pub fn apply(&self, name: &str, x: &[f32], out: &mut [f32]) -> Result<()> {
        let Some(p) = self.pairs.get(name) else {
            return Ok(());
        };
        if x.len() != p.inp || out.len() != p.out {
            return Err(RuntimeError::Format(
                "adapter input or output width mismatch".into(),
            ));
        }
        let mut ax = vec![0f32; p.r];
        for (k, slot) in ax.iter_mut().enumerate() {
            let row = &p.a[k * p.inp..(k + 1) * p.inp];
            *slot = row.iter().zip(x).map(|(a, b)| a * b).sum::<f32>() * self.scale;
        }
        for (o, y) in out.iter_mut().enumerate() {
            let row = &p.b[o * p.r..(o + 1) * p.r];
            *y += row.iter().zip(&ax).map(|(a, b)| a * b).sum::<f32>();
        }
        Ok(())
    }
}

fn decode_checked(t: &AdapterTensor) -> Result<Vec<f32>> {
    let want = t
        .shape
        .iter()
        .product::<usize>()
        .checked_mul(t.dtype.bytes());
    if want != Some(t.data.len()) {
        return Err(RuntimeError::InvalidInput(
            "adapter byte length does not match its shape".into(),
        ));
    }
    let v = decode(t.dtype, &t.data);
    // SECURITY: a NaN or infinity would spread through every later activation (CWE-754).
    if v.iter().any(|x| !x.is_finite()) {
        return Err(RuntimeError::InvalidInput(
            "adapter holds non-finite values".into(),
        ));
    }
    Ok(v)
}

/// A loaded `.nexus` model seen as an update base for the `.nxu` verifier.
pub struct NexusBase<'a> {
    file: &'a NexusFile,
    sha256: String,
    arch: String,
    params: u64,
}

impl<'a> NexusBase<'a> {
    /// `sha256` is the lowercase hex SHA-256 of the `.nexus` file (see [`file_sha256`]).
    pub fn new(file: &'a NexusFile, sha256: String) -> Self {
        let params = file
            .manifest()
            .tensors
            .iter()
            .map(|e| e.shape.iter().product::<usize>() as u64)
            .sum();
        Self {
            file,
            sha256,
            arch: file.manifest().architecture.family.clone(),
            params,
        }
    }

    /// The family id recorded in updates for this base.
    pub fn arch_id(&self) -> &str {
        &self.arch
    }

    /// Parameter count recorded in updates for this base.
    pub fn param_count(&self) -> u64 {
        self.params
    }
}

impl BaseView for NexusBase<'_> {
    fn sha256(&self) -> &str {
        &self.sha256
    }
    fn arch(&self) -> Option<&str> {
        Some(&self.arch)
    }
    fn params(&self) -> Option<u64> {
        Some(self.params)
    }
    fn shape(&self, name: &str) -> Option<Vec<usize>> {
        self.file.tensor_entry(name).map(|e| e.shape.clone())
    }
    fn frobenius(&self, name: &str) -> Option<f64> {
        let e = self.file.tensor_entry(name)?;
        let v = self.file.read_tensor_f32_entry(e).ok()?;
        Some(
            v.iter()
                .map(|x| (*x as f64) * (*x as f64))
                .sum::<f64>()
                .sqrt(),
        )
    }
}

/// Streams a file through SHA-256 (lowercase hex) without loading it whole (CWE-400).
pub fn file_sha256(path: &std::path::Path) -> Result<String> {
    use sha2::{Digest, Sha256};
    use std::io::Read;
    let mut f = std::fs::File::open(path)?;
    let mut h = Sha256::new();
    let mut buf = vec![0u8; 1 << 20];
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
    }
    Ok(h.finalize().iter().map(|b| format!("{b:02x}")).collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::native_io::Dt;

    #[test]
    fn apply_adds_scaled_low_rank_product() {
        let p = Pair {
            a: vec![1.0, 0.0, 0.0, 1.0],
            b: vec![2.0, 0.0, 0.0, 3.0, 1.0, 1.0],
            r: 2,
            inp: 2,
            out: 3,
        };
        let mut pairs = HashMap::new();
        pairs.insert("t.weight".to_string(), p);
        let ov = LoraOverlay {
            pairs,
            scale: 0.5,
            update_id: None,
        };
        let mut out = vec![1.0f32; 3];
        ov.apply("t.weight", &[2.0, 4.0], &mut out).unwrap();
        // A x = (2, 4) * 0.5 = (1, 2); B (1, 2) = (2, 6, 3); plus 1.
        assert_eq!(out, vec![3.0, 7.0, 4.0]);
        let mut same = vec![1.0f32; 3];
        ov.apply("other.weight", &[2.0, 4.0], &mut same).unwrap();
        assert_eq!(same, vec![1.0; 3]);
        assert!(ov.apply("t.weight", &[1.0], &mut out).is_err());
    }

    #[test]
    fn non_finite_adapter_is_refused() {
        let t = AdapterTensor {
            name: "x".into(),
            dtype: Dt::F32,
            shape: vec![1, 1],
            data: f32::NAN.to_le_bytes().to_vec(),
        };
        assert!(decode_checked(&t).is_err());
    }
}
