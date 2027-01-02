//! Gemma 3n text graph for the native engine (PRC-21b): alternating updates (AltUp), Laurel blocks and Gaussian
//! top-k activation sparsity.
//!
//! Security references in this file: CWE-125, CWE-787, CWE-20, NIST SI-10, CWE-190, CWE-754, CWE-369 (cited in the comments below).
//!
//! Where it fits: a child module of `engine` (declared there with `#[path]`), so it extends [`NexusEngine`] with the
//! Gemma 3n layer loop while reusing the engine's attention block (Q/K/V norms, RoPE, sliding windows, KV-shared
//! layers), dense GeGLU MLP block and per-layer-embedding (PLE) inputs unchanged. The engine routes a model here only
//! when its manifest carries `ArchVariant::altup` (written by the GGUF reader for `general.architecture = gemma3n`).
//!
//! Arithmetic follows Hugging Face `Gemma3nTextModel` / `Gemma3nTextDecoderLayer` / `Gemma3nTextAltUp`
//! (transformers 5.27.1), checked against llama.cpp `llm_build_gemma3n_iswa`. Where the two differ, Hugging Face is
//! followed because it is the model's reference implementation:
//! - the Gaussian top-k threshold uses the population standard deviation (`unbiased=False`); llama.cpp divides by
//!   `n - 1`;
//! - stream magnitudes use `sqrt(max(mean(x^2), 1e-5))` for the projected copies (llama.cpp has no floor).
//!
//! Per token (hidden size `H`, `n` copies, active copy `a`):
//! 1. Copies: `S_0 = embedding`, `S_i = W_i S_0` rescaled to the RMS of `S_0` (`altup_proj`, i = 1..n-1).
//! 2. Each layer: predict `P_j = S_j + sum_i c_ji S_i` with `c = predict_coef(tanh(router(RMSNorm(S_a) / H)))`;
//!    attention and Laurel on `P_a`; `A = (P_a + attn + laurel) / sqrt 2 + FFN`; correct
//!    `C_j = P_j + (A - P_a) (1 + correct_coef(tanh(router(RMSNorm(A) / H))))_j`; then the per-layer embedding of
//!    `C_a * correct_scale` is added to `C_1..C_{n-1}`.
//! 3. Merge: `S_i` (i >= 1) mapped back with `altup_unembd_proj`, rescaled to the RMS of `S_0`, and all copies averaged.
//!
//! Inputs / trust boundary: the model file (untrusted until the load-time checks in [`validate_altup`] pass) and the
//! token's embedding produced by the engine. Output: the merged residual stream for the engine's final norm and head.
//!
//! Security controls:
//! - Every tensor shape, the AltUp geometry and the sparsity table are checked at load ([`validate_altup`]), so the
//!   per-token code indexes only checked lengths (CWE-125, CWE-787, CWE-20; NIST SI-10).
//! - The 3-D `altup_proj` / `altup_unembd_proj` tensors are split into equal 2-D views with checked arithmetic; a
//!   layout that does not split evenly is refused (CWE-190, CWE-754).
//! - The AltUp copies in the inference state carry their token position and are refused for any other position, so a
//!   stale copy can never leak into another token (fail closed, CWE-754).
//! - No new dependency; no unsafe code.

use super::*;
use nexus_ollama::NexusTensorEntry;

/// Floor on the mean square of a projected copy before its RMS divides (Hugging Face `clamp(min=1e-5)`, CWE-369).
const MAGNITUDE_FLOOR: f64 = 1e-5;

/// The Gaussian top-k multiplier of layer `index`, or `None` when the layer is dense or the model is not Gemma 3n.
pub(super) fn sparsity_multiplier(
    arch: &nexus_ollama::ArchitectureConfig,
    index: usize,
) -> Option<f32> {
    arch.variant
        .altup
        .as_ref()?
        .sparsity
        .get(index)
        .copied()
        .flatten()
}

/// Hugging Face `Gemma3nTextMLP._gaussian_topk`: `x = relu(x - (mean(x) + mult * std(x)))` with the population standard
/// deviation, computed in f64 so the threshold matches a float64 reference.
///
/// # Arguments
/// * `x` - the gate projection of one token (modified in place); an empty slice is left unchanged.
/// * `mult` - standard-normal quantile of the target sparsity (1.6449 for 95 %).
pub(super) fn gaussian_topk(x: &mut [f32], mult: f32) {
    if x.is_empty() {
        return;
    }
    let n = x.len() as f64;
    let mean = x.iter().map(|&v| v as f64).sum::<f64>() / n;
    let var = x.iter().map(|&v| (v as f64 - mean).powi(2)).sum::<f64>() / n;
    let cutoff = mean + var.sqrt() * mult as f64;
    for v in x.iter_mut() {
        *v = ((*v as f64) - cutoff).max(0.0) as f32;
    }
}

/// RMS of `x` as Hugging Face computes a copy's magnitude: `sqrt(mean(x^2))`, with the `1e-5` floor on the mean
/// square when `floor` is set.
fn magnitude(x: &[f32], floor: bool) -> f64 {
    let ms = x.iter().map(|&v| (v as f64) * (v as f64)).sum::<f64>() / x.len().max(1) as f64;
    if floor {
        ms.max(MAGNITUDE_FLOOR).sqrt()
    } else {
        ms.sqrt()
    }
}

/// Load-time checks of a Gemma 3n manifest: AltUp geometry, the two 3-D stream projections, per-layer embeddings and
/// every per-layer AltUp / Laurel tensor shape. Does nothing for other models.
///
/// # Security
/// Refuses (fail closed) any missing tensor, wrong shape, unsplittable 3-D layout or out-of-range geometry before a
/// token runs, so the token path indexes only checked lengths (CWE-125, CWE-190, CWE-754; NIST SI-10).
pub(super) fn validate_altup(file: &NexusFile) -> Result<()> {
    let manifest = file.manifest();
    let arch = &manifest.architecture;
    let Some(spec) = arch.variant.altup.as_ref() else {
        return Ok(());
    };
    let bad = |what: String| Err(RuntimeError::Format(format!("Gemma 3n: {what}")));
    let n_layers = manifest.layers.len();
    if !spec.is_valid(n_layers) {
        return bad("AltUp geometry is out of range".into());
    }
    if arch.variant.ple_dim.is_none() {
        return bad("per-layer embeddings are required".into());
    }
    let h = arch.hidden_size;
    let n = spec.inputs;
    for name in ["altup_proj.weight", "altup_unembd_proj.weight"] {
        stream_projection_views(file, name, n - 1, h)?;
    }
    let shape = |name: &str| file.tensor_entry(name).map(|e| e.shape.clone());
    let rank = manifest
        .layers
        .first()
        .and_then(|l| l.tensors.get("laurel_l"))
        .and_then(|t| shape(t))
        .and_then(|s| s.first().copied())
        .filter(|&r| r > 0 && r <= h)
        .ok_or_else(|| {
            RuntimeError::Format("Gemma 3n: Laurel rank missing or out of range".into())
        })?;
    for layer in &manifest.layers {
        let want: [(&str, Vec<usize>); 8] = [
            ("altup_router", vec![n, h]),
            ("altup_router_norm", vec![h]),
            ("altup_predict_coef", vec![n * n, n]),
            ("altup_correct_coef", vec![n, n]),
            ("altup_correct_scale", vec![h]),
            ("laurel_l", vec![rank, h]),
            ("laurel_r", vec![h, rank]),
            ("laurel_post_norm", vec![h]),
        ];
        for (role, dims) in want {
            let got = layer.tensors.get(role).and_then(|t| shape(t));
            if got.as_deref() != Some(&dims[..]) {
                return bad(format!(
                    "layer {} tensor '{role}' is missing or not {dims:?}",
                    layer.index
                ));
            }
        }
        if layer.kind != LayerKind::AttentionMlp {
            return bad(format!(
                "layer {} is not an attention + MLP layer",
                layer.index
            ));
        }
    }
    Ok(())
}

/// Splits the 3-D `[parts, rows, cols]` tensor `name` into `parts` 2-D `[rows, cols]` entries that view consecutive
/// byte ranges of the same payload (zero copy).
///
/// # Security
/// Shape, dtype and byte arithmetic are checked (no ternary-grouped layout, an exact split, checked multiplication),
/// so each view stays inside the original tensor (CWE-125, CWE-190).
fn stream_projection_views(
    file: &NexusFile,
    name: &str,
    parts: usize,
    h: usize,
) -> Result<Vec<NexusTensorEntry>> {
    let entry = file
        .tensor_entry(name)
        .ok_or_else(|| RuntimeError::Format(format!("Gemma 3n: missing '{name}'")))?;
    if entry.shape != [parts, h, h] || entry.dtype == NexusTensorDtype::Ternary2BitGrouped {
        return Err(RuntimeError::Format(format!(
            "Gemma 3n: '{name}' must be a [{parts}, {h}, {h}] row-blocked tensor, got {:?} {:?}",
            entry.shape, entry.dtype
        )));
    }
    let part_bytes = entry.byte_len / parts as u64;
    if part_bytes == 0 || part_bytes.checked_mul(parts as u64) != Some(entry.byte_len) {
        return Err(RuntimeError::Format(format!(
            "Gemma 3n: '{name}' does not split into {parts} equal parts"
        )));
    }
    (0..parts)
        .map(|i| {
            let offset = (i as u64)
                .checked_mul(part_bytes)
                .and_then(|o| entry.byte_offset.checked_add(o))
                .ok_or_else(|| {
                    RuntimeError::Format(format!("Gemma 3n: '{name}' offset overflow"))
                })?;
            Ok(NexusTensorEntry {
                name: format!("{name}#{i}"),
                shape: vec![h, h],
                dtype: entry.dtype,
                byte_offset: offset,
                byte_len: part_bytes,
                group_size: None,
                scales_byte_len: None,
            })
        })
        .collect()
}

impl NexusEngine {
    /// `out = W_part x` for one 2-D part of a 3-D stream projection (`altup_proj` / `altup_unembd_proj`).
    fn stream_projection(
        &self,
        name: &str,
        part: usize,
        x: &[f32],
        out: &mut [f32],
        state: &mut InferenceState,
    ) -> Result<()> {
        let arch = &self.file.manifest().architecture;
        let parts = arch.variant.altup.as_ref().map_or(0, |s| s.inputs - 1);
        let views = stream_projection_views(&self.file, name, parts, arch.hidden_size)?;
        let view = views.get(part).ok_or_else(|| {
            RuntimeError::Format("Gemma 3n: stream projection index out of range".into())
        })?;
        let h = arch.hidden_size;
        matvec_serial_rows(&self.file, view, name, h, h, x, out)?;
        state.cpu_matvecs = state.cpu_matvecs.saturating_add(1);
        Ok(())
    }

    /// `tanh(router(RMSNorm(x) / H))`: the AltUp mixing weights of one copy (`compute_router_modalities`).
    fn altup_modalities(
        &self,
        layer: &LayerDescriptor,
        x: &[f32],
        n: usize,
        state: &mut InferenceState,
    ) -> Result<Vec<f32>> {
        let arch = &self.file.manifest().architecture;
        let mut normed = vec![0.0f32; x.len()];
        rmsnorm(
            x,
            self.get_norm(require_role(layer, "altup_router_norm")?)?,
            arch.rms_norm_eps,
            &mut normed,
        )?;
        let scale = 1.0 / arch.hidden_size as f32;
        normed.iter_mut().for_each(|v| *v *= scale);
        let mut m = vec![0.0f32; n];
        self.linear(require_role(layer, "altup_router")?, &normed, &mut m, state)?;
        m.iter_mut().for_each(|v| *v = v.tanh());
        Ok(m)
    }

    /// `out = W m` for a small F32 coefficient table cached at load (`altup_predict_coef` `[n*n, n]`,
    /// `altup_correct_coef` `[n, n]`).
    fn altup_coefs(
        &self,
        layer: &LayerDescriptor,
        role: &str,
        m: &[f32],
        rows: usize,
    ) -> Result<Vec<f32>> {
        let w = self.get_norm(require_role(layer, role)?)?;
        let cols = m.len();
        if w.len() != rows * cols {
            return Err(RuntimeError::Format(format!(
                "Gemma 3n: '{role}' has the wrong size"
            )));
        }
        Ok((0..rows)
            .map(|r| (0..cols).map(|c| w[r * cols + c] * m[c]).sum())
            .collect())
    }

    /// The AltUp copies of one token from its input embedding `h0` (step 1 of the module docs).
    fn altup_init(&self, h0: &[f32], state: &mut InferenceState) -> Result<Vec<f32>> {
        let n = self
            .file
            .manifest()
            .architecture
            .variant
            .altup
            .as_ref()
            .map_or(0, |s| s.inputs);
        let h = h0.len();
        let mut streams = vec![0.0f32; n * h];
        streams[..h].copy_from_slice(h0);
        let target = magnitude(h0, false);
        let mut p = vec![0.0f32; h];
        for i in 1..n {
            self.stream_projection("altup_proj.weight", i - 1, h0, &mut p, state)?;
            let ratio = target / magnitude(&p, true);
            for (o, &v) in streams[i * h..(i + 1) * h].iter_mut().zip(&p) {
                *o = (v as f64 * ratio) as f32;
            }
        }
        Ok(streams)
    }

    /// Averages the AltUp copies back into one residual stream (step 3 of the module docs).
    fn altup_merge(
        &self,
        streams: &[f32],
        out: &mut [f32],
        state: &mut InferenceState,
    ) -> Result<()> {
        let n = self
            .file
            .manifest()
            .architecture
            .variant
            .altup
            .as_ref()
            .map_or(0, |s| s.inputs);
        let h = out.len();
        let s0 = &streams[..h];
        let target = magnitude(s0, false);
        let mut acc: Vec<f64> = s0.iter().map(|&v| v as f64).collect();
        let mut p = vec![0.0f32; h];
        for i in 1..n {
            self.stream_projection(
                "altup_unembd_proj.weight",
                i - 1,
                &streams[i * h..(i + 1) * h],
                &mut p,
                state,
            )?;
            let ratio = target / magnitude(&p, true);
            for (a, &v) in acc.iter_mut().zip(&p) {
                *a += (v as f64 * ratio) as f32 as f64;
            }
        }
        for (o, a) in out.iter_mut().zip(&acc) {
            *o = (a / n as f64) as f32;
        }
        Ok(())
    }

    /// One Gemma 3n decoder layer over the token's AltUp copies `streams` (step 2 of the module docs).
    fn gemma3n_layer(
        &self,
        layer: &LayerDescriptor,
        layer_pos: usize,
        pos: usize,
        streams: &mut [f32],
        state: &mut InferenceState,
    ) -> Result<()> {
        let arch = &self.file.manifest().architecture;
        let spec = arch
            .variant
            .altup
            .as_ref()
            .ok_or_else(|| RuntimeError::Format("Gemma 3n: no AltUp spec".into()))?;
        let (n, a) = (spec.inputs, spec.active);
        let h = arch.hidden_size;
        if streams.len() != n * h {
            return Err(RuntimeError::InvalidInput(
                "AltUp copies have the wrong length".into(),
            ));
        }
        // Predict: P_j = S_j + sum_i coef[j*n + i] S_i.
        let m = self.altup_modalities(layer, &streams[a * h..(a + 1) * h], n, state)?;
        let coefs = self.altup_coefs(layer, "altup_predict_coef", &m, n * n)?;
        let mut pred = streams.to_vec();
        for j in 0..n {
            for i in 0..n {
                let c = coefs[j * n + i];
                if c != 0.0 {
                    for t in 0..h {
                        pred[j * h + t] += c * streams[i * h + t];
                    }
                }
            }
        }
        let active: Vec<f32> = pred[a * h..(a + 1) * h].to_vec();

        // Laurel on the normed active prediction: normed + RMSNorm(R (L normed)).
        let mut normed = vec![0.0f32; h];
        rmsnorm(
            &active,
            self.get_norm(require_role(layer, "attn_norm")?)?,
            arch.rms_norm_eps,
            &mut normed,
        )?;
        let rank = self.tensor_out_rows(require_role(layer, "laurel_l")?)?;
        let mut low = vec![0.0f32; rank];
        self.linear(require_role(layer, "laurel_l")?, &normed, &mut low, state)?;
        let mut up = vec![0.0f32; h];
        self.linear(require_role(layer, "laurel_r")?, &low, &mut up, state)?;
        let mut laurel = vec![0.0f32; h];
        rmsnorm(
            &up,
            self.get_norm(require_role(layer, "laurel_post_norm")?)?,
            arch.rms_norm_eps,
            &mut laurel,
        )?;

        // Attention (the engine's block: norm, Q/K/V norms, RoPE, cache, post-norm, residual add onto `x`).
        let mut x = active.clone();
        let mut norm_buf = vec![0.0f32; h];
        let mut proj_buf = vec![0.0f32; h];
        self.run_attention_block(
            layer,
            layer_pos,
            pos,
            &mut x,
            &mut norm_buf,
            &mut proj_buf,
            state,
        )?;
        let half = std::f32::consts::FRAC_1_SQRT_2;
        for t in 0..h {
            x[t] = (x[t] + normed[t] + laurel[t]) * half;
        }
        // FFN (pre-norm, Gaussian top-k on sparse layers, GeGLU, post-norm, residual add).
        self.run_dense_mlp_block(layer, &mut x, &mut norm_buf, &mut proj_buf, state)?;

        // Correct: C_j = P_j + (A - P_a) * (1 + correct_coef(m'))_j.
        let m2 = self.altup_modalities(layer, &x, n, state)?;
        let corr = self.altup_coefs(layer, "altup_correct_coef", &m2, n)?;
        for j in 0..n {
            let c = corr[j] + 1.0;
            for t in 0..h {
                pred[j * h + t] += (x[t] - active[t]) * c;
            }
        }

        // Per-layer embedding of the scaled active copy, added to copies 1..n (Hugging Face `[1:]`).
        let scale = self.get_norm(require_role(layer, "altup_correct_scale")?)?;
        let first: Vec<f32> = pred[a * h..(a + 1) * h]
            .iter()
            .zip(scale)
            .map(|(v, s)| v * s)
            .collect();
        let p = arch
            .variant
            .ple_dim
            .ok_or_else(|| RuntimeError::Format("Gemma 3n: no PLE width".into()))?;
        let slice = match &state.ple {
            Some((at, v)) if *at == pos && v.len() >= (layer_pos + 1) * p => {
                v[layer_pos * p..(layer_pos + 1) * p].to_vec()
            }
            _ => {
                return Err(RuntimeError::InvalidInput(
                    "per-layer embedding inputs were not prepared for this token".into(),
                ))
            }
        };
        let mut g = vec![0.0f32; p];
        self.linear(require_role(layer, "ple_gate")?, &first, &mut g, state)?;
        let mut gated = vec![0.0f32; p];
        geglu_elementwise(&g, &slice, &mut gated)?;
        let mut out = vec![0.0f32; h];
        self.linear(require_role(layer, "ple_proj")?, &gated, &mut out, state)?;
        let mut out_n = vec![0.0f32; h];
        rmsnorm(
            &out,
            self.get_norm(require_role(layer, "ple_post_norm")?)?,
            arch.rms_norm_eps,
            &mut out_n,
        )?;
        for j in 1..n {
            for t in 0..h {
                pred[j * h + t] += out_n[t];
            }
        }
        streams.copy_from_slice(&pred);
        Ok(())
    }

    /// The Gemma 3n form of [`NexusEngine::forward_token_layers`]: runs layers `layers` of one token over its AltUp
    /// copies kept in `state.altup`. The first range (starting at layer 0) builds the copies from `hidden` (the
    /// token's input embedding); the last range (ending at the final layer) merges them back into `hidden`. In between,
    /// `hidden` holds the active copy, so a pass cut into consecutive ranges equals one whole pass.
    ///
    /// # Security
    /// The caller validated the range, residual length and state shape; the stored copies are used only for the same
    /// position and length, otherwise the call fails closed (CWE-754, CWE-125).
    pub(super) fn gemma3n_token_layers(
        &self,
        pos: usize,
        state: &mut InferenceState,
        hidden: &mut [f32],
        layers: std::ops::Range<usize>,
    ) -> Result<()> {
        let manifest = self.file.manifest();
        let arch = &manifest.architecture;
        let spec = arch
            .variant
            .altup
            .as_ref()
            .ok_or_else(|| RuntimeError::Format("Gemma 3n: no AltUp spec".into()))?;
        let (n, a, h) = (spec.inputs, spec.active, arch.hidden_size);
        let mut streams = if layers.start == 0 {
            self.altup_init(hidden, state)?
        } else {
            match state.altup.take() {
                Some((at, v)) if at == pos && v.len() == n * h => v,
                _ => {
                    return Err(RuntimeError::InvalidInput(
                        "AltUp copies were not prepared for this token".into(),
                    ))
                }
            }
        };
        for (layer_pos, layer) in manifest
            .layers
            .iter()
            .enumerate()
            .skip(layers.start)
            .take(layers.end - layers.start)
        {
            crate::qos::layer_boundary();
            let next = manifest.layers[..layers.end].get(layer_pos + 1);
            self.prefetch_layer(layer, next, false);
            self.gemma3n_layer(layer, layer_pos, pos, &mut streams, state)?;
        }
        if layers.end == manifest.layers.len() {
            self.altup_merge(&streams, hidden, state)?;
            state.altup = None;
        } else {
            hidden.copy_from_slice(&streams[a * h..(a + 1) * h]);
            state.altup = Some((pos, streams));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Gaussian top-k keeps only values above mean + mult * population std, shifted down by the cutoff.
    #[test]
    fn gaussian_topk_matches_population_std() {
        let mut x = vec![1.0f32, 2.0, 3.0, 4.0, 10.0];
        let mean = 4.0f64;
        let std = ((9.0 + 4.0 + 1.0 + 0.0 + 36.0) / 5.0f64).sqrt();
        let cutoff = mean + std * 1.0;
        gaussian_topk(&mut x, 1.0);
        assert_eq!(&x[..4], &[0.0, 0.0, 0.0, 0.0]);
        assert!((x[4] as f64 - (10.0 - cutoff)).abs() < 1e-6);
        let mut empty: Vec<f32> = Vec::new();
        gaussian_topk(&mut empty, 1.6);
        assert!(empty.is_empty());
    }

    /// The magnitude floor only applies when asked (projected copies), never to the embedding copy.
    #[test]
    fn magnitude_floor() {
        let z = [0.0f32; 8];
        assert_eq!(magnitude(&z, false), 0.0);
        assert!((magnitude(&z, true) - MAGNITUDE_FLOOR.sqrt()).abs() < 1e-12);
        assert!((magnitude(&[3.0, 4.0], false) - (12.5f64).sqrt()).abs() < 1e-12);
    }
}
