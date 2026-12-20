// =============================================================================
// File: crates/nexus-runtime/src/vision_gemma3.rs
// Purpose: The native SigLIP vision encoder (plan stage NRT-1) with the Gemma 3
//          multimodal projector, and since NRT-5 the Idefics3 / SmolVLM pixel-
//          shuffle projector, run in-process on the CPU with candle. It turns one picture into `tokens_per_image` soft-token
//          embeddings that the text engine feeds into the model between
//          `<start_of_image>` and `<end_of_image>` (`engine.rs`,
//          `NexusEngine::generate_chat_images`). Where it fits: the encoder is
//          built lazily from the `v.*` / `mm.*` tensors that `nexus-ollama
//          compile` stores in the `.nexus` file when the source carries a Gemma 3
//          projector (Ollama `image.projector` layer or `--mmproj`).
// Inputs:  The model's own `.nexus` file (already digest-verified at load) and
//          RGB8 pixels decoded from a client request (untrusted).
// Outputs: `Vec<Vec<f32>>` - one text-width vector per soft token.
// Trust boundary: the pixels come from a client; the weights come from the
//          person's model file. Geometry comes from the manifest, which
//          `VisionSpec::validate` bounded at conversion and is re-checked here.
// Security controls:
//   - CWE-20 / CWE-754: every tensor shape is checked against the spec before
//     any math; an unknown projector type is refused, never approximated.
//   - CWE-400 / NIST SC-5: geometry bounds are re-validated at load; image
//     sides are capped by the decoder (`image_codec::MAX_SIDE`); attention is
//     computed one head at a time so peak memory is n^2 floats per head.
//   - CWE-119: no `unsafe`; candle tensors own their buffers.
//   - No model content is executed; weights are plain numbers (CWE-502).
// Dependencies: candle-core and candle-nn (already pinned in the workspace,
//          used for the SD-Turbo and Whisper backends; gemm gives fast CPU
//          matmul), nexus-ollama (`NexusFile`, `VisionSpec`).
// Reference semantics: Hugging Face `Gemma3ForConditionalGeneration`
//          (SigLIP vision tower + `Gemma3MultiModalProjector`),
//          `Idefics3ForConditionalGeneration` (`Idefics3Connector`) and llama.cpp
//          clip `PROJECTOR_TYPE_GEMMA3` / `PROJECTOR_TYPE_IDEFICS3`, read as
//          specifications only.
// =============================================================================

use crate::error::{Result, RuntimeError};
use crate::image_codec::Rgb;
use candle_core::{DType, Device, Tensor, D};
use nexus_ollama::{NexusFile, VisionSpec};

/// One SigLIP encoder block (pre-LayerNorm attention and MLP, all with biases).
struct Block {
    ln1_w: Tensor,
    ln1_b: Tensor,
    q_w: Tensor,
    q_b: Tensor,
    k_w: Tensor,
    k_b: Tensor,
    v_w: Tensor,
    v_b: Tensor,
    o_w: Tensor,
    o_b: Tensor,
    ln2_w: Tensor,
    ln2_b: Tensor,
    /// fc1: `[ff, hidden]` (matched by shape, see `load`).
    up_w: Tensor,
    up_b: Tensor,
    /// fc2: `[hidden, ff]`.
    down_w: Tensor,
    down_b: Tensor,
}

/// The loaded Gemma 3 vision encoder and projector (f32 on the CPU).
pub struct Gemma3Vision {
    spec: VisionSpec,
    device: Device,
    /// Patch embedding as a matrix `[hidden, 3 * p * p]` (conv weight flattened `(c, ky, kx)`).
    patch_w: Tensor,
    patch_b: Tensor,
    /// Learned position embedding `[patches, hidden]`.
    pos: Tensor,
    blocks: Vec<Block>,
    post_w: Tensor,
    post_b: Tensor,
    /// The projector after the encoder.
    head: Head,
    /// NNS-11 patch-level reuse (opt-in): tolerance, the last frame's per-layer state, counters.
    token_reuse: std::sync::Mutex<TokenReuse>,
}

/// NNS-11 patch-level reuse state of one encoder (see `neuro_token_reuse.rs`).
#[derive(Default)]
struct TokenReuse {
    tol: Option<f32>,
    state: Option<crate::neuro_token_reuse::TokenState>,
    stats: crate::neuro_token_reuse::TokenReuseStats,
}

/// The projector that turns the encoder's patch grid into text-width soft tokens.
enum Head {
    /// Gemma 3: k x k average pool, RMSNorm with the stored `1 + w` weight (`mm.soft_emb_norm.weight`), then
    /// `mm.input_projection.weight`, row-major `[hidden, text_hidden]` (out = x @ W).
    Gemma3 { soft_norm_w: Tensor, proj: Tensor },
    /// Idefics3 / SmolVLM (NRT-5): k x k pixel shuffle (each token concatenates its k x k window of patches,
    /// row-major, channels innermost: `Idefics3Connector.pixel_shuffle`), then the bias-free linear layer
    /// `mm.model.fc.weight`, row-major `[text_hidden, hidden * k * k]` (out = x @ W^T).
    Idefics3 { fc: Tensor },
}

fn ce(e: candle_core::Error) -> RuntimeError {
    RuntimeError::Format(format!("vision encoder: {e}"))
}

impl Gemma3Vision {
    /// Builds the encoder from the `v.*` / `mm.*` tensors of `file`.
    ///
    /// # Errors
    /// A missing tensor, a shape that differs from `spec`, or a projector other than `gemma3` (fail closed,
    /// CWE-754). Loading needs about `4 * params` bytes of RAM (Gemma 3: ~1.7 GB), so it happens only on the first
    /// image a model is asked about.
    pub fn load(file: &NexusFile, spec: &VisionSpec, text_hidden: usize) -> Result<Self> {
        // SECURITY: re-check the manifest geometry here; the manifest is covered by the file digest, but the bounds
        // are what keep the work and memory below finite (CWE-400).
        spec.validate(text_hidden)
            .map_err(|e| RuntimeError::Format(format!("vision encoder: {e}")))?;
        let device = Device::Cpu;
        let (h, f, p) = (spec.hidden, spec.ff, spec.patch_size);
        let n = (spec.image_size / p).pow(2);
        let get = |name: &str, shape: &[usize]| -> Result<Tensor> {
            let entry = file.tensor_entry(name).ok_or_else(|| {
                RuntimeError::Format(format!("vision encoder: missing tensor '{name}'"))
            })?;
            if entry.shape != shape {
                return Err(RuntimeError::Format(format!(
                    "vision encoder: tensor '{name}' has shape {:?}, expected {shape:?}",
                    entry.shape
                )));
            }
            let data = file.read_tensor_f32_entry(entry)?;
            Tensor::from_vec(data, shape, &device).map_err(ce)
        };
        // Some exporters swap the ffn_up / ffn_down names; the matrix whose rows equal `ff` is fc1.
        let get_mlp = |i: usize| -> Result<(Tensor, Tensor, Tensor, Tensor)> {
            let a = format!("v.blk.{i}.ffn_up");
            let b = format!("v.blk.{i}.ffn_down");
            let a_shape = file
                .tensor_entry(&format!("{a}.weight"))
                .map(|e| e.shape.clone())
                .unwrap_or_default();
            let (up, down) = if a_shape == [f, h] { (a, b) } else { (b, a) };
            Ok((
                get(&format!("{up}.weight"), &[f, h])?,
                get(&format!("{up}.bias"), &[f])?,
                get(&format!("{down}.weight"), &[h, f])?,
                get(&format!("{down}.bias"), &[h])?,
            ))
        };
        let patch_w = get("v.patch_embd.weight", &[h, 3, p, p])?
            .reshape((h, 3 * p * p))
            .map_err(ce)?;
        let mut blocks = Vec::with_capacity(spec.layers);
        for i in 0..spec.layers {
            let t = |s: &str, shape: &[usize]| get(&format!("v.blk.{i}.{s}"), shape);
            let (up_w, up_b, down_w, down_b) = get_mlp(i)?;
            blocks.push(Block {
                ln1_w: t("ln1.weight", &[h])?,
                ln1_b: t("ln1.bias", &[h])?,
                q_w: t("attn_q.weight", &[h, h])?,
                q_b: t("attn_q.bias", &[h])?,
                k_w: t("attn_k.weight", &[h, h])?,
                k_b: t("attn_k.bias", &[h])?,
                v_w: t("attn_v.weight", &[h, h])?,
                v_b: t("attn_v.bias", &[h])?,
                o_w: t("attn_out.weight", &[h, h])?,
                o_b: t("attn_out.bias", &[h])?,
                ln2_w: t("ln2.weight", &[h])?,
                ln2_b: t("ln2.bias", &[h])?,
                up_w,
                up_b,
                down_w,
                down_b,
            });
        }
        Ok(Self {
            spec: spec.clone(),
            patch_w,
            patch_b: get("v.patch_embd.bias", &[h])?,
            pos: get("v.position_embd.weight", &[n, h])?,
            blocks,
            post_w: get("v.post_ln.weight", &[h])?,
            post_b: get("v.post_ln.bias", &[h])?,
            // SECURITY: the projector type comes from the validated allow-list; each reads only its own tensors,
            // shape-checked (CWE-754, CWE-20).
            head: match spec.projector.as_str() {
                "gemma3" => Head::Gemma3 {
                    soft_norm_w: get("mm.soft_emb_norm.weight", &[h])?,
                    proj: get("mm.input_projection.weight", &[h, text_hidden])?,
                },
                "idefics3" => {
                    let k = spec.merge_factor();
                    Head::Idefics3 {
                        fc: get("mm.model.fc.weight", &[text_hidden, h * k * k])?,
                    }
                }
                other => {
                    return Err(RuntimeError::Format(format!(
                        "vision encoder: projector '{other}' is not implemented"
                    )))
                }
            },
            device,
            token_reuse: std::sync::Mutex::new(TokenReuse {
                tol: crate::neuro_token_reuse::tolerance_from_env(),
                ..Default::default()
            }),
        })
    }

    /// NNS-11: turns patch-level reuse on (`Some(relative tolerance)`, validated by
    /// [`crate::neuro_token_reuse::parse_tolerance`]'s range) or off. Turning it off or changing it drops the stored
    /// frame (CWE-200: nothing of the last picture is kept once reuse is off).
    ///
    /// # Errors
    /// A tolerance outside the accepted range (CWE-20).
    pub fn set_token_reuse(&self, tol: Option<f32>) -> Result<()> {
        use crate::neuro_token_reuse::{MAX_TOLERANCE, MIN_TOLERANCE};
        if let Some(t) = tol {
            if !t.is_finite() || !(MIN_TOLERANCE..=MAX_TOLERANCE).contains(&t) {
                return Err(RuntimeError::InvalidInput(format!(
                    "token reuse tolerance must be {MIN_TOLERANCE} to {MAX_TOLERANCE}"
                )));
            }
        }
        let mut g = self.token_reuse.lock().unwrap_or_else(|e| e.into_inner());
        *g = TokenReuse {
            tol,
            state: None,
            stats: g.stats,
        };
        Ok(())
    }

    /// NNS-11 counters.
    pub fn token_reuse_stats(&self) -> crate::neuro_token_reuse::TokenReuseStats {
        self.token_reuse
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .stats
    }

    /// Soft tokens one image becomes.
    pub fn tokens_per_image(&self) -> usize {
        self.spec.tokens_per_image
    }

    /// Resizes `img` to the encoder's square input and normalises it to the channel-first tensor `[3, S, S]`:
    /// `(pixel / 255 - mean) / std`. The resize is a PIL-style bilinear (triangle) filter whose support widens when
    /// shrinking, which is what the Hugging Face Gemma 3 processor uses (`resample=BILINEAR`).
    pub fn preprocess(&self, img: &Rgb) -> Result<Vec<f32>> {
        let s = self.spec.image_size;
        let resized = resize_triangle(img, s, s)?;
        let mut out = vec![0.0f32; 3 * s * s];
        for y in 0..s {
            for x in 0..s {
                for c in 0..3 {
                    let v = resized[(y * s + x) * 3 + c] / 255.0;
                    out[c * s * s + y * s + x] =
                        (v - self.spec.image_mean[c]) / self.spec.image_std[c];
                }
            }
        }
        Ok(out)
    }

    /// Encodes one picture into `tokens_per_image` vectors of the text model's width.
    ///
    /// # Security
    /// Input dimensions are capped by the decoder; all tensor shapes were checked at load (CWE-20, CWE-400).
    pub fn encode(&self, img: &Rgb) -> Result<Vec<Vec<f32>>> {
        let sp = &self.spec;
        let (s, p, h) = (sp.image_size, sp.patch_size, sp.hidden);
        let side = s / p;
        let n = side * side;
        let pix = self.preprocess(img)?;
        // Patch extraction: patch (py, px) flattened as (c, ky, kx), the layout of the conv weight [h, 3, p, p].
        let mut patches = vec![0.0f32; n * 3 * p * p];
        for py in 0..side {
            for px in 0..side {
                let row = &mut patches[(py * side + px) * 3 * p * p..][..3 * p * p];
                for c in 0..3 {
                    for ky in 0..p {
                        let src = c * s * s + (py * p + ky) * s + px * p;
                        row[(c * p + ky) * p..][..p].copy_from_slice(&pix[src..src + p]);
                    }
                }
            }
        }
        let dev = &self.device;
        let x = Tensor::from_vec(patches, (n, 3 * p * p), dev).map_err(ce)?;
        // Conv-as-matmul + bias + learned position embedding (SigLIP has no class token).
        let x = x
            .matmul(&self.patch_w.t().map_err(ce)?)
            .and_then(|t| t.broadcast_add(&self.patch_b))
            .and_then(|t| t.add(&self.pos))
            .map_err(ce)?;
        let x = {
            let mut g = self.token_reuse.lock().unwrap_or_else(|e| e.into_inner());
            match g.tol {
                Some(tol) => self.blocks_reuse(x, n, tol, &mut g)?,
                None => self.blocks_full(x)?,
            }
        };
        let x = candle_nn::ops::layer_norm(&x, &self.post_w, &self.post_b, sp.eps).map_err(ce)?;
        let pooled = (sp.tokens_per_image as f64).sqrt() as usize;
        let k = side / pooled;
        let x = match &self.head {
            Head::Gemma3 { soft_norm_w, proj } => {
                // Average-pool the side x side patch grid down to pooled x pooled (k x k windows).
                let x = x
                    .reshape((pooled, k, pooled, k, h))
                    .and_then(|t| t.mean(3))
                    .and_then(|t| t.mean(1))
                    .and_then(|t| t.reshape((pooled * pooled, h)))
                    .map_err(ce)?;
                // RMSNorm with the stored (1 + w) weight, then the linear projection into the text width.
                let ms = x
                    .sqr()
                    .and_then(|t| t.mean_keepdim(D::Minus1))
                    .map_err(ce)?;
                x.broadcast_div(
                    &ms.affine(1.0, sp.eps as f64)
                        .and_then(|t| t.sqrt())
                        .map_err(ce)?,
                )
                .and_then(|t| t.broadcast_mul(soft_norm_w))
                .and_then(|t| t.matmul(proj))
                .and_then(|t| t.to_dtype(DType::F32))
                .map_err(ce)?
            }
            Head::Idefics3 { fc } => {
                // Pixel shuffle: token (i1, j1) = concat over (i2, j2) in its k x k window, row-major, of patch
                // (i1*k + i2, j1*k + j2); channels innermost. [side, side, h] -> [p, k, p, k, h] -> [p, p, k, k, h].
                let x = x
                    .reshape((pooled, k, pooled, k, h))
                    .and_then(|t| t.permute((0, 2, 1, 3, 4)))
                    .and_then(|t| t.contiguous())
                    .and_then(|t| t.reshape((pooled * pooled, k * k * h)))
                    .map_err(ce)?;
                x.matmul(&fc.t().map_err(ce)?)
                    .and_then(|t| t.to_dtype(DType::F32))
                    .map_err(ce)?
            }
        };
        let rows: Vec<Vec<f32>> = x.to_vec2().map_err(ce)?;
        // SECURITY: refuse non-finite output instead of feeding NaN/inf into the text model (CWE-754).
        if rows.iter().flatten().any(|v| !v.is_finite()) {
            return Err(RuntimeError::Format(
                "vision encoder produced non-finite values".into(),
            ));
        }
        Ok(rows)
    }

    /// All encoder blocks on every patch (the reference path).
    fn blocks_full(&self, mut x: Tensor) -> Result<Tensor> {
        let sp = &self.spec;
        let h = sp.hidden;
        let heads = sp.heads;
        let hd = h / heads;
        let scale = 1.0 / (hd as f64).sqrt();
        for b in &self.blocks {
            // --- self-attention (bidirectional over all patches) ---
            let y = candle_nn::ops::layer_norm(&x, &b.ln1_w, &b.ln1_b, sp.eps).map_err(ce)?;
            let lin = |w: &Tensor, bias: &Tensor| -> Result<Tensor> {
                y.matmul(&w.t().map_err(ce)?)
                    .and_then(|t| t.broadcast_add(bias))
                    .map_err(ce)
            };
            let q = lin(&b.q_w, &b.q_b)?;
            let k = lin(&b.k_w, &b.k_b)?;
            let v = lin(&b.v_w, &b.v_b)?;
            // One head at a time keeps the score matrix at n x n floats (CWE-400).
            let mut outs = Vec::with_capacity(heads);
            for hi in 0..heads {
                let qh = q.narrow(1, hi * hd, hd).map_err(ce)?;
                let kh = k.narrow(1, hi * hd, hd).map_err(ce)?;
                let vh = v.narrow(1, hi * hd, hd).map_err(ce)?;
                let scores = qh
                    .contiguous()
                    .and_then(|q| q.matmul(&kh.t()?.contiguous()?))
                    .and_then(|t| t.affine(scale, 0.0))
                    .map_err(ce)?;
                let probs = candle_nn::ops::softmax_last_dim(&scores).map_err(ce)?;
                outs.push(probs.matmul(&vh.contiguous().map_err(ce)?).map_err(ce)?);
            }
            let attn = Tensor::cat(&outs, 1).map_err(ce)?;
            let o = attn
                .matmul(&b.o_w.t().map_err(ce)?)
                .and_then(|t| t.broadcast_add(&b.o_b))
                .map_err(ce)?;
            x = x.add(&o).map_err(ce)?;
            // --- MLP: fc1, GELU (tanh approximation, `gelu_pytorch_tanh`), fc2 ---
            let y = candle_nn::ops::layer_norm(&x, &b.ln2_w, &b.ln2_b, sp.eps).map_err(ce)?;
            let u = y
                .matmul(&b.up_w.t().map_err(ce)?)
                .and_then(|t| t.broadcast_add(&b.up_b))
                .and_then(|t| t.gelu())
                .map_err(ce)?;
            let d = u
                .matmul(&b.down_w.t().map_err(ce)?)
                .and_then(|t| t.broadcast_add(&b.down_b))
                .map_err(ce)?;
            x = x.add(&d).map_err(ce)?;
        }
        Ok(x)
    }

    /// NNS-11: the encoder blocks with patch-level reuse against the last frame. Per layer, two gates:
    /// - the Q/K/V projections are recomputed only for patches whose block input moved by more than `tol` (relative
    ///   L2) from their stored reference; the others keep their stored Q, K and V;
    /// - attention and the output projection run for EVERY patch (so a change anywhere reaches every patch, which a
    ///   gate on the block input alone would miss), then the MLP is recomputed only for patches whose MLP input moved
    ///   by more than `tol`; the others add their stored MLP output.
    ///
    /// The first frame, a size change or a state over `MAX_STATE_BYTES` runs in full (and records the state).
    ///
    /// # Security
    /// Row indices come from the gates over the encoder's own activations, always `< n` (CWE-129); the state is size
    /// capped (CWE-400); output finiteness is still checked by the caller (CWE-754).
    fn blocks_reuse(&self, x: Tensor, n: usize, tol: f32, g: &mut TokenReuse) -> Result<Tensor> {
        use crate::neuro_token_reuse::{
            changed_rows, gather, scatter, state_bytes, LayerState, TokenState, MAX_STATE_BYTES,
        };
        let sp = &self.spec;
        let h = sp.hidden;
        let dev = &self.device;
        let heads = sp.heads;
        let hd = h / heads;
        let scale = 1.0 / (hd as f64).sqrt();
        let layers = self.blocks.len();
        // SECURITY: refuse to hold a state larger than the cap; run without reuse instead (CWE-400).
        if state_bytes(layers, n, h).is_none_or(|b| b > MAX_STATE_BYTES) {
            g.stats.full_frames += 1;
            return self.blocks_full(x);
        }
        let rows = |t: &Tensor| -> Result<Vec<f32>> {
            t.flatten_all().and_then(|t| t.to_vec1::<f32>()).map_err(ce)
        };
        let mk = |v: Vec<f32>, r: usize| Tensor::from_vec(v, (r, h), dev).map_err(ce);
        let lin = |y: &Tensor, w: &Tensor, b: &Tensor| -> Result<Tensor> {
            y.matmul(&w.t().map_err(ce)?)
                .and_then(|t| t.broadcast_add(b))
                .map_err(ce)
        };
        let mlp = |x: &Tensor, b: &Block| -> Result<Tensor> {
            let y = candle_nn::ops::layer_norm(x, &b.ln2_w, &b.ln2_b, sp.eps).map_err(ce)?;
            y.matmul(&b.up_w.t().map_err(ce)?)
                .and_then(|t| t.broadcast_add(&b.up_b))
                .and_then(|t| t.gelu())
                .and_then(|u| u.matmul(&b.down_w.t()?))
                .and_then(|t| t.broadcast_add(&b.down_b))
                .map_err(ce)
        };
        let attend = |q: &Tensor, k: &Tensor, v: &Tensor, b: &Block| -> Result<Tensor> {
            let mut outs = Vec::with_capacity(heads);
            for hi in 0..heads {
                let qh = q.narrow(1, hi * hd, hd).map_err(ce)?;
                let kh = k.narrow(1, hi * hd, hd).map_err(ce)?;
                let vh = v.narrow(1, hi * hd, hd).map_err(ce)?;
                let scores = qh
                    .contiguous()
                    .and_then(|q| q.matmul(&kh.t()?.contiguous()?))
                    .and_then(|t| t.affine(scale, 0.0))
                    .map_err(ce)?;
                let probs = candle_nn::ops::softmax_last_dim(&scores).map_err(ce)?;
                outs.push(probs.matmul(&vh.contiguous().map_err(ce)?).map_err(ce)?);
            }
            Tensor::cat(&outs, 1)
                .and_then(|a| a.matmul(&b.o_w.t()?))
                .and_then(|t| t.broadcast_add(&b.o_b))
                .map_err(ce)
        };
        let have = g
            .state
            .as_ref()
            .is_some_and(|st| st.n == n && st.h == h && st.layers.len() == layers);
        if !have {
            // Full frame that also records the state.
            g.stats.full_frames += 1;
            let mut st = TokenState {
                n,
                h,
                layers: Vec::with_capacity(layers),
            };
            let mut x = x;
            for b in &self.blocks {
                let input = rows(&x)?;
                let y = candle_nn::ops::layer_norm(&x, &b.ln1_w, &b.ln1_b, sp.eps).map_err(ce)?;
                let (q, k, v) = (
                    lin(&y, &b.q_w, &b.q_b)?,
                    lin(&y, &b.k_w, &b.k_b)?,
                    lin(&y, &b.v_w, &b.v_b)?,
                );
                let x2 = x.add(&attend(&q, &k, &v, b)?).map_err(ce)?;
                let d = mlp(&x2, b)?;
                st.layers.push(LayerState {
                    input,
                    q: rows(&q)?,
                    k: rows(&k)?,
                    v: rows(&v)?,
                    mlp_in: rows(&x2)?,
                    mlp_out: rows(&d)?,
                });
                x = x2.add(&d).map_err(ce)?;
            }
            g.state = Some(st);
            return Ok(x);
        }
        let st = g.state.as_mut().expect("checked above");
        let mut x = x;
        for (b, ls) in self.blocks.iter().zip(st.layers.iter_mut()) {
            // Gate 1: Q/K/V for patches whose block input moved.
            let cur = rows(&x)?;
            let idx = changed_rows(&cur, &ls.input, h, tol);
            g.stats.rows_recomputed += idx.len() as u64;
            g.stats.rows_kept += (n - idx.len()) as u64;
            if !idx.is_empty() {
                let xc = gather(&cur, &idx, h);
                scatter(&mut ls.input, &idx, &xc, h);
                let y = candle_nn::ops::layer_norm(&mk(xc, idx.len())?, &b.ln1_w, &b.ln1_b, sp.eps)
                    .map_err(ce)?;
                scatter(&mut ls.q, &idx, &rows(&lin(&y, &b.q_w, &b.q_b)?)?, h);
                scatter(&mut ls.k, &idx, &rows(&lin(&y, &b.k_w, &b.k_b)?)?, h);
                scatter(&mut ls.v, &idx, &rows(&lin(&y, &b.v_w, &b.v_b)?)?, h);
            }
            // Attention and output projection for every patch.
            let (q, k, v) = (
                mk(ls.q.clone(), n)?,
                mk(ls.k.clone(), n)?,
                mk(ls.v.clone(), n)?,
            );
            let x2 = x.add(&attend(&q, &k, &v, b)?).map_err(ce)?;
            // Gate 2: the MLP for patches whose MLP input moved.
            let x2v = rows(&x2)?;
            let idx = changed_rows(&x2v, &ls.mlp_in, h, tol);
            g.stats.rows_recomputed += idx.len() as u64;
            g.stats.rows_kept += (n - idx.len()) as u64;
            if !idx.is_empty() {
                let xc = gather(&x2v, &idx, h);
                scatter(&mut ls.mlp_in, &idx, &xc, h);
                let d = mlp(&mk(xc, idx.len())?, b)?;
                scatter(&mut ls.mlp_out, &idx, &rows(&d)?, h);
            }
            x = x2.add(&mk(ls.mlp_out.clone(), n)?).map_err(ce)?;
        }
        g.stats.reuse_frames += 1;
        Ok(x)
    }
}

/// PIL-style separable bilinear resize of RGB8 to `nw x nh`, returning RGB as f32 in 0..=255 (not rounded, the
/// processor rescales the float result). When shrinking, the triangle filter's support grows by the scale factor so
/// every source pixel contributes (antialiasing), exactly like `PIL.Image.resize(..., BILINEAR)`.
///
/// # Security
/// Sizes are bounded by the caller (decoder caps, encoder geometry); arithmetic is checked (CWE-190).
pub fn resize_triangle(img: &Rgb, nw: usize, nh: usize) -> Result<Vec<f32>> {
    let (w, h) = (img.width as usize, img.height as usize);
    let need = w
        .checked_mul(h)
        .and_then(|v| v.checked_mul(3))
        .ok_or_else(|| RuntimeError::InvalidInput("image size overflows".into()))?;
    if w == 0 || h == 0 || img.pixels.len() != need || nw == 0 || nh == 0 {
        return Err(RuntimeError::InvalidInput(
            "image has no pixels or a bad buffer".into(),
        ));
    }
    // One axis: for each output index, the source range and normalised weights.
    fn coeffs(src: usize, dst: usize) -> Vec<(usize, Vec<f32>)> {
        let scale = src as f64 / dst as f64;
        let support = if scale > 1.0 { scale } else { 1.0 };
        (0..dst)
            .map(|i| {
                let center = (i as f64 + 0.5) * scale;
                let lo = ((center - support).floor().max(0.0)) as usize;
                let hi = ((center + support).ceil() as usize).min(src);
                let mut ws: Vec<f32> = (lo..hi)
                    .map(|j| {
                        let t = ((j as f64 + 0.5 - center) / support).abs();
                        (1.0 - t).max(0.0) as f32
                    })
                    .collect();
                let sum: f32 = ws.iter().sum();
                if sum > 0.0 {
                    ws.iter_mut().for_each(|v| *v /= sum);
                }
                (lo, ws)
            })
            .collect()
    }
    let cx = coeffs(w, nw);
    let cy = coeffs(h, nh);
    // Horizontal pass: h x nw.
    let mut tmp = vec![0.0f32; h * nw * 3];
    for y in 0..h {
        for (x, (lo, ws)) in cx.iter().enumerate() {
            let mut acc = [0.0f32; 3];
            for (j, wt) in ws.iter().enumerate() {
                let s = (y * w + lo + j) * 3;
                for c in 0..3 {
                    acc[c] += wt * img.pixels[s + c] as f32;
                }
            }
            tmp[(y * nw + x) * 3..][..3].copy_from_slice(&acc);
        }
    }
    // Vertical pass: nh x nw.
    let mut out = vec![0.0f32; nh * nw * 3];
    for (y, (lo, ws)) in cy.iter().enumerate() {
        for x in 0..nw {
            let mut acc = [0.0f32; 3];
            for (j, wt) in ws.iter().enumerate() {
                let s = ((lo + j) * nw + x) * 3;
                for c in 0..3 {
                    acc[c] += wt * tmp[s + c];
                }
            }
            out[(y * nw + x) * 3..][..3].copy_from_slice(&acc);
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A uniform picture stays uniform at any size, and weights sum to one (no brightness drift).
    #[test]
    fn triangle_resize_keeps_flat_colour_and_size() {
        let img = Rgb {
            width: 37,
            height: 19,
            pixels: [10u8, 128, 250].repeat(37 * 19),
        };
        for (nw, nh) in [(896, 896), (8, 8), (37, 19)] {
            let out = resize_triangle(&img, nw, nh).unwrap();
            assert_eq!(out.len(), nw * nh * 3);
            for px in out.chunks(3) {
                assert!(
                    (px[0] - 10.0).abs() < 1e-3
                        && (px[1] - 128.0).abs() < 1e-3
                        && (px[2] - 250.0).abs() < 1e-3
                );
            }
        }
    }

    /// Shrinking by 2 averages pixel pairs (PIL bilinear: support 2, weights 1/4 3/4 3/4 1/4 -> centre pair).
    #[test]
    fn triangle_resize_halving_averages_neighbours() {
        let img = Rgb {
            width: 4,
            height: 1,
            pixels: vec![0, 0, 0, 100, 100, 100, 200, 200, 200, 255, 255, 255],
        };
        let out = resize_triangle(&img, 2, 1).unwrap();
        // Output 0 centre 1.0: source 0 (w .75) and 1 (w .75), 2 (w .25) -> (0*.75 + 100*.75 + 200*.25)/1.75.
        assert!((out[0] - (75.0 + 50.0) / 1.75).abs() < 1e-3, "{}", out[0]);
    }

    #[test]
    fn bad_buffers_are_refused() {
        let img = Rgb {
            width: 4,
            height: 4,
            pixels: vec![0; 5],
        };
        assert!(resize_triangle(&img, 2, 2).is_err());
    }
}
