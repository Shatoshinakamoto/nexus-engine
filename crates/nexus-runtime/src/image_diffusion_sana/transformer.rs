// =============================================================================
// Security references in this file: CWE-20, CWE-400, CWE-754 (cited in the comments below).
//
// File: crates/nexus-runtime/src/image_diffusion_sana/transformer.rs
// @security CWE-20 (config values from allow-lists), CWE-400 (bounded sizes), CWE-754 (fail closed)
// Purpose: LTX-E31 step 1: the diffusion transformer of Sana-Sprint, native. It predicts the velocity of noisy
//          latents `[1, 32, h, w]` for a text, a step and a guidance strength.
// How:     28 blocks (0.6B model) of linear self-attention, attention to the text, and a gated depthwise
//          feed-forward, each around a residual. One latent pixel is one token and there is no position embedding:
//          the 3x3 depthwise layer carries the position. Everything stays `[1, channels, h, w]`, so every fully
//          connected layer is a 1x1 convolution and norms, gates and residuals run on each band right after it.
//          What depends on the text alone (keys and values of every block) is computed once per prompt
//          (`Transformer::prompt`) and serves all steps.
// Inputs:  the transformer's config and tensors; latents, text states, step and guidance.
// Outputs: the prediction, `[1, 32, h, w]`.
// Trust boundary: config and weights come from disk (untrusted data).
// Security controls: CWE-20: every config value is an allow-listed constant or range-checked; CWE-400: width, depth
//   and token counts are capped; CWE-754: anything else refuses the model.
// Credits: architecture after "SANA" and "SANA-Sprint" (NVIDIA, MIT) and its implementation in Hugging Face
//   diffusers (Apache-2.0), read for the exact layer order; no code was copied.
// Dependencies: candle-core, serde_json (already in the workspace).
// =============================================================================

use candle_core::{bail, Device, Result, Tensor, D};

use super::decoder::LATENT;
use super::weights::Weights;
use crate::sd_blocks::conv::Conv;
use crate::sd_blocks::fast::with_f32;
use crate::sd_blocks::planes::{
    gated_residual, linear_attention_grouped, modulated_norm, silu_finish, Context, GatedDepthwise,
    RmsNorm,
};

/// Channels of one self-attention head.
const HEAD: usize = 32;
/// Numbers a step or a guidance strength is spread into before the first layer.
const WAVES: usize = 256;
/// Constant under the root of the layer norms.
const NORM_EPS: f32 = 1e-6;
/// Most text tokens one prompt may bring (the model's own limit; CWE-400).
pub const MAX_TEXT_TOKENS: usize = 300;

/// The sizes of a Sana-Sprint transformer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Spec {
    /// Channels of every token.
    pub width: usize,
    /// Blocks.
    pub layers: usize,
    /// Heads of the attention to the text.
    pub text_heads: usize,
    /// Channels of a text state.
    pub text_width: usize,
}

impl Spec {
    /// Reads `transformer/config.json`.
    ///
    /// # Errors
    /// A fixed code for any value this engine does not implement (CWE-20: never guessed).
    pub fn from_config(c: &serde_json::Value) -> std::result::Result<Self, String> {
        let number = |key: &str, lo: usize, hi: usize| {
            c[key]
                .as_u64()
                .and_then(|v| usize::try_from(v).ok())
                .filter(|v| (lo..=hi).contains(v))
                .ok_or_else(|| "sana-config-unsupported".to_string())
        };
        // SECURITY: the parts of the architecture that are written into the code must be what the file says.
        let same = c["_class_name"].as_str() == Some("SanaTransformer2DModel")
            && c["qk_norm"].as_str() == Some("rms_norm_across_heads")
            && c["guidance_embeds"].as_bool() == Some(true)
            && c["attention_bias"].as_bool() == Some(false)
            && c["norm_elementwise_affine"].as_bool() == Some(false)
            && c["interpolation_scale"].is_null()
            && c["mlp_ratio"].as_f64() == Some(2.5)
            && c["norm_eps"].as_f64() == Some(1e-6)
            && c["timestep_scale"].as_f64() == Some(1.0)
            && c["patch_size"].as_u64() == Some(1)
            && c["in_channels"].as_u64() == Some(LATENT as u64)
            && c["out_channels"].as_u64() == Some(LATENT as u64);
        if !same {
            return Err("sana-config-unsupported".into());
        }
        let head = number("attention_head_dim", HEAD, HEAD)?;
        let spec = Self {
            width: number("num_attention_heads", 1, 128)? * head,
            layers: number("num_layers", 1, 64)?,
            text_heads: number("num_cross_attention_heads", 1, 64)?,
            text_width: number("caption_channels", 1, 8192)?,
        };
        let text_head = number("cross_attention_head_dim", 1, 512)?;
        if spec.text_heads * text_head != spec.width
            || number("cross_attention_dim", 1, 8192)? != spec.width
        {
            return Err("sana-config-unsupported".into());
        }
        Ok(spec)
    }
}

/// Queries, keys and values of the attention to the text.
struct TextAttention {
    query: Conv,
    query_norm: RmsNorm,
    key: Conv,
    key_norm: RmsNorm,
    value: Conv,
    out: Conv,
}

/// One block.
struct Block {
    qkv: Conv,
    query_norm: RmsNorm,
    key_norm: RmsNorm,
    out: Conv,
    text: TextAttention,
    up: Conv,
    gate: GatedDepthwise,
    down: Conv,
    /// What the block adds to the step's six rows: shift, scale and gate of the attention, then of the feed-forward.
    table: Vec<f32>,
}

/// `norm` of a band of `width`-channel pixels, as a finishing step.
fn norm_finish(norm: &RmsNorm, plane: usize) -> impl Fn(&mut [&mut [f32]], usize) + Sync + '_ {
    move |planes, at| norm.finish(planes, at, plane, None)
}

/// `layer(x) * gate + residual`, band by band.
fn gated(layer: &Conv, x: &Tensor, gate: Option<&[f32]>, residual: &Tensor) -> Result<Tensor> {
    let (_, _, h, w) = residual.dims4()?;
    with_f32(residual, |r| {
        layer.forward_then(
            x,
            false,
            Some(&|planes: &mut [&mut [f32]], at| gated_residual(planes, at, h * w, gate, r)),
        )
    })?
}

impl Block {
    fn new(ws: &mut Weights, name: &str, width: usize) -> Result<Self> {
        let (own, text, ff) = (
            format!("{name}.attn1"),
            format!("{name}.attn2"),
            format!("{name}.ff"),
        );
        let (square, hidden) = ((width, width), width * 5);
        Ok(Self {
            qkv: ws.qkv(&own, width)?,
            query_norm: ws.rms(&format!("{own}.norm_q"), width, false)?,
            key_norm: ws.rms(&format!("{own}.norm_k"), width, false)?,
            out: ws.linear(&format!("{own}.to_out.0"), square, true)?,
            text: TextAttention {
                query: ws.linear(&format!("{text}.to_q"), square, true)?,
                query_norm: ws.rms(&format!("{text}.norm_q"), width, false)?,
                key: ws.linear(&format!("{text}.to_k"), square, true)?,
                key_norm: ws.rms(&format!("{text}.norm_k"), width, false)?,
                value: ws.linear(&format!("{text}.to_v"), square, true)?,
                out: ws.linear(&format!("{text}.to_out.0"), square, true)?,
            },
            up: ws.conv(
                &format!("{ff}.conv_inverted"),
                (width, hidden),
                1,
                true,
                false,
            )?,
            gate: GatedDepthwise::new(
                &ws.take(&format!("{ff}.conv_depth.weight"), &[hidden, 1, 3, 3])?,
                &ws.take(&format!("{ff}.conv_depth.bias"), &[hidden])?,
            )?,
            down: ws.conv(
                &format!("{ff}.conv_point"),
                (hidden / 2, width),
                1,
                false,
                false,
            )?,
            table: ws.values(&format!("{name}.scale_shift_table"), &[6, width])?,
        })
    }

    /// Keys and values of the projected text `[1, width, 1, tokens]`.
    fn context(&self, text: &Tensor) -> Result<Context> {
        let finish = norm_finish(&self.text.key_norm, text.dim(D::Minus1)?);
        let keys = self.text.key.forward_then(text, false, Some(&finish))?;
        Context::new(&keys, &self.text.value.forward(text)?)
    }

    /// `step` holds the step's six rows.
    fn forward(&self, x: &Tensor, step: &[f32], context: &Context, heads: usize) -> Result<Tensor> {
        let (_, width, h, w) = x.dims4()?;
        let plane = h * w;
        let rows: Vec<f32> = self.table.iter().zip(step).map(|(a, b)| a + b).collect();
        let row = |i: usize| &rows[i * width..(i + 1) * width];

        // Linear self-attention.
        let normed = modulated_norm(x, row(1), row(0), NORM_EPS)?;
        let norms = |planes: &mut [&mut [f32]], at: usize| {
            let (queries, rest) = planes.split_at_mut(width);
            self.query_norm.finish(queries, at, plane, None);
            self.key_norm.finish(&mut rest[..width], at, plane, None);
        };
        let qkv = self.qkv.forward_then(&normed, false, Some(&norms))?;
        let heads_out = linear_attention_grouped(&qkv, HEAD)?;
        let x = gated(&self.out, &heads_out, Some(row(2)), x)?;

        // Attention to the text.
        let finish = norm_finish(&self.text.query_norm, plane);
        let queries = self.text.query.forward_then(&x, false, Some(&finish))?;
        let x = gated(&self.text.out, &context.attend(&queries, heads)?, None, &x)?;

        // Gated depthwise feed-forward.
        let normed = modulated_norm(&x, row(4), row(3), NORM_EPS)?;
        let hidden = self.up.forward_then(&normed, false, Some(&silu_finish))?;
        gated(&self.down, &self.gate.forward(&hidden)?, Some(row(5)), &x)
    }
}

/// Two fully connected layers with SiLU between: the embedding of one number.
struct Embedding {
    first: Conv,
    second: Conv,
}

impl Embedding {
    fn new(ws: &mut Weights, name: &str, width: usize) -> Result<Self> {
        Ok(Self {
            first: ws.linear(&format!("{name}.linear_1"), (WAVES, width), true)?,
            second: ws.linear(&format!("{name}.linear_2"), (width, width), true)?,
        })
    }

    /// Cosines, then sines, of `value` at 128 frequencies from 1 down to 1/10,000, through both layers.
    fn forward(&self, value: f64) -> Result<Tensor> {
        const HALF: usize = WAVES / 2;
        let angle = |i: usize| value * (-(10_000f64.ln()) * i as f64 / HALF as f64).exp();
        let cosines = (0..HALF).map(|i| angle(i).cos() as f32);
        let waves: Vec<f32> = cosines
            .chain((0..HALF).map(|i| angle(i).sin() as f32))
            .collect();
        let waves = Tensor::from_vec(waves, (1, WAVES, 1, 1), &Device::Cpu)?;
        let h = self.first.forward_then(&waves, false, Some(&silu_finish))?;
        self.second.forward(&h)
    }
}

/// What the text contributes to every block: the same for all steps of one prompt.
pub struct Prompt(Vec<Context>);

/// The transformer.
pub struct Transformer {
    spec: Spec,
    patch: Conv,
    step: Embedding,
    guidance: Embedding,
    rows: Conv,
    text_in: Conv,
    text_out: Conv,
    text_norm: RmsNorm,
    blocks: Vec<Block>,
    table: Vec<f32>,
    out: Conv,
}

impl Transformer {
    /// Builds the model from its tensors.
    ///
    /// # Errors
    /// A missing, misshapen or left-over tensor.
    pub(super) fn new(spec: Spec, mut ws: Weights) -> Result<Self> {
        let width = spec.width;
        let blocks = (0..spec.layers)
            .map(|i| Block::new(&mut ws, &format!("transformer_blocks.{i}"), width))
            .collect::<Result<_>>()?;
        let model = Self {
            spec,
            patch: ws.conv("patch_embed.proj", (LATENT, width), 1, true, false)?,
            step: Embedding::new(&mut ws, "time_embed.timestep_embedder", width)?,
            guidance: Embedding::new(&mut ws, "time_embed.guidance_embedder", width)?,
            rows: ws.linear("time_embed.linear", (width, 6 * width), true)?,
            text_in: ws.linear(
                "caption_projection.linear_1",
                (spec.text_width, width),
                true,
            )?,
            text_out: ws.linear("caption_projection.linear_2", (width, width), true)?,
            text_norm: ws.rms("caption_norm", width, false)?,
            blocks,
            table: ws.values("scale_shift_table", &[2, width])?,
            out: ws.linear("proj_out", (width, LATENT), true)?,
        };
        ws.finish()?;
        Ok(model)
    }

    /// Prepares the text states of one prompt: `[tokens, text_width]`, row by row.
    ///
    /// # Errors
    /// No token, more than [`MAX_TEXT_TOKENS`], or a length that is no whole number of tokens.
    pub fn prompt(&self, states: &[f32]) -> Result<Prompt> {
        let c = self.spec.text_width;
        let tokens = states.len() / c;
        // SECURITY: bounded text (CWE-400), whole rows (CWE-20).
        if !(1..=MAX_TEXT_TOKENS).contains(&tokens) || states.len() != tokens * c {
            bail!("{} text values for states of {c}", states.len());
        }
        let x = Tensor::from_slice(states, (tokens, c), &Device::Cpu)?
            .t()?
            .contiguous()?
            .reshape((1, c, 1, tokens))?;
        // The reference's activation here is the GELU with the tanh curve, which is candle's `gelu`.
        let x = self.text_in.forward(&x)?.gelu()?;
        let finish = norm_finish(&self.text_norm, tokens);
        let x = self.text_out.forward_then(&x, false, Some(&finish))?;
        let contexts = self.blocks.iter().map(|b| b.context(&x));
        Ok(Prompt(contexts.collect::<Result<_>>()?))
    }

    /// The model's prediction for `latents` at `step` (0..1) with the embedded `guidance`.
    ///
    /// # Errors
    /// Latents of another depth, more than one picture, or not CPU f32.
    pub fn forward(
        &self,
        latents: &Tensor,
        prompt: &Prompt,
        step: f64,
        guidance: f64,
    ) -> Result<Tensor> {
        let (n, c, _, _) = latents.dims4()?;
        if (n, c) != (1, LATENT) {
            bail!("latents of shape {:?}", latents.dims());
        }
        let width = self.spec.width;
        let embedded = (self.step.forward(step)? + self.guidance.forward(guidance)?)?;
        let rows = self.rows.forward(&embedded.silu()?)?;
        let rows = rows.flatten_all()?.to_vec1::<f32>()?;
        let mut x = self.patch.forward(latents)?;
        for (block, context) in self.blocks.iter().zip(&prompt.0) {
            x = block.forward(&x, &rows, context, self.spec.text_heads)?;
        }
        // The last norm takes its shift and scale from the embedding itself.
        let embedded = embedded.flatten_all()?.to_vec1::<f32>()?;
        let last = |i: usize| -> Vec<f32> {
            let table = &self.table[i * width..(i + 1) * width];
            table.iter().zip(&embedded).map(|(a, b)| a + b).collect()
        };
        self.out
            .forward(&modulated_norm(&x, &last(1), &last(0), NORM_EPS)?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config() -> serde_json::Value {
        serde_json::json!({
            "_class_name": "SanaTransformer2DModel", "attention_bias": false, "attention_head_dim": 32,
            "caption_channels": 2304, "cross_attention_dim": 1152, "cross_attention_head_dim": 72,
            "guidance_embeds": true, "in_channels": 32, "interpolation_scale": null, "mlp_ratio": 2.5,
            "norm_elementwise_affine": false, "norm_eps": 1e-6, "num_attention_heads": 36,
            "num_cross_attention_heads": 16, "num_layers": 28, "out_channels": 32, "patch_size": 1,
            "qk_norm": "rms_norm_across_heads", "timestep_scale": 1.0
        })
    }

    #[test]
    fn the_config_of_the_published_model_is_accepted() {
        let spec = Spec::from_config(&config()).unwrap();
        assert_eq!(
            spec,
            Spec {
                width: 1152,
                layers: 28,
                text_heads: 16,
                text_width: 2304
            }
        );
    }

    /// SECURITY: CWE-20 / CWE-400 - another architecture or an absurd size is refused, never guessed.
    #[test]
    fn other_configs_are_refused() {
        for (key, value) in [
            ("_class_name", serde_json::json!("Other")),
            ("qk_norm", serde_json::json!(null)),
            ("guidance_embeds", serde_json::json!(false)),
            ("mlp_ratio", serde_json::json!(4.0)),
            ("patch_size", serde_json::json!(2)),
            ("num_layers", serde_json::json!(1_000_000)),
            ("num_attention_heads", serde_json::json!(-1)),
            ("num_attention_heads", serde_json::json!(37)),
            ("attention_head_dim", serde_json::json!(64)),
            ("cross_attention_dim", serde_json::json!(2240)),
            ("caption_channels", serde_json::json!("2304")),
        ] {
            let mut c = config();
            c[key] = value;
            assert!(Spec::from_config(&c).is_err(), "{key}");
        }
        assert!(Spec::from_config(&serde_json::Value::Null).is_err());
    }
}
