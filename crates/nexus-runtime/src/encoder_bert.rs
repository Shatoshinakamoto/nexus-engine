// =============================================================================
// File: crates/nexus-runtime/src/encoder_bert.rs
// Purpose: The native BERT-family text encoder (plan stage NRT-2b): runs a
//          `bert` or `nomic-bert` embedding model in-process on the CPU with
//          candle. Token embeddings (looked up by the engine) go through the
//          embedding LayerNorm and N post-LayerNorm blocks with bidirectional
//          attention; the engine then pools and L2-normalises the hidden states
//          (`NexusEngine::embed_text`).
// Inputs:  The model's own file (tensors matched by name and shape at
//          conversion and again here) and token embeddings of an input text
//          (untrusted text, bounded in length by the engine).
// Outputs: One hidden-state vector per token.
// Trust boundary: weights come from the person's model file; the geometry comes
//          from the manifest and is re-validated (`EncoderSpec::validate`).
// Security controls:
//   - CWE-20 / CWE-754: every tensor shape checked before any math; a missing
//     required tensor fails the load; non-finite output is refused.
//   - CWE-400 / NIST SC-5: the sequence length is capped by the caller
//     (`MAX_EMBED_BLOCK`) and by the position table; attention runs one head at
//     a time (memory O(n^2) per head, n <= 4096).
//   - CWE-119: no `unsafe`; candle tensors own their buffers.
// Dependencies: candle-core and candle-nn (already pinned in the workspace),
//          nexus-ollama (`NexusFile`, `EncoderSpec`).
// Reference semantics: Hugging Face `BertModel` / `NomicBertModel` and
//          llama.cpp `build_bert`, read as specifications only.
// =============================================================================

use crate::error::{Result, RuntimeError};
use candle_core::{Device, Tensor};
use nexus_ollama::{EncoderSpec, NexusFile};

fn ce(e: candle_core::Error) -> RuntimeError {
    RuntimeError::Format(format!("encoder: {e}"))
}

/// A linear layer: weight `[out, in]`, optional bias `[out]`.
struct Linear {
    w: Tensor,
    b: Option<Tensor>,
}

impl Linear {
    fn forward(&self, x: &Tensor) -> Result<Tensor> {
        let y = x.matmul(&self.w.t().map_err(ce)?).map_err(ce)?;
        match &self.b {
            Some(b) => y.broadcast_add(b).map_err(ce),
            None => Ok(y),
        }
    }
}

struct Norm {
    w: Tensor,
    b: Tensor,
}

struct Block {
    /// Q, K, V: one fused linear (`nomic-bert`) or three (`bert`).
    qkv: Vec<Linear>,
    out: Linear,
    attn_norm: Norm,
    up: Linear,
    /// SwiGLU gate (`nomic-bert`); `None` for the GELU MLP of `bert`.
    gate: Option<Linear>,
    down: Linear,
    out_norm: Norm,
}

/// A loaded BERT-family encoder.
pub struct BertEncoder {
    spec: EncoderSpec,
    /// Segment-0 embedding row added to every token (`token_types.weight[0]`), when the model has one.
    type0: Option<Tensor>,
    /// Learned positions `[positions, hidden]` (`bert`).
    positions: Option<Tensor>,
    embd_norm: Norm,
    blocks: Vec<Block>,
    device: Device,
}

impl BertEncoder {
    /// Builds the encoder from the tensors of `file` (about `4 * params` bytes of RAM: ~0.4 GB for nomic-embed).
    ///
    /// # Errors
    /// Invalid geometry, a missing required tensor or a shape that differs from `spec` (fail closed, CWE-754).
    pub fn load(file: &NexusFile, spec: &EncoderSpec, vocab: usize) -> Result<Self> {
        // SECURITY: re-check the manifest geometry (CWE-20, CWE-400).
        spec.validate(vocab).map_err(|e| RuntimeError::Format(e.to_string()))?;
        let device = Device::Cpu;
        let (h, f) = (spec.hidden, spec.ff);
        let get = |name: &str, shape: &[usize]| -> Result<Option<Tensor>> {
            let Some(entry) = file.tensor_entry(name) else { return Ok(None) };
            if entry.shape != shape {
                return Err(RuntimeError::Format(format!(
                    "encoder: tensor '{name}' has shape {:?}, expected {shape:?}",
                    entry.shape
                )));
            }
            Ok(Some(Tensor::from_vec(file.read_tensor_f32_entry(entry)?, shape, &device).map_err(ce)?))
        };
        let need = |name: &str, shape: &[usize]| -> Result<Tensor> {
            get(name, shape)?.ok_or_else(|| RuntimeError::Format(format!("encoder: missing tensor '{name}'")))
        };
        let lin = |name: &str, rows: usize, cols: usize| -> Result<Linear> {
            Ok(Linear { w: need(&format!("{name}.weight"), &[rows, cols])?, b: get(&format!("{name}.bias"), &[rows])? })
        };
        let norm = |name: &str| -> Result<Norm> {
            Ok(Norm { w: need(&format!("{name}.weight"), &[h])?, b: need(&format!("{name}.bias"), &[h])? })
        };
        let mut blocks = Vec::with_capacity(spec.layers);
        for i in 0..spec.layers {
            let p = |s: &str| format!("blk.{i}.{s}");
            let qkv = if spec.is_nomic() {
                vec![lin(&p("attn_qkv"), 3 * h, h)?]
            } else {
                vec![lin(&p("attn_q"), h, h)?, lin(&p("attn_k"), h, h)?, lin(&p("attn_v"), h, h)?]
            };
            blocks.push(Block {
                qkv,
                out: lin(&p("attn_output"), h, h)?,
                attn_norm: norm(&p("attn_output_norm"))?,
                up: lin(&p("ffn_up"), f, h)?,
                gate: if spec.is_nomic() { Some(lin(&p("ffn_gate"), f, h)?) } else { None },
                down: lin(&p("ffn_down"), h, f)?,
                out_norm: norm(&p("layer_output_norm"))?,
            });
        }
        let type0 = match spec.token_types {
            0 => None,
            n => Some(need("token_types.weight", &[n, h])?.get(0).map_err(ce)?),
        };
        let positions = if spec.positions > 0 { Some(need("position_embd.weight", &[spec.positions, h])?) } else { None };
        Ok(Self { spec: spec.clone(), type0, positions, embd_norm: norm("token_embd_norm")?, blocks, device })
    }

    /// Longest input in tokens (the position table for learned positions; unbounded here for rotary models, where
    /// the engine's `max_tokens` applies).
    pub fn max_tokens(&self) -> Option<usize> {
        (self.spec.positions > 0).then_some(self.spec.positions)
    }

    /// Runs the encoder over the token embeddings of one sequence and returns one hidden state per token.
    ///
    /// # Errors
    /// An empty or over-long sequence, rows of the wrong width, or non-finite output (CWE-20, CWE-754).
    pub fn forward(&self, embeds: &[Vec<f32>]) -> Result<Vec<Vec<f32>>> {
        let (h, n) = (self.spec.hidden, embeds.len());
        if n == 0 || self.max_tokens().is_some_and(|m| n > m) || embeds.iter().any(|e| e.len() != h) {
            return Err(RuntimeError::InvalidInput("encoder: input length or width out of range".into()));
        }
        let eps = f64::from(self.spec.eps);
        let flat: Vec<f32> = embeds.iter().flatten().copied().collect();
        let mut x = Tensor::from_vec(flat, (n, h), &self.device).map_err(ce)?;
        if let Some(t) = &self.type0 {
            x = x.broadcast_add(t).map_err(ce)?;
        }
        if let Some(p) = &self.positions {
            x = (x + p.narrow(0, 0, n).map_err(ce)?).map_err(ce)?;
        }
        x = candle_nn::ops::layer_norm(&x, &self.embd_norm.w, &self.embd_norm.b, eps as f32).map_err(ce)?;
        let rope = match self.spec.rope_theta {
            Some(theta) => Some(self.rope_tables(n, theta)?),
            None => None,
        };
        let (heads, hd) = (self.spec.heads, self.spec.head_dim());
        let scale = 1.0 / (hd as f64).sqrt();
        for b in &self.blocks {
            let (q, k, v) = if b.qkv.len() == 1 {
                let qkv = b.qkv[0].forward(&x)?;
                (
                    qkv.narrow(1, 0, h).map_err(ce)?,
                    qkv.narrow(1, h, h).map_err(ce)?,
                    qkv.narrow(1, 2 * h, h).map_err(ce)?,
                )
            } else {
                (b.qkv[0].forward(&x)?, b.qkv[1].forward(&x)?, b.qkv[2].forward(&x)?)
            };
            let mut outs = Vec::with_capacity(heads);
            for head in 0..heads {
                let qh = q.narrow(1, head * hd, hd).map_err(ce)?;
                let kh = k.narrow(1, head * hd, hd).map_err(ce)?;
                let vh = v.narrow(1, head * hd, hd).map_err(ce)?.contiguous().map_err(ce)?;
                let (qh, kh) = match &rope {
                    Some((cos, sin)) => (apply_neox(&qh, cos, sin)?, apply_neox(&kh, cos, sin)?),
                    None => (qh.contiguous().map_err(ce)?, kh.contiguous().map_err(ce)?),
                };
                // Bidirectional attention: every token sees every token of the same text (no mask, one sequence).
                let scores = (qh.matmul(&kh.t().map_err(ce)?).map_err(ce)? * scale).map_err(ce)?;
                let probs = candle_nn::ops::softmax_last_dim(&scores).map_err(ce)?;
                outs.push(probs.matmul(&vh).map_err(ce)?);
            }
            let attn = Tensor::cat(&outs, 1).map_err(ce)?;
            let o = b.out.forward(&attn)?;
            x = candle_nn::ops::layer_norm(&(x + o).map_err(ce)?, &b.attn_norm.w, &b.attn_norm.b, eps as f32)
                .map_err(ce)?;
            let up = b.up.forward(&x)?;
            let act = match &b.gate {
                // nomic-bert SwiGLU: silu(gate) * up (Hugging Face `fc12` is the gate, `fc11` the value).
                Some(g) => (candle_nn::ops::silu(&g.forward(&x)?).map_err(ce)? * up).map_err(ce)?,
                // BERT: exact (erf) GELU, as Hugging Face `hidden_act = "gelu"`.
                None => up.gelu_erf().map_err(ce)?,
            };
            let ffn = b.down.forward(&act)?;
            x = candle_nn::ops::layer_norm(&(x + ffn).map_err(ce)?, &b.out_norm.w, &b.out_norm.b, eps as f32)
                .map_err(ce)?;
        }
        let rows: Vec<Vec<f32>> = x.to_vec2().map_err(ce)?;
        // SECURITY: non-finite hidden states are refused rather than pooled into a meaningless vector (CWE-754).
        if rows.iter().flatten().any(|v| !v.is_finite()) {
            return Err(RuntimeError::Format("encoder output is not finite".into()));
        }
        Ok(rows)
    }

    /// NeoX rotary tables `cos, sin` of shape `[n, head_dim / 2]` for positions `0..n`.
    fn rope_tables(&self, n: usize, theta: f32) -> Result<(Tensor, Tensor)> {
        let half = self.spec.head_dim() / 2;
        let mut cos = Vec::with_capacity(n * half);
        let mut sin = Vec::with_capacity(n * half);
        for pos in 0..n {
            for i in 0..half {
                // Computed in f64 so long positions keep their phase (the reference does the same).
                let inv = (f64::from(theta)).powf(-(2.0 * i as f64) / (2.0 * half as f64));
                let a = pos as f64 * inv;
                cos.push(a.cos() as f32);
                sin.push(a.sin() as f32);
            }
        }
        Ok((
            Tensor::from_vec(cos, (n, half), &self.device).map_err(ce)?,
            Tensor::from_vec(sin, (n, half), &self.device).map_err(ce)?,
        ))
    }
}

/// NeoX rotation of one head `[n, d]`: pairs `(i, i + d/2)` rotated by the position angle.
fn apply_neox(x: &Tensor, cos: &Tensor, sin: &Tensor) -> Result<Tensor> {
    let d = x.dim(1).map_err(ce)?;
    let half = d / 2;
    let x1 = x.narrow(1, 0, half).map_err(ce)?;
    let x2 = x.narrow(1, half, half).map_err(ce)?;
    let r1 = ((&x1 * cos).map_err(ce)? - (&x2 * sin).map_err(ce)?).map_err(ce)?;
    let r2 = ((&x2 * cos).map_err(ce)? + (&x1 * sin).map_err(ce)?).map_err(ce)?;
    Tensor::cat(&[r1, r2], 1).map_err(ce)?.contiguous().map_err(ce)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The NeoX rotation keeps each pair's length and is the identity at position 0.
    #[test]
    fn neox_rotation_preserves_norm() {
        let d = Device::Cpu;
        let x = Tensor::from_vec(vec![1.0f32, 2.0, 3.0, 4.0, 0.5, -1.0, 2.0, 0.0], (2, 4), &d).unwrap();
        let (cos, sin) = {
            let mut c = Vec::new();
            let mut s = Vec::new();
            for pos in 0..2 {
                for i in 0..2 {
                    let a = pos as f64 * 1000f64.powf(-(2.0 * i as f64) / 4.0);
                    c.push(a.cos() as f32);
                    s.push(a.sin() as f32);
                }
            }
            (Tensor::from_vec(c, (2, 2), &d).unwrap(), Tensor::from_vec(s, (2, 2), &d).unwrap())
        };
        let y: Vec<Vec<f32>> = apply_neox(&x, &cos, &sin).unwrap().to_vec2().unwrap();
        assert_eq!(y[0], vec![1.0, 2.0, 3.0, 4.0]);
        let len = |r: &[f32], a: usize, b: usize| (r[a] * r[a] + r[b] * r[b]).sqrt();
        let x1 = [0.5f32, -1.0, 2.0, 0.0];
        assert!((len(&y[1], 0, 2) - len(&x1, 0, 2)).abs() < 1e-5);
        assert!((len(&y[1], 1, 3) - len(&x1, 1, 3)).abs() < 1e-5);
    }
}
