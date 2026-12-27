// =============================================================================
// File: crates/nexus-runtime/src/encoder_bert.rs
// Purpose: The native BERT-family text encoder (plan stage NRT-2b): runs a
//          `bert`, `nomic-bert`, `nomic-bert-moe` (a mixture of experts in
//          place of the MLP on some layers), `jina-bert-v2` (ALiBi, GeGLU) or
//          `modern-bert` (pre-LayerNorm, alternating sliding/global RoPE
//          attention, GLU) model in-process on the CPU with candle. Token
//          embeddings (looked up by the engine) go through the embedding
//          LayerNorm and N blocks with bidirectional attention; the engine
//          then pools and L2-normalises the hidden states
//          (`NexusEngine::embed_text`), or a cross-encoder head scores a
//          query/document pair (`score`, PRC-14, 2026-12-12, used by
//          `/v1/rerank`).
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
// Reference semantics: Hugging Face `BertModel` / `NomicBertModel` /
//          `JinaBertModel` / `ModernBertModel` and their `ForSequenceClassification`
//          heads, and llama.cpp `build_bert` / `build_modern_bert` /
//          `LLAMA_POOLING_TYPE_RANK`, read as specifications only.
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

/// A LayerNorm with an optional bias (`modern-bert` norms have none).
struct Norm {
    w: Tensor,
    b: Option<Tensor>,
}

impl Norm {
    fn forward(&self, x: &Tensor, eps: f32) -> Result<Tensor> {
        match &self.b {
            Some(b) => candle_nn::ops::layer_norm(x, &self.w, b, eps).map_err(ce),
            None => {
                let zero = self.w.zeros_like().map_err(ce)?;
                candle_nn::ops::layer_norm(x, &self.w, &zero, eps).map_err(ce)
            }
        }
    }
}

struct MoeMlp {
    router: Linear,
    /// `None`: the experts are plain GELU layers (nomic-embed-text v2); else SwiGLU.
    gate_exps: Option<Tensor>,
    up_exps: Tensor,
    down_exps: Tensor,
    top_k: usize,
}

enum BlockFfn {
    Dense {
        up: Linear,
        gate: Option<Linear>,
        down: Linear,
    },
    ModernGlu {
        up: Linear,
        down: Linear,
    },
    Moe(MoeMlp),
}

struct Block {
    /// Q, K, V: one fused linear (`nomic-bert`, `nomic-bert-moe`, `modern-bert`) or three (`bert`, `jina-bert-v2`).
    qkv: Vec<Linear>,
    out: Linear,
    /// Post-attention LayerNorm (post-LN families) or the pre-attention LayerNorm (`modern-bert`; `None` in layer 0).
    attn_norm: Option<Norm>,
    ffn: BlockFfn,
    /// Post-MLP LayerNorm (post-LN families) or the pre-MLP LayerNorm (`modern-bert`).
    out_norm: Norm,
}

/// The cross-encoder classification head (PRC-14): see [`nexus_ollama::RankHead`].
struct Head {
    spec: nexus_ollama::RankHead,
    dense: Linear,
    norm: Option<Norm>,
    output: Option<Linear>,
}

/// A loaded BERT-family encoder.
pub struct BertEncoder {
    spec: EncoderSpec,
    /// Segment embeddings `[types, hidden]` (`token_types.weight`), when the model has them.
    types: Option<Tensor>,
    /// Learned positions `[positions, hidden]` (`bert`).
    positions: Option<Tensor>,
    embd_norm: Norm,
    /// Final LayerNorm of pre-LN models (`modern-bert` `final_norm`).
    final_norm: Option<Norm>,
    blocks: Vec<Block>,
    /// ALiBi slope per head (`jina-bert-v2`), Hugging Face `JinaBertEncoder` rule, already negated.
    alibi: Option<Vec<f64>>,
    head: Option<Head>,
    device: Device,
}

/// ALiBi head slopes exactly as Hugging Face `JinaBertEncoder._get_alibi_head_slopes`, including its halving of the
/// interleaved slopes for head counts that are not a power of two ("quick fix on large jump at header=12").
pub fn jina_alibi_slopes(n_heads: usize) -> Vec<f64> {
    fn pow2(n: usize) -> Vec<f64> {
        let start = 2f64.powf(-(2f64.powf(-((n as f64).log2() - 3.0))));
        (0..n).map(|i| start * start.powi(i as i32)).collect()
    }
    if n_heads == 0 {
        return Vec::new();
    }
    if (n_heads as f64).log2().fract() == 0.0 {
        return pow2(n_heads);
    }
    let closest = 1usize << (n_heads as f64).log2().floor() as u32;
    let mut out = pow2(closest);
    let b: Vec<f64> = jina_alibi_slopes(2 * closest)
        .into_iter()
        .step_by(2)
        .take(n_heads - closest)
        .map(|x| x / 2.0)
        .collect();
    out.extend(b);
    out
}

impl BertEncoder {
    /// Builds the encoder from the tensors of `file` (about `4 * params` bytes of RAM: ~0.4 GB for nomic-embed).
    ///
    /// # Errors
    /// Invalid geometry, a missing required tensor or a shape that differs from `spec` (fail closed, CWE-754).
    pub fn load(file: &NexusFile, spec: &EncoderSpec, vocab: usize) -> Result<Self> {
        // SECURITY: re-check the manifest geometry (CWE-20, CWE-400).
        spec.validate(vocab)
            .map_err(|e| RuntimeError::Format(e.to_string()))?;
        let device = Device::Cpu;
        let (h, f) = (spec.hidden, spec.ff);
        let get = |name: &str, shape: &[usize]| -> Result<Option<Tensor>> {
            let Some(entry) = file.tensor_entry(name) else {
                return Ok(None);
            };
            let n: usize = shape.iter().product();
            // A one-row head weight may be stored 1-D; anything else must match exactly.
            let same = entry.shape == shape
                || (shape.len() == 2 && shape[0] == 1 && entry.shape == [shape[1]]);
            if !same {
                return Err(RuntimeError::Format(format!(
                    "encoder: tensor '{name}' has shape {:?}, expected {shape:?}",
                    entry.shape
                )));
            }
            let data = file.read_tensor_f32_entry(entry)?;
            if data.len() != n {
                return Err(RuntimeError::Format(format!(
                    "encoder: tensor '{name}' has the wrong element count"
                )));
            }
            Ok(Some(Tensor::from_vec(data, shape, &device).map_err(ce)?))
        };
        let need = |name: &str, shape: &[usize]| -> Result<Tensor> {
            get(name, shape)?
                .ok_or_else(|| RuntimeError::Format(format!("encoder: missing tensor '{name}'")))
        };
        let lin = |name: &str, rows: usize, cols: usize| -> Result<Linear> {
            Ok(Linear {
                w: need(&format!("{name}.weight"), &[rows, cols])?,
                b: get(&format!("{name}.bias"), &[rows])?,
            })
        };
        let norm = |name: &str, width: usize| -> Result<Norm> {
            Ok(Norm {
                w: need(&format!("{name}.weight"), &[width])?,
                b: get(&format!("{name}.bias"), &[width])?,
            })
        };
        let modern = spec.is_modern();
        let mut blocks = Vec::with_capacity(spec.layers);
        for i in 0..spec.layers {
            let p = |s: &str| format!("blk.{i}.{s}");
            let qkv = if spec.is_nomic() || modern {
                vec![lin(&p("attn_qkv"), 3 * h, h)?]
            } else {
                vec![
                    lin(&p("attn_q"), h, h)?,
                    lin(&p("attn_k"), h, h)?,
                    lin(&p("attn_v"), h, h)?,
                ]
            };
            blocks.push(if modern {
                Block {
                    qkv,
                    out: lin(&p("attn_output"), h, h)?,
                    attn_norm: if file.tensor_entry(&p("attn_norm.weight")).is_some() {
                        Some(norm(&p("attn_norm"), h)?)
                    } else if i == 0 {
                        None
                    } else {
                        return Err(RuntimeError::Format(format!(
                            "encoder: missing tensor 'blk.{i}.attn_norm.weight'"
                        )));
                    },
                    ffn: BlockFfn::ModernGlu {
                        up: lin(&p("ffn_up"), 2 * f, h)?,
                        down: lin(&p("ffn_down"), h, f)?,
                    },
                    out_norm: norm(&p("ffn_norm"), h)?,
                }
            } else if spec.layer_is_moe(i) {
                let ne = spec.expert_count;
                let ef = spec.expert_ff;
                Block {
                    qkv,
                    out: lin(&p("attn_output"), h, h)?,
                    attn_norm: Some(norm(&p("attn_output_norm"), h)?),
                    ffn: BlockFfn::Moe(MoeMlp {
                        router: lin(&p("ffn_gate_inp"), ne, h)?,
                        gate_exps: get(&p("ffn_gate_exps.weight"), &[ne, ef, h])?,
                        up_exps: need(&p("ffn_up_exps.weight"), &[ne, ef, h])?,
                        down_exps: need(&p("ffn_down_exps.weight"), &[ne, h, ef])?,
                        top_k: spec.expert_used_count,
                    }),
                    out_norm: norm(&p("layer_output_norm"), h)?,
                }
            } else {
                Block {
                    qkv,
                    out: lin(&p("attn_output"), h, h)?,
                    attn_norm: Some(norm(&p("attn_output_norm"), h)?),
                    ffn: BlockFfn::Dense {
                        up: lin(&p("ffn_up"), f, h)?,
                        // A `nomic-bert-moe` file without gates has plain GELU layers; every other family that has
                        // gates must carry them.
                        gate: if (spec.is_nomic() || spec.is_jina())
                            && !(spec.family == "nomic-bert-moe"
                                && file.tensor_entry(&p("ffn_gate.weight")).is_none())
                        {
                            Some(lin(&p("ffn_gate"), f, h)?)
                        } else {
                            None
                        },
                        down: lin(&p("ffn_down"), h, f)?,
                    },
                    out_norm: norm(&p("layer_output_norm"), h)?,
                }
            });
        }
        let types = match spec.token_types {
            0 => None,
            n => Some(need("token_types.weight", &[n, h])?),
        };
        let positions = if spec.positions > 0 {
            Some(need("position_embd.weight", &[spec.positions, h])?)
        } else {
            None
        };
        let head = match &spec.rank_head {
            None => None,
            Some(rh) => {
                let d = rh.dense_rows;
                Some(Head {
                    spec: rh.clone(),
                    dense: lin("cls", d, h)?,
                    norm: if rh.norm {
                        Some(norm("cls.norm", d)?)
                    } else {
                        None
                    },
                    output: if rh.has_output {
                        Some(lin("cls.output", rh.labels, d)?)
                    } else {
                        None
                    },
                })
            }
        };
        Ok(Self {
            spec: spec.clone(),
            types,
            positions,
            embd_norm: norm("token_embd_norm", h)?,
            final_norm: if modern {
                Some(norm("output_norm", h)?)
            } else {
                None
            },
            blocks,
            alibi: spec.is_jina().then(|| {
                jina_alibi_slopes(spec.heads)
                    .into_iter()
                    .map(|m| -m)
                    .collect()
            }),
            head,
            device,
        })
    }

    /// Longest input in tokens (the position table for learned positions; unbounded here for rotary and ALiBi
    /// models, where the engine's `max_tokens` applies).
    pub fn max_tokens(&self) -> Option<usize> {
        (self.spec.positions > 0).then_some(self.spec.positions)
    }

    /// Whether this encoder carries a cross-encoder classification head (a reranker).
    pub fn is_reranker(&self) -> bool {
        self.head.is_some()
    }

    /// Runs the encoder over the token embeddings of one sequence (every token type 0) and returns one hidden state
    /// per token.
    ///
    /// # Errors
    /// As [`Self::forward_typed`].
    pub fn forward(&self, embeds: &[Vec<f32>]) -> Result<Vec<Vec<f32>>> {
        self.forward_typed(embeds, None)
    }

    /// Runs the encoder with per-token segment ids (`types`, BERT `token_type_ids`; `None` = all 0).
    ///
    /// # Errors
    /// An empty or over-long sequence, rows of the wrong width, a type id outside the model's table, or non-finite
    /// output (CWE-20, CWE-754).
    pub fn forward_typed(
        &self,
        embeds: &[Vec<f32>],
        types: Option<&[u32]>,
    ) -> Result<Vec<Vec<f32>>> {
        let (h, n) = (self.spec.hidden, embeds.len());
        if n == 0 || self.max_tokens().is_some_and(|m| n > m) || embeds.iter().any(|e| e.len() != h)
        {
            return Err(RuntimeError::InvalidInput(
                "encoder: input length or width out of range".into(),
            ));
        }
        if let Some(t) = types {
            // SECURITY: segment ids index the type table; out-of-range ids are refused (CWE-129).
            if t.len() != n
                || t.iter()
                    .any(|&id| id as usize >= self.spec.token_types.max(1))
            {
                return Err(RuntimeError::InvalidInput(
                    "encoder: token type ids out of range".into(),
                ));
            }
        }
        let eps = self.spec.eps;
        let flat: Vec<f32> = embeds.iter().flatten().copied().collect();
        let mut x = Tensor::from_vec(flat, (n, h), &self.device).map_err(ce)?;
        if let Some(table) = &self.types {
            let ids: Vec<u32> = types.map(<[u32]>::to_vec).unwrap_or_else(|| vec![0; n]);
            let idx = Tensor::from_vec(ids, n, &self.device).map_err(ce)?;
            x = (x + table.index_select(&idx, 0).map_err(ce)?).map_err(ce)?;
        }
        if let Some(p) = &self.positions {
            x = (x + p.narrow(0, 0, n).map_err(ce)?).map_err(ce)?;
        }
        x = self.embd_norm.forward(&x, eps)?;
        let modern = self.spec.is_modern();
        let rope_global = match self.spec.rope_theta {
            Some(theta) => Some(self.rope_tables(n, theta)?),
            None => None,
        };
        let rope_local = match self.spec.rope_theta_local {
            Some(theta) if modern => Some(self.rope_tables(n, theta)?),
            _ => None,
        };
        // Additive attention biases `[n, n]`: the symmetric sliding window of `modern-bert` and ALiBi of Jina.
        let window_mask = if modern && self.spec.sliding_window > 0 {
            let half = (self.spec.sliding_window / 2) as i64;
            let m: Vec<f32> = (0..n)
                .flat_map(|i| {
                    (0..n).map(move |j| {
                        if (i as i64 - j as i64).abs() <= half {
                            0.0
                        } else {
                            f32::NEG_INFINITY
                        }
                    })
                })
                .collect();
            Some(Tensor::from_vec(m, (n, n), &self.device).map_err(ce)?)
        } else {
            None
        };
        let (heads, hd) = (self.spec.heads, self.spec.head_dim());
        let scale = 1.0 / (hd as f64).sqrt();
        for (li, b) in self.blocks.iter().enumerate() {
            // Pre-LN (`modern-bert`): attention reads the normed input; post-LN families read the residual stream.
            let attn_in = match (&b.attn_norm, modern) {
                (Some(nm), true) => nm.forward(&x, eps)?,
                _ => x.clone(),
            };
            let (q, k, v) = if b.qkv.len() == 1 {
                let qkv = b.qkv[0].forward(&attn_in)?;
                (
                    qkv.narrow(1, 0, h).map_err(ce)?,
                    qkv.narrow(1, h, h).map_err(ce)?,
                    qkv.narrow(1, 2 * h, h).map_err(ce)?,
                )
            } else {
                (
                    b.qkv[0].forward(&attn_in)?,
                    b.qkv[1].forward(&attn_in)?,
                    b.qkv[2].forward(&attn_in)?,
                )
            };
            let windowed = self.spec.layer_is_windowed(li);
            let rope = if windowed {
                rope_local.as_ref()
            } else {
                rope_global.as_ref()
            };
            let mut outs = Vec::with_capacity(heads);
            for head in 0..heads {
                let qh = q.narrow(1, head * hd, hd).map_err(ce)?;
                let kh = k.narrow(1, head * hd, hd).map_err(ce)?;
                let vh = v
                    .narrow(1, head * hd, hd)
                    .map_err(ce)?
                    .contiguous()
                    .map_err(ce)?;
                let (qh, kh) = match rope {
                    Some((cos, sin)) => (apply_neox(&qh, cos, sin)?, apply_neox(&kh, cos, sin)?),
                    None => (qh.contiguous().map_err(ce)?, kh.contiguous().map_err(ce)?),
                };
                // Bidirectional attention: every token sees every token of the same text (one sequence).
                let mut scores =
                    (qh.matmul(&kh.t().map_err(ce)?).map_err(ce)? * scale).map_err(ce)?;
                if let Some(slopes) = &self.alibi {
                    // ALiBi (Jina): bias = -slope * |i - j|, added after scaling, as Hugging Face does.
                    let m = slopes[head];
                    let bias: Vec<f32> = (0..n)
                        .flat_map(|i| (0..n).map(move |j| (m * (i as f64 - j as f64).abs()) as f32))
                        .collect();
                    scores = (scores + Tensor::from_vec(bias, (n, n), &self.device).map_err(ce)?)
                        .map_err(ce)?;
                }
                if let (true, Some(mask)) = (windowed, &window_mask) {
                    scores = (scores + mask).map_err(ce)?;
                }
                let probs = candle_nn::ops::softmax_last_dim(&scores).map_err(ce)?;
                outs.push(probs.matmul(&vh).map_err(ce)?);
            }
            let attn = Tensor::cat(&outs, 1).map_err(ce)?;
            let o = b.out.forward(&attn)?;
            if modern {
                x = (x + o).map_err(ce)?;
                let m = b.out_norm.forward(&x, eps)?;
                let BlockFfn::ModernGlu { up: u, down: d } = &b.ffn else {
                    return Err(RuntimeError::Format(
                        "encoder: expected ModernGlu FFN".into(),
                    ));
                };
                let up = u.forward(&m)?;
                let ff = self.spec.ff;
                // Hugging Face `ModernBertMLP`: `input, gate = Wi(x).chunk(2)`; `act(input) * gate`.
                let (inp, gate) = (
                    up.narrow(1, 0, ff).map_err(ce)?,
                    up.narrow(1, ff, ff).map_err(ce)?,
                );
                let act = match self.spec.glu_act.as_str() {
                    "silu" => candle_nn::ops::silu(&inp).map_err(ce)?,
                    _ => inp.gelu_erf().map_err(ce)?,
                };
                let ffn = d.forward(&(act * gate).map_err(ce)?)?;
                x = (x + ffn).map_err(ce)?;
                continue;
            }
            let attn_norm = b
                .attn_norm
                .as_ref()
                .ok_or_else(|| RuntimeError::Format("encoder: missing norm".into()))?;
            x = attn_norm.forward(&(x + o).map_err(ce)?, eps)?;
            let ffn = match &b.ffn {
                BlockFfn::Dense { up: u, gate, down } => {
                    let up = u.forward(&x)?;
                    let act = match (gate, self.spec.is_jina()) {
                        // Jina GeGLU: gelu(gate) * up (Hugging Face `gated_layers` first half is the activated one).
                        (Some(g), true) => {
                            (g.forward(&x)?.gelu_erf().map_err(ce)? * up).map_err(ce)?
                        }
                        // nomic-bert SwiGLU: silu(gate) * up (Hugging Face `fc12` is the gate, `fc11` the value).
                        (Some(g), false) => {
                            (candle_nn::ops::silu(&g.forward(&x)?).map_err(ce)? * up).map_err(ce)?
                        }
                        // BERT: exact (erf) GELU, as Hugging Face `hidden_act = "gelu"`.
                        (None, _) => up.gelu_erf().map_err(ce)?,
                    };
                    down.forward(&act)?
                }
                BlockFfn::Moe(moe) => {
                    let router_logits = moe.router.forward(&x)?;
                    let probs = candle_nn::ops::softmax_last_dim(&router_logits).map_err(ce)?;
                    let prob_rows: Vec<Vec<f32>> = probs.to_vec2().map_err(ce)?;
                    let mut tok_outs = Vec::with_capacity(n);
                    for (t, row) in prob_rows.iter().enumerate() {
                        let mut indexed: Vec<(usize, f32)> =
                            row.iter().copied().enumerate().collect();
                        indexed.sort_by(|a, b| b.1.total_cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
                        let x_t = x.narrow(0, t, 1).map_err(ce)?;
                        let mut acc = Tensor::zeros((1, h), x.dtype(), &self.device).map_err(ce)?;
                        for &(e, w) in indexed.iter().take(moe.top_k) {
                            let u_w = moe.up_exps.get(e).map_err(ce)?;
                            let d_w = moe.down_exps.get(e).map_err(ce)?;
                            let u = x_t.matmul(&u_w.t().map_err(ce)?).map_err(ce)?;
                            let act = match &moe.gate_exps {
                                Some(gates) => {
                                    let g_w = gates.get(e).map_err(ce)?;
                                    let g = x_t.matmul(&g_w.t().map_err(ce)?).map_err(ce)?;
                                    (candle_nn::ops::silu(&g).map_err(ce)? * u).map_err(ce)?
                                }
                                None => u.gelu_erf().map_err(ce)?,
                            };
                            let o_e = act.matmul(&d_w.t().map_err(ce)?).map_err(ce)?;
                            acc = (acc + (o_e * (w as f64)).map_err(ce)?).map_err(ce)?;
                        }
                        tok_outs.push(acc);
                    }
                    Tensor::cat(&tok_outs, 0).map_err(ce)?
                }
                BlockFfn::ModernGlu { .. } => {
                    return Err(RuntimeError::Format(
                        "encoder: unexpected ModernGlu FFN in post-LN block".into(),
                    ));
                }
            };
            x = b.out_norm.forward(&(x + ffn).map_err(ce)?, eps)?;
        }
        if let Some(fnorm) = &self.final_norm {
            x = fnorm.forward(&x, eps)?;
        }
        let rows: Vec<Vec<f32>> = x.to_vec2().map_err(ce)?;
        // SECURITY: non-finite hidden states are refused rather than pooled into a meaningless vector (CWE-754).
        if rows.iter().flatten().any(|v| !v.is_finite()) {
            return Err(RuntimeError::Format("encoder output is not finite".into()));
        }
        Ok(rows)
    }

    /// Applies the cross-encoder head to the hidden states of one query/document pair and returns the raw logits
    /// (one per label; rerankers have one). Pools the first token or the mean, then `cls` -> activation ->
    /// `cls.norm` -> `cls.output`, as llama.cpp `LLAMA_POOLING_TYPE_RANK`.
    ///
    /// # Errors
    /// The model has no head, the hidden states are empty or of the wrong width, or a logit is not finite (CWE-754).
    pub fn score(&self, hidden: &[Vec<f32>]) -> Result<Vec<f32>> {
        let head = self
            .head
            .as_ref()
            .ok_or_else(|| RuntimeError::InvalidInput("this model is not a reranker".into()))?;
        let h = self.spec.hidden;
        if hidden.is_empty() || hidden.iter().any(|r| r.len() != h) {
            return Err(RuntimeError::InvalidInput(
                "encoder: hidden states out of range".into(),
            ));
        }
        let pooled: Vec<f32> = if head.spec.pool == "mean" {
            let mut acc = vec![0.0f64; h];
            for r in hidden {
                acc.iter_mut().zip(r).for_each(|(a, b)| *a += f64::from(*b));
            }
            acc.iter()
                .map(|a| (*a / hidden.len() as f64) as f32)
                .collect()
        } else {
            hidden[0].clone()
        };
        let x = Tensor::from_vec(pooled, (1, h), &self.device).map_err(ce)?;
        let mut y = head.dense.forward(&x)?;
        y = match head.spec.act.as_str() {
            "tanh" => y.tanh().map_err(ce)?,
            "gelu" => y.gelu_erf().map_err(ce)?,
            "silu" => candle_nn::ops::silu(&y).map_err(ce)?,
            _ => y,
        };
        if let Some(nm) = &head.norm {
            y = nm.forward(&y, self.spec.eps)?;
        }
        if let Some(out) = &head.output {
            y = out.forward(&y)?;
        }
        let logits: Vec<f32> = y.flatten_all().map_err(ce)?.to_vec1().map_err(ce)?;
        // SECURITY: a non-finite score is refused rather than ranked (CWE-754).
        if logits.is_empty() || logits.iter().any(|v| !v.is_finite()) {
            return Err(RuntimeError::Format("reranker score is not finite".into()));
        }
        Ok(logits)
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
    Tensor::cat(&[r1, r2], 1)
        .map_err(ce)?
        .contiguous()
        .map_err(ce)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// ALiBi slopes follow the Hugging Face Jina rule: powers of two are geometric; 12 heads add four halved
    /// interleaved slopes.
    #[test]
    fn jina_alibi_slopes_match_reference_rule() {
        let s8 = jina_alibi_slopes(8);
        assert_eq!(s8.len(), 8);
        assert!((s8[0] - 0.5).abs() < 1e-12 && (s8[7] - 0.5f64.powi(8)).abs() < 1e-12);
        let s12 = jina_alibi_slopes(12);
        assert_eq!(&s12[..8], &s8[..]);
        let want = [
            2f64.powf(-0.5),
            2f64.powf(-1.5),
            2f64.powf(-2.5),
            2f64.powf(-3.5),
        ]
        .map(|x| x / 2.0);
        for (a, b) in s12[8..].iter().zip(want) {
            assert!((a - b).abs() < 1e-12, "{a} vs {b}");
        }
    }

    /// The NeoX rotation keeps each pair's length and is the identity at position 0.
    #[test]
    fn neox_rotation_preserves_norm() {
        let d = Device::Cpu;
        let x =
            Tensor::from_vec(vec![1.0f32, 2.0, 3.0, 4.0, 0.5, -1.0, 2.0, 0.0], (2, 4), &d).unwrap();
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
            (
                Tensor::from_vec(c, (2, 2), &d).unwrap(),
                Tensor::from_vec(s, (2, 2), &d).unwrap(),
            )
        };
        let y: Vec<Vec<f32>> = apply_neox(&x, &cos, &sin).unwrap().to_vec2().unwrap();
        assert_eq!(y[0], vec![1.0, 2.0, 3.0, 4.0]);
        let len = |r: &[f32], a: usize, b: usize| (r[a] * r[a] + r[b] * r[b]).sqrt();
        let x1 = [0.5f32, -1.0, 2.0, 0.0];
        assert!((len(&y[1], 0, 2) - len(&x1, 0, 2)).abs() < 1e-5);
        assert!((len(&y[1], 1, 3) - len(&x1, 1, 3)).abs() < 1e-5);
    }

    #[test]
    fn nomic_moe_forward_is_finite_and_routes_top_k() {
        let d = Device::Cpu;
        let (h, heads, ff, ne, ef, top_k) = (4usize, 2usize, 8usize, 4usize, 6usize, 2usize);
        let spec = EncoderSpec {
            family: "nomic-bert-moe".into(),
            layers: 2,
            hidden: h,
            heads,
            ff,
            eps: 1e-6,
            positions: 0,
            rope_theta: Some(1000.0),
            token_types: 0,
            rank_head: None,
            rope_theta_local: None,
            sliding_window: 0,
            swa_pattern: 0,
            glu_act: String::new(),
            expert_count: ne,
            expert_used_count: top_k,
            moe_every_n_layers: 2,
            expert_ff: ef,
        };
        assert!(spec.validate(16).is_ok());
        let w = |rows: usize, cols: usize, val: f32| {
            Tensor::from_vec(vec![val; rows * cols], (rows, cols), &d).unwrap()
        };
        let norm1 = |width: usize| Norm {
            w: Tensor::from_vec(vec![1.0f32; width], width, &d).unwrap(),
            b: Some(Tensor::from_vec(vec![0.0f32; width], width, &d).unwrap()),
        };
        let enc = BertEncoder {
            spec,
            types: None,
            positions: None,
            embd_norm: norm1(h),
            final_norm: None,
            blocks: vec![
                Block {
                    qkv: vec![Linear {
                        w: w(3 * h, h, 0.1),
                        b: None,
                    }],
                    out: Linear {
                        w: w(h, h, 0.1),
                        b: None,
                    },
                    attn_norm: Some(norm1(h)),
                    ffn: BlockFfn::Dense {
                        up: Linear {
                            w: w(ff, h, 0.1),
                            b: None,
                        },
                        gate: Some(Linear {
                            w: w(ff, h, 0.1),
                            b: None,
                        }),
                        down: Linear {
                            w: w(h, ff, 0.1),
                            b: None,
                        },
                    },
                    out_norm: norm1(h),
                },
                Block {
                    qkv: vec![Linear {
                        w: w(3 * h, h, 0.1),
                        b: None,
                    }],
                    out: Linear {
                        w: w(h, h, 0.1),
                        b: None,
                    },
                    attn_norm: Some(norm1(h)),
                    ffn: BlockFfn::Moe(MoeMlp {
                        router: Linear {
                            w: w(ne, h, 0.25),
                            b: None,
                        },
                        gate_exps: Some(
                            Tensor::from_vec(vec![0.1f32; ne * ef * h], (ne, ef, h), &d).unwrap(),
                        ),
                        up_exps: Tensor::from_vec(vec![0.1f32; ne * ef * h], (ne, ef, h), &d)
                            .unwrap(),
                        down_exps: Tensor::from_vec(vec![0.1f32; ne * h * ef], (ne, h, ef), &d)
                            .unwrap(),
                        top_k,
                    }),
                    out_norm: norm1(h),
                },
            ],
            alibi: None,
            head: None,
            device: d,
        };
        let out = enc
            .forward(&[vec![1.0, -0.5, 0.25, 0.75], vec![-0.25, 0.5, 1.0, -0.5]])
            .unwrap();
        assert_eq!(out.len(), 2);
        assert_eq!(out[0].len(), h);
        assert!(out.iter().flatten().all(|v| v.is_finite()));
    }
}
