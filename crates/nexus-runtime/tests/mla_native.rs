//! tests/mla_native.rs -- NRT-3: DeepSeek multi-head latent attention (MLA) and DeepSeek MoE routing, native.
//!
//! Purpose: prove that (1) the engine's absorbed MLA kernel (cache only the latent and the shared rotary key) gives
//! the same attention output as expanding every cached latent into full per-head keys and values, (2) the DeepSeek
//! routing rules (softmax without renormalisation; sigmoid with a selection-only bias, group-limited choice,
//! renormalisation and scale) pick and weight the experts as specified, (3) a malformed routing or geometry fails
//! closed, and (4) on a real DeepSeek-V2-Lite file the native engine's logits match an independent reference
//! implementation of the Hugging Face model (candle-transformers `deepseek2`, non-absorbed MLA) run on the same
//! dequantised weights. (4) runs when `NEXUS_REAL_DEEPSEEK_MODEL` points at a small `.nexus` cut from a DeepSeek-V2
//! GGUF (the archived runs use the first two blocks of DeepSeek-Coder-V2-Lite: one dense and one MoE block).
//! Inputs: random tensors from a fixed seed; optionally the model file named above.
//! Security: read-only use of the model file; no network; no secrets. Checks the fail-closed paths (CWE-754, CWE-20).
//! Dependencies: candle-core / candle-nn / candle-transformers 0.11.1 (already in the workspace) for the reference.

use nexus_ollama::MoeRouting;
use nexus_runtime::engine::{mla_attend_head, route_experts_with, MlaHeadGeometry};
use nexus_runtime::{NexusEngine, KV_PAGE_TOKENS};

/// Small deterministic generator (xorshift) so the synthetic checks need no extra dependency.
struct Rng(u64);
impl Rng {
    fn next(&mut self) -> f32 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        ((self.0 >> 40) as f32 / (1u64 << 24) as f32) * 2.0 - 1.0
    }
    fn vec(&mut self, n: usize) -> Vec<f32> {
        (0..n).map(|_| self.next()).collect()
    }
}

/// Reference: expand every cached latent into this head's key and value, then ordinary softmax attention.
fn expanded_head(
    q_nope: &[f32],
    q_pe: &[f32],
    w_h: &[f32],
    cache: &[Vec<f32>],
    g: &MlaHeadGeometry,
    scale: f32,
) -> Vec<f32> {
    let row = |i: usize| &w_h[i * g.r..(i + 1) * g.r];
    let dot = |a: &[f32], b: &[f32]| {
        a.iter()
            .zip(b)
            .map(|(x, y)| (*x as f64) * (*y as f64))
            .sum::<f64>()
    };
    let mut scores = Vec::new();
    let mut values = Vec::new();
    for e in cache {
        let (c, k_pe) = e.split_at(g.r);
        let k_nope: Vec<f64> = (0..g.dn).map(|i| dot(row(i), c)).collect();
        let v: Vec<f64> = (0..g.dv).map(|j| dot(row(g.dn + j), c)).collect();
        let s = (q_nope
            .iter()
            .zip(&k_nope)
            .map(|(a, b)| *a as f64 * b)
            .sum::<f64>()
            + dot(q_pe, k_pe))
            * scale as f64;
        scores.push(s);
        values.push(v);
    }
    let max = scores.iter().cloned().fold(f64::NEG_INFINITY, f64::max);
    let ex: Vec<f64> = scores.iter().map(|s| (s - max).exp()).collect();
    let sum: f64 = ex.iter().sum();
    (0..g.dv)
        .map(|j| {
            ex.iter()
                .zip(&values)
                .map(|(p, v)| p / sum * v[j])
                .sum::<f64>() as f32
        })
        .collect()
}

#[test]
fn absorbed_mla_equals_expanded_attention() {
    let g = MlaHeadGeometry {
        dn: 12,
        dr: 4,
        dv: 10,
        r: 16,
    };
    let stride = g.r + g.dr;
    let mut rng = Rng(0x5eed_1234_abcd_ef01);
    // 2.5 pages of cached tokens so the page arithmetic is exercised.
    let seq = KV_PAGE_TOKENS * 2 + KV_PAGE_TOKENS / 2;
    let cache: Vec<Vec<f32>> = (0..seq).map(|_| rng.vec(stride)).collect();
    let mut pages: Vec<Vec<f32>> =
        vec![vec![0.0; KV_PAGE_TOKENS * stride]; seq.div_ceil(KV_PAGE_TOKENS)];
    for (t, e) in cache.iter().enumerate() {
        let off = (t % KV_PAGE_TOKENS) * stride;
        pages[t / KV_PAGE_TOKENS][off..off + stride].copy_from_slice(e);
    }
    let page_refs: Vec<&[f32]> = pages.iter().map(|p| p.as_slice()).collect();
    for _ in 0..4 {
        let q_nope = rng.vec(g.dn);
        let q_pe = rng.vec(g.dr);
        let w_h = rng.vec((g.dn + g.dv) * g.r);
        let mut out = vec![0.0; g.dv];
        mla_attend_head(&q_nope, &q_pe, &w_h, &page_refs, seq, &g, 0.3, &mut out).unwrap();
        let want = expanded_head(&q_nope, &q_pe, &w_h, &cache, &g, 0.3);
        for (a, b) in out.iter().zip(&want) {
            assert!((a - b).abs() < 1e-4, "absorbed {a} vs expanded {b}");
        }
    }
    // Fail closed on a geometry that does not match the inputs.
    let mut out = vec![0.0; g.dv];
    let bad = MlaHeadGeometry { dn: 11, ..g };
    assert!(mla_attend_head(
        &rng.vec(12),
        &rng.vec(4),
        &rng.vec(26 * 16),
        &page_refs,
        seq,
        &bad,
        0.3,
        &mut out
    )
    .is_err());
    assert!(mla_attend_head(
        &rng.vec(12),
        &rng.vec(4),
        &rng.vec(22 * 16),
        &page_refs,
        seq + 1_000,
        &g,
        0.3,
        &mut out
    )
    .is_err());
}

#[test]
fn deepseek_routing_rules() {
    // DeepSeek-V2: softmax over all experts, top-k, weights NOT renormalised, scale 1.
    let v2 = MoeRouting {
        gating: "softmax".into(),
        norm_topk: false,
        scale: 1.0,
        groups: None,
    };
    let logits = [1.0f32, 3.0, 2.0, 0.0];
    let got = route_experts_with(&v2, &logits, None, 2).unwrap();
    let z: f32 = logits.iter().map(|x| x.exp()).sum();
    assert_eq!(got.iter().map(|(i, _)| *i).collect::<Vec<_>>(), vec![1, 2]);
    assert!((got[0].1 - 3f32.exp() / z).abs() < 1e-6 && (got[1].1 - 2f32.exp() / z).abs() < 1e-6);

    // DeepSeek-V3: sigmoid scores; the bias changes which experts win but not their weights; 4 groups of 2, best 2
    // groups by the sum of their top two; renormalised and scaled by 2.5.
    let v3 = MoeRouting {
        gating: "sigmoid".into(),
        norm_topk: true,
        scale: 2.5,
        groups: Some((4, 2)),
    };
    let logits = [0.0f32, 0.1, 2.0, -3.0, 0.5, 0.4, 1.5, 1.4];
    let bias = [0.0f32, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 5.0];
    let got = route_experts_with(&v3, &logits, Some(&bias), 2).unwrap();
    // Group scores with bias: g0 0.5+0.525, g1 0.881+0.047, g2 0.622+0.599, g3 0.818+5.80 -> keep g3 and g2.
    let ids: Vec<usize> = got.iter().map(|(i, _)| *i).collect();
    assert_eq!(
        ids,
        vec![7, 6],
        "expert 2 has the best raw score but its group is not kept"
    );
    let sig = |x: f32| 1.0 / (1.0 + (-x).exp());
    let (a, b) = (sig(1.4), sig(1.5));
    assert!(
        (got[0].1 - 2.5 * a / (a + b)).abs() < 1e-5 && (got[1].1 - 2.5 * b / (a + b)).abs() < 1e-5
    );

    // Fail closed: bias of the wrong length, groups that do not divide the experts, unknown gating.
    assert!(route_experts_with(&v3, &logits, Some(&bias[..7]), 2).is_err());
    let bad_groups = MoeRouting {
        groups: Some((3, 1)),
        ..v3.clone()
    };
    assert!(route_experts_with(&bad_groups, &logits, None, 2).is_err());
    let bad_gate = MoeRouting {
        gating: "relu".into(),
        ..v2
    };
    assert!(route_experts_with(&bad_gate, &logits, None, 2).is_err());
}

/// Maps a canonical `.nexus` tensor name to the Hugging Face DeepSeek-V2 name the reference model reads.
fn hf_name(n: &str) -> Option<String> {
    let top = match n {
        "token_embd.weight" => Some("model.embed_tokens.weight"),
        "output_norm.weight" => Some("model.norm.weight"),
        "output.weight" => Some("lm_head.weight"),
        _ => None,
    };
    if let Some(t) = top {
        return Some(t.to_string());
    }
    let rest = n.strip_prefix("layers.")?;
    let (idx, tail) = rest.split_once('.')?;
    let tail = match tail {
        "attn_norm.weight" => "input_layernorm.weight".to_string(),
        "ffn_norm.weight" => "post_attention_layernorm.weight".to_string(),
        "attn.kv_a_norm.weight" => "self_attn.kv_a_layernorm.weight".to_string(),
        "attn.q_a_norm.weight" => "self_attn.q_a_layernorm.weight".to_string(),
        "moe.router.weight" => "mlp.gate.weight".to_string(),
        t if t.starts_with("attn.") => format!("self_attn.{}", &t[5..]),
        t if t.starts_with("moe.experts.") => format!("mlp.experts.{}", &t[12..]),
        t if t.starts_with("moe.shared.") => format!("mlp.shared_experts.{}", &t[11..]),
        t if t.starts_with("mlp.") => t.to_string(),
        _ => return None,
    };
    Some(format!("model.layers.{idx}.{tail}"))
}

#[test]
fn real_deepseek_engine_matches_reference_model() {
    let Ok(path) = std::env::var("NEXUS_REAL_DEEPSEEK_MODEL") else {
        eprintln!("NEXUS_REAL_DEEPSEEK_MODEL not set; real-model check skipped");
        return;
    };
    use candle_core::{DType, Device, Tensor};
    let engine = NexusEngine::load(&path, None).expect("load model");
    let m = engine.manifest();
    let arch = &m.architecture;
    let mla = arch.variant.mla.clone().expect("a DeepSeek MLA model");
    assert_eq!(arch.family, "deepseek2");

    // Same dequantised weights for the reference, renamed to the HF layout.
    let dev = Device::Cpu;
    let mut tensors = std::collections::HashMap::new();
    for t in &m.tensors {
        let hf = hf_name(&t.name).unwrap_or_else(|| panic!("no HF name for {}", t.name));
        let data = engine.file().read_tensor_f32(&t.name).expect("read tensor");
        tensors.insert(
            hf,
            Tensor::from_vec(data, t.shape.as_slice(), &dev).unwrap(),
        );
    }
    if !tensors.contains_key("lm_head.weight") {
        let e = tensors["model.embed_tokens.weight"].clone();
        tensors.insert("lm_head.weight".into(), e);
    }
    let moe_layer = m.layers.iter().find(|l| l.num_experts.is_some());
    let first_dense = m
        .layers
        .iter()
        .take_while(|l| l.num_experts.is_none())
        .count();
    let moe_inter = moe_layer.map(|l| {
        let name = &l.tensors["expert.0.gate_proj"];
        m.tensors.iter().find(|t| &t.name == name).unwrap().shape[0]
    });
    let shared = moe_layer
        .and_then(|l| l.tensors.get("shared.gate_proj"))
        .map(|name| {
            m.tensors.iter().find(|t| &t.name == name).unwrap().shape[0] / moe_inter.unwrap()
        });
    let routing = arch.variant.moe_routing.clone().expect("routing");
    let factor = arch.variant.rope_yarn_factor.expect("yarn") as f64;
    // mscale_all_dim from the attention scale: scale = get_mscale(f, m)^2 / sqrt(head_dim).
    let ms = ((arch.variant.attn_scale.unwrap() as f64) * (arch.head_dim as f64).sqrt()).sqrt();
    let mscale_all_dim = (ms - 1.0) / (0.1 * factor.ln());
    let cfg = serde_json::json!({
        "vocab_size": arch.vocab_size, "hidden_size": arch.hidden_size,
        "intermediate_size": arch.intermediate_size, "moe_intermediate_size": moe_inter.unwrap_or(1),
        "num_hidden_layers": m.layers.len(), "num_attention_heads": arch.num_attention_heads,
        "n_shared_experts": shared, "n_routed_experts": arch.num_experts,
        "routed_scaling_factor": routing.scale, "num_experts_per_tok": arch.num_experts_per_tok,
        "moe_layer_freq": 1, "first_k_dense_replace": first_dense, "norm_topk_prob": routing.norm_topk,
        "max_position_embeddings": arch.max_seq_len, "rms_norm_eps": arch.rms_norm_eps,
        "tie_word_embeddings": false, "rope_theta": arch.rope_theta,
        "rope_scaling": {"type": "yarn", "factor": factor, "original_max_position_embeddings":
            arch.variant.rope_original_ctx.unwrap_or(4096), "beta_fast": 32.0, "beta_slow": 1.0,
            "mscale": mscale_all_dim, "mscale_all_dim": mscale_all_dim},
        "attention_bias": false, "q_lora_rank": mla.q_lora_rank, "qk_rope_head_dim": mla.qk_rope_dim,
        "kv_lora_rank": mla.kv_lora_rank, "v_head_dim": mla.v_head_dim, "qk_nope_head_dim": mla.qk_nope_dim,
        "n_group": 1, "topk_group": 1,
    });
    let cfg: candle_transformers::models::deepseek2::DeepSeekV2Config =
        serde_json::from_value(cfg).unwrap();
    let vb = candle_nn::VarBuilder::from_tensors(tensors, DType::F32, &dev);
    let mut reference =
        candle_transformers::models::deepseek2::DeepSeekV2::new(&cfg, vb).expect("reference model");

    let ids = engine
        .prompt_token_ids("def fibonacci(n):\n    \"\"\"Return the n-th Fibonacci number.\"\"\"\n")
        .unwrap();
    assert!(ids.len() >= 8, "prompt too short: {ids:?}");
    let mut state = engine.new_state().unwrap();
    let mut worst = 0f32;
    let mut agree = 0usize;
    for (pos, &tok) in ids.iter().enumerate() {
        let ours = engine.forward_token(tok, pos, &mut state).unwrap();
        // The reference runs the whole prefix each time (no cache), an independent path for every position.
        let input = Tensor::new(&ids[..=pos], &dev)
            .unwrap()
            .unsqueeze(0)
            .unwrap();
        reference.clear_kv_cache();
        let theirs: Vec<f32> = reference
            .forward(&input, 0)
            .unwrap()
            .flatten_all()
            .unwrap()
            .to_vec1()
            .unwrap();
        let range = theirs.iter().cloned().fold(f32::NEG_INFINITY, f32::max)
            - theirs.iter().cloned().fold(f32::INFINITY, f32::min);
        let diff = ours
            .iter()
            .zip(&theirs)
            .map(|(a, b)| (a - b).abs())
            .fold(0f32, f32::max);
        worst = worst.max(diff / range);
        let am = |v: &[f32]| {
            v.iter()
                .enumerate()
                .max_by(|a, b| a.1.total_cmp(b.1))
                .unwrap()
                .0
        };
        agree += usize::from(am(&ours) == am(&theirs));
        eprintln!("pos {pos}: max |diff| {diff:.5} over a logit range of {range:.2}");
    }
    eprintln!(
        "REAL DeepSeek: worst relative diff {worst:.6}, argmax agreement {agree}/{}",
        ids.len()
    );
    assert!(
        worst < 2e-3,
        "native MLA differs from the reference by {worst} of the logit range"
    );
    assert_eq!(agree, ids.len());
}

/// The DeepSeek-V2 pre-tokenizer (`deepseek-llm`) gives the same ids as the model's own Hugging Face tokenizer on a
/// fixed text set (code, digits, punctuation, whitespace runs, Windows newlines, accents, Greek, Cyrillic, CJK, Hangul,
/// emoji). The expected ids were made with `tokenizers` 0.21.1 from DeepSeek-Coder-V2-Lite-Instruct's
/// `tokenizer.json` (sha256 091b9dad...0a668714), recorded in `tests/fixtures/deepseek_v2_tokenizer.json`.
#[test]
fn real_deepseek_tokenizer_matches_hugging_face() {
    let Ok(path) = std::env::var("NEXUS_REAL_DEEPSEEK_MODEL") else {
        eprintln!("NEXUS_REAL_DEEPSEEK_MODEL not set; tokenizer check skipped");
        return;
    };
    let engine = NexusEngine::load(&path, None).expect("load model");
    let fixture: serde_json::Value =
        serde_json::from_str(include_str!("fixtures/deepseek_v2_tokenizer.json")).expect("fixture");
    let mut checked = 0;
    for case in fixture["cases"].as_array().unwrap() {
        let text = case["text"].as_str().unwrap();
        let want: Vec<u32> = case["ids"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_u64().unwrap() as u32)
            .collect();
        let got = engine.tokenizer().encode(text, false);
        assert_eq!(got, want, "token ids differ for {text:?}");
        assert_eq!(
            engine.tokenizer().decode(&got, false),
            text,
            "decode does not round-trip {text:?}"
        );
        checked += 1;
    }
    eprintln!("REAL DeepSeek tokenizer: {checked} texts match the Hugging Face ids");
}
