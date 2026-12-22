// =============================================================================
// @security NIST SP 800-53 SA-11, OWASP ASVS L2 V14.2, CWE-377, CWE-400.
// File: crates/nexus-runtime/tests/toy_models/mod.rs
// Purpose: Tiny language models and LoRA adapters for tests, written in the real file formats: Hugging Face
//          safetensors folders, GGUF files, PEFT adapters and llama.cpp GGUF adapters. Shared by `adapter_bind.rs`
//          (does an adapter do the same as a merged model?) and `share_use_http.rs` (using community items over HTTP).
// Inputs:  numbers from a fixed seed; nothing is downloaded and nothing here is a secret.
// Outputs: files in a scratch folder below the cargo target folder, removed on drop (CWE-377).
// Dependencies: `nexus-ollama` (safetensors writer), `serde_json`. The row orders used here are written out from
//          llama.cpp's own definition, not taken from the crates under test, so that a shared mistake would show.
// =============================================================================
// Every test file uses another part of this module.
#![allow(dead_code)]

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};

use nexus_ollama::synth::write_safetensors_file;
use serde_json::{json, Value};

static COUNTER: AtomicUsize = AtomicUsize::new(0);

/// Per-test scratch folder under the cargo target tmp dir, removed on drop.
pub struct Scratch(pub PathBuf);
impl Scratch {
    pub fn new(label: &str) -> Self {
        let p = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!(
            "toy_{label}_{}_{}",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&p);
        fs::create_dir_all(&p).unwrap();
        Self(p)
    }
    pub fn at(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }
}
impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// Reproducible test numbers (SplitMix64); nothing here is a secret.
pub struct Rng(pub u64);
impl Rng {
    pub fn next(&mut self) -> f32 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        ((z ^ (z >> 31)) >> 40) as f32 / (1u32 << 23) as f32 - 1.0
    }
    pub fn vec(&mut self, n: usize, scale: f32) -> Vec<f32> {
        (0..n).map(|_| self.next() * scale).collect()
    }
}

pub fn le(v: &[f32]) -> Vec<u8> {
    v.iter().flat_map(|x| x.to_le_bytes()).collect()
}

// -----------------------------------------------------------------------------
// A tiny model, held in Hugging Face order and written in either format
// -----------------------------------------------------------------------------

pub const HIDDEN: usize = 32;
pub const HEADS: usize = 4;
pub const KV_HEADS: usize = 2;
pub const HEAD_DIM: usize = HIDDEN / HEADS;
pub const KV_ROWS: usize = KV_HEADS * HEAD_DIM;
pub const INTER: usize = 48;
pub const VOCAB: usize = 64;
pub const LAYERS: usize = 2;

/// Row-major matrix.
#[derive(Clone)]
pub struct Mat {
    pub rows: usize,
    pub cols: usize,
    pub v: Vec<f32>,
}

impl Mat {
    pub fn random(rows: usize, cols: usize, scale: f32, rng: &mut Rng) -> Self {
        Self {
            rows,
            cols,
            v: rng.vec(rows * cols, scale),
        }
    }
    pub fn stack(parts: &[&Mat]) -> Self {
        Self {
            rows: parts.iter().map(|m| m.rows).sum(),
            cols: parts[0].cols,
            v: parts.iter().flat_map(|m| m.v.iter().copied()).collect(),
        }
    }
    /// llama.cpp's `LlamaModel.permute`: `reshape(heads, 2, d / 2, cols).swapaxes(1, 2)`, so the new row
    /// `(head, j, k)` is the old row `(head, k, j)`.
    pub fn permuted(&self, heads: usize) -> Self {
        let (d, c) = (self.rows / heads, self.cols);
        let mut v = Vec::with_capacity(self.v.len());
        for h in 0..heads {
            for j in 0..d / 2 {
                for k in 0..2 {
                    let old = h * d + k * (d / 2) + j;
                    v.extend_from_slice(&self.v[old * c..(old + 1) * c]);
                }
            }
        }
        Self { v, ..*self }
    }
}

#[derive(Clone)]
pub struct Toy {
    /// `llama` (rows reordered by llama.cpp), `qwen2` (rows kept) or `phi3` (fused matrices).
    pub family: &'static str,
    /// `<block>.<short name>` such as `1.q_proj`, plus `embed`, `head`, `norm`, `<block>.norm1` and `.norm2`.
    pub w: BTreeMap<String, Mat>,
}

/// The seven projections of a block with their sizes.
pub const PROJECTIONS: [(&str, usize, usize); 7] = [
    ("q_proj", HIDDEN, HIDDEN),
    ("k_proj", KV_ROWS, HIDDEN),
    ("v_proj", KV_ROWS, HIDDEN),
    ("o_proj", HIDDEN, HIDDEN),
    ("gate_proj", INTER, HIDDEN),
    ("up_proj", INTER, HIDDEN),
    ("down_proj", HIDDEN, INTER),
];

impl Toy {
    pub fn new(family: &'static str, seed: u64) -> Self {
        let mut rng = Rng(seed);
        let mut w = BTreeMap::new();
        w.insert("embed".into(), Mat::random(VOCAB, HIDDEN, 0.3, &mut rng));
        w.insert("head".into(), Mat::random(VOCAB, HIDDEN, 0.3, &mut rng));
        let ones = Mat {
            rows: HIDDEN,
            cols: 1,
            v: vec![1.0; HIDDEN],
        };
        w.insert("norm".into(), ones.clone());
        for l in 0..LAYERS {
            w.insert(format!("{l}.norm1"), ones.clone());
            w.insert(format!("{l}.norm2"), ones.clone());
            for (p, rows, cols) in PROJECTIONS {
                w.insert(format!("{l}.{p}"), Mat::random(rows, cols, 0.35, &mut rng));
            }
        }
        Self { family, w }
    }

    /// The same model with the adapter added to its weights.
    pub fn merged(&self, lora: &Lora) -> Self {
        let mut out = self.clone();
        let scale = lora.scale();
        for (name, (a, b)) in &lora.layers {
            let w = out.w.get_mut(name).unwrap();
            assert_eq!((w.rows, w.cols), (b.rows, a.cols));
            for i in 0..w.rows {
                for j in 0..w.cols {
                    let d: f32 = (0..lora.rank)
                        .map(|k| b.v[i * lora.rank + k] * a.v[k * a.cols + j])
                        .sum();
                    w.v[i * w.cols + j] += scale * d;
                }
            }
        }
        out
    }

    /// Heads of a projection whose rows llama.cpp reorders for this family.
    pub fn reordered_heads(&self, p: &str) -> Option<usize> {
        match (self.family, p) {
            ("llama", "q_proj") => Some(HEADS),
            ("llama", "k_proj") => Some(KV_HEADS),
            _ => None,
        }
    }

    pub fn write_hf(&self, dir: &Path) -> PathBuf {
        fs::create_dir_all(dir).unwrap();
        let mut t: Vec<(String, Vec<usize>, Vec<u8>)> = Vec::new();
        let mut mat = |name: String, m: &Mat| t.push((name, vec![m.rows, m.cols], le(&m.v)));
        mat("model.embed_tokens.weight".into(), &self.w["embed"]);
        mat("lm_head.weight".into(), &self.w["head"]);
        for l in 0..LAYERS {
            for (p, _, _) in PROJECTIONS {
                let group = if p.ends_with("e_proj") || p == "up_proj" || p == "down_proj" {
                    "mlp"
                } else {
                    "self_attn"
                };
                mat(
                    format!("model.layers.{l}.{group}.{p}.weight"),
                    &self.w[&format!("{l}.{p}")],
                );
            }
        }
        let mut norm = |name: String, m: &Mat| t.push((name, vec![m.rows], le(&m.v)));
        norm("model.norm.weight".into(), &self.w["norm"]);
        for l in 0..LAYERS {
            norm(
                format!("model.layers.{l}.input_layernorm.weight"),
                &self.w[&format!("{l}.norm1")],
            );
            norm(
                format!("model.layers.{l}.post_attention_layernorm.weight"),
                &self.w[&format!("{l}.norm2")],
            );
        }
        let refs: Vec<(&str, &str, Vec<usize>, Vec<u8>)> = t
            .iter()
            .map(|(n, s, b)| (n.as_str(), "F32", s.clone(), b.clone()))
            .collect();
        write_safetensors_file(&dir.join("model.safetensors"), &BTreeMap::new(), &refs).unwrap();
        let config = json!({
            "model_type": self.family, "vocab_size": VOCAB, "hidden_size": HIDDEN,
            "num_hidden_layers": LAYERS, "num_attention_heads": HEADS, "num_key_value_heads": KV_HEADS,
            "intermediate_size": INTER, "max_position_embeddings": 512, "rms_norm_eps": 1e-5,
            "rope_theta": 10000.0, "bos_token_id": 1, "eos_token_id": 2, "tie_word_embeddings": false
        });
        fs::write(dir.join("config.json"), config.to_string()).unwrap();
        let vocab: serde_json::Map<String, Value> =
            (0..VOCAB).map(|i| (format!("t{i}"), json!(i))).collect();
        let tokenizer =
            json!({"version": "1.0", "model": {"type": "BPE", "vocab": vocab, "merges": []}});
        fs::write(dir.join("tokenizer.json"), tokenizer.to_string()).unwrap();
        dir.to_path_buf()
    }

    pub fn write_gguf(&self, path: &Path) -> PathBuf {
        let mut g = Gguf::default();
        let a = self.family;
        g.text("general.architecture", a);
        g.text("general.name", "toy");
        for (k, v) in [
            ("block_count", LAYERS),
            ("embedding_length", HIDDEN),
            ("feed_forward_length", INTER),
            ("attention.head_count", HEADS),
            ("attention.head_count_kv", KV_HEADS),
            ("context_length", 512),
        ] {
            g.number(&format!("{a}.{k}"), v as u32);
        }
        g.float(&format!("{a}.attention.layer_norm_rms_epsilon"), 1e-5);
        g.float(&format!("{a}.rope.freq_base"), 10_000.0);
        g.text("tokenizer.ggml.model", "llama");
        g.texts(
            "tokenizer.ggml.tokens",
            &(0..VOCAB).map(|i| format!("t{i}")).collect::<Vec<_>>(),
        );
        g.floats("tokenizer.ggml.scores", &vec![0.0; VOCAB]);
        g.number("tokenizer.ggml.bos_token_id", 1);
        g.number("tokenizer.ggml.eos_token_id", 2);
        g.mat("token_embd.weight", &self.w["embed"]);
        g.mat("output.weight", &self.w["head"]);
        g.vec("output_norm.weight", &self.w["norm"].v);
        for l in 0..LAYERS {
            let w = |p: &str| &self.w[&format!("{l}.{p}")];
            g.vec(&format!("blk.{l}.attn_norm.weight"), &w("norm1").v);
            g.vec(&format!("blk.{l}.ffn_norm.weight"), &w("norm2").v);
            if self.family == "phi3" {
                let qkv = Mat::stack(&[w("q_proj"), w("k_proj"), w("v_proj")]);
                g.mat(&format!("blk.{l}.attn_qkv.weight"), &qkv);
                g.mat(
                    &format!("blk.{l}.ffn_up.weight"),
                    &Mat::stack(&[w("gate_proj"), w("up_proj")]),
                );
                g.mat(&format!("blk.{l}.attn_output.weight"), w("o_proj"));
                g.mat(&format!("blk.{l}.ffn_down.weight"), w("down_proj"));
                continue;
            }
            for (p, _, _) in PROJECTIONS {
                let m = match self.reordered_heads(p) {
                    Some(h) => w(p).permuted(h),
                    None => w(p).clone(),
                };
                g.mat(&format!("blk.{l}.{}.weight", gguf_name(p)), &m);
            }
        }
        g.write(path)
    }
}

pub fn gguf_name(p: &str) -> &'static str {
    match p {
        "q_proj" => "attn_q",
        "k_proj" => "attn_k",
        "v_proj" => "attn_v",
        "o_proj" => "attn_output",
        "gate_proj" => "ffn_gate",
        "up_proj" => "ffn_up",
        "down_proj" => "ffn_down",
        _ => unreachable!(),
    }
}

pub fn hf_name(l: &str, p: &str) -> String {
    let group = match p {
        "q_proj" | "k_proj" | "v_proj" | "o_proj" | "qkv_proj" => "self_attn",
        _ => "mlp",
    };
    format!("model.layers.{l}.{group}.{p}")
}

// -----------------------------------------------------------------------------
// A small GGUF v3 writer (F32 tensors only)
// -----------------------------------------------------------------------------

#[derive(Default)]
pub struct Gguf {
    pub kv: Vec<u8>,
    pub n_kv: u64,
    pub tensors: Vec<(String, Vec<u64>, Vec<u8>)>,
}

impl Gguf {
    pub fn string(out: &mut Vec<u8>, s: &str) {
        out.extend_from_slice(&(s.len() as u64).to_le_bytes());
        out.extend_from_slice(s.as_bytes());
    }
    pub fn key(&mut self, k: &str, ty: u32) {
        Self::string(&mut self.kv, k);
        self.kv.extend_from_slice(&ty.to_le_bytes());
        self.n_kv += 1;
    }
    pub fn text(&mut self, k: &str, v: &str) {
        self.key(k, 8);
        Self::string(&mut self.kv, v);
    }
    pub fn number(&mut self, k: &str, v: u32) {
        self.key(k, 4);
        self.kv.extend_from_slice(&v.to_le_bytes());
    }
    pub fn float(&mut self, k: &str, v: f32) {
        self.key(k, 6);
        self.kv.extend_from_slice(&v.to_le_bytes());
    }
    pub fn texts(&mut self, k: &str, v: &[String]) {
        self.key(k, 9);
        self.kv.extend_from_slice(&8u32.to_le_bytes());
        self.kv.extend_from_slice(&(v.len() as u64).to_le_bytes());
        v.iter().for_each(|s| Self::string(&mut self.kv, s));
    }
    pub fn floats(&mut self, k: &str, v: &[f32]) {
        self.key(k, 9);
        self.kv.extend_from_slice(&6u32.to_le_bytes());
        self.kv.extend_from_slice(&(v.len() as u64).to_le_bytes());
        self.kv.extend_from_slice(&le(v));
    }
    /// GGUF lists the row length first.
    pub fn mat(&mut self, name: &str, m: &Mat) {
        self.tensors
            .push((name.into(), vec![m.cols as u64, m.rows as u64], le(&m.v)));
    }
    pub fn vec(&mut self, name: &str, v: &[f32]) {
        self.tensors
            .push((name.into(), vec![v.len() as u64], le(v)));
    }
    pub fn write(&self, path: &Path) -> PathBuf {
        let mut out = b"GGUF".to_vec();
        out.extend_from_slice(&3u32.to_le_bytes());
        out.extend_from_slice(&(self.tensors.len() as u64).to_le_bytes());
        out.extend_from_slice(&self.n_kv.to_le_bytes());
        out.extend_from_slice(&self.kv);
        let mut at = 0u64;
        for (name, dims, data) in &self.tensors {
            Self::string(&mut out, name);
            out.extend_from_slice(&(dims.len() as u32).to_le_bytes());
            dims.iter()
                .for_each(|d| out.extend_from_slice(&d.to_le_bytes()));
            out.extend_from_slice(&0u32.to_le_bytes()); // F32
            out.extend_from_slice(&at.to_le_bytes());
            at += (data.len() as u64).next_multiple_of(32);
        }
        out.resize(out.len().next_multiple_of(32), 0);
        for (_, _, data) in &self.tensors {
            out.extend_from_slice(data);
            out.resize(out.len().next_multiple_of(32), 0);
        }
        fs::write(path, out).unwrap();
        path.to_path_buf()
    }
}

// -----------------------------------------------------------------------------
// A LoRA adapter for the toy, written in each format
// -----------------------------------------------------------------------------

#[derive(Clone)]
pub struct Lora {
    pub rank: usize,
    pub alpha: f32,
    pub rslora: bool,
    /// `<block>.<projection>` to its factors A `[rank, in]` and B `[out, rank]`, rows in Hugging Face order.
    pub layers: BTreeMap<String, (Mat, Mat)>,
}

impl Lora {
    /// Changes `projections` of every block noticeably (a few percent of the weights).
    pub fn new(rank: usize, alpha: f32, projections: &[&str], seed: u64) -> Self {
        let mut rng = Rng(seed);
        let mut layers = BTreeMap::new();
        for l in 0..LAYERS {
            for (p, rows, cols) in PROJECTIONS {
                if projections.contains(&p) {
                    let a = Mat::random(rank, cols, 0.25, &mut rng);
                    let b = Mat::random(rows, rank, 0.25, &mut rng);
                    layers.insert(format!("{l}.{p}"), (a, b));
                }
            }
        }
        Self {
            rank,
            alpha,
            rslora: false,
            layers,
        }
    }

    pub fn all(rank: usize, alpha: f32) -> Self {
        let names: Vec<&str> = PROJECTIONS.iter().map(|p| p.0).collect();
        Self::new(rank, alpha, &names, 77)
    }

    pub fn scale(&self) -> f32 {
        if self.rslora {
            self.alpha / (self.rank as f32).sqrt()
        } else {
            self.alpha / self.rank as f32
        }
    }

    /// For Phi-3 the three attention factors share one A, and so do gate and up: that is what training a fused
    /// matrix gives.
    pub fn sharing_a_like_phi3(mut self) -> Self {
        for l in 0..LAYERS {
            for (first, others) in [
                ("q_proj", vec!["k_proj", "v_proj"]),
                ("gate_proj", vec!["up_proj"]),
            ] {
                let a = self.layers[&format!("{l}.{first}")].0.clone();
                for o in others {
                    self.layers.get_mut(&format!("{l}.{o}")).unwrap().0 = a.clone();
                }
            }
        }
        self
    }

    /// `(Hugging Face layer name, llama.cpp layer name, A, B)` of each trained matrix as `toy`'s family names them.
    pub fn trained(&self, toy: &Toy) -> Vec<(String, String, Mat, Mat)> {
        let mut out = Vec::new();
        for l in 0..LAYERS {
            let get = |p: &str| self.layers.get(&format!("{l}.{p}"));
            if toy.family == "phi3" {
                let (q, k, v) = (get("q_proj"), get("k_proj"), get("v_proj"));
                let (q, k, v) = (q.unwrap(), k.unwrap(), v.unwrap());
                out.push((
                    hf_name(&l.to_string(), "qkv_proj"),
                    format!("blk.{l}.attn_qkv"),
                    q.0.clone(),
                    Mat::stack(&[&q.1, &k.1, &v.1]),
                ));
                let (g, u) = (get("gate_proj").unwrap(), get("up_proj").unwrap());
                out.push((
                    hf_name(&l.to_string(), "gate_up_proj"),
                    format!("blk.{l}.ffn_up"),
                    g.0.clone(),
                    Mat::stack(&[&g.1, &u.1]),
                ));
            }
            for (p, _, _) in PROJECTIONS {
                let fused = toy.family == "phi3" && !matches!(p, "o_proj" | "down_proj");
                if let (Some((a, b)), false) = (get(p), fused) {
                    out.push((
                        hf_name(&l.to_string(), p),
                        format!("blk.{l}.{}", gguf_name(p)),
                        a.clone(),
                        b.clone(),
                    ));
                }
            }
        }
        out
    }

    pub fn config(&self) -> Value {
        json!({
            "peft_type": "LORA", "task_type": "CAUSAL_LM", "r": self.rank, "lora_alpha": self.alpha,
            "use_rslora": self.rslora, "bias": "none", "init_lora_weights": true, "lora_dropout": 0.05,
            "target_modules": ["q_proj"], "base_model_name_or_path": "someone/toy", "peft_version": "0.18.0"
        })
    }

    pub fn write_peft(&self, toy: &Toy, path: &Path) -> PathBuf {
        let mut t: Vec<(String, Vec<usize>, Vec<u8>)> = Vec::new();
        for (hf, _, a, b) in self.trained(toy) {
            let stem = format!("base_model.model.{hf}");
            t.push((
                format!("{stem}.lora_A.weight"),
                vec![a.rows, a.cols],
                le(&a.v),
            ));
            t.push((
                format!("{stem}.lora_B.weight"),
                vec![b.rows, b.cols],
                le(&b.v),
            ));
        }
        write_tensors(path, &t)
    }

    /// As llama.cpp's `convert_lora_to_gguf.py` writes it: the rows of B follow the converted base model.
    pub fn write_gguf(&self, toy: &Toy, path: &Path) -> PathBuf {
        let mut g = Gguf::default();
        g.text("general.type", "adapter");
        g.text("general.architecture", toy.family);
        g.text("adapter.type", "lora");
        g.float("adapter.lora.alpha", self.alpha);
        for (hf, name, a, b) in self.trained(toy) {
            let p = hf.rsplit('.').next().unwrap();
            let b = match toy.reordered_heads(p) {
                Some(h) => b.permuted(h),
                None => b,
            };
            g.mat(&format!("{name}.weight.lora_a"), &a);
            g.mat(&format!("{name}.weight.lora_b"), &b);
        }
        g.write(path)
    }
}

pub fn write_tensors(path: &Path, t: &[(String, Vec<usize>, Vec<u8>)]) -> PathBuf {
    let refs: Vec<(&str, &str, Vec<usize>, Vec<u8>)> = t
        .iter()
        .map(|(n, s, b)| (n.as_str(), "F32", s.clone(), b.clone()))
        .collect();
    write_safetensors_file(path, &BTreeMap::new(), &refs).unwrap();
    path.to_path_buf()
}
