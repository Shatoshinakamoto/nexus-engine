// =============================================================================
// @security NIST SP 800-53 SI-7 / SI-10 / SA-11, OWASP ASVS L2 V5.1, CWE-20, CWE-354, CWE-400, CWE-754.
// File: crates/nexus-runtime/tests/adapter_bind.rs
// Purpose: Proves the converter of shared LoRA adapters (`nexus_runtime::adapter_bind`, hub plan row CSH-48) on real
//          engines. The yardstick is always a model whose weights had the adapter added to them beforehand: base +
//          bound adapter must give the same numbers as that merged model, for every pairing of adapter format (PEFT,
//          llama.cpp GGUF, NEXUS update) and model format (Hugging Face safetensors, GGUF).
// Inputs:  tiny models and adapters written by this file into a scratch folder (removed on drop); hostile adapters
//          built the same way. No network and no downloaded model.
// Security controls exercised: all-or-nothing refusal of unknown layers, wrong sizes, unknown training options and
//          unknown row order (CWE-20, CWE-754); rank and size limits (CWE-400, CWE-770); a tampered or unsigned
//          update (CWE-345, CWE-354); the full update verifier runs on every result.
// Dependencies: `nexus-ollama` (file writers, loaders), `serde_json`. The row orders used here are written out from
//          llama.cpp's own definition, not taken from the crate, so that a shared mistake would show.
// =============================================================================

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};

use nexus_ollama::synth::write_safetensors_file;
use nexus_ollama::{open_direct, DirectLoadOptions, NexusFile, QuantPolicy};
use nexus_runtime::adapter_bind::{bind, Adapter, Bound, Limits, Refused};
use nexus_runtime::lora_overlay::{file_sha256, LoraOverlay, NexusBase};
use nexus_runtime::media_signing::SigningKey;
use nexus_runtime::native_io::Dt;
use nexus_runtime::nxu::{self, AdapterTensor, BaseRef, SignRequest, Stats, VerifyPolicy};
use nexus_runtime::NexusEngine;
use serde_json::{json, Value};

static COUNTER: AtomicUsize = AtomicUsize::new(0);

/// Per-test scratch folder under the cargo target tmp dir, removed on drop.
struct Scratch(PathBuf);
impl Scratch {
    fn new(label: &str) -> Self {
        let p = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!(
            "bind_{label}_{}_{}",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&p);
        fs::create_dir_all(&p).unwrap();
        Self(p)
    }
    fn at(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }
}
impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// Reproducible test numbers (SplitMix64); nothing here is a secret.
struct Rng(u64);
impl Rng {
    fn next(&mut self) -> f32 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        ((z ^ (z >> 31)) >> 40) as f32 / (1u32 << 23) as f32 - 1.0
    }
    fn vec(&mut self, n: usize, scale: f32) -> Vec<f32> {
        (0..n).map(|_| self.next() * scale).collect()
    }
}

fn le(v: &[f32]) -> Vec<u8> {
    v.iter().flat_map(|x| x.to_le_bytes()).collect()
}

// -----------------------------------------------------------------------------
// A tiny model, held in Hugging Face order and written in either format
// -----------------------------------------------------------------------------

const HIDDEN: usize = 32;
const HEADS: usize = 4;
const KV_HEADS: usize = 2;
const HEAD_DIM: usize = HIDDEN / HEADS;
const KV_ROWS: usize = KV_HEADS * HEAD_DIM;
const INTER: usize = 48;
const VOCAB: usize = 64;
const LAYERS: usize = 2;

/// Row-major matrix.
#[derive(Clone)]
struct Mat {
    rows: usize,
    cols: usize,
    v: Vec<f32>,
}

impl Mat {
    fn random(rows: usize, cols: usize, scale: f32, rng: &mut Rng) -> Self {
        Self {
            rows,
            cols,
            v: rng.vec(rows * cols, scale),
        }
    }
    fn stack(parts: &[&Mat]) -> Self {
        Self {
            rows: parts.iter().map(|m| m.rows).sum(),
            cols: parts[0].cols,
            v: parts.iter().flat_map(|m| m.v.iter().copied()).collect(),
        }
    }
    /// llama.cpp's `LlamaModel.permute`: `reshape(heads, 2, d / 2, cols).swapaxes(1, 2)`, so the new row
    /// `(head, j, k)` is the old row `(head, k, j)`.
    fn permuted(&self, heads: usize) -> Self {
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
struct Toy {
    /// `llama` (rows reordered by llama.cpp), `qwen2` (rows kept) or `phi3` (fused matrices).
    family: &'static str,
    /// `<block>.<short name>` such as `1.q_proj`, plus `embed`, `head`, `norm`, `<block>.norm1` and `.norm2`.
    w: BTreeMap<String, Mat>,
}

/// The seven projections of a block with their sizes.
const PROJECTIONS: [(&str, usize, usize); 7] = [
    ("q_proj", HIDDEN, HIDDEN),
    ("k_proj", KV_ROWS, HIDDEN),
    ("v_proj", KV_ROWS, HIDDEN),
    ("o_proj", HIDDEN, HIDDEN),
    ("gate_proj", INTER, HIDDEN),
    ("up_proj", INTER, HIDDEN),
    ("down_proj", HIDDEN, INTER),
];

impl Toy {
    fn new(family: &'static str, seed: u64) -> Self {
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
    fn merged(&self, lora: &Lora) -> Self {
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
    fn reordered_heads(&self, p: &str) -> Option<usize> {
        match (self.family, p) {
            ("llama", "q_proj") => Some(HEADS),
            ("llama", "k_proj") => Some(KV_HEADS),
            _ => None,
        }
    }

    fn write_hf(&self, dir: &Path) -> PathBuf {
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

    fn write_gguf(&self, path: &Path) -> PathBuf {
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

fn gguf_name(p: &str) -> &'static str {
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

fn hf_name(l: &str, p: &str) -> String {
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
struct Gguf {
    kv: Vec<u8>,
    n_kv: u64,
    tensors: Vec<(String, Vec<u64>, Vec<u8>)>,
}

impl Gguf {
    fn string(out: &mut Vec<u8>, s: &str) {
        out.extend_from_slice(&(s.len() as u64).to_le_bytes());
        out.extend_from_slice(s.as_bytes());
    }
    fn key(&mut self, k: &str, ty: u32) {
        Self::string(&mut self.kv, k);
        self.kv.extend_from_slice(&ty.to_le_bytes());
        self.n_kv += 1;
    }
    fn text(&mut self, k: &str, v: &str) {
        self.key(k, 8);
        Self::string(&mut self.kv, v);
    }
    fn number(&mut self, k: &str, v: u32) {
        self.key(k, 4);
        self.kv.extend_from_slice(&v.to_le_bytes());
    }
    fn float(&mut self, k: &str, v: f32) {
        self.key(k, 6);
        self.kv.extend_from_slice(&v.to_le_bytes());
    }
    fn texts(&mut self, k: &str, v: &[String]) {
        self.key(k, 9);
        self.kv.extend_from_slice(&8u32.to_le_bytes());
        self.kv.extend_from_slice(&(v.len() as u64).to_le_bytes());
        v.iter().for_each(|s| Self::string(&mut self.kv, s));
    }
    fn floats(&mut self, k: &str, v: &[f32]) {
        self.key(k, 9);
        self.kv.extend_from_slice(&6u32.to_le_bytes());
        self.kv.extend_from_slice(&(v.len() as u64).to_le_bytes());
        self.kv.extend_from_slice(&le(v));
    }
    /// GGUF lists the row length first.
    fn mat(&mut self, name: &str, m: &Mat) {
        self.tensors
            .push((name.into(), vec![m.cols as u64, m.rows as u64], le(&m.v)));
    }
    fn vec(&mut self, name: &str, v: &[f32]) {
        self.tensors
            .push((name.into(), vec![v.len() as u64], le(v)));
    }
    fn write(&self, path: &Path) -> PathBuf {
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
struct Lora {
    rank: usize,
    alpha: f32,
    rslora: bool,
    /// `<block>.<projection>` to its factors A `[rank, in]` and B `[out, rank]`, rows in Hugging Face order.
    layers: BTreeMap<String, (Mat, Mat)>,
}

impl Lora {
    /// Changes `projections` of every block noticeably (a few percent of the weights).
    fn new(rank: usize, alpha: f32, projections: &[&str], seed: u64) -> Self {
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

    fn all(rank: usize, alpha: f32) -> Self {
        let names: Vec<&str> = PROJECTIONS.iter().map(|p| p.0).collect();
        Self::new(rank, alpha, &names, 77)
    }

    fn scale(&self) -> f32 {
        if self.rslora {
            self.alpha / (self.rank as f32).sqrt()
        } else {
            self.alpha / self.rank as f32
        }
    }

    /// For Phi-3 the three attention factors share one A, and so do gate and up: that is what training a fused
    /// matrix gives.
    fn sharing_a_like_phi3(mut self) -> Self {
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
    fn trained(&self, toy: &Toy) -> Vec<(String, String, Mat, Mat)> {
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

    fn config(&self) -> Value {
        json!({
            "peft_type": "LORA", "task_type": "CAUSAL_LM", "r": self.rank, "lora_alpha": self.alpha,
            "use_rslora": self.rslora, "bias": "none", "init_lora_weights": true, "lora_dropout": 0.05,
            "target_modules": ["q_proj"], "base_model_name_or_path": "someone/toy", "peft_version": "0.18.0"
        })
    }

    fn write_peft(&self, toy: &Toy, path: &Path) -> PathBuf {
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
    fn write_gguf(&self, toy: &Toy, path: &Path) -> PathBuf {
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

fn write_tensors(path: &Path, t: &[(String, Vec<usize>, Vec<u8>)]) -> PathBuf {
    let refs: Vec<(&str, &str, Vec<usize>, Vec<u8>)> = t
        .iter()
        .map(|(n, s, b)| (n.as_str(), "F32", s.clone(), b.clone()))
        .collect();
    write_safetensors_file(path, &BTreeMap::new(), &refs).unwrap();
    path.to_path_buf()
}

// -----------------------------------------------------------------------------
// Running a model
// -----------------------------------------------------------------------------

const LIMITS: Limits = Limits {
    max_rank: 128,
    max_bytes: 512 * 1024 * 1024,
};

/// Opens a model without a conversion. What the engine cannot use in place (fused layers) is stored in half precision
/// instead of the usual 8 bits, so that rounding does not hide a fault.
fn open(path: &Path) -> NexusFile {
    let options = DirectLoadOptions {
        transcode: QuantPolicy::F16,
        ..Default::default()
    };
    open_direct(path, &options).unwrap()
}

fn engine(path: &Path) -> NexusEngine {
    NexusEngine::from_direct_file(open(path), Some(256)).unwrap()
}

/// The numbers the model gives for a fixed list of tokens.
fn logits(engine: &NexusEngine) -> Vec<f32> {
    let mut st = engine.new_state().unwrap();
    [5u32, 9, 3, 17, 42, 11]
        .iter()
        .enumerate()
        .flat_map(|(pos, &t)| engine.forward_token(t, pos, &mut st).unwrap())
        .collect()
}

/// Largest difference, relative to the largest value.
fn apart(a: &[f32], b: &[f32]) -> f32 {
    assert_eq!(a.len(), b.len());
    let top = a.iter().fold(0f32, |m, x| m.max(x.abs()));
    a.iter().zip(b).fold(0f32, |m, (x, y)| m.max((x - y).abs())) / top
}

/// The file whose hash stands for a model in these tests.
fn weights_of(model: &Path) -> PathBuf {
    if model.is_dir() {
        model.join("model.safetensors")
    } else {
        model.to_path_buf()
    }
}

fn key(dir: &Scratch) -> SigningKey {
    nxu::load_update_key(&dir.at("keys").join("ed25519.pk8")).unwrap()
}

/// Signs a bound adapter as an update for `file`, as the hub does.
fn signed(key: &SigningKey, file: &NexusFile, sha: &str, bound: &Bound) -> Vec<u8> {
    let base = NexusBase::new(file, sha.to_string());
    let req = SignRequest {
        base: BaseRef {
            sha256: sha.to_string(),
            arch: base.arch_id().to_string(),
            params: base.param_count(),
        },
        alpha_milli: bound.alpha_milli,
        parent: bound.parent.clone(),
        stats: Stats {
            rows: 0,
            steps: 0,
            dp_epsilon_milli: None,
            clip_norm_milli: 0,
        },
        issued_at: nxu::unix_now(),
        lifetime_s: 3600,
    };
    nxu::build_update_ranked(key, &bound.tensors, &req, 128).unwrap()
}

fn policy() -> VerifyPolicy {
    let mut p = VerifyPolicy::at(nxu::unix_now());
    p.max_rel_norm = 0.9;
    p.max_rank = 128;
    p
}

/// Binds, signs, verifies and applies an adapter; the numbers the model then gives, and the bound adapter.
fn run_with(dir: &Scratch, model: &Path, adapter: &Adapter<'_>) -> (Vec<f32>, Bound) {
    let e = engine(model);
    let sha = file_sha256(&weights_of(model)).unwrap();
    let bound = bind(adapter, e.file(), &sha, &LIMITS).unwrap_or_else(|r| panic!("refused: {r}"));
    let bytes = signed(&key(dir), e.file(), &sha, &bound);
    let overlay = LoraOverlay::from_nxu(&bytes, &NexusBase::new(e.file(), sha), &policy()).unwrap();
    e.set_adapter(Some(overlay));
    (logits(&e), bound)
}

fn refused(model: &Path, adapter: &Adapter<'_>) -> Refused {
    let file = open(model);
    let sha = file_sha256(&weights_of(model)).unwrap();
    match bind(adapter, &file, &sha, &LIMITS) {
        Ok(_) => panic!("the adapter was accepted"),
        Err(r) => r,
    }
}

// -----------------------------------------------------------------------------
// Tests
// -----------------------------------------------------------------------------

/// Largest difference that counts as the same numbers. The weights are full precision; what is left is the order in
/// which sums are rounded.
const SAME: f32 = 2.0e-4;
/// Smallest difference an adapter in these tests must make, so that "the same" cannot mean "nothing happened".
const CHANGED: f32 = 2.0e-2;

#[test]
fn every_pairing_of_formats_equals_the_merged_model() {
    let dir = Scratch::new("pairs");
    for family in ["llama", "qwen2"] {
        let toy = Toy::new(family, 11);
        let mut lora = Lora::all(4, 6.0);
        // Both ways of stating the strength.
        for rslora in [false, true] {
            lora.rslora = rslora;
            let merged = toy.merged(&lora);
            let hf = toy.write_hf(&dir.at(&format!("{family}-{rslora}-hf")));
            let gguf = toy.write_gguf(&dir.at(&format!("{family}-{rslora}.gguf")));
            let want = logits(&engine(
                &merged.write_hf(&dir.at(&format!("{family}-{rslora}-m"))),
            ));
            let want_gguf = logits(&engine(
                &merged.write_gguf(&dir.at(&format!("{family}-{rslora}-m.gguf"))),
            ));
            let plain = logits(&engine(&hf));
            // The two files hold the same model, and the adapter changes it.
            assert!(apart(&want, &want_gguf) < SAME, "{family}");
            assert!(apart(&plain, &logits(&engine(&gguf))) < SAME, "{family}");
            assert!(apart(&plain, &want) > CHANGED, "{family}");

            let peft = lora.write_peft(&toy, &dir.at("adapter_model.safetensors"));
            let config = lora.config().to_string();
            let peft = Adapter::Peft {
                weights: &peft,
                config: config.as_bytes(),
            };
            let mut cases = vec![("peft on hf", &hf, &peft), ("peft on gguf", &gguf, &peft)];
            // llama.cpp's converter writes alpha as it is, so a GGUF adapter cannot say "rsLoRA".
            let as_gguf = lora.write_gguf(&toy, &dir.at("adapter.gguf"));
            let as_gguf = Adapter::Gguf(&as_gguf);
            if !rslora {
                cases.push(("gguf on gguf", &gguf, &as_gguf));
                cases.push(("gguf on hf", &hf, &as_gguf));
            }
            for (what, model, adapter) in cases {
                let (got, bound) = run_with(&dir, model, adapter);
                let off = apart(&want, &got);
                assert!(off < SAME, "{family} {what} rslora {rslora}: {off}");
                assert_eq!((bound.rank, bound.targets, bound.split), (4, 7 * LAYERS, 0));
                assert_eq!(bound.dtype, Dt::F32);
                // Rows move only between the two formats, and only in a family that llama.cpp reorders.
                let crosses = what == "peft on gguf" || what == "gguf on hf";
                let moved = if family == "llama" && crosses {
                    2 * LAYERS
                } else {
                    0
                };
                assert_eq!(bound.reordered, moved, "{family} {what}");
            }
        }
    }
}

/// The reason for the row order rules: with the rows left as they are, the model still answers, and wrongly.
#[test]
fn the_wrong_row_order_would_not_be_noticed_by_any_size_check() {
    let dir = Scratch::new("order");
    let toy = Toy::new("llama", 12);
    let lora = Lora::new(4, 6.0, &["q_proj", "k_proj"], 5);
    let gguf = toy.write_gguf(&dir.at("m.gguf"));
    let want = logits(&engine(
        &toy.merged(&lora).write_gguf(&dir.at("merged.gguf")),
    ));
    let e = engine(&gguf);
    // What a converter without the rule would do: names mapped, rows kept.
    let naive: Vec<AdapterTensor> = lora
        .trained(&toy)
        .into_iter()
        .flat_map(|(hf, _, a, b)| {
            let stem = hf
                .replace("model.layers", "layers")
                .replace("self_attn", "attn");
            [("lora_A", a), ("lora_B", b)].map(|(f, m)| AdapterTensor {
                name: format!("{stem}.{f}.weight"),
                dtype: Dt::F32,
                shape: vec![m.rows, m.cols],
                data: le(&m.v),
            })
        })
        .collect();
    e.set_adapter(Some(
        LoraOverlay::from_tensors(e.file(), &naive, lora.alpha).unwrap(),
    ));
    assert!(apart(&want, &logits(&e)) > CHANGED);
    let peft = lora.write_peft(&toy, &dir.at("a.safetensors"));
    let config = lora.config().to_string();
    let (got, _) = run_with(
        &dir,
        &gguf,
        &Adapter::Peft {
            weights: &peft,
            config: config.as_bytes(),
        },
    );
    assert!(apart(&want, &got) < SAME);
}

/// Phi-3 trains one matrix for query, key and value and one for gate and up; NEXUS keeps them apart.
#[test]
fn adapters_of_fused_layers_are_split_exactly() {
    let dir = Scratch::new("fused");
    let toy = Toy::new("phi3", 13);
    let lora = Lora::all(4, 6.0).sharing_a_like_phi3();
    let gguf = toy.write_gguf(&dir.at("m.gguf"));
    let want = logits(&engine(
        &toy.merged(&lora).write_gguf(&dir.at("merged.gguf")),
    ));
    assert!(apart(&logits(&engine(&gguf)), &want) > CHANGED);
    let peft = lora.write_peft(&toy, &dir.at("a.safetensors"));
    let config = lora.config().to_string();
    let as_gguf = lora.write_gguf(&toy, &dir.at("a.gguf"));
    for adapter in [
        Adapter::Peft {
            weights: &peft,
            config: config.as_bytes(),
        },
        Adapter::Gguf(&as_gguf),
    ] {
        let (got, bound) = run_with(&dir, &gguf, &adapter);
        // The loader stores split layers again in half precision, once for each of the two models: that rounding is
        // the difference (it was 0.0099 with 8 bits and 0.0008 with half precision on 2026-12-22).
        let off = apart(&want, &got);
        assert!(off < CHANGED / 10.0, "{off}");
        assert_eq!(
            (bound.targets, bound.split, bound.reordered),
            (7 * LAYERS, 2 * LAYERS, 0)
        );
    }
}

#[test]
fn an_update_is_bound_again_for_the_exact_file() {
    let dir = Scratch::new("nxu");
    let toy = Toy::new("llama", 14);
    let lora = Lora::all(4, 6.0);
    let gguf = toy.write_gguf(&dir.at("m.gguf"));
    let peft = lora.write_peft(&toy, &dir.at("a.safetensors"));
    let config = lora.config().to_string();
    let peft = Adapter::Peft {
        weights: &peft,
        config: config.as_bytes(),
    };
    let e = engine(&gguf);
    let sha = file_sha256(&gguf).unwrap();
    let first = bind(&peft, e.file(), &sha, &LIMITS).unwrap();
    // Another person's key, and an update older than the 30 days it would live in network mode.
    let other = nxu::load_update_key(&dir.at("other").join("ed25519.pk8")).unwrap();
    let base = NexusBase::new(e.file(), sha.clone());
    let mut req = SignRequest {
        base: BaseRef {
            sha256: sha.clone(),
            arch: base.arch_id().to_string(),
            params: base.param_count(),
        },
        alpha_milli: first.alpha_milli,
        parent: None,
        stats: Stats {
            rows: 1,
            steps: 1,
            dp_epsilon_milli: None,
            clip_norm_milli: 0,
        },
        issued_at: nxu::unix_now() - 200 * 86_400,
        lifetime_s: 3600,
    };
    let bytes = nxu::build_update(&other, &first.tensors, &req).unwrap();
    let again = bind(&Adapter::Nxu(&bytes), e.file(), &sha, &LIMITS).unwrap();
    assert_eq!((again.reordered, again.targets), (0, 7 * LAYERS));
    assert_eq!(again.alpha_milli, first.alpha_milli);
    // The original's id is kept as the parent, so the new file says where it came from.
    let id = nxu::parse_and_authenticate(&bytes, &VerifyPolicy::at(req.issued_at))
        .unwrap()
        .update_id;
    assert_eq!(again.parent.as_deref(), Some(id.as_str()));
    // Not `assert_eq!`: a difference would print every number.
    let by_name = |b: &Bound| -> BTreeMap<String, Vec<u8>> {
        b.tensors
            .iter()
            .map(|t| (t.name.clone(), t.data.clone()))
            .collect()
    };
    assert!(by_name(&first) == by_name(&again));

    // For another file of the same model nothing tells which row order the numbers have. In a reordered family that
    // is a refusal; in a family with one order for all files it is not.
    req.base.sha256 = "0".repeat(64);
    let elsewhere = nxu::build_update(&other, &first.tensors, &req).unwrap();
    let e2 = bind(&Adapter::Nxu(&elsewhere), e.file(), &sha, &LIMITS).unwrap_err();
    assert_eq!(e2.to_string(), "row_order_unknown:llama");
    let qwen = Toy::new("qwen2", 14).write_gguf(&dir.at("q.gguf"));
    let q = engine(&qwen);
    assert!(bind(
        &Adapter::Nxu(&elsewhere),
        q.file(),
        &file_sha256(&qwen).unwrap(),
        &LIMITS
    )
    .is_ok());

    // SECURITY: one changed byte, a cut file and no file at all.
    let mut bad = bytes.clone();
    let last = bad.len() - 1;
    bad[last] ^= 1;
    for (b, why) in [
        (bad.as_slice(), "update_refused"),
        (&bytes[..100], "update_refused"),
        (&[], "update_refused"),
    ] {
        let r = bind(&Adapter::Nxu(b), e.file(), &sha, &LIMITS).unwrap_err();
        assert_eq!(r.code, why, "{r}");
    }
}

/// A strength outside the range of an update moves into B by a power of two.
#[test]
fn a_very_strong_or_weak_alpha_keeps_its_effect() {
    let dir = Scratch::new("alpha");
    let toy = Toy::new("qwen2", 15);
    let hf = toy.write_hf(&dir.at("m"));
    for (alpha, scale_b) in [(4096.0f32, 1.0f32 / 700.0), (0.05, 90.0)] {
        let mut lora = Lora::all(4, alpha);
        for (_, b) in lora.layers.values_mut() {
            b.v.iter_mut().for_each(|x| *x *= scale_b);
        }
        let want = logits(&engine(
            &toy.merged(&lora).write_hf(&dir.at(&format!("m-{alpha}"))),
        ));
        let peft = lora.write_peft(&toy, &dir.at("a.safetensors"));
        let config = lora.config().to_string();
        let (got, bound) = run_with(
            &dir,
            &hf,
            &Adapter::Peft {
                weights: &peft,
                config: config.as_bytes(),
            },
        );
        assert!((1_000..=1_000_000).contains(&bound.alpha_milli));
        assert!(apart(&want, &got) < SAME, "{alpha}: {}", apart(&want, &got));
    }
}

/// SECURITY: an adapter is used whole or not at all.
#[test]
fn an_adapter_that_does_not_fit_is_refused_as_a_whole() {
    let dir = Scratch::new("hostile");
    let toy = Toy::new("llama", 16);
    let hf = toy.write_hf(&dir.at("m"));
    let lora = Lora::new(4, 6.0, &["v_proj", "o_proj"], 9);
    let config = lora.config().to_string();
    let good: Vec<(String, Vec<usize>, Vec<u8>)> = lora
        .trained(&toy)
        .into_iter()
        .flat_map(|(hf, _, a, b)| {
            [("lora_A", a), ("lora_B", b)].map(|(f, m)| {
                (
                    format!("base_model.model.{hf}.{f}.weight"),
                    vec![m.rows, m.cols],
                    le(&m.v),
                )
            })
        })
        .collect();
    let try_with = |change: &dyn Fn(&mut Vec<(String, Vec<usize>, Vec<u8>)>), config: &str| {
        let mut t = good.clone();
        change(&mut t);
        let p = write_tensors(&dir.at("bad.safetensors"), &t);
        refused(
            &hf,
            &Adapter::Peft {
                weights: &p,
                config: config.as_bytes(),
            },
        )
        .to_string()
    };
    let zeros = |r: usize, c: usize| (vec![r, c], vec![0u8; r * c * 4]);
    let pair = |stem: &str, out: usize, inp: usize| {
        let ((sa, a), (sb, b)) = (zeros(4, inp), zeros(out, 4));
        [
            (format!("base_model.model.{stem}.lora_A.weight"), sa, a),
            (format!("base_model.model.{stem}.lora_B.weight"), sb, b),
        ]
    };
    for (stem, out, inp, want) in [
        // A layer name nobody knows, one this model lacks, and names that try to be paths.
        (
            "model.layers.0.self_attn.x_proj",
            32,
            32,
            "layer_unknown:model.layers.0.self_attn.x_proj",
        ),
        (
            "model.layers.7.self_attn.v_proj",
            16,
            32,
            "layer_missing:model.layers.7.self_attn.v_proj",
        ),
        (
            "../../../etc/passwd",
            32,
            32,
            "layer_unknown:......etcpasswd",
        ),
        // Layers no shared adapter may change.
        ("lm_head", VOCAB, 32, "layer_not_allowed:lm_head"),
        (
            "model.embed_tokens",
            VOCAB,
            32,
            "layer_not_allowed:model.embed_tokens",
        ),
        ("model.norm", 32, 1, "layer_unknown:model.norm"),
        // Sizes of another model.
        (
            "model.layers.0.mlp.up_proj",
            INTER + 1,
            32,
            "shape_mismatch:model.layers.0.mlp.up_proj",
        ),
        (
            "model.layers.0.mlp.up_proj",
            INTER,
            33,
            "shape_mismatch:model.layers.0.mlp.up_proj",
        ),
        (
            "model.layers.0.self_attn.qkv_proj",
            63,
            32,
            "shape_mismatch:model.layers.0.self_attn.qkv_proj",
        ),
    ] {
        let got = try_with(&|t| t.extend(pair(stem, out, inp)), &config);
        assert_eq!(got, want);
    }
    // The same layer twice under two names.
    let twice = try_with(
        &|t| {
            t.extend(pair(
                "model.language_model.layers.0.self_attn.v_proj",
                16,
                32,
            ))
        },
        &config,
    );
    assert_eq!(twice, "not_plain_lora:model.layers.0.self_attn.v_proj");
    // One factor without its partner; something that is not a factor at all.
    assert!(try_with(&|t| t.truncate(3), &config).starts_with("not_plain_lora:"));
    for extra in [
        "base_model.model.model.layers.0.self_attn.v_proj.lora_magnitude_vector",
        "base_model.model.model.layers.0.self_attn.v_proj.bias",
        "base_model.model.lm_head.weight",
    ] {
        let got = try_with(&|t| t.push((extra.into(), vec![1], vec![0; 4])), &config);
        assert!(got.starts_with("not_plain_lora:"), "{got}");
    }
    // Ranks: different from the config, mixed, none, and above the limit.
    assert!(try_with(&|_| {}, &config.replace("\"r\":4", "\"r\":8")).starts_with("rank_mismatch:"));
    let mixed = |t: &mut Vec<(String, Vec<usize>, Vec<u8>)>| {
        t[0].1 = vec![2, 32];
        t[0].2.truncate(2 * 32 * 4);
        t[1].1[1] = 2;
        let half = t[1].1[0] * 2 * 4;
        t[1].2.truncate(half);
    };
    assert!(try_with(&mixed, &config).starts_with("rank_mismatch:"));
    let high = |t: &mut Vec<(String, Vec<usize>, Vec<u8>)>| {
        t.clear();
        t.push((
            "base_model.model.model.layers.0.self_attn.v_proj.lora_A.weight".into(),
            vec![200, 32],
            vec![0; 200 * 32 * 4],
        ));
        t.push((
            "base_model.model.model.layers.0.self_attn.v_proj.lora_B.weight".into(),
            vec![16, 200],
            vec![0; 200 * 16 * 4],
        ));
    };
    assert_eq!(
        try_with(&high, &config.replace("\"r\":4", "\"r\":200")),
        "rank_too_high:200"
    );
    // Three-dimensional and empty adapters.
    assert!(try_with(&|t| t[0].1 = vec![4, 32, 1], &config).starts_with("not_plain_lora:"));
    assert_eq!(try_with(&|t| t.clear(), &config), "not_plain_lora");
    // Not a tensor file at all, a model file, and a GGUF model in place of a GGUF adapter.
    let junk = dir.at("junk.safetensors");
    fs::write(&junk, b"MZ not a tensor file").unwrap();
    let as_peft = |p: &Path| {
        refused(
            &hf,
            &Adapter::Peft {
                weights: p,
                config: config.as_bytes(),
            },
        )
    };
    assert_eq!(as_peft(&junk).code, "adapter_unreadable");
    assert_eq!(
        as_peft(&hf.join("model.safetensors")).code,
        "not_plain_lora"
    );
    let model = toy.write_gguf(&dir.at("m.gguf"));
    assert_eq!(refused(&hf, &Adapter::Gguf(&model)).code, "not_plain_lora");
    assert_eq!(
        refused(&hf, &Adapter::Gguf(&junk)).code,
        "adapter_unreadable"
    );
    // The untouched adapter is fine, so every refusal above was about the change.
    let p = write_tensors(&dir.at("good.safetensors"), &good);
    run_with(
        &dir,
        &hf,
        &Adapter::Peft {
            weights: &p,
            config: config.as_bytes(),
        },
    );
}

/// SECURITY: the size of the result is settled before the numbers are read (CWE-770).
#[test]
fn an_adapter_larger_than_the_limit_is_refused() {
    let dir = Scratch::new("size");
    let toy = Toy::new("qwen2", 17);
    let hf = toy.write_hf(&dir.at("m"));
    let lora = Lora::all(4, 6.0);
    let p = lora.write_peft(&toy, &dir.at("a.safetensors"));
    let config = lora.config().to_string();
    let adapter = Adapter::Peft {
        weights: &p,
        config: config.as_bytes(),
    };
    let file = open(&hf);
    let small = Limits {
        max_rank: 128,
        max_bytes: 10_000,
    };
    let r = bind(&adapter, &file, &"0".repeat(64), &small).unwrap_err();
    assert_eq!(r.code, "adapter_too_large");
    let low = Limits {
        max_rank: 3,
        ..LIMITS
    };
    let r = bind(&adapter, &file, &"0".repeat(64), &low).unwrap_err();
    assert_eq!(r.to_string(), "rank_too_high:4");
}

/// Every layer that an adapter may change must really be changed by the engine in every kind of model: a layer that is
/// accepted and then ignored would be an adapter applied in part (CWE-754).
#[test]
fn no_accepted_layer_is_ignored_by_the_engine() {
    use nexus_ollama as no;
    let dir = Scratch::new("layers");
    let mut models: Vec<(String, PathBuf)> = Vec::new();
    for f in [
        "gemma2",
        "gemma3",
        "granite",
        "granitemoe",
        "qwen3moe",
        "qwen2moe",
    ] {
        let p = dir.at(&format!("{f}.gguf"));
        models.push((f.into(), no::build_synthetic_variant_gguf(&p, f).unwrap()));
    }
    for v3 in [false, true] {
        let p = dir.at(&format!("deepseek-{v3}.gguf"));
        models.push((
            format!("deepseek2 v3 {v3}"),
            no::build_synthetic_deepseek2_gguf(&p, v3).unwrap(),
        ));
    }
    for (moe, fused) in [(false, false), (true, false), (true, true)] {
        let p = dir.at(&format!("qwen35-{moe}-{fused}.gguf"));
        models.push((
            format!("qwen35 {moe} {fused}"),
            no::build_synthetic_qwen35_gguf(&p, moe, fused).unwrap(),
        ));
    }
    let p = dir.at("gemma4.gguf");
    models.push((
        "gemma4 moe".into(),
        no::build_synthetic_gemma4_moe_gguf(&p).unwrap(),
    ));
    let p = dir.at("mixtral");
    models.push((
        "mixtral".into(),
        no::build_synthetic_moe_safetensors(&p).unwrap(),
    ));
    let p = dir.at("hybrid");
    models.push((
        "hybrid".into(),
        no::build_synthetic_hybrid_safetensors(&p).unwrap(),
    ));
    // One thread per model: this is about 500 small adapters.
    std::thread::scope(|scope| {
        for (what, path) in &models {
            scope.spawn(move || check_layers(what, path));
        }
    });
}

/// Applies a small adapter to one layer after the other and looks whether the model's numbers change.
fn check_layers(what: &str, path: &Path) {
    let e = engine(path);
    let numbers = |e: &NexusEngine| -> Vec<f32> {
        let mut st = e.new_state().unwrap();
        (0..16u32)
            .flat_map(|i| e.forward_token(4 + i * 5, i as usize, &mut st).unwrap())
            .collect()
    };
    let plain = numbers(&e);
    let mut rng = Rng(3);
    let (mut changed, mut ignored) = (0usize, Vec::new());
    for t in &e.manifest().tensors {
        let &[rows, cols] = t.shape.as_slice() else {
            continue;
        };
        if !nxu::is_allowed_target(&t.name) {
            continue;
        }
        let stem = t.name.trim_end_matches(".weight");
        let pair = [("lora_A", 1, cols), ("lora_B", rows, 1)].map(|(f, r, c)| AdapterTensor {
            name: format!("{stem}.{f}.weight"),
            dtype: Dt::F32,
            shape: vec![r, c],
            data: le(&rng.vec(r * c, 0.5)),
        });
        e.set_adapter(Some(
            LoraOverlay::from_tensors(e.file(), &pair, 1.0).unwrap(),
        ));
        if apart(&plain, &numbers(&e)) < 1.0e-5 {
            ignored.push(t.name.clone());
        } else {
            changed += 1;
        }
    }
    // Taking the adapter away gives exactly the plain model again.
    e.set_adapter(None);
    assert!(apart(&plain, &numbers(&e)) == 0.0, "{what}");
    // An expert that the router never picked for these tokens cannot show a change: then none of its three layers
    // does. Anything else that shows no change is a fault.
    let of_expert = |name: &str| {
        name.rsplit_once(".experts.")
            .map(|(l, r)| (l.to_string(), r.split('.').next().unwrap_or("").to_string()))
    };
    let mut never_picked: BTreeMap<(String, String), usize> = BTreeMap::new();
    for name in &ignored {
        let expert = of_expert(name).unwrap_or_else(|| panic!("{what}: {name} is ignored"));
        *never_picked.entry(expert).or_default() += 1;
    }
    assert!(
        never_picked.values().all(|n| *n == 3),
        "{what}: {ignored:?}"
    );
    assert!(changed > ignored.len() * 2, "{what}: {ignored:?}");
}

/// The same proof with a real model and a real adapter from a public source, on request:
///
/// ```text
/// NEXUS_BIND_MODEL=<model folder or GGUF file> NEXUS_BIND_ADAPTER=<PEFT folder or GGUF adapter> \
///   [NEXUS_BIND_MERGED=<model>] \
///   cargo test --release -p nexus-runtime --test adapter_bind -- --ignored --nocapture real_adapter
/// ```
///
/// `NEXUS_BIND_MERGED` is the same model with the adapter added to its weights by another program; the test then also
/// demands equal numbers. Without it the numbers are only printed, together with the time each step takes.
#[test]
#[ignore = "needs a downloaded model and adapter"]
fn real_adapter_equals_its_merged_model() {
    let var = |k: &str| std::env::var_os(k).map(PathBuf::from);
    let model = var("NEXUS_BIND_MODEL").expect("NEXUS_BIND_MODEL");
    let folder = var("NEXUS_BIND_ADAPTER").expect("NEXUS_BIND_ADAPTER");
    let dir = Scratch::new("real");
    let weights = folder.join("adapter_model.safetensors");
    let config = fs::read(folder.join("adapter_config.json")).unwrap_or_default();
    let adapter = if folder.is_file() {
        Adapter::Gguf(&folder)
    } else {
        Adapter::Peft {
            weights: &weights,
            config: &config,
        }
    };
    let clock = std::time::Instant::now();
    let step = |what: &str| eprintln!("{:8.2} s  {what}", clock.elapsed().as_secs_f64());
    let e = engine(&model);
    step("model opened");
    let plain = logits(&e);
    step("numbers of the plain model");
    let sha = "0".repeat(64);
    let bound = bind(&adapter, e.file(), &sha, &LIMITS).unwrap_or_else(|r| panic!("refused: {r}"));
    step("adapter fitted");
    let bytes = signed(&key(&dir), e.file(), &sha, &bound);
    step("signed");
    let base = NexusBase::new(e.file(), sha);
    let overlay = LoraOverlay::from_nxu(&bytes, &base, &policy()).unwrap();
    step("verified");
    e.set_adapter(Some(overlay));
    let got = logits(&e);
    step("numbers with the adapter");
    eprintln!(
        "rank {}, {} layers, {} reordered, {} split, {:?}, {} MiB, changes the numbers by {:.4}",
        bound.rank,
        bound.targets,
        bound.reordered,
        bound.split,
        bound.dtype,
        bytes.len() / (1024 * 1024),
        apart(&plain, &got)
    );
    if let Some(merged) = var("NEXUS_BIND_MERGED") {
        let want = logits(&engine(&merged));
        let (off, moved) = (apart(&want, &got), apart(&want, &plain));
        eprintln!("from the merged model: {off:.5} with the adapter, {moved:.5} without it");
        assert!(off < 0.01 && (moved < 0.01 || off < moved / 5.0));
    }
}
