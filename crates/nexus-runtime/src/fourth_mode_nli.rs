// =============================================================================
// File: crates/nexus-runtime/src/fourth_mode_nli.rs
// @security NIST SP 800-53 SI-10 / SI-7 / SA-11, NIST SSDF PW.7, OWASP ASVS L2 V5.1 / V12.3,
//           CWE-20 / CWE-22 / CWE-59 / CWE-400 / CWE-1284
// Purpose: CAP-376 (fourth mode, 2026-12-08, opt-in library API): citation-to-claim entailment
//   check. A native NLI cross-encoder (RoBERTa / BERT sequence classifier read from a local
//   safetensors checkpoint, e.g. cross-encoder/nli-MiniLM2-L6-H768) scores every
//   (cited source slice, generated claim) pair; a claim whose entailment probability is below
//   0.75 (the threshold the capability names) is flagged as a citation the source does not
//   support. `cited_claims` pulls the pairs out of an answer: each sentence carrying a Markdown
//   link `[text](relative/path#Lstart-Lend)` is paired with those lines of that file, read only
//   from inside the project root.
//   Optional ternary mode (`NliModel::ternarize`): every encoder projection is replaced by
//   {-1, 0, +1} x per-row absmean scale (BitNet b1.58 style, no retraining), for measuring how
//   much a 1.58-bit micro-cell loses against the float model.
// Inputs:  local model directory (trusted operator choice), answer text (UNTRUSTED), project
//   files (read-only).
// Outputs: label probabilities, per-claim verdicts.
// Security: safetensors header bounded and every tensor's dtype / shape / offsets checked before
//   use (CWE-20, CWE-1284); config dimensions bounded (CWE-400); input truncated to the model's
//   positions; cited paths must be relative, inside the root, not symlinks, regular files, and
//   bounded in size (CWE-22, CWE-59); no network.
// Dependencies: std, serde_json, tokenizers (already pinned in the workspace), rayon.
// =============================================================================

use crate::error::{Result, RuntimeError};
use rayon::prelude::*;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::{Component, Path};

fn bad(msg: impl Into<String>) -> RuntimeError {
    RuntimeError::InvalidInput(msg.into())
}

/// Entailment probability below which a citation is flagged (CAP-376).
pub const ENTAILMENT_THRESHOLD: f32 = 0.75;
/// Largest checkpoint read (bytes).
pub const MAX_CHECKPOINT_BYTES: u64 = 2 << 30;
/// Largest cited file read (bytes).
pub const MAX_CITED_FILE: u64 = 4 << 20;

struct Linear {
    w: Vec<f32>, // [out, in] row-major
    b: Vec<f32>,
    out: usize,
    inp: usize,
}

impl Linear {
    fn apply(&self, x: &[f32], rows: usize) -> Vec<f32> {
        let mut y = vec![0f32; rows * self.out];
        y.par_chunks_mut(self.out).enumerate().for_each(|(r, yr)| {
            let xr = &x[r * self.inp..(r + 1) * self.inp];
            for (o, yo) in yr.iter_mut().enumerate() {
                let wr = &self.w[o * self.inp..(o + 1) * self.inp];
                let mut s = 0f32;
                for k in 0..self.inp {
                    s += wr[k] * xr[k];
                }
                *yo = s + self.b[o];
            }
        });
        y
    }
    /// BitNet b1.58 absmean ternarization per output row.
    fn ternarize(&mut self) {
        for row in self.w.chunks_mut(self.inp) {
            let g = row.iter().map(|v| v.abs()).sum::<f32>() / row.len() as f32 + 1e-8;
            for v in row.iter_mut() {
                *v = (*v / g).round().clamp(-1.0, 1.0) * g;
            }
        }
    }
}

struct Norm {
    g: Vec<f32>,
    b: Vec<f32>,
    eps: f32,
}

impl Norm {
    fn apply(&self, x: &mut [f32]) {
        let d = self.g.len();
        for row in x.chunks_mut(d) {
            let m = row.iter().sum::<f32>() / d as f32;
            let v = row.iter().map(|x| (x - m) * (x - m)).sum::<f32>() / d as f32;
            let inv = 1.0 / (v + self.eps).sqrt();
            for (i, x) in row.iter_mut().enumerate() {
                *x = (*x - m) * inv * self.g[i] + self.b[i];
            }
        }
    }
}

struct Layer {
    q: Linear,
    k: Linear,
    v: Linear,
    o: Linear,
    ln1: Norm,
    up: Linear,
    down: Linear,
    ln2: Norm,
}

/// A loaded NLI cross-encoder.
pub struct NliModel {
    tok: tokenizers::Tokenizer,
    word: Vec<f32>,
    pos: Vec<f32>,
    ttype: Vec<f32>,
    ln_emb: Norm,
    layers: Vec<Layer>,
    head_dense: Option<Linear>,
    head_out: Linear,
    hidden: usize,
    heads: usize,
    max_pos: usize,
    pos_offset: usize,
    /// label name per output index (from config `id2label`).
    pub labels: Vec<String>,
    entail_idx: usize,
    /// SWP-R10: the evidence-gate thresholds (defaults 0.35 / 0.30). The executor reads these so
    /// a caller can pass custom thresholds and still have them take effect on the gate.
    pub min_entailment: f32,
    pub max_question_contra: f32,
}

/// Reads a safetensors file into named f32 tensors (F32 / F16 / BF16 accepted).
fn read_safetensors(path: &Path) -> Result<BTreeMap<String, (Vec<usize>, Vec<f32>)>> {
    let meta = std::fs::symlink_metadata(path).map_err(|e| bad(format!("checkpoint: {e}")))?;
    // SECURITY: no symlinks, bounded size (CWE-59, CWE-400).
    if !meta.is_file() || meta.len() > MAX_CHECKPOINT_BYTES {
        return Err(bad(
            "checkpoint must be a regular file under the size limit",
        ));
    }
    let bytes = std::fs::read(path).map_err(|e| bad(format!("checkpoint: {e}")))?;
    if bytes.len() < 8 {
        return Err(bad("checkpoint too short"));
    }
    let n = u64::from_le_bytes(bytes[..8].try_into().unwrap_or([0; 8])) as usize;
    if n > 16 << 20 || 8 + n > bytes.len() {
        return Err(bad("safetensors header length out of range"));
    }
    let header: serde_json::Value =
        serde_json::from_slice(&bytes[8..8 + n]).map_err(|_| bad("bad safetensors header"))?;
    let data = &bytes[8 + n..];
    let mut out = BTreeMap::new();
    for (name, v) in header.as_object().ok_or_else(|| bad("bad header"))? {
        if name == "__metadata__" {
            continue;
        }
        let dtype = v["dtype"].as_str().unwrap_or("");
        let shape: Vec<usize> = v["shape"]
            .as_array()
            .ok_or_else(|| bad("shape"))?
            .iter()
            .map(|x| x.as_u64().unwrap_or(0) as usize)
            .collect();
        let off = v["data_offsets"].as_array().ok_or_else(|| bad("offsets"))?;
        let (a, b) = (
            off[0].as_u64().unwrap_or(u64::MAX) as usize,
            off[1].as_u64().unwrap_or(0) as usize,
        );
        let count: usize = shape
            .iter()
            .try_fold(1usize, |acc, &d| acc.checked_mul(d))
            .ok_or_else(|| bad("shape overflow"))?;
        let width = match dtype {
            "F32" => 4,
            "F16" | "BF16" => 2,
            _ => continue, // position_ids (I64) and the like are not needed
        };
        // SECURITY: offsets must describe exactly this tensor inside the data block (CWE-1284).
        if a > b || b > data.len() || b - a != count * width {
            return Err(bad(format!("tensor {name} has inconsistent offsets")));
        }
        let raw = &data[a..b];
        let vals: Vec<f32> = match dtype {
            "F32" => raw
                .as_chunks::<4>()
                .0
                .iter()
                .map(|c| f32::from_le_bytes([c[0], c[1], c[2], c[3]]))
                .collect(),
            "F16" => raw
                .as_chunks::<2>()
                .0
                .iter()
                .map(|c| half::f16::from_le_bytes([c[0], c[1]]).to_f32())
                .collect(),
            _ => raw
                .as_chunks::<2>()
                .0
                .iter()
                .map(|c| half::bf16::from_le_bytes([c[0], c[1]]).to_f32())
                .collect(),
        };
        out.insert(name.clone(), (shape, vals));
    }
    Ok(out)
}

impl NliModel {
    /// Loads `config.json`, `tokenizer.json` and `model.safetensors` from `dir`.
    ///
    /// # Errors
    /// Missing files, unsupported architecture, out-of-range dimensions, or missing tensors.
    pub fn load(dir: &Path) -> Result<Self> {
        let cfg: serde_json::Value = serde_json::from_slice(
            &std::fs::read(dir.join("config.json")).map_err(|e| bad(format!("config: {e}")))?,
        )
        .map_err(|_| bad("bad config.json"))?;
        let mt = cfg["model_type"].as_str().unwrap_or("");
        let prefix = match mt {
            "roberta" => "roberta",
            "bert" => "bert",
            _ => {
                return Err(bad(format!(
                    "unsupported model_type {mt:?} (roberta or bert)"
                )))
            }
        };
        let get = |k: &str| cfg[k].as_u64().unwrap_or(0) as usize;
        let (hidden, heads, layers_n, max_pos) = (
            get("hidden_size"),
            get("num_attention_heads"),
            get("num_hidden_layers"),
            get("max_position_embeddings"),
        );
        // SECURITY: bounded dimensions (CWE-400).
        if hidden == 0
            || hidden > 4096
            || heads == 0
            || hidden % heads != 0
            || layers_n == 0
            || layers_n > 48
            || max_pos == 0
            || max_pos > 8192
        {
            return Err(bad("config dimensions out of range"));
        }
        let eps = cfg["layer_norm_eps"].as_f64().unwrap_or(1e-12) as f32;
        let mut labels: Vec<String> = Vec::new();
        if let Some(m) = cfg["id2label"].as_object() {
            let mut v: Vec<(usize, String)> = m
                .iter()
                .filter_map(|(k, v)| Some((k.parse().ok()?, v.as_str()?.to_lowercase())))
                .collect();
            v.sort();
            labels = v.into_iter().map(|x| x.1).collect();
        }
        let entail_idx = labels
            .iter()
            .position(|l| l.starts_with("entail"))
            .ok_or_else(|| bad("config has no entailment label"))?;
        let tok = tokenizers::Tokenizer::from_file(dir.join("tokenizer.json"))
            .map_err(|_| bad("bad tokenizer.json"))?;
        let mut t = read_safetensors(&dir.join("model.safetensors"))?;
        let mut take = |name: &str, shape: &[usize]| -> Result<Vec<f32>> {
            let (s, v) = t
                .remove(name)
                .ok_or_else(|| bad(format!("missing tensor {name}")))?;
            if s != shape {
                return Err(bad(format!(
                    "tensor {name} has shape {s:?}, expected {shape:?}"
                )));
            }
            Ok(v)
        };
        let vocab = tok.get_vocab_size(true);
        let p = prefix;
        let word = take(
            &format!("{p}.embeddings.word_embeddings.weight"),
            &[
                cfg["vocab_size"].as_u64().unwrap_or(vocab as u64) as usize,
                hidden,
            ],
        )?;
        let pos = take(
            &format!("{p}.embeddings.position_embeddings.weight"),
            &[max_pos, hidden],
        )?;
        let tt_n = get("type_vocab_size").max(1);
        let ttype = take(
            &format!("{p}.embeddings.token_type_embeddings.weight"),
            &[tt_n, hidden],
        )?;
        let ln_emb = Norm {
            g: take(&format!("{p}.embeddings.LayerNorm.weight"), &[hidden])?,
            b: take(&format!("{p}.embeddings.LayerNorm.bias"), &[hidden])?,
            eps,
        };
        let inter = get("intermediate_size");
        if inter == 0 || inter > 16384 {
            return Err(bad("intermediate_size out of range"));
        }
        let mut layers = Vec::with_capacity(layers_n);
        for i in 0..layers_n {
            let l = format!("{p}.encoder.layer.{i}");
            let mut mk = |n: &str, out: usize, inp: usize| -> Result<Linear> {
                Ok(Linear {
                    w: take(&format!("{l}.{n}.weight"), &[out, inp])?,
                    b: take(&format!("{l}.{n}.bias"), &[out])?,
                    out,
                    inp,
                })
            };
            let q = mk("attention.self.query", hidden, hidden)?;
            let k = mk("attention.self.key", hidden, hidden)?;
            let v = mk("attention.self.value", hidden, hidden)?;
            let o = mk("attention.output.dense", hidden, hidden)?;
            let up = mk("intermediate.dense", inter, hidden)?;
            let down = mk("output.dense", hidden, inter)?;
            let ln1 = Norm {
                g: take(&format!("{l}.attention.output.LayerNorm.weight"), &[hidden])?,
                b: take(&format!("{l}.attention.output.LayerNorm.bias"), &[hidden])?,
                eps,
            };
            let ln2 = Norm {
                g: take(&format!("{l}.output.LayerNorm.weight"), &[hidden])?,
                b: take(&format!("{l}.output.LayerNorm.bias"), &[hidden])?,
                eps,
            };
            layers.push(Layer {
                q,
                k,
                v,
                o,
                ln1,
                up,
                down,
                ln2,
            });
        }
        let n_labels = labels.len();
        let (head_dense, head_out) = if prefix == "roberta" {
            (
                Some(Linear {
                    w: take("classifier.dense.weight", &[hidden, hidden])?,
                    b: take("classifier.dense.bias", &[hidden])?,
                    out: hidden,
                    inp: hidden,
                }),
                Linear {
                    w: take("classifier.out_proj.weight", &[n_labels, hidden])?,
                    b: take("classifier.out_proj.bias", &[n_labels])?,
                    out: n_labels,
                    inp: hidden,
                },
            )
        } else {
            (
                Some(Linear {
                    w: take("bert.pooler.dense.weight", &[hidden, hidden])?,
                    b: take("bert.pooler.dense.bias", &[hidden])?,
                    out: hidden,
                    inp: hidden,
                }),
                Linear {
                    w: take("classifier.weight", &[n_labels, hidden])?,
                    b: take("classifier.bias", &[n_labels])?,
                    out: n_labels,
                    inp: hidden,
                },
            )
        };
        // RoBERTa positions start after the padding index (padding_idx + 1).
        let pos_offset = if prefix == "roberta" {
            cfg["pad_token_id"].as_u64().unwrap_or(1) as usize + 1
        } else {
            0
        };
        Ok(NliModel {
            tok,
            word,
            pos,
            ttype,
            ln_emb,
            layers,
            head_dense,
            head_out,
            hidden,
            heads,
            max_pos,
            pos_offset,
            labels,
            entail_idx,
            // SWP-R10 defaults; EvidenceCheck::open sets them from the extras.
            min_entailment: crate::sweep_plus::DEFAULT_MIN_EVIDENCE_ENTAILMENT,
            max_question_contra: crate::sweep_plus::DEFAULT_MAX_QUESTION_CONTRADICTION,
        })
    }

    /// Replaces every encoder projection with its ternary (1.58-bit) version.
    pub fn ternarize(&mut self) {
        for l in &mut self.layers {
            for lin in [
                &mut l.q,
                &mut l.k,
                &mut l.v,
                &mut l.o,
                &mut l.up,
                &mut l.down,
            ] {
                lin.ternarize();
            }
        }
    }

    /// Token ids for a (premise, hypothesis) pair, truncated to the model's positions.
    ///
    /// # Errors
    /// Tokenizer failure.
    pub fn pair_ids(&self, premise: &str, hypothesis: &str) -> Result<Vec<u32>> {
        let enc = self
            .tok
            .encode((premise, hypothesis), true)
            .map_err(|_| bad("tokenizer failed"))?;
        let mut ids = enc.get_ids().to_vec();
        let limit = self.max_pos - self.pos_offset;
        if ids.len() > limit {
            // SECURITY/CORRECTNESS: keep the start of the premise and the whole hypothesis tail;
            // simple head truncation keeps the classifier token at index 0.
            let tail = ids[ids.len() - (limit / 2)..].to_vec();
            ids.truncate(limit - tail.len());
            ids.extend(tail);
        }
        Ok(ids)
    }

    /// Label logits for token ids from [`Self::pair_ids`].
    ///
    /// # Errors
    /// Empty input or an id outside the vocabulary.
    pub fn logits_for_ids(&self, ids: &[u32]) -> Result<Vec<f32>> {
        let (h, n) = (self.hidden, ids.len());
        if n == 0 || n + self.pos_offset > self.max_pos {
            return Err(bad("bad input length"));
        }
        let vocab = self.word.len() / h;
        let mut x = vec![0f32; n * h];
        for (t, &id) in ids.iter().enumerate() {
            let id = id as usize;
            if id >= vocab {
                return Err(bad("token id outside vocabulary"));
            }
            let p = t + self.pos_offset;
            for d in 0..h {
                x[t * h + d] = self.word[id * h + d] + self.pos[p * h + d] + self.ttype[d];
            }
        }
        self.ln_emb.apply(&mut x);
        let hd = h / self.heads;
        let scale = 1.0 / (hd as f32).sqrt();
        for l in &self.layers {
            let (q, k, v) = (l.q.apply(&x, n), l.k.apply(&x, n), l.v.apply(&x, n));
            let mut ctx = vec![0f32; n * h];
            for head in 0..self.heads {
                let off = head * hd;
                for i in 0..n {
                    let mut sc: Vec<f32> = (0..n)
                        .map(|j| {
                            (0..hd)
                                .map(|d| q[i * h + off + d] * k[j * h + off + d])
                                .sum::<f32>()
                                * scale
                        })
                        .collect();
                    let m = sc.iter().copied().fold(f32::NEG_INFINITY, f32::max);
                    let mut s = 0f32;
                    for v in sc.iter_mut() {
                        *v = (*v - m).exp();
                        s += *v;
                    }
                    for j in 0..n {
                        let w = sc[j] / s;
                        for d in 0..hd {
                            ctx[i * h + off + d] += w * v[j * h + off + d];
                        }
                    }
                }
            }
            let a = l.o.apply(&ctx, n);
            for i in 0..x.len() {
                x[i] += a[i];
            }
            l.ln1.apply(&mut x);
            let mut u = l.up.apply(&x, n);
            for z in u.iter_mut() {
                // exact (erf) GELU, as in the reference implementation
                *z = 0.5 * *z * (1.0 + erf(*z / std::f32::consts::SQRT_2));
            }
            let dn = l.down.apply(&u, n);
            for i in 0..x.len() {
                x[i] += dn[i];
            }
            l.ln2.apply(&mut x);
        }
        let cls = &x[..h];
        let mut pooled = match &self.head_dense {
            Some(d) => d.apply(cls, 1),
            None => cls.to_vec(),
        };
        for z in pooled.iter_mut() {
            *z = z.tanh();
        }
        Ok(self.head_out.apply(&pooled, 1))
    }

    /// Label probabilities (softmax over logits) for a (premise, hypothesis) pair.
    ///
    /// # Errors
    /// As [`Self::logits_for_ids`].
    pub fn classify(&self, premise: &str, hypothesis: &str) -> Result<Vec<f32>> {
        let l = self.logits_for_ids(&self.pair_ids(premise, hypothesis)?)?;
        let m = l.iter().copied().fold(f32::NEG_INFINITY, f32::max);
        let e: Vec<f32> = l.iter().map(|x| (x - m).exp()).collect();
        let s: f32 = e.iter().sum();
        Ok(e.into_iter().map(|x| x / s).collect())
    }

    /// Entailment probability of `claim` given `source`.
    ///
    /// # Errors
    /// As [`Self::classify`].
    pub fn entailment(&self, source: &str, claim: &str) -> Result<f32> {
        Ok(self.classify(source, claim)?[self.entail_idx])
    }
}

/// erf via the Numerical Recipes Chebyshev erfc approximation (fractional error < 1.2e-7).
fn erf(x: f32) -> f32 {
    let x = x as f64;
    let z = x.abs();
    let t = 1.0 / (1.0 + 0.5 * z);
    let r = t
        * (-z * z - 1.265_512_23
            + t * (1.000_023_68
                + t * (0.374_091_96
                    + t * (0.096_784_18
                        + t * (-0.186_288_06
                            + t * (0.278_868_07
                                + t * (-1.135_203_98
                                    + t * (1.488_515_87
                                        + t * (-0.822_152_23 + t * 0.170_872_77)))))))))
            .exp();
    (if x >= 0.0 { 1.0 - r } else { r - 1.0 }) as f32
}

/// One claim with its cited source slice.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CitedClaim {
    pub claim: String,
    pub path: String,
    pub lines: (usize, usize),
    pub source: String,
}

/// Verdict for one cited claim.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CitationVerdict {
    pub claim: String,
    pub path: String,
    pub entailment: f32,
    pub contradiction: f32,
    /// True when entailment < [`ENTAILMENT_THRESHOLD`].
    pub flagged: bool,
}

/// Reads lines `a..=b` (1-based) of `rel` inside `root`.
fn read_slice(root: &Path, rel: &str, a: usize, b: usize) -> Result<String> {
    let p = Path::new(rel);
    // SECURITY: relative, no `..`, no root/prefix components (CWE-22).
    if p.is_absolute()
        || p.components()
            .any(|c| !matches!(c, Component::Normal(_) | Component::CurDir))
    {
        return Err(bad(format!(
            "cited path {rel:?} must be relative and inside the project"
        )));
    }
    let full = root.join(p);
    let meta = std::fs::symlink_metadata(&full)
        .map_err(|_| bad(format!("cited file {rel:?} not found")))?;
    // SECURITY: no symlinks, regular file, bounded (CWE-59, CWE-400).
    if !meta.is_file() || meta.len() > MAX_CITED_FILE {
        return Err(bad(format!(
            "cited file {rel:?} is not a regular file under the limit"
        )));
    }
    let text = std::fs::read_to_string(&full).map_err(|_| bad("cited file is not UTF-8"))?;
    if a == 0 || b < a || b - a > 200 {
        return Err(bad("bad line range"));
    }
    Ok(text
        .lines()
        .skip(a - 1)
        .take(b - a + 1)
        .collect::<Vec<_>>()
        .join("\n"))
}

/// Finds every sentence in `answer` that cites `[text](path#La-Lb)` (or `#La`) and pairs the
/// sentence (link markup removed) with the cited lines.
///
/// # Errors
/// A cited path outside the root, missing, a symlink, or too large.
pub fn cited_claims(answer: &str, root: &Path) -> Result<Vec<CitedClaim>> {
    if answer.len() > 256 * 1024 {
        return Err(bad("answer too large"));
    }
    let mut out = Vec::new();
    for sent in split_sentences(answer) {
        let sent = sent.as_str();
        let mut rest = sent;
        let mut plain = String::new();
        let mut cites = Vec::new();
        while let Some(i) = rest.find('[') {
            plain.push_str(&rest[..i]);
            let after = &rest[i + 1..];
            let (Some(j), true) = (after.find("]("), true) else {
                plain.push_str(&rest[i..]);
                rest = "";
                break;
            };
            let Some(k) = after[j + 2..].find(')') else {
                plain.push_str(&rest[i..]);
                rest = "";
                break;
            };
            let label = &after[..j];
            let target = &after[j + 2..j + 2 + k];
            // A citation link's label is a marker ("[1]", "[cache]"), not part of the claim;
            // other links keep their label text.
            if !target.contains("#L") {
                plain.push_str(label);
            }
            if let Some((path, frag)) = target.split_once("#L") {
                let (a, b) = match frag.split_once("-L") {
                    Some((a, b)) => (a.parse::<usize>().ok(), b.parse::<usize>().ok()),
                    None => (frag.parse::<usize>().ok(), frag.parse::<usize>().ok()),
                };
                if let (Some(a), Some(b)) = (a, b) {
                    cites.push((path.to_string(), a, b));
                }
            }
            rest = &after[j + 2 + k + 1..];
        }
        plain.push_str(rest);
        let claim = plain
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ")
            .replace(" .", ".")
            .replace(" ,", ",");
        for (path, a, b) in cites {
            let source = read_slice(root, &path, a, b)?;
            out.push(CitedClaim {
                claim: claim.clone(),
                path,
                lines: (a, b),
                source,
            });
        }
    }
    Ok(out)
}

/// Splits text into sentences at `.`, `!` or `?` followed by whitespace (or the end) and at
/// newlines, never inside `[...]` or `(...)` (so link targets like `a.md#L4` stay whole).
fn split_sentences(t: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut depth = 0i32;
    let chars: Vec<char> = t.chars().collect();
    for (i, &c) in chars.iter().enumerate() {
        cur.push(c);
        match c {
            '[' | '(' => depth += 1,
            ']' | ')' => depth = (depth - 1).max(0),
            _ => {}
        }
        let end = c == '\n'
            || (depth == 0
                && matches!(c, '.' | '!' | '?')
                && chars.get(i + 1).is_none_or(|n| n.is_whitespace()));
        if end {
            if !cur.trim().is_empty() {
                out.push(std::mem::take(&mut cur));
            } else {
                cur.clear();
            }
        }
    }
    if !cur.trim().is_empty() {
        out.push(cur);
    }
    out
}

/// Scores every cited claim; flags those the cited slice does not entail.
///
/// # Errors
/// Model errors.
pub fn verify_citations(model: &NliModel, claims: &[CitedClaim]) -> Result<Vec<CitationVerdict>> {
    let ci = model.labels.iter().position(|l| l.starts_with("contra"));
    claims
        .iter()
        .map(|c| {
            let p = model.classify(&c.source, &c.claim)?;
            let e = p[model.entail_idx];
            Ok(CitationVerdict {
                claim: c.claim.clone(),
                path: c.path.clone(),
                entailment: e,
                contradiction: ci.map_or(0.0, |i| p[i]),
                flagged: e < ENTAILMENT_THRESHOLD,
            })
        })
        .collect()
}
