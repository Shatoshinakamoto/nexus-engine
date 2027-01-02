// =============================================================================
// File: crates/nexus-runtime/examples/switch_fidelity.rs
// Purpose: how much does a switch change the answers of a model? Many switches (`NEXUS_CPU_KERNELS`,
//          `NEXUS_PANEL_KERNELS`, `NEXUS_MLA_BLOCK`, `NEXUS_LOWBIT_NATIVE`, ...) are read once per process, so one
//          process cannot compare two settings. This tool runs twice: `save` writes the scores of every next token along
//          a text, `compare` runs with the other setting and says how far its scores are from the saved ones. Both
//          also print how long the model took to read the text.
//          Written for BML-13 (whole-number kernels) and BML-14 (latent attention). Study tool, not part of the product.
// Usage:   switch_fidelity MODEL TEXT POSITIONS save|compare FILE
//          (docs/commands/switch-fidelity.md)
// Inputs:  a model, a text file and, for `compare`, the file of an earlier `save`. Outputs: that file, or one JSON line.
// Trust boundaries: the model goes through the engine's own loader; the saved file is checked before use.
// Security controls:
//   - CWE-400: 256 KiB of text and 1,024 positions at most; scores are written and read one position at a time.
//   - CWE-20: a saved file for another text, another vocabulary or of another length is refused.
//   - CWE-200: the output names files without their folders.
// Dependencies: `nexus_runtime`, `serde_json` (output line).
// Remove: delete this file and docs/commands/switch-fidelity.md.
// =============================================================================

use nexus_runtime::NexusEngine;
use std::io::{Read, Write};
use std::path::Path;

type Failure = Box<dyn std::error::Error>;

/// First bytes of a saved file; the number is the version of the layout.
const MAGIC: &[u8; 8] = b"NXSWFID1";

/// Most text bytes that are read.
const MAX_TEXT: u64 = 256 * 1024;

/// Tokens per pass through the model.
const BLOCK: usize = 64;

/// The beginning of a saved file: layout, vocabulary, positions and a fingerprint of the token ids. Two files can only
/// be compared when all of it is equal.
fn header(vocab: usize, ids: &[u32]) -> Vec<u8> {
    // FNV-1a. It guards against mixed-up files, not against forgery.
    let print = ids.iter().fold(0xcbf2_9ce4_8422_2325u64, |h, &id| {
        (h ^ u64::from(id)).wrapping_mul(0x100_0000_01b3)
    });
    let mut out = MAGIC.to_vec();
    for number in [vocab as u64, ids.len() as u64, print] {
        out.extend(number.to_le_bytes());
    }
    out
}

/// Probabilities of the next token, in `f64` because the differences of interest are small.
fn softmax(scores: &[f32]) -> Vec<f64> {
    let max = f64::from(scores.iter().copied().fold(f32::NEG_INFINITY, f32::max));
    let mut p: Vec<f64> = scores.iter().map(|&s| (f64::from(s) - max).exp()).collect();
    let sum: f64 = p.iter().sum();
    p.iter_mut().for_each(|x| *x /= sum);
    p
}

/// The token with the highest score, the first one among equals.
fn top(p: &[f64]) -> usize {
    (0..p.len()).fold(0, |best, i| if p[i] > p[best] { i } else { best })
}

/// What `compare` adds up over the positions.
#[derive(Default)]
struct Comparison {
    /// Kullback-Leibler divergence of this run from the saved one, in nats, per position.
    kl: Vec<f64>,
    same_top: usize,
    same_bits: usize,
    /// Sums of the surprise (negative logarithm of the probability) at the token that really came next.
    surprise: [f64; 2],
    /// Largest difference of a score, as a share of the range of the saved scores.
    worst: f32,
}

impl Comparison {
    /// Adds one position: the `saved` and the `new` scores, and the token that follows in the text, if there is one.
    fn add(&mut self, saved: &[f32], new: &[f32], next: Option<u32>) {
        let (p, q) = (softmax(saved), softmax(new));
        let kl: f64 = p
            .iter()
            .zip(&q)
            .filter(|(p, _)| **p > 0.0)
            .map(|(p, q)| p * (p / q.max(f64::MIN_POSITIVE)).ln())
            .sum();
        self.kl.push(kl.max(0.0));
        self.same_top += usize::from(top(&p) == top(&q));
        self.same_bits += usize::from(
            saved
                .iter()
                .zip(new)
                .all(|(a, b)| a.to_bits() == b.to_bits()),
        );
        if let Some(token) = next.map(|t| t as usize).filter(|&t| t < p.len()) {
            self.surprise[0] -= p[token].max(f64::MIN_POSITIVE).ln();
            self.surprise[1] -= q[token].max(f64::MIN_POSITIVE).ln();
        }
        let (low, high) = saved
            .iter()
            .fold((f32::INFINITY, f32::NEG_INFINITY), |(l, h), &x| {
                (l.min(x), h.max(x))
            });
        let apart = saved.iter().zip(new).map(|(a, b)| (a - b).abs());
        self.worst = self.worst.max(apart.fold(0.0, f32::max) / (high - low));
    }

    fn report(mut self, model: &str) -> serde_json::Value {
        let n = self.kl.len();
        self.kl.sort_by(f64::total_cmp);
        let perplexity = |sum: f64| (sum / (n.max(2) - 1) as f64).exp();
        serde_json::json!({
            "model": model,
            "positions": n,
            "same_bits": self.same_bits,
            "same_top_token": self.same_top,
            "mean_kl": self.kl.iter().sum::<f64>() / n as f64,
            "p99_kl": self.kl[(n * 99 / 100).min(n - 1)],
            "max_kl": self.kl[n - 1],
            "worst_score_difference_of_range": self.worst,
            "perplexity_saved": perplexity(self.surprise[0]),
            "perplexity_now": perplexity(self.surprise[1]),
        })
    }
}

fn main() -> Result<(), Failure> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let [model, text, positions, action, path] = &args[..] else {
        return Err("usage: switch_fidelity MODEL TEXT POSITIONS save|compare FILE".into());
    };
    let save = match action.as_str() {
        "save" => true,
        "compare" => false,
        _ => return Err("the fourth argument must be `save` or `compare`".into()),
    };
    // SECURITY: bounded work (CWE-400).
    let positions = positions.parse::<usize>()?.clamp(2, 1024);
    let mut raw = Vec::new();
    std::fs::File::open(text)?
        .take(MAX_TEXT)
        .read_to_end(&mut raw)?;
    let engine = NexusEngine::load(Path::new(model), Some(positions as u64 + 8))?;
    let mut ids = engine.prompt_token_ids(&String::from_utf8_lossy(&raw))?;
    if ids.len() < positions {
        return Err(format!("the text has only {} tokens", ids.len()).into());
    }
    ids.truncate(positions);
    let vocab = engine.manifest().architecture.vocab_size;
    let header = header(vocab, &ids);

    let mut writer = None;
    let mut reader = None;
    if save {
        let mut file = std::io::BufWriter::new(std::fs::File::create(path)?);
        file.write_all(&header)?;
        writer = Some(file);
    } else {
        let mut file = std::io::BufReader::new(std::fs::File::open(path)?);
        let mut found = vec![0u8; header.len()];
        file.read_exact(&mut found)?;
        // SECURITY: only scores of the same text and vocabulary are compared (CWE-20).
        if found != header {
            return Err("the saved file belongs to another text, model or length".into());
        }
        reader = Some(file);
    }

    let mut state = engine.new_state()?;
    let mut result = Comparison::default();
    let mut bytes = vec![0u8; vocab * 4];
    let mut read_s = 0.0;
    for (k, block) in ids.chunks(BLOCK).enumerate() {
        let start = std::time::Instant::now();
        let rows = engine.forward_chain(block, k * BLOCK, &mut state, true)?;
        read_s += start.elapsed().as_secs_f64();
        for (i, scores) in rows.iter().enumerate() {
            if scores.len() != vocab {
                return Err(
                    "the model returned another number of scores than its vocabulary".into(),
                );
            }
            if let Some(file) = &mut writer {
                for s in scores {
                    file.write_all(&s.to_le_bytes())?;
                }
            }
            if let Some(file) = &mut reader {
                file.read_exact(&mut bytes)?;
                let words = bytes.as_chunks::<4>().0;
                let saved: Vec<f32> = words.iter().map(|b| f32::from_le_bytes(*b)).collect();
                result.add(&saved, scores, ids.get(k * BLOCK + i + 1).copied());
            }
        }
    }
    let name = Path::new(model)
        .file_name()
        .map_or_else(String::new, |n| n.to_string_lossy().into_owned());
    if let Some(mut file) = writer {
        file.flush()?;
        let line = serde_json::json!({
            "model": name, "positions": positions, "vocabulary": vocab, "read_s": read_s,
        });
        println!("{line}");
    } else {
        let mut line = result.report(&name);
        line["read_s"] = read_s.into();
        println!("{line}");
    }
    Ok(())
}
