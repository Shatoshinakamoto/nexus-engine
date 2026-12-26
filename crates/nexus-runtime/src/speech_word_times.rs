// =============================================================================
// File: crates/nexus-runtime/src/speech_word_times.rs
// @security NIST SP 800-53 SI-7 / SI-10 / SC-5, CWE-20 / CWE-400 / CWE-502 (detail below)
// Purpose: A time for every word of a Whisper transcript (DSV-50). Whisper itself only gives times for whole
//          segments. Its decoder looks at the part of the sound it is writing down, though, so the times can be read
//          from the cross-attention: a few "alignment heads" follow the sound closely, and dynamic time warping turns
//          their pattern into one moving line through the recording.
// Method:  the one published with Whisper (openai/whisper `timing.py`, MIT): median filter over time, normalised heads,
//          dynamic time warping, words cut at spaces, punctuation joined to its word. Checked against the reference
//          implementation (docs/features/media-tools.md, section "Test evidence").
// Why a second decoder: `candle-transformers` does not hand out attention weights, and its layers are private. This
//          file runs the decoder once over the finished text of a window, with the same weights.
// Inputs:  the model folder (local), the encoder output and the token ids of one window.
// Outputs: `Word { text, start, end, confidence }`, seconds inside the window.
// Trust boundary: the folder was installed by the person; the sound behind the encoder output is client controlled.
// Security controls:
//   - CWE-502: safetensors only. NIST SI-7: the file must have the digest of the model that wrote the text.
//   - CWE-400 / NIST SC-5: at most `MAX_TOKENS` tokens of one window; the warping table is tokens x 1500.
//   - CWE-20: shapes come from the model's own config and a mismatch is a refusal, not a panic.
// Dependencies: candle and tokenizers (already pinned).
// =============================================================================

use std::collections::HashMap;
use std::path::Path;

use candle_core::{DType, Device, Tensor, D};
use candle_transformers::models::whisper::Config;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokenizers::Tokenizer;

/// Seconds one encoder step stands for.
const STEP: f32 = 0.02;
/// Width of the median filter over time (steps).
const MEDIAN: usize = 7;
/// Whisper's own text context.
const MAX_TOKENS: usize = 448;

/// One spoken word.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Word {
    /// The word with its punctuation, without spaces around it.
    pub text: String,
    /// Seconds from the start of the recording.
    pub start: f32,
    pub end: f32,
    /// Mean probability the model gave the pieces of this word (0..=1). It is the model's own belief, not a
    /// measured accuracy.
    pub confidence: f32,
}

/// The decoder of one Whisper model, with its attention open.
pub struct Aligner {
    t: HashMap<String, Tensor>,
    layers: usize,
    heads: usize,
    /// `(layer, head)` pairs that follow the sound.
    align: Vec<(usize, usize)>,
    /// Digest of the weights file, to match the transcriber.
    pub sha256: String,
}

fn ce(e: candle_core::Error) -> String {
    format!(
        "word-times-failed:{}",
        e.to_string().chars().take(80).collect::<String>()
    )
}

/// The published alignment heads (`alignment_heads` in each model's `generation_config.json`), read from the folder
/// when the file is there. Else: every head of the upper half of the decoder, the default of the reference.
fn alignment_heads(dir: &Path, layers: usize, heads: usize) -> Vec<(usize, usize)> {
    #[derive(Deserialize)]
    struct Gen {
        alignment_heads: Option<Vec<[usize; 2]>>,
    }
    let listed = std::fs::read(dir.join("generation_config.json"))
        .ok()
        .and_then(|b| serde_json::from_slice::<Gen>(&b).ok())
        .and_then(|g| g.alignment_heads)
        .unwrap_or_default();
    // SECURITY: a pair outside the model is dropped instead of being used as an index (CWE-129).
    let good: Vec<(usize, usize)> = listed
        .into_iter()
        .map(|[l, h]| (l, h))
        .filter(|(l, h)| *l < layers && *h < heads)
        .collect();
    if !good.is_empty() {
        return good;
    }
    (layers / 2..layers)
        .flat_map(|l| (0..heads).map(move |h| (l, h)))
        .collect()
}

impl Aligner {
    /// Loads the decoder half of a Whisper folder.
    ///
    /// # Errors
    /// A fixed reason; `weights-changed` when the file is no longer the one the transcriber loaded.
    pub fn load(dir: &Path, config: &Config, expect_sha256: &str) -> Result<Self, String> {
        let bytes = std::fs::read(dir.join("model.safetensors"))
            .map_err(|_| "weights-unreadable".to_string())?;
        // SECURITY: both halves must come from the same file (NIST SI-7).
        let sha256 = hex::encode(Sha256::digest(&bytes));
        if sha256 != expect_sha256 {
            return Err("weights-changed".into());
        }
        let all = candle_core::safetensors::load_buffer(&bytes, &Device::Cpu)
            .map_err(|_| "weights-invalid".to_string())?;
        let mut t = HashMap::new();
        for (name, x) in all {
            let short = name.strip_prefix("model.").unwrap_or(&name);
            if let Some(n) = short.strip_prefix("decoder.") {
                t.insert(n.to_string(), x.to_dtype(DType::F32).map_err(ce)?);
            }
        }
        let (layers, heads) = (config.decoder_layers, config.decoder_attention_heads);
        if layers == 0 || heads == 0 || !config.d_model.is_multiple_of(heads) {
            return Err("config-invalid".into());
        }
        Ok(Self {
            t,
            layers,
            heads,
            align: alignment_heads(dir, layers, heads),
            sha256,
        })
    }

    fn get(&self, name: &str) -> Result<&Tensor, String> {
        self.t
            .get(name)
            .ok_or_else(|| "weights-incomplete".to_string())
    }

    fn linear(&self, x: &Tensor, name: &str) -> Result<Tensor, String> {
        let w = self.get(&format!("{name}.weight"))?.t().map_err(ce)?;
        let y = x.matmul(&w).map_err(ce)?;
        match self.t.get(&format!("{name}.bias")) {
            Some(b) => y.broadcast_add(b).map_err(ce),
            None => Ok(y),
        }
    }

    fn norm(&self, x: &Tensor, name: &str) -> Result<Tensor, String> {
        let f = || -> candle_core::Result<Tensor> {
            let x = x.broadcast_sub(&x.mean_keepdim(D::Minus1)?)?;
            x.broadcast_div(&(x.sqr()?.mean_keepdim(D::Minus1)? + 1e-5)?.sqrt()?)
        };
        f().map_err(ce)?
            .broadcast_mul(self.get(&format!("{name}.weight"))?)
            .map_err(ce)?
            .broadcast_add(self.get(&format!("{name}.bias"))?)
            .map_err(ce)
    }

    /// Multi-head attention; also gives the scores before the softmax, `[heads, queries, keys]`.
    fn attend(
        &self,
        x: &Tensor,
        kv: &Tensor,
        mask: Option<&Tensor>,
        name: &str,
    ) -> Result<(Tensor, Tensor), String> {
        let split = |t: Tensor| -> candle_core::Result<Tensor> {
            let (n, d) = t.dims2()?;
            t.reshape((n, self.heads, d / self.heads))?
                .transpose(0, 1)?
                .contiguous()
        };
        let q = split(self.linear(x, &format!("{name}.q_proj"))?).map_err(ce)?;
        let k = split(self.linear(kv, &format!("{name}.k_proj"))?).map_err(ce)?;
        let v = split(self.linear(kv, &format!("{name}.v_proj"))?).map_err(ce)?;
        let scale = 1.0 / (k.dim(D::Minus1).map_err(ce)? as f64).sqrt();
        let f = || -> candle_core::Result<(Tensor, Tensor)> {
            let mut s = (q.matmul(&k.transpose(1, 2)?.contiguous()?)? * scale)?;
            if let Some(m) = mask {
                s = s.broadcast_add(m)?;
            }
            let y = candle_nn::ops::softmax_last_dim(&s)?.matmul(&v)?;
            let (h, n, d) = y.dims3()?;
            Ok((y.transpose(0, 1)?.contiguous()?.reshape((n, h * d))?, s))
        };
        let (y, s) = f().map_err(ce)?;
        Ok((self.linear(&y, &format!("{name}.out_proj"))?, s))
    }

    /// Runs the decoder over `tokens` and returns the scores of the alignment heads and the logits.
    fn scores(&self, tokens: &[u32], audio: &Tensor) -> Result<(Vec<Tensor>, Tensor), String> {
        let n = tokens.len();
        let ids = Tensor::new(tokens, &Device::Cpu).map_err(ce)?;
        let emb = self.get("embed_tokens.weight")?;
        let pos = self
            .get("embed_positions.weight")?
            .narrow(0, 0, n)
            .map_err(ce)?;
        let mut x = emb
            .index_select(&ids, 0)
            .and_then(|e| e + pos)
            .map_err(ce)?;
        let mask: Vec<f32> = (0..n * n)
            .map(|i| {
                if i % n > i / n {
                    f32::NEG_INFINITY
                } else {
                    0.0
                }
            })
            .collect();
        let mask = Tensor::from_vec(mask, (n, n), &Device::Cpu).map_err(ce)?;
        let mut kept = vec![None; self.align.len()];
        for l in 0..self.layers {
            let p = format!("layers.{l}");
            let h = self.norm(&x, &format!("{p}.self_attn_layer_norm"))?;
            let (y, _) = self.attend(&h, &h, Some(&mask), &format!("{p}.self_attn"))?;
            x = (x + y).map_err(ce)?;
            let h = self.norm(&x, &format!("{p}.encoder_attn_layer_norm"))?;
            let (y, s) = self.attend(&h, audio, None, &format!("{p}.encoder_attn"))?;
            for (slot, (al, ah)) in kept.iter_mut().zip(&self.align) {
                if *al == l {
                    *slot = Some(s.get(*ah).map_err(ce)?);
                }
            }
            x = (x + y).map_err(ce)?;
            let h = self.norm(&x, &format!("{p}.final_layer_norm"))?;
            let h = self
                .linear(&h, &format!("{p}.fc1"))?
                .gelu_erf()
                .map_err(ce)?;
            x = (x + self.linear(&h, &format!("{p}.fc2"))?).map_err(ce)?;
        }
        let x = self.norm(&x, "layer_norm")?;
        let logits = x.matmul(&emb.t().map_err(ce)?).map_err(ce)?;
        Ok((kept.into_iter().flatten().collect(), logits))
    }

    /// Finds the words of one window. `prompt` is the start sequence up to and including "no timestamps", `text` the
    /// text tokens the transcriber wrote, `secs` the length of the window's sound.
    ///
    /// # Errors
    /// A fixed reason. An empty text gives an empty list.
    pub fn words(
        &self,
        tokenizer: &Tokenizer,
        audio: &Tensor,
        prompt: &[u32],
        text: &[u32],
        eot: u32,
        language: &str,
        secs: f32,
    ) -> Result<Vec<Word>, String> {
        if text.is_empty() {
            return Ok(Vec::new());
        }
        let mut tokens = prompt.to_vec();
        tokens.extend_from_slice(text);
        tokens.push(eot);
        // SECURITY: never past the model's own context (CWE-129, CWE-400).
        if prompt.is_empty() || tokens.len() > MAX_TOKENS {
            return Err("text-too-long".into());
        }
        let audio = audio.squeeze(0).map_err(ce)?;
        let steps = ((secs / STEP).round() as usize).clamp(1, audio.dim(0).map_err(ce)?);
        let (heads, logits) = self.scores(&tokens, &audio)?;
        if heads.is_empty() {
            return Err("alignment-heads-missing".into());
        }
        // Rows: from "no timestamps" (it predicts the first piece) to the last piece (it predicts the end).
        let first = prompt.len() - 1;
        let rows = text.len() + 1;
        let mut cost = vec![0f32; rows * steps];
        for h in &heads {
            let all = h.to_vec2::<f32>().map_err(ce)?;
            let mut m: Vec<Vec<f32>> = all.iter().map(|r| attention_row(&r[..steps])).collect();
            normalise_columns(&mut m, steps);
            for (r, row) in m[first..first + rows].iter().enumerate() {
                for (c, v) in cost[r * steps..].iter_mut().zip(row) {
                    *c -= v / heads.len() as f32;
                }
            }
        }
        let starts = warp(&cost, rows, steps);
        // How sure the model was of each piece.
        let probs =
            candle_nn::ops::softmax_last_dim(&logits.narrow(0, first, text.len()).map_err(ce)?)
                .and_then(|p| p.to_vec2::<f32>())
                .map_err(ce)?;
        let mut out = Vec::new();
        for (from, to, word) in split_words(tokenizer, text, language) {
            let p = (from..to)
                .map(|i| probs[i].get(text[i] as usize).copied().unwrap_or(0.0))
                .sum::<f32>()
                / (to - from) as f32;
            out.push(Word {
                text: word,
                start: starts[from] as f32 * STEP,
                end: starts[to] as f32 * STEP,
                confidence: p.clamp(0.0, 1.0),
            });
        }
        merge_punctuation(&mut out);
        shorten_long_words(&mut out);
        for w in &mut out {
            w.text = w.text.trim().to_string();
            w.end = w.end.clamp(w.start, secs.max(w.start));
        }
        out.retain(|w| !w.text.is_empty());
        Ok(out)
    }
}

/// Median filter over time, then the softmax, for one row of scores.
fn attention_row(r: &[f32]) -> Vec<f32> {
    let n = r.len();
    let half = MEDIAN / 2;
    let smooth: Vec<f32> = (0..n)
        .map(|i| {
            if n <= half {
                return r[i];
            }
            // Mirrored edges, as the reference pads.
            let mut w: Vec<f32> = (0..MEDIAN)
                .map(|k| {
                    let j = i as isize + k as isize - half as isize;
                    let j = if j < 0 { -j } else { j } as usize;
                    r[if j >= n { 2 * (n - 1) - j } else { j }]
                })
                .collect();
            w.sort_by(f32::total_cmp);
            w[half]
        })
        .collect();
    let max = smooth.iter().copied().fold(f32::NEG_INFINITY, f32::max);
    let e: Vec<f32> = smooth.iter().map(|v| (v - max).exp()).collect();
    let sum: f32 = e.iter().sum();
    e.into_iter().map(|v| v / sum.max(1e-30)).collect()
}

/// Every time step gets mean 0 and deviation 1 over the tokens, so loud heads do not outvote the others.
fn normalise_columns(m: &mut [Vec<f32>], steps: usize) {
    let n = m.len() as f32;
    for c in 0..steps {
        let mean = m.iter().map(|r| r[c]).sum::<f32>() / n;
        let var = m.iter().map(|r| (r[c] - mean).powi(2)).sum::<f32>() / n;
        let sd = var.sqrt().max(1e-12);
        m.iter_mut().for_each(|r| r[c] = (r[c] - mean) / sd);
    }
}

/// Dynamic time warping: the cheapest path that only moves down and right. Gives the step at which each row starts.
fn warp(cost: &[f32], rows: usize, steps: usize) -> Vec<usize> {
    let w = steps + 1;
    let mut acc = vec![f32::INFINITY; (rows + 1) * w];
    let mut from = vec![0u8; (rows + 1) * w];
    acc[0] = 0.0;
    for r in 1..=rows {
        for c in 1..=steps {
            let (diag, up, left) = (
                acc[(r - 1) * w + c - 1],
                acc[(r - 1) * w + c],
                acc[r * w + c - 1],
            );
            let (best, dir) = if diag < up && diag < left {
                (diag, 0)
            } else if up < diag && up < left {
                (up, 1)
            } else {
                (left, 2)
            };
            acc[r * w + c] = cost[(r - 1) * steps + c - 1] + best;
            from[r * w + c] = dir;
        }
    }
    let mut starts = vec![0usize; rows];
    let (mut r, mut c) = (rows, steps);
    while r > 0 && c > 0 {
        // Walking back, the last write of a row is its first step.
        starts[r - 1] = c - 1;
        match from[r * w + c] {
            0 => {
                r -= 1;
                c -= 1;
            }
            1 => r -= 1,
            _ => c -= 1,
        }
    }
    starts
}

/// Cuts the pieces into words: `(first piece, one past the last piece, text)`.
fn split_words(tk: &Tokenizer, ids: &[u32], language: &str) -> Vec<(usize, usize, String)> {
    // First into parts that are whole characters: one letter of many scripts is two or three pieces.
    let mut units: Vec<(usize, usize, String)> = Vec::new();
    let mut from = 0;
    for to in 1..=ids.len() {
        let s = tk.decode(&ids[from..to], false).unwrap_or_default();
        if !s.contains('\u{FFFD}') || to == ids.len() {
            units.push((from, to, s.replace('\u{FFFD}', "")));
            from = to;
        }
    }
    // These languages are written without spaces, so each unit stands on its own.
    if matches!(language, "zh" | "ja" | "th" | "lo" | "my" | "yue") {
        return units;
    }
    let mut words: Vec<(usize, usize, String)> = Vec::new();
    for (a, b, s) in units {
        let mark = !s.trim().is_empty() && s.trim().chars().all(|c| c.is_ascii_punctuation());
        match words.last_mut() {
            Some(w) if !s.starts_with(' ') && !mark => {
                w.1 = b;
                w.2.push_str(&s);
            }
            _ => words.push((a, b, s)),
        }
    }
    words
}

/// Joins opening marks to the next word and closing marks to the one before.
fn merge_punctuation(words: &mut Vec<Word>) {
    const OPEN: &str = "\"'“¿([{-";
    const CLOSE: &str = "\"'.。,，!！?？:：;”)]}、%";
    let only = |s: &str, set: &str| {
        let t = s.trim();
        !t.is_empty() && t.chars().all(|c| set.contains(c))
    };
    let mut out: Vec<Word> = Vec::with_capacity(words.len());
    let mut open: Option<Word> = None;
    for mut w in words.drain(..) {
        if let Some(o) = open.take() {
            w.text = format!("{}{}", o.text, w.text.trim_start());
        }
        if w.text.starts_with(' ') && only(&w.text, OPEN) {
            open = Some(w);
        } else if let (true, false, Some(last)) = (
            only(&w.text, CLOSE),
            w.text.starts_with(' '),
            out.last_mut(),
        ) {
            // The mark adds nothing to the time: a pause after a full stop is not part of the word.
            last.text.push_str(&w.text);
        } else {
            out.push(w);
        }
    }
    out.extend(open);
    *words = out;
}

/// At a pause the warping gives the silence to the word before or after it. A word that is more than twice as long
/// as usual is cut back on the side of the pause (the reference does the same at the edges of a segment).
fn shorten_long_words(words: &mut [Word]) {
    let mut d: Vec<f32> = words
        .iter()
        .map(|w| w.end - w.start)
        .filter(|d| *d > 0.0)
        .collect();
    if d.len() < 3 {
        return;
    }
    d.sort_by(f32::total_cmp);
    let most = 2.0 * d[d.len() / 2].min(0.7);
    let ends = |s: &str| s.ends_with(['.', '!', '?', ',', ';', ':', '。', '！', '？', '，']);
    for i in 0..words.len() {
        if words[i].end - words[i].start <= most {
            continue;
        }
        if ends(&words[i].text) || i + 1 == words.len() {
            words[i].end = words[i].start + most;
        } else {
            words[i].start = words[i].end - most;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn w(text: &str, start: f32, end: f32) -> Word {
        Word {
            text: text.into(),
            start,
            end,
            confidence: 1.0,
        }
    }

    #[test]
    fn warping_follows_the_cheap_line() {
        // Three rows over nine steps; each row is cheap on its own three steps.
        let mut cost = vec![1.0; 27];
        for r in 0..3 {
            for c in r * 3..r * 3 + 3 {
                cost[r * 9 + c] = -1.0;
            }
        }
        assert_eq!(warp(&cost, 3, 9), vec![0, 3, 6]);
        // More rows than steps still ends, with every row somewhere inside.
        assert!(warp(&[0.0; 10], 5, 2).iter().all(|s| *s < 2));
    }

    #[test]
    fn marks_join_their_word_and_pauses_do_not_count() {
        let mut v = vec![
            w(" \"", 0.0, 0.1),
            w("Hello", 0.1, 0.4),
            w(",", 0.4, 2.0),
            w(" world", 2.0, 2.4),
            w(".", 2.4, 9.0),
        ];
        merge_punctuation(&mut v);
        let t: Vec<_> = v.iter().map(|w| w.text.trim()).collect();
        assert_eq!(t, ["\"Hello,", "world."]);
        assert_eq!((v[0].end, v[1].end), (0.4, 2.4));
    }

    #[test]
    fn a_word_does_not_swallow_the_pause_next_to_it() {
        let mut v = vec![
            w("one", 0.0, 0.3),
            w("two.", 0.3, 3.0),
            w("three", 3.0, 3.3),
            w("four", 3.3, 6.0),
            w("five", 6.0, 6.3),
        ];
        shorten_long_words(&mut v);
        assert!((v[1].end - 0.9).abs() < 1e-5, "{v:?}");
        assert!((v[3].start - 5.4).abs() < 1e-5, "{v:?}");
    }

    /// The real model on a real recording (run by hand or by `scripts/real/media_tools_check.sh`):
    /// `NEXUS_WORDS_WHISPER_DIR=<whisper-tiny folder> NEXUS_WORDS_AUDIO=<jfk.flac of openai/whisper>`.
    /// The expected ends are those of the reference implementation in `transformers` for the same model and file.
    #[test]
    #[ignore = "needs the whisper-tiny folder and the public JFK clip"]
    fn real_word_times_match_the_reference() {
        let dir = std::env::var("NEXUS_WORDS_WHISPER_DIR").expect("set NEXUS_WORDS_WHISPER_DIR");
        let file = std::fs::read(std::env::var("NEXUS_WORDS_AUDIO").expect("set it")).unwrap();
        let mut asr = crate::speech_asr_candle::WhisperAsr::load(Path::new(&dir)).unwrap();
        let pcm = crate::media_pcm::decode(&file).unwrap();
        let t0 = std::time::Instant::now();
        let t = asr
            .run_words(&pcm.mono_16k(), Some("en"), &mut |_| true)
            .unwrap();
        println!(
            "{:.1} s for {:.1} s of sound",
            t0.elapsed().as_secs_f32(),
            pcm.secs()
        );
        let want = [
            ("And", 0.74),
            ("so", 1.08),
            ("my", 1.34),
            ("fellow", 1.70),
            ("Americans", 2.24),
            ("ask", 3.78),
            ("not", 4.60),
            ("what", 5.70),
            ("your", 5.96),
            ("country", 6.42),
            ("can", 6.72),
            ("do", 6.96),
            ("for", 7.22),
            ("you", 8.02),
            ("ask", 8.60),
            ("what", 8.98),
            ("you", 9.22),
            ("can", 9.44),
            ("do", 9.70),
            ("for", 9.86),
            ("your", 10.08),
            ("country", 10.54),
        ];
        for w in &t.words {
            println!(
                "{:6.2} {:6.2} {:.2} {}",
                w.start, w.end, w.confidence, w.text
            );
        }
        assert_eq!(t.words.len(), want.len());
        let near = t
            .words
            .iter()
            .zip(want)
            .filter(|(w, r)| (w.end - r.1).abs() <= 0.1)
            .count();
        assert!(t
            .words
            .iter()
            .zip(want)
            .all(|(w, r)| w.text.trim_end_matches([',', '.']) == r.0));
        assert!(
            near >= 18,
            "{near} of {} word ends within 0.1 s",
            want.len()
        );
        assert!(t.words.windows(2).all(|w| w[0].end <= w[1].start + 1e-3));
    }

    #[test]
    fn attention_rows_are_probabilities_and_single_spikes_vanish() {
        let mut r = vec![0.0f32; 40];
        r[20] = 50.0;
        let a = attention_row(&r);
        assert!((a.iter().sum::<f32>() - 1.0).abs() < 1e-5);
        assert!(a[20] < 0.05);
        assert_eq!(attention_row(&[3.0]).len(), 1);
    }
}
