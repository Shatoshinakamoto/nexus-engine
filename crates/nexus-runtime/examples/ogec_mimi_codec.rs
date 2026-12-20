// =============================================================================
// Security references in this file: CWE-400, CWE-502 (cited in the comments below).
//
// File: crates/nexus-runtime/examples/ogec_mimi_codec.rs
// Purpose: OGEC-11 step 1 measurement harness (docs/roadmap/OMNIMODAL-GENERATIVE-CORTEX-PLAN.md
//          section 9.21): Kyutai's Mimi speech codec (the audio tokenizer of
//          the Moshi full-duplex model) run natively on CPU through candle's
//          `mimi` module. Each fixed benign sentence is spoken by the native
//          VITS voice (`ogec_vits.rs`), resampled to 24 kHz, then
//            - whole: encoded and decoded in one pass;
//            - stream: fed in 80 ms frames (1920 samples, one Mimi frame)
//              through `encode_step` / `decode_step`, as a full-duplex model
//              would hear and speak, timing every frame.
//          For each number of codebooks it reports load time, real-time
//          factor, per-frame latency (p50 / p95 / max against the 80 ms
//          budget), SNR of the stream against the whole decode, and
//          intelligibility: Whisper tiny word error rate of the decoded speech
//          next to the WER of the VITS input itself.
// Synopsis: ogec_mimi_codec <mimi-dir> <vits-dir> <whisper-dir> <out-dir> <codebooks,...> -- <sentence>...
//          codebooks: each 1..=32 (Moshi uses 8).
// Inputs:  model folders installed by the person; sentences on the command line.
// Outputs: WAV files in out-dir (24 kHz), one JSON line per run on stdout.
// Security: development tool, never shipped. Weights are read through a
//          size-capped buffer as safetensors only (no mmap, no pickle;
//          CWE-400, CWE-502); at most 4 codebook settings and 8 sentences;
//          the sentence text is benign fixed test text.
// Dependencies: the crate itself, candle-core / candle-nn / candle-transformers
//          (already in the workspace), serde_json.
// =============================================================================

use std::path::Path;

use candle_core::{DType, Device, StreamTensor, Tensor};
use candle_nn::VarBuilder;
use candle_transformers::models::mimi::encodec::{Config, Encodec};
use nexus_runtime::audio_musicgen_candle::encode_wav_mono16;
use nexus_runtime::ogec_vits::{VitsPlan, VitsSettings, VitsTts, SAMPLE_RATE as VITS_RATE};
use nexus_runtime::speech_asr_candle::WhisperAsr;

/// Mimi's sample rate and frame size (24 kHz, 12.5 frames/s).
const MIMI_RATE: u32 = 24_000;
const FRAME: usize = 1920;
/// The Mimi checkpoint is about 385 MB; anything much larger is not this model (CWE-400).
const MAX_WEIGHTS: u64 = 600 * 1024 * 1024;

fn die(msg: &str) -> ! {
    eprintln!("error: {msg}");
    std::process::exit(2)
}

fn to_i16(x: &[f32]) -> Vec<i16> {
    x.iter()
        .map(|&v| (v.clamp(-1.0, 1.0) * 32767.0).round() as i16)
        .collect()
}

fn snr_db(a: &[f32], b: &[f32]) -> f64 {
    let n = a.len().min(b.len());
    let sig: f64 = a[..n].iter().map(|&x| (x as f64).powi(2)).sum();
    let err: f64 = a[..n]
        .iter()
        .zip(&b[..n])
        .map(|(&x, &y)| (x as f64 - y as f64).powi(2))
        .sum();
    if err == 0.0 {
        999.0
    } else {
        10.0 * (sig / err).log10()
    }
}

/// Band-limited resampling (windowed sinc, cut-off 0.9 of the lower Nyquist).
fn resample(x: &[f32], from: u32, to: u32) -> Vec<f32> {
    let ratio = from as f64 / to as f64;
    let n_out = (x.len() as f64 / ratio) as usize;
    let half = 16i64;
    let fc = 0.9 * 0.5 * from.min(to) as f64 / from as f64;
    (0..n_out)
        .map(|i| {
            let t = i as f64 * ratio;
            let c = t.floor() as i64;
            let mut acc = 0.0;
            for j in (c - half)..=(c + half) {
                if j < 0 || j as usize >= x.len() {
                    continue;
                }
                let d = t - j as f64;
                let sinc = if d.abs() < 1e-9 {
                    2.0 * fc
                } else {
                    (std::f64::consts::PI * 2.0 * fc * d).sin() / (std::f64::consts::PI * d)
                };
                let w = 0.5 + 0.5 * (std::f64::consts::PI * d / (half as f64 + 1.0)).cos();
                acc += x[j as usize] as f64 * sinc * w;
            }
            acc as f32
        })
        .collect()
}

/// Loads Mimi with `n_q` codebooks from `<dir>/model.safetensors` through a size-capped buffer.
fn load_mimi(dir: &Path, n_q: usize) -> Encodec {
    let p = dir.join("model.safetensors");
    let meta = std::fs::metadata(&p).unwrap_or_else(|_| die("mimi model.safetensors missing"));
    if !meta.is_file() || meta.len() > MAX_WEIGHTS {
        die("mimi weights too large or not a file");
    }
    let bytes = std::fs::read(&p).unwrap_or_else(|_| die("mimi weights unreadable"));
    let vb = VarBuilder::from_buffered_safetensors(bytes, DType::F32, &Device::Cpu)
        .unwrap_or_else(|_| die("mimi weights invalid"));
    Encodec::new(Config::v0_1(Some(n_q)), vb).unwrap_or_else(|e| die(&format!("mimi load: {e}")))
}

fn pcm_of(t: &Tensor) -> Vec<f32> {
    t.flatten_all()
        .and_then(|x| x.to_vec1::<f32>())
        .unwrap_or_else(|e| die(&format!("pcm: {e}")))
}

fn pct(v: &[f64], q: f64) -> f64 {
    let mut s = v.to_vec();
    s.sort_by(|a, b| a.partial_cmp(b).unwrap());
    if s.is_empty() {
        0.0
    } else {
        s[((s.len() - 1) as f64 * q).round() as usize]
    }
}

fn main() {
    let a: Vec<String> = std::env::args().collect();
    let sep = a
        .iter()
        .position(|s| s == "--")
        .unwrap_or_else(|| die("missing --"));
    if sep != 6 || a.len() <= sep + 1 {
        die(
            "usage: <mimi-dir> <vits-dir> <whisper-dir> <out-dir> <codebooks,...> -- <sentence>...",
        );
    }
    let out = Path::new(&a[4]);
    std::fs::create_dir_all(out).unwrap_or_else(|_| die("out dir"));
    let books: Vec<usize> = a[5]
        .split(',')
        .map(|x| x.parse().unwrap_or_else(|_| die("codebooks")))
        .collect();
    let sentences = &a[sep + 1..];
    if books.is_empty()
        || books.len() > 4
        || books.iter().any(|&b| !(1..=32).contains(&b))
        || sentences.len() > 8
    {
        die("1..=4 codebook settings of 1..=32, at most 8 sentences");
    }
    let tts = VitsTts::load(Path::new(&a[2])).unwrap_or_else(|e| die(&e));
    let mut asr = WhisperAsr::load(Path::new(&a[3])).unwrap_or_else(|e| die(&e));
    let settings = VitsSettings {
        seed: 42,
        ..Default::default()
    };
    // The VITS input once per sentence, with its own WER as the reference.
    let mut inputs = vec![];
    for (si, text) in sentences.iter().enumerate() {
        let mut v: Vec<f32> = vec![];
        tts.synthesize_text_streaming(text, &settings, &VitsPlan::WHOLE, &mut |c, _| {
            v.extend_from_slice(c);
            true
        })
        .unwrap_or_else(|e| die(&e));
        let hyp = asr
            .transcribe(&resample(&v, VITS_RATE, 16_000), Some("en"))
            .unwrap_or_else(|e| die(&e));
        let wer = nexus_runtime::speech::score_pair(text, &hyp)
            .map(|p| p.wer)
            .unwrap_or(1.0);
        let x24 = resample(&v, VITS_RATE, MIMI_RATE);
        std::fs::write(
            out.join(format!("s{si}_input.wav")),
            encode_wav_mono16(&to_i16(&x24), MIMI_RATE),
        )
        .unwrap_or_else(|_| die("wav"));
        inputs.push((x24, wer));
    }
    for &n_q in &books {
        let t_load = std::time::Instant::now();
        let mut mimi = load_mimi(Path::new(&a[1]), n_q);
        let load_ms = t_load.elapsed().as_secs_f64() * 1000.0;
        // Warm-up: one second of silence through both paths.
        let warm = Tensor::zeros((1, 1, MIMI_RATE as usize), DType::F32, &Device::Cpu).unwrap();
        let c = mimi
            .encode(&warm)
            .unwrap_or_else(|e| die(&format!("encode: {e}")));
        let _ = mimi.decode(&c);
        mimi.reset_state();
        for (si, text) in sentences.iter().enumerate() {
            let (x24, wer_in) = &inputs[si];
            // Pad to whole frames (silence), as a live microphone stream would be.
            let mut x = x24.clone();
            x.resize(x.len().div_ceil(FRAME) * FRAME, 0.0);
            let audio_s = x.len() as f64 / MIMI_RATE as f64;
            let xt = Tensor::from_vec(x.clone(), (1, 1, x.len()), &Device::Cpu).unwrap();
            // Whole pass.
            let t0 = std::time::Instant::now();
            let codes = mimi
                .encode(&xt)
                .unwrap_or_else(|e| die(&format!("encode: {e}")));
            let y_whole = pcm_of(
                &mimi
                    .decode(&codes)
                    .unwrap_or_else(|e| die(&format!("decode: {e}"))),
            );
            let whole_s = t0.elapsed().as_secs_f64();
            mimi.reset_state();
            // Streaming pass, one 80 ms frame at a time.
            let mut y_stream: Vec<f32> = vec![];
            let mut frame_ms: Vec<f64> = vec![];
            let t1 = std::time::Instant::now();
            for f in x.chunks(FRAME) {
                let tf = std::time::Instant::now();
                let ft = Tensor::from_vec(f.to_vec(), (1, 1, FRAME), &Device::Cpu).unwrap();
                let codes = mimi
                    .encode_step(&StreamTensor::from_tensor(ft))
                    .unwrap_or_else(|e| die(&format!("encode_step: {e}")));
                let pcm = mimi
                    .decode_step(&codes)
                    .unwrap_or_else(|e| die(&format!("decode_step: {e}")));
                if let Some(p) = pcm.as_option() {
                    y_stream.extend(pcm_of(p));
                }
                frame_ms.push(tf.elapsed().as_secs_f64() * 1000.0);
            }
            let stream_s = t1.elapsed().as_secs_f64();
            mimi.reset_state();
            let mut wers = vec![];
            for (name, y) in [("whole", &y_whole), ("stream", &y_stream)] {
                std::fs::write(
                    out.join(format!("s{si}_q{n_q}_{name}.wav")),
                    encode_wav_mono16(&to_i16(y), MIMI_RATE),
                )
                .unwrap_or_else(|_| die("wav"));
                let hyp = asr
                    .transcribe(&resample(y, MIMI_RATE, 16_000), Some("en"))
                    .unwrap_or_else(|e| die(&e));
                wers.push((
                    hyp.clone(),
                    nexus_runtime::speech::score_pair(text, &hyp)
                        .map(|p| p.wer)
                        .unwrap_or(1.0),
                ));
            }
            let r = |v: f64| (v * 1000.0).round() / 1000.0;
            println!(
                "{}",
                serde_json::json!({
                    "sentence_index": si, "text": text, "codebooks": n_q, "audio_s": r(audio_s), "load_ms": load_ms.round(),
                    "whole_rtf": r(whole_s / audio_s), "stream_rtf": r(stream_s / audio_s),
                    "frame_ms_p50": r(pct(&frame_ms, 0.5)), "frame_ms_p95": r(pct(&frame_ms, 0.95)),
                    "frame_ms_max": r(frame_ms.iter().cloned().fold(0.0, f64::max)), "frame_budget_ms": 80.0,
                    "frames": frame_ms.len(), "stream_samples": y_stream.len(), "whole_samples": y_whole.len(),
                    "snr_stream_vs_whole_db": r(snr_db(&y_whole, &y_stream)), "snr_whole_vs_input_db": r(snr_db(&x, &y_whole)),
                    "wer_input": r(*wer_in), "wer_whole": r(wers[0].1), "wer_stream": r(wers[1].1),
                    "transcript_stream": wers[1].0,
                })
            );
        }
    }
}
