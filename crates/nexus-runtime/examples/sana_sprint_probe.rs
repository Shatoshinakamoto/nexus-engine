// =============================================================================
// File: crates/nexus-runtime/examples/sana_sprint_probe.rs
// @security NIST SP 800-53 SI-10, CWE-20 / CWE-22 / CWE-200 / CWE-400 (detail below)
// Purpose: LTX-E31 step 1 evidence tool (docs/features/native-sana.md). Two modes:
//            paint    one picture, painted once or several times, with the seconds of every part each time and the
//                     peak memory of loading and painting;
//            compare  every part against numbers of the authors' reference code (diffusers), written by
//                     `scripts/research/ltx_e31_sana_reference.py`: text states, latents after the last step, and
//                     the picture. The parts get the reference's own inputs, so one part's difference never hides
//                     in the next, and the last line gives the whole chain.
// Synopsis: sana_sprint_probe paint <sana-dir> <width> <height> <steps> <seed> <prompt 0..3> <rounds 1..9> [new.png]
//           sana_sprint_probe compare <sana-dir> <reference.safetensors>
// Inputs:  a Sana-Sprint folder the person installed under its own licence; the reference numbers.
// Outputs: JSON lines on stdout. `paint` writes the picture only to a file that does not exist yet.
// Security controls (development tool, never shipped; CPU only, no GPU is touched):
//   - CWE-20 / CWE-400: numbers are parsed and range-checked by the engine before any model work; the reference
//     file goes through the bounds-checked reader with a size cap.
//   - CWE-22 / CWE-59: the picture file is created new; an existing file or link is never written to.
//   - CWE-200: the output carries numbers, fixed words and hashes only: no path, no prompt.
//   - NIST SP 800-53 SI-10: nothing is passed to a shell.
// Dependencies: the crate itself, candle-core, serde_json, sha2 (already in the workspace).
// =============================================================================

use std::io::Write as _;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

use candle_core::{Device, Tensor};
use nexus_runtime::image_diffusion_candle::encode_png_rgb;
use nexus_runtime::image_diffusion_sana::{
    Noise, SanaDecoder, SanaDenoiser, SanaRequest, SanaText, DEFAULT_GUIDANCE, DEFAULT_STEPS,
};
use nexus_runtime::image_diffusion_sdxl::read_safetensors_f32;
use sha2::{Digest, Sha256};

/// Benign prompts; the first is the one the reference script uses.
const PROMPTS: [&str; 4] = [
    "a small red boat on a calm lake at sunrise, mist over the water",
    "a wooden sign in a forest with the word HELLO painted on it",
    "a black cat lying on top of an open book next to a lit candle",
    "three blue coffee cups in a row on a white shelf",
];
/// Width of the text states every Sana-Sprint reads.
const TEXT_WIDTH: usize = 2304;
/// Largest reference file (CWE-400); a 1,024-pixel one has 13 MB.
const MAX_REFERENCE_BYTES: u64 = 64 * 1024 * 1024;

/// Memory of the process in GiB as `(now, highest so far)`.
///
/// Linux: private memory now (`RssAnon`) and the highest seen by [`watch_memory`]. Weight files that are mapped are not
/// in it, because the system takes those pages back when it needs them. Elsewhere: the peak of the private bytes.
fn memory_gib() -> (f64, f64) {
    let gib = |bytes: u64| bytes as f64 / f64::from(1u32 << 30);
    let status = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
    let now = status
        .lines()
        .find_map(|l| l.strip_prefix("RssAnon:"))
        .and_then(|v| v.trim().trim_end_matches(" kB").parse::<u64>().ok())
        .map_or_else(
            || nexus_ollama::big_model::mem_sample().process_private_peak,
            |k| k * 1024,
        );
    let peak = PEAK.fetch_max(now, Ordering::Relaxed).max(now);
    (gib(now), gib(peak))
}

/// Highest private memory seen, in bytes.
static PEAK: AtomicU64 = AtomicU64::new(0);

/// The highest private memory since the last call, in GiB. Starts a new count, so every part gets its own number.
fn part_peak_gib() -> f64 {
    let (now, peak) = memory_gib();
    PEAK.store((now * f64::from(1u32 << 30)) as u64, Ordering::Relaxed);
    peak
}

/// Looks at the memory 50 times a second until the process ends (a small cost that every timing here includes).
fn watch_memory() {
    std::thread::spawn(|| loop {
        memory_gib();
        std::thread::sleep(std::time::Duration::from_millis(20));
    });
}

/// Runs `f` and gives its result and its seconds.
fn timed<T>(f: impl FnOnce() -> Result<T, String>) -> Result<(T, f64), String> {
    let start = Instant::now();
    let out = f()?;
    Ok((out, start.elapsed().as_secs_f64()))
}

fn paint(args: &[String]) -> Result<(), String> {
    let [dir, width, height, steps, seed, prompt, rounds, file @ ..] = args else {
        return Err(
            "paint <dir> <width> <height> <steps> <seed> <prompt 0..3> <rounds 1..9> [new.png]"
                .into(),
        );
    };
    let number = |s: &String| s.parse::<u32>().map_err(|_| "a number was expected");
    let request = SanaRequest {
        prompt: PROMPTS
            .get(number(prompt)? as usize)
            .ok_or("prompt must be 0..3")?,
        width: number(width)?,
        height: number(height)?,
        steps: number(steps)?,
        guidance: DEFAULT_GUIDANCE,
        seed: number(seed)?.into(),
    };
    // SECURITY: refuse before a model is loaded (CWE-20, CWE-400).
    request.check()?;
    let rounds = number(rounds)?;
    if !(1..=9).contains(&rounds) {
        return Err("rounds must be 1..9".into());
    }
    watch_memory();
    let dir = Path::new(dir);
    let (text, text_load) = timed(|| SanaText::load(dir, TEXT_WIDTH))?;
    let (denoiser, denoiser_load) = timed(|| SanaDenoiser::load(dir))?;
    let (decoder, decoder_load) = timed(|| SanaDecoder::load(dir))?;
    let peak_load = part_peak_gib();
    let (loaded, _) = memory_gib();
    let [mut peak_text, mut peak_denoise, mut peak_decode] = [0f64; 3];
    let (mut tokens, mut pixels) = (0, Vec::new());
    let [mut text_s, mut denoise_s, mut decode_s, mut total_s] = [const { Vec::new() }; 4];
    for _ in 0..rounds {
        let (states, a) = timed(|| text.encode(request.prompt))?;
        peak_text = peak_text.max(part_peak_gib());
        // The same seed every round, so every round paints the same picture.
        let mut noise = Noise::new(request.seed, request.width, request.height);
        let (latents, b) =
            timed(|| denoiser.run(&states, request.steps, request.guidance, || noise.take()))?;
        peak_denoise = peak_denoise.max(part_peak_gib());
        let (painted, c) = timed(|| decoder.run(&latents))?;
        peak_decode = peak_decode.max(part_peak_gib());
        if !pixels.is_empty() && pixels != painted {
            return Err("two rounds painted different pictures".into());
        }
        (tokens, pixels) = (states.len() / TEXT_WIDTH, painted);
        text_s.push(a);
        denoise_s.push(b);
        decode_s.push(c);
        total_s.push(a + b + c);
    }
    let (resident, _) = memory_gib();
    if let Some(file) = file.first() {
        let png = encode_png_rgb(&pixels, request.width, request.height)?;
        // SECURITY: a new file only (CWE-59).
        std::fs::File::create_new(file)
            .and_then(|mut f| f.write_all(&png))
            .map_err(|_| "the picture file exists or can't be written")?;
    }
    println!(
        "{}",
        serde_json::json!({
            "size": [request.width, request.height], "steps": request.steps, "seed": request.seed,
            "text_tokens": tokens,
            "load_s": {"text": text_load, "transformer": denoiser_load, "decoder": decoder_load},
            "text_s": text_s, "denoise_s": denoise_s, "decode_s": decode_s,
            "total_s": total_s,
            "private_gib": {
                "peak_while_loading": peak_load, "loaded": loaded, "peak_text": peak_text,
                "peak_denoise": peak_denoise, "peak_decode": peak_decode, "after_painting": resident,
            },
            "px_sha256": hex::encode(Sha256::digest(&pixels)),
        })
    );
    Ok(())
}

/// Largest difference and relative error (root of the summed squares) of `got` against `want`.
fn apart(got: &[f32], want: &[f32]) -> Result<serde_json::Value, String> {
    if got.len() != want.len() {
        return Err(format!("{} values, wanted {}", got.len(), want.len()));
    }
    let (mut most, mut off, mut all) = (0f32, 0f64, 0f64);
    for (g, w) in got.iter().zip(want) {
        most = most.max((g - w).abs());
        off += f64::from(g - w).powi(2);
        all += f64::from(*w).powi(2);
    }
    Ok(serde_json::json!({"max": most, "relative": (off / all.max(f64::MIN_POSITIVE)).sqrt()}))
}

/// Differences of two pictures on the 0..255 scale.
fn pictures_apart(got: &[u8], want: &[u8]) -> serde_json::Value {
    let d: Vec<u8> = got.iter().zip(want).map(|(a, b)| a.abs_diff(*b)).collect();
    let square: f64 = d.iter().map(|&d| f64::from(d).powi(2)).sum::<f64>() / d.len() as f64;
    serde_json::json!({
        "values": want.len(), "same_size": got.len() == want.len(),
        "differ": d.iter().filter(|&&d| d > 0).count(), "max": d.iter().max(),
        "psnr_db": 10.0 * (255.0f64.powi(2) / square).log10(),
    })
}

fn compare(args: &[String]) -> Result<(), String> {
    let [dir, reference] = args else {
        return Err("compare <dir> <reference.safetensors>".into());
    };
    let dir = Path::new(dir);
    let (reference, _) =
        read_safetensors_f32(Path::new(reference), MAX_REFERENCE_BYTES, &Device::Cpu)?;
    let of = |name: &str| {
        reference
            .get(name)
            .ok_or(format!("reference has no {name}"))
    };
    let flat = |t: &Tensor| {
        t.flatten_all()
            .and_then(|t| t.to_vec1::<f32>())
            .map_err(|e| e.to_string())
    };
    let show = |what: &str, value: serde_json::Value| {
        println!("{}", serde_json::json!({"part": what, "apart": value}));
    };
    let states = SanaText::load(dir, TEXT_WIDTH)?.encode(PROMPTS[0])?;
    let want_states = flat(of("states")?)?;
    show("text states", apart(&states, &want_states)?);

    let denoiser = SanaDenoiser::load(dir)?;
    let decoder = SanaDecoder::load(dir)?;
    let latents = |states: &[f32]| {
        let mut noises = [of("noise")?, of("step_noise")?].into_iter().cloned();
        denoiser.run(states, DEFAULT_STEPS, DEFAULT_GUIDANCE, || {
            noises
                .next()
                .ok_or(candle_core::Error::Msg("no more noise".into()))
        })
    };
    let want_latents = of("latents")?;
    let from_reference = latents(&want_states)?;
    show(
        "latents, from the reference's text states",
        apart(&flat(&from_reference)?, &flat(want_latents)?)?,
    );
    // The reference's picture, `[1, 3, h, w]` in -1..1, as bytes row by row.
    let picture = flat(of("image")?)?;
    let plane = picture.len() / 3;
    let want: Vec<u8> = (0..plane)
        .flat_map(|i| [0, 1, 2].map(|c| picture[c * plane + i]))
        .map(|v| ((v.clamp(-1.0, 1.0) + 1.0) * 127.5).round() as u8)
        .collect();
    show(
        "picture, from the reference's latents",
        pictures_apart(&decoder.run(want_latents)?, &want),
    );
    show(
        "picture, from the reference's text states and noise",
        pictures_apart(&decoder.run(&from_reference)?, &want),
    );
    show(
        "picture, from the prompt and the reference's noise",
        pictures_apart(&decoder.run(&latents(&states)?)?, &want),
    );
    Ok(())
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let done = match args.split_first() {
        Some((mode, rest)) if mode == "paint" => paint(rest),
        Some((mode, rest)) if mode == "compare" => compare(rest),
        _ => Err("sana_sprint_probe <paint|compare> ...".into()),
    };
    if let Err(e) = done {
        eprintln!("error: {e}");
        std::process::exit(2);
    }
}
