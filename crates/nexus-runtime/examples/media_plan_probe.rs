// =============================================================================
// File: crates/nexus-runtime/examples/media_plan_probe.rs
// @security NIST SP 800-53 SI-10, CWE-20 / CWE-200 / CWE-400 (detail below)
// Purpose: LTX-E1..E4 measurement probe (docs/roadmap/LTX-CONCEPTS-PLAN.md, docs/features/media-job-planner.md).
//          Runs ONE real SD-Turbo picture on the CPU and prints one JSON line with the time of each stage (load,
//          text encode, one denoise step, decode) and the peak memory of each stage. The media job planner's memory
//          law and stage costs are fitted to these lines (`scripts/real/media_plan_cells.py`).
// Synopsis: media_plan_probe <sd-turbo-dir> <width> <height> <steps>
//          The decoder is chosen like the engine does it: `NEXUS_SD_DECODE=full|tiny`, otherwise banded. So are
//          the U-Net loader (`NEXUS_SD_LOAD=buffered`, otherwise streamed; LTX-E28) and the attention kernel
//          (`NEXUS_SD_ATTENTION=sliced`, otherwise whole; LTX-E29).
// Inputs:  the SD-Turbo folder installed by the person under its licence opt-in; a fixed benign prompt.
// Outputs: one JSON line on stdout. No picture is written and nothing is kept; `px_sha256` is the SHA-256 of
//          the picture's pixels, so two runs can be compared without keeping either picture.
// Memory:  Linux reads `/proc/self/status` and resets the peak between stages, so each peak belongs to its
//          stage (`peak_scope` = `stage`). Elsewhere (Windows) the peak of the process's private memory cannot
//          be reset, so each value is the largest seen SO FAR (`peak_scope` = `so_far`): `peak_load` is exact,
//          the later two are at least the earlier ones.
//          LTX-E30: the engine is loaded without a decoder and the decoder is loaded right after, so the line
//          also says what the decoder's weights hold (`decoder_bytes`) and how far the memory rose above the
//          loaded engine while the decoder loaded (`decoder_load_extra`). `load_s`, `resident` and `peak_load`
//          keep their meaning: the engine WITH its decoder.
// Security controls (development tool, never shipped; CPU only, no GPU is touched):
//   - CWE-20 / CWE-400: width, height and steps are range-checked here and again by the engine before any tensor
//     is built; exactly four arguments are accepted.
//   - CWE-200: the output carries numbers, fixed words and one hash of the pixels; no path and no prompt.
//   - NIST SP 800-53 SI-10: every argument is parsed into a number before use; nothing is passed to a shell.
// Dependencies: the crate itself; `nexus-ollama` (already a dependency of the crate) for its memory sampler
//          on systems without `/proc`; `sha2` (already a dependency) through the crate's `sha256_hex`.
// =============================================================================

use std::path::Path;
use std::time::Instant;

use nexus_runtime::image_diffusion_candle::{SdTurbo, VaeDecode, MAX_SIDE, MAX_STEPS, MIN_SIDE};

fn die(msg: &str) -> ! {
    eprintln!("error: {msg}");
    std::process::exit(2)
}

/// One `Vm...` value of this process in bytes (Linux `/proc/self/status`); `None` elsewhere.
fn status_bytes(key: &str) -> Option<u64> {
    let text = std::fs::read_to_string("/proc/self/status").ok()?;
    let line = text.lines().find(|l| l.starts_with(key))?;
    let kb: u64 = line.split_whitespace().nth(1)?.parse().ok()?;
    kb.checked_mul(1024)
}

/// True when `/proc/self/status` answers: peaks can then be reset and belong to one stage each.
fn has_proc() -> bool {
    status_bytes("VmHWM:").is_some()
}

/// A non-zero reading as `Some`.
fn seen(bytes: u64) -> Option<u64> {
    (bytes > 0).then_some(bytes)
}

/// Peak memory of this process: since the last [`reset_peak`] on Linux, since the start elsewhere (the
/// crate's cross-platform sampler; on Windows the peak of the private bytes).
fn peak() -> Option<u64> {
    status_bytes("VmHWM:")
        .or_else(|| seen(nexus_ollama::big_model::mem_sample().process_private_peak))
}

/// Memory this process holds now (Linux resident set; elsewhere its private bytes).
fn held() -> Option<u64> {
    status_bytes("VmRSS:").or_else(|| seen(nexus_ollama::big_model::mem_sample().process_private))
}

/// Resets the peak counter so the next stage is measured alone (Linux; a no-op elsewhere).
fn reset_peak() {
    let _ = std::fs::write("/proc/self/clear_refs", "5");
}

fn num(v: Option<u64>) -> String {
    v.map_or("null".to_string(), |b| b.to_string())
}

fn main() {
    let a: Vec<String> = std::env::args().collect();
    if a.len() != 5 {
        die("usage: media_plan_probe <sd-turbo-dir> <width> <height> <steps>");
    }
    // SECURITY: CWE-20 range checks before the model is even read.
    let side = |s: &str| -> u32 {
        s.parse()
            .ok()
            .filter(|v| (MIN_SIDE..=MAX_SIDE).contains(v) && v % 64 == 0)
            .unwrap_or_else(|| die("width and height are multiples of 64 inside 64..=768"))
    };
    let (width, height) = (side(&a[2]), side(&a[3]));
    let steps: u32 = a[4]
        .parse()
        .ok()
        .filter(|s| (1..=MAX_STEPS).contains(s))
        .unwrap_or_else(|| die("steps are 1..=8"));

    let avail_before = nexus_runtime::hardware::HardwareProfile::probe().available_ram_bytes;
    let t0 = Instant::now();
    // LTX-E30: the engine first, then its decoder, so the decoder's own cost is seen apart. Together the two
    // steps are exactly what `SdTurbo::load` does.
    let model = SdTurbo::load_without_decoder(Path::new(&a[1])).unwrap_or_else(|e| die(&e));
    let (peak_engine, held_engine) = (peak(), held());
    reset_peak();
    model
        .ensure_decoder(model.decode_mode())
        .unwrap_or_else(|e| die(&e));
    let load_s = t0.elapsed().as_secs_f64();
    let (peak_decoder, resident) = (peak(), held());
    // The largest value of the whole load, as before the split.
    let peak_load = peak_engine.max(peak_decoder);
    let decoder_bytes = resident.zip(held_engine).map(|(a, b)| a.saturating_sub(b));
    let decoder_load_extra = peak_decoder.zip(resident).map(|(a, b)| a.saturating_sub(b));
    reset_peak();

    // The hook runs right after the U-Net at each step and changes nothing (`None`), so the picture is exactly
    // what `generate` makes. Its call times split the run into encode, steps and decode.
    let mut marks: Vec<Instant> = Vec::with_capacity(steps as usize);
    let mut peak_denoise = None;
    let last = steps as usize - 1;
    let t1 = Instant::now();
    let mut hook = |i: usize, _x: &candle_core::Tensor, _eps: &candle_core::Tensor| {
        marks.push(Instant::now());
        if i == last {
            peak_denoise = peak();
            reset_peak();
        }
        Ok(None)
    };
    let pixels = model
        .generate_with_step_hook(
            "a red apple on a wooden table, photo",
            width,
            height,
            steps,
            7,
            &mut hook,
        )
        .unwrap_or_else(|e| die(&e));
    let end = Instant::now();
    let peak_decode = peak();
    if pixels.len() != (width as usize) * (height as usize) * 3 || marks.len() != steps as usize {
        die("unexpected output");
    }

    // With two or more steps the step time is the gap between hook calls; with one step it cannot be told apart
    // from the text encode, so both are reported together as `first_s` and `step_s` is null.
    let first_s = marks[0].duration_since(t1).as_secs_f64();
    let step_s = (steps > 1)
        .then(|| marks[last].duration_since(marks[0]).as_secs_f64() / f64::from(steps - 1));
    let decode_s = end.duration_since(marks[last]).as_secs_f64();
    let decode = match model.decode_mode() {
        VaeDecode::Full => "full",
        VaeDecode::Banded => "banded",
        VaeDecode::Tiny => "tiny",
    };
    // Fixed words and a hex digest only (CWE-200): nothing here comes from the arguments.
    let (unet_load, attention) = (model.unet_load().name(), model.attention_mode().name());
    let kernels = model.kernels().name();
    let peak_scope = if has_proc() { "stage" } else { "so_far" };
    let px_sha256 = nexus_runtime::media_provenance::sha256_hex(&pixels);
    println!(
        "{{\"engine\":\"sd-turbo\",\"width\":{width},\"height\":{height},\"steps\":{steps},\"decode\":\"{decode}\",\
         \"load_s\":{load_s:.3},\"first_s\":{first_s:.3},\"step_s\":{},\"decode_s\":{decode_s:.3},\
         \"total_s\":{:.3},\"avail_before\":{avail_before},\"resident\":{},\"peak_load\":{},\"peak_denoise\":{},\
         \"peak_decode\":{},\"decoder_bytes\":{},\"decoder_load_extra\":{},\
         \"unet_load\":\"{unet_load}\",\"attention\":\"{attention}\",\"kernels\":\"{kernels}\",\
         \"peak_scope\":\"{peak_scope}\",\"px_sha256\":\"{px_sha256}\"}}",
        step_s.map_or("null".to_string(), |s| format!("{s:.3}")),
        end.duration_since(t1).as_secs_f64(),
        num(resident),
        num(peak_load),
        num(peak_denoise),
        num(peak_decode),
        num(decoder_bytes),
        num(decoder_load_extra),
    );
}
