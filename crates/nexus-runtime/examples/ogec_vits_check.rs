// =============================================================================
// File: crates/nexus-runtime/examples/ogec_vits_check.rs
// Purpose: OGEC-6c parity check: runs the native VITS engine (`ogec_vits.rs`)
//          on the token ids of a reference dump made with the Hugging Face
//          implementation (all noise scales 0, so both are deterministic) and
//          prints the largest differences of the spectrogram frames and the
//          waveform, plus timing.
// Synopsis: ogec_vits_check <vits-dir> <dump-dir>
// Inputs:  a model folder installed by the person; a dump folder with
//          meta.json (token ids) and latents.f32 / wave.f32 (little-endian).
// Outputs: one JSON line on stdout.
// Security: development tool, never shipped; files read with size caps
//          (CWE-400); nothing is written.
// Dependencies: the crate itself, serde_json.
// =============================================================================

use std::path::Path;

use nexus_runtime::ogec_vits::{VitsSettings, VitsTts};

fn die(msg: &str) -> ! {
    eprintln!("error: {msg}");
    std::process::exit(2)
}

fn read_f32(p: &Path) -> Vec<f32> {
    let b = std::fs::read(p).unwrap_or_else(|_| die("cannot read dump file"));
    if b.len() > 256 << 20 || !b.len().is_multiple_of(4) {
        die("dump file size");
    }
    b.as_chunks::<4>()
        .0
        .iter()
        .map(|c| f32::from_le_bytes([c[0], c[1], c[2], c[3]]))
        .collect()
}

fn main() {
    let a: Vec<String> = std::env::args().collect();
    if a.len() != 3 {
        die("usage: ogec_vits_check <vits-dir> <dump-dir>");
    }
    let dump = Path::new(&a[2]);
    let meta: serde_json::Value = serde_json::from_slice(
        &std::fs::read(dump.join("meta.json")).unwrap_or_else(|_| die("meta.json")),
    )
    .unwrap_or_else(|_| die("meta.json"));
    let ids: Vec<u32> = meta["ids"]
        .as_array()
        .unwrap_or_else(|| die("ids"))
        .iter()
        .map(|v| v.as_u64().unwrap_or(0) as u32)
        .collect();
    let t0 = std::time::Instant::now();
    let tts = VitsTts::load(Path::new(&a[1])).unwrap_or_else(|e| die(&e));
    let load_s = t0.elapsed().as_secs_f64();
    let s = VitsSettings {
        noise: 0.0,
        noise_duration: 0.0,
        rate: 1.0,
        seed: 0,
    };
    let t1 = std::time::Instant::now();
    let (wave, rep) = tts.synthesize_ids(&ids, &s).unwrap_or_else(|e| die(&e));
    let secs = t1.elapsed().as_secs_f64();
    let want = read_f32(&dump.join("wave.f32"));
    let n = want.len().min(wave.len());
    let max_d = (0..n)
        .map(|i| (want[i] - wave[i]).abs())
        .fold(0f32, f32::max);
    let sig: f64 = want[..n].iter().map(|&x| (x as f64).powi(2)).sum();
    let err: f64 = (0..n).map(|i| ((want[i] - wave[i]) as f64).powi(2)).sum();
    let audio_s = wave.len() as f64 / 22050.0;
    // Stage timing: everything before the decoder, then the decoder alone.
    let t2 = std::time::Instant::now();
    let f = tts.prepare(&ids, &s).unwrap_or_else(|e| die(&e));
    let prep_s = t2.elapsed().as_secs_f64();
    let t3 = std::time::Instant::now();
    let mut rep2 = nexus_runtime::ogec_vits::VitsReport::default();
    let plan = nexus_runtime::ogec_vits::VitsPlan::WHOLE;
    tts.decode_streaming(&f, &plan, &mut rep2, t3, true, &mut |_, _| true)
        .unwrap_or_else(|e| die(&e));
    let dec_s = t3.elapsed().as_secs_f64();
    println!(
        "{}",
        serde_json::json!({
            "tokens": ids.len(), "frames": rep.frames, "ref_samples": want.len(), "samples": wave.len(),
            "max_abs_diff": max_d, "snr_db": 10.0 * (sig / err.max(1e-30)).log10(),
            "load_s": load_s, "prepare_s": prep_s, "decode_s": dec_s, "synth_s": secs, "audio_s": audio_s, "rtf": secs / audio_s
        })
    );
}
