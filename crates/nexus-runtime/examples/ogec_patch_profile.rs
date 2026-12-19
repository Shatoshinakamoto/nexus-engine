// =============================================================================
// File: crates/nexus-runtime/examples/ogec_patch_profile.rs
// Purpose: OGEC-2 measurement harness (docs/roadmap/OMNIMODAL-GENERATIVE-CORTEX-PLAN.md):
//          runs real SD-Turbo generations with `ogec_sampler::PatchProfiler`
//          as the step hook. For each prompt it makes one unfrozen picture
//          (profile only), then one picture per freeze threshold with the same
//          seed, and reports the per-step convergence statistics, the share of
//          frozen patch-steps and the PSNR against the unfrozen picture.
// Synopsis: ogec_patch_profile <sd-turbo-dir> <out-dir> <steps> <patch> <side> <tau,...> -- <prompt>...
// Inputs:  the SD-Turbo diffusers folder (installed by the person under its
//          licence opt-in); fixed benign test prompts given on the command line.
// Outputs: PPM pictures in out-dir and one JSON line per run on stdout.
// Security: development tool, never shipped; arguments range-checked (steps
//          1..=8, patch 1..=16, side 64..=768 by SdTurbo itself, at most 8
//          thresholds and 16 prompts, CWE-400); prompts are not logged to files.
// Dependencies: the crate itself.
// =============================================================================

use std::io::Write;
use std::path::Path;
use std::time::Instant;

use nexus_runtime::image_diffusion_candle::SdTurbo;
use nexus_runtime::ogec_decode::psnr_u8;
use nexus_runtime::ogec_sampler::PatchProfiler;

fn die(msg: &str) -> ! {
    eprintln!("error: {msg}");
    std::process::exit(2)
}

fn write_ppm(p: &Path, side: u32, rgb: &[u8]) {
    let mut f = std::fs::File::create(p).unwrap_or_else(|_| die("ppm create"));
    write!(f, "P6\n{side} {side}\n255\n").unwrap();
    f.write_all(rgb).unwrap();
}

fn main() {
    let a: Vec<String> = std::env::args().collect();
    let sep = a
        .iter()
        .position(|s| s == "--")
        .unwrap_or_else(|| die("missing --"));
    if sep != 7 || a.len() <= sep + 1 {
        die("usage: <sd-dir> <out-dir> <steps> <patch> <side> <tau,...> -- <prompt>...");
    }
    let steps: u32 = a[3]
        .parse()
        .ok()
        .filter(|s| (1..=8).contains(s))
        .unwrap_or_else(|| die("steps"));
    let patch: usize = a[4]
        .parse()
        .ok()
        .filter(|p| (1..=16).contains(p))
        .unwrap_or_else(|| die("patch"));
    let side: u32 = a[5].parse().unwrap_or_else(|_| die("side"));
    let taus: Vec<f32> = a[6]
        .split(',')
        .map(|t| t.parse().unwrap_or_else(|_| die("tau")))
        .collect();
    let prompts = &a[sep + 1..];
    if taus.len() > 8 || prompts.len() > 16 {
        die("too many thresholds or prompts");
    }
    let out = Path::new(&a[2]);
    std::fs::create_dir_all(out).unwrap_or_else(|_| die("out dir"));
    let t0 = Instant::now();
    let sd = SdTurbo::load(Path::new(&a[1])).unwrap_or_else(|e| die(&e));
    eprintln!("loaded in {:.1}s", t0.elapsed().as_secs_f64());
    for (pi, prompt) in prompts.iter().enumerate() {
        let seed = 1000 + pi as u64;
        let mut base: Option<Vec<u8>> = None;
        for &tau in std::iter::once(&0.0f32).chain(taus.iter()) {
            let mut prof = PatchProfiler::new(patch, tau).unwrap_or_else(|e| die(&e));
            let t = Instant::now();
            let px = sd
                .generate_with_step_hook(prompt, side, side, steps, seed, &mut |i, x, e| {
                    prof.on_step(i, x, e)
                })
                .unwrap_or_else(|e| die(&e));
            let ms = t.elapsed().as_secs_f64() * 1000.0;
            write_ppm(
                &out.join(format!("p{pi}_s{steps}_k{patch}_t{tau}.ppm")),
                side,
                &px,
            );
            let psnr = base.as_ref().map(|b| psnr_u8(b, &px).unwrap());
            if base.is_none() {
                base = Some(px);
            }
            println!(
                "{}",
                serde_json::json!({
                    "prompt_index": pi, "seed": seed, "steps": steps, "patch": patch, "side": side,
                    "tau": tau, "ms": (ms * 10.0).round() / 10.0,
                    "frozen_share": prof.frozen_share(),
                    "psnr_vs_unfrozen_db": psnr.map(|p| if p.is_finite() { (p * 100.0).round() / 100.0 } else { 999.0 }),
                    "per_step": prof.steps,
                })
            );
        }
    }
}
