// =============================================================================
// Security references in this file: CWE-20, CWE-400, CWE-532 (cited in the comments below).
//
// File: crates/nexus-runtime/examples/ogec_sd21_profile.rs
// Purpose: OGEC-8a measurement harness (docs/roadmap/OMNIMODAL-GENERATIVE-CORTEX-PLAN.md):
//          the OGEC-2 patch profile repeated on a many-step sampler. Runs real
//          Stable Diffusion 2.1-base generations (native multi-step engine of
//          NRT-7, DDIM or UniPC with guidance) with
//          `ogec_sampler::PatchProfiler` as the step hook. For each prompt it
//          makes one unfrozen picture (profile only), then one picture per
//          freeze threshold with the same seed, and reports the per-step
//          convergence statistics, the share of frozen patch-steps (an upper
//          bound of what a token-skipping model could skip) and the PSNR
//          against the unfrozen picture.
// Synopsis: ogec_sd21_profile <sd21-dir> <out-dir> <steps> <patch> <side> <ddim|unipc> <tau,...|-> -- <prompt>...
// Inputs:  the SD 2.1-base diffusers folder (fetched by the person; licence on
//          the allow-list); fixed benign test prompts on the command line.
// Outputs: PPM pictures in out-dir and one JSON line per run on stdout.
// Security: development tool, never shipped, CPU only. Arguments are
//          range-checked here (steps 2..=50, patch 1..=16, at most 4 thresholds
//          and 8 prompts, CWE-20 / CWE-400) and again by SdPipeline (side,
//          guidance); the output folder must not exist yet (no overwrite);
//          prompts are not written to files or logs (CWE-532).
// Dependencies: the crate itself.
// =============================================================================

use std::io::Write;
use std::path::Path;
use std::time::Instant;

use nexus_runtime::image_diffusion_sd::{SdPipeline, SdRequest, SdScheduler};
use nexus_runtime::ogec_decode::psnr_u8;
use nexus_runtime::ogec_sampler::PatchProfiler;

/// Prints a short error and stops (no internals, exit code 2).
fn die(msg: &str) -> ! {
    eprintln!("error: {msg}");
    std::process::exit(2)
}

/// Writes one square RGB8 picture as a binary PPM.
fn write_ppm(p: &Path, side: u32, rgb: &[u8]) {
    let mut f = std::fs::File::create(p).unwrap_or_else(|_| die("ppm create"));
    write!(f, "P6\n{side} {side}\n255\n").unwrap_or_else(|_| die("ppm write"));
    f.write_all(rgb).unwrap_or_else(|_| die("ppm write"));
}

fn main() {
    let a: Vec<String> = std::env::args().collect();
    let sep = a
        .iter()
        .position(|s| s == "--")
        .unwrap_or_else(|| die("missing --"));
    if sep != 8 || a.len() <= sep + 1 {
        die("usage: <sd21-dir> <out-dir> <steps> <patch> <side> <ddim|unipc> <tau,...|-> -- <prompt>...");
    }
    // SECURITY: bounded work (CWE-400): each step is two U-Net passes with guidance.
    let steps: u32 = a[3]
        .parse()
        .ok()
        .filter(|s| (2..=50).contains(s))
        .unwrap_or_else(|| die("steps 2..=50"));
    let patch: usize = a[4]
        .parse()
        .ok()
        .filter(|p| (1..=16).contains(p))
        .unwrap_or_else(|| die("patch 1..=16"));
    let side: u32 = a[5].parse().unwrap_or_else(|_| die("side"));
    // SECURITY: allow-list of schedulers (CWE-20).
    let scheduler = match a[6].as_str() {
        "ddim" => SdScheduler::Ddim,
        "unipc" => SdScheduler::UniPc,
        _ => die("scheduler is ddim or unipc"),
    };
    let taus: Vec<f32> = if a[7] == "-" {
        Vec::new()
    } else {
        a[7].split(',')
            .map(|t| t.parse().unwrap_or_else(|_| die("tau")))
            .collect()
    };
    let prompts = &a[sep + 1..];
    if taus.len() > 4 || prompts.len() > 8 {
        die("at most 4 thresholds and 8 prompts");
    }
    let out = Path::new(&a[2]);
    // SECURITY: a new folder only, so nothing is overwritten.
    std::fs::create_dir(out).unwrap_or_else(|_| die("out dir must not exist"));
    let t0 = Instant::now();
    let sd = SdPipeline::load(Path::new(&a[1])).unwrap_or_else(|e| die(&e));
    eprintln!("loaded in {:.1}s", t0.elapsed().as_secs_f64());
    for (pi, prompt) in prompts.iter().enumerate() {
        // Same seeds as ogec_patch_profile, so the SD-Turbo pictures pair up by prompt.
        let seed = 1000 + pi as u64;
        let req = SdRequest {
            prompt,
            negative: "",
            width: side,
            height: side,
            steps,
            guidance: 7.5,
            scheduler,
            seed,
        };
        let mut base: Option<Vec<u8>> = None;
        // Threshold 0 first: the unfrozen picture and the plain profile.
        for &tau in std::iter::once(&0.0f32).chain(taus.iter()) {
            let mut prof = PatchProfiler::new(patch, tau).unwrap_or_else(|e| die(&e));
            let t = Instant::now();
            let mut hook =
                |i: usize, _t: usize, x: &candle_core::Tensor, e: &candle_core::Tensor| {
                    prof.on_step(i, x, e)
                };
            let px = sd
                .generate_with_hook(&req, Some(&mut hook))
                .unwrap_or_else(|e| die(&e));
            let ms = t.elapsed().as_secs_f64() * 1000.0;
            write_ppm(
                &out.join(format!("p{pi}_s{steps}_k{patch}_t{tau}.ppm")),
                side,
                &px,
            );
            let psnr = base.as_ref().and_then(|b| psnr_u8(b, &px).ok());
            if base.is_none() {
                base = Some(px);
            }
            println!(
                "{}",
                serde_json::json!({
                    "prompt_index": pi, "seed": seed, "steps": steps, "patch": patch, "side": side,
                    "tau": tau, "ms": ms.round(),
                    "frozen_share": prof.frozen_share(),
                    "psnr_vs_unfrozen_db": psnr.map(|p| if p.is_finite() { (p * 100.0).round() / 100.0 } else { 999.0 }),
                    "per_step": prof.steps,
                })
            );
        }
    }
}
