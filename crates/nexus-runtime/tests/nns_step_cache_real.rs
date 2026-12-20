//! @security NIST SP 800-53 SI-10 / SC-5, OWASP ASVS L2 V5.1, CWE-20, CWE-400.
//! tests/nns_step_cache_real.rs -- NNS-7: diffusion step cache on the real SD 2.1-base weights.
//!
//! Purpose: measures how much time the step cache (`neuro_step_cache.rs`) saves and how close its pictures stay to the
//! same request run without it. For each fixed prompt and seed, it runs off (the reference) and then every setting in
//! `NEXUS_NNS_STEP_SETTINGS` (default `every=2,every=3,adaptive=0.1,adaptive=0.2,adaptive=0.3`), and prints one
//! `NNS_STEP_CACHE` JSON line: seconds, U-Net passes skipped, and PSNR / mean absolute pixel difference against off.
//! `off` must give exactly the pixels of `generate` (checked). Skipped unless `NEXUS_REAL_SD2_DIR` names the model
//! folder (`scripts/real/fetch_models.py fetch sd21-base`). `NEXUS_SD2_OUT` keeps the PNGs for review.
//! Inputs: the model folder (read only); env settings parsed with the runtime's strict grammar.
//! Security: no network, no secrets; fixed, harmless prompts; output only to a test folder.

use nexus_runtime::image_diffusion_candle::encode_png_rgb;
use nexus_runtime::image_diffusion_sd::{SdPipeline, SdRequest, SdScheduler};
use nexus_runtime::neuro_step_cache::{generate_cached, StepCacheMode};
use std::time::Instant;

const PROMPTS: [(&str, u64); 3] = [
    ("a red apple on a wooden table, soft daylight, photo", 42),
    ("a lighthouse on a rocky coast at sunset, painting", 7),
    (
        "a cosy reading room with bookshelves and a green armchair",
        1234,
    ),
];

fn psnr_and_mad(a: &[u8], b: &[u8]) -> (f64, f64) {
    let n = a.len() as f64;
    let mse = a
        .iter()
        .zip(b)
        .map(|(&x, &y)| (x as f64 - y as f64).powi(2))
        .sum::<f64>()
        / n;
    let mad = a
        .iter()
        .zip(b)
        .map(|(&x, &y)| (x as f64 - y as f64).abs())
        .sum::<f64>()
        / n;
    let psnr = if mse == 0.0 {
        f64::INFINITY
    } else {
        10.0 * (255.0f64 * 255.0 / mse).log10()
    };
    (psnr, mad)
}

#[test]
fn real_sd2_step_cache_table() {
    let Ok(dir) = std::env::var("NEXUS_REAL_SD2_DIR") else {
        eprintln!("skipped: NEXUS_REAL_SD2_DIR not set");
        return;
    };
    let steps: u32 = std::env::var("NEXUS_NNS_STEPS")
        .ok()
        .and_then(|v| v.parse().ok())
        .filter(|s| (4..=50).contains(s))
        .unwrap_or(20);
    let side: u32 = std::env::var("NEXUS_NNS_SIDE")
        .ok()
        .and_then(|v| v.parse().ok())
        .filter(|s| [256, 384, 512].contains(s))
        .unwrap_or(512);
    let list = std::env::var("NEXUS_NNS_STEP_SETTINGS")
        .unwrap_or_else(|_| "every=2,every=3,adaptive=0.1,adaptive=0.2,adaptive=0.3".into());
    let settings: Vec<(String, StepCacheMode)> = list
        .split(',')
        .map(|t| {
            (
                t.trim().to_string(),
                StepCacheMode::parse(t).expect("valid setting"),
            )
        })
        .collect();
    let out = std::env::var("NEXUS_SD2_OUT")
        .ok()
        .map(std::path::PathBuf::from);
    if let Some(o) = &out {
        std::fs::create_dir_all(o).unwrap();
    }
    let p = SdPipeline::load(std::path::Path::new(&dir)).expect("load SD 2.1-base");
    let mut rows = Vec::new();
    for (pi, (prompt, seed)) in PROMPTS.iter().enumerate() {
        let req = SdRequest {
            prompt,
            negative: "",
            width: side,
            height: side,
            steps,
            guidance: 7.5,
            scheduler: SdScheduler::Ddim,
            seed: *seed,
        };
        let t0 = Instant::now();
        let base = generate_cached(&p, &req, StepCacheMode::Off).unwrap();
        let base_s = t0.elapsed().as_secs_f64();
        assert_eq!(base.skipped_steps, 0);
        if pi == 0 {
            assert_eq!(
                base.pixels,
                p.generate(&req).unwrap(),
                "off must equal generate"
            );
        }
        eprintln!("prompt {pi}: off {base_s:.1} s");
        rows.push(
            serde_json::json!({"prompt": pi, "setting": "off", "seconds": base_s, "skipped": 0}),
        );
        if let Some(o) = &out {
            std::fs::write(
                o.join(format!("p{pi}_off.png")),
                encode_png_rgb(&base.pixels, side, side).unwrap(),
            )
            .unwrap();
        }
        for (label, mode) in &settings {
            let t0 = Instant::now();
            let got = generate_cached(&p, &req, *mode).unwrap();
            let s = t0.elapsed().as_secs_f64();
            let (psnr, mad) = psnr_and_mad(&base.pixels, &got.pixels);
            eprintln!("prompt {pi}: {label:>13} {s:6.1} s  skipped {:2}/{steps}  PSNR {psnr:5.2} dB  MAD {mad:5.2}", got.skipped_steps);
            rows.push(serde_json::json!({"prompt": pi, "setting": label, "seconds": s, "speedup": base_s / s,
                "skipped": got.skipped_steps, "psnr_db": psnr, "mean_abs_diff": mad}));
            if let Some(o) = &out {
                let name = format!("p{pi}_{}.png", label.replace('=', "_"));
                std::fs::write(
                    o.join(name),
                    encode_png_rgb(&got.pixels, side, side).unwrap(),
                )
                .unwrap();
            }
        }
    }
    println!(
        "NNS_STEP_CACHE {}",
        serde_json::json!({"steps": steps, "side": side, "scheduler": "ddim", "guidance": 7.5, "rows": rows})
    );
}
