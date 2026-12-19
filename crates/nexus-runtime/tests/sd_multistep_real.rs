//! @security NIST SP 800-53 SI-10 / SC-5, OWASP ASVS L2 V5.1, CWE-20, CWE-400.
//! tests/sd_multistep_real.rs -- NRT-7: multi-step Stable Diffusion 2.1-base, native on candle.
//!
//! Purpose: on the real SD 2.1-base weights (`NEXUS_REAL_SD2_DIR`, fetched with
//! `scripts/real/fetch_models.py fetch sd21-base`), prove that (1) the same seed and request give byte-identical
//! pixels (deterministic schedulers, seeded noise), (2) DDIM and UniPC with classifier-free guidance make 512 x 512
//! pictures in 20-25 steps whose content follows the prompt (the test writes PNGs for review and checks they are not
//! flat or noise), (3) guidance changes the picture, and (4) the per-step hook sees every step and can replace the
//! noise prediction. Skipped when the variable is not set. `NEXUS_SD2_OUT` names a folder for the PNGs.
//! Inputs: the model folder (read only). Outputs: PNG files in `NEXUS_SD2_OUT` (or CARGO_TARGET_TMPDIR).
//! Security: no network, no secrets; the prompts are fixed, harmless scenes.

use nexus_runtime::image_diffusion_candle::encode_png_rgb;
use nexus_runtime::image_diffusion_sd::{
    is_sd2_multistep_folder, SdOutput, SdPipeline, SdRequest, SdScheduler,
};
use std::path::PathBuf;
use std::time::Instant;

fn out_dir() -> PathBuf {
    let d = std::env::var("NEXUS_SD2_OUT")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("sd2_out"));
    std::fs::create_dir_all(&d).unwrap();
    d
}

/// Mean and standard deviation of the pixel values, and the mean absolute difference between horizontal neighbours
/// (a flat picture has a small deviation; pure noise has a neighbour difference close to its deviation).
fn stats(px: &[u8], w: usize) -> (f64, f64, f64) {
    let n = px.len() as f64;
    let mean = px.iter().map(|&v| v as f64).sum::<f64>() / n;
    let sd = (px.iter().map(|&v| (v as f64 - mean).powi(2)).sum::<f64>() / n).sqrt();
    let mut nd = 0.0;
    let mut c = 0usize;
    for (i, ch) in px.chunks(3).enumerate() {
        if (i + 1) % w != 0 && (i + 1) * 3 + 2 < px.len() {
            nd += (ch[0] as f64 - px[(i + 1) * 3] as f64).abs();
            c += 1;
        }
    }
    (mean, sd, nd / c.max(1) as f64)
}

#[test]
fn sd21_base_multistep_real() {
    let Ok(dir) = std::env::var("NEXUS_REAL_SD2_DIR") else {
        eprintln!("skipped: NEXUS_REAL_SD2_DIR not set");
        return;
    };
    let dir = PathBuf::from(dir);
    assert!(
        is_sd2_multistep_folder(&dir),
        "not an SD 2 multi-step folder"
    );
    let t0 = Instant::now();
    let p = SdPipeline::load(&dir).unwrap();
    eprintln!(
        "loaded in {:.1} s, unet sha256 {}",
        t0.elapsed().as_secs_f64(),
        p.model_sha256
    );
    let out = out_dir();

    // (1) Determinism, small and quick: same request twice -> same bytes; another seed -> different bytes.
    let small = SdRequest {
        prompt: "a red apple on a wooden table",
        negative: "",
        width: 256,
        height: 256,
        steps: 4,
        guidance: 7.5,
        scheduler: SdScheduler::Ddim,
        seed: 42,
    };
    let a = p.generate(&small).unwrap();
    let b = p.generate(&small).unwrap();
    assert_eq!(a, b, "same seed must give the same pixels");
    let c = p
        .generate(&SdRequest {
            seed: 43,
            ..small.clone()
        })
        .unwrap();
    assert_ne!(a, c, "another seed must give another picture");

    // (4) The hook sees every step in order and a replacement is used.
    let mut seen = Vec::new();
    let mut hook = |i: usize, t: usize, _x: &candle_core::Tensor, eps: &candle_core::Tensor| {
        seen.push((i, t));
        Ok(if i == 3 {
            Some((eps * 0.0).unwrap())
        } else {
            None
        })
    };
    let hooked = p.generate_with_hook(&small, Some(&mut hook)).unwrap();
    assert_eq!(
        seen.iter().map(|s| s.0).collect::<Vec<_>>(),
        vec![0, 1, 2, 3]
    );
    assert!(
        seen.windows(2).all(|w| w[0].1 > w[1].1),
        "timesteps must decrease: {seen:?}"
    );
    assert_ne!(
        hooked, a,
        "a replaced noise prediction must change the picture"
    );
    // A replacement of the wrong shape is refused before it touches the latents.
    let mut bad = |_: usize, _: usize, _x: &candle_core::Tensor, _e: &candle_core::Tensor| {
        Ok(Some(
            candle_core::Tensor::zeros((1, 1), candle_core::DType::F32, &candle_core::Device::Cpu)
                .unwrap(),
        ))
    };
    assert_eq!(
        p.generate_with_hook(&small, Some(&mut bad)).unwrap_err(),
        "step-hook-shape"
    );
    // Out-of-range requests are refused by name.
    assert_eq!(
        p.generate(&SdRequest {
            steps: 101,
            ..small.clone()
        })
        .unwrap_err(),
        "steps-out-of-range"
    );
    assert_eq!(
        p.generate(&SdRequest {
            guidance: 0.5,
            ..small.clone()
        })
        .unwrap_err(),
        "guidance-out-of-range"
    );
    assert_eq!(
        p.generate(&SdRequest {
            width: 100,
            ..small.clone()
        })
        .unwrap_err(),
        "size-out-of-range"
    );

    // (2)/(3) Full pictures: two schedulers, guided; the same seed without guidance for comparison.
    let scenes = [
        (
            "ddim25",
            SdScheduler::Ddim,
            25u32,
            7.5,
            "a lighthouse on a rocky coast at sunset, oil painting",
        ),
        (
            "unipc20",
            SdScheduler::UniPc,
            20,
            7.5,
            "a lighthouse on a rocky coast at sunset, oil painting",
        ),
        (
            "unipc20-g1",
            SdScheduler::UniPc,
            20,
            1.0,
            "a lighthouse on a rocky coast at sunset, oil painting",
        ),
        (
            "unipc20-cat",
            SdScheduler::UniPc,
            20,
            7.5,
            "a photo of a grey cat sleeping on a green sofa",
        ),
    ];
    let mut pics = Vec::new();
    for (name, scheduler, steps, guidance, prompt) in scenes {
        let req = SdRequest {
            prompt,
            negative: "blurry, low quality",
            width: 512,
            height: 512,
            steps,
            guidance,
            scheduler,
            seed: 1234,
        };
        let t0 = Instant::now();
        let px = p.generate(&req).unwrap();
        let secs = t0.elapsed().as_secs_f64();
        let (mean, sd, nd) = stats(&px, 512);
        eprintln!(
            "{name}: {steps} steps, guidance {guidance}, {secs:.1} s ({:.2} s/step); mean {mean:.1}, sd {sd:.1}, \
             neighbour diff {nd:.1}",
            secs / steps as f64
        );
        std::fs::write(
            out.join(format!("{name}.png")),
            encode_png_rgb(&px, 512, 512).unwrap(),
        )
        .unwrap();
        // Not flat, and smooth like a picture rather than per-pixel noise.
        assert!(sd > 20.0, "{name}: picture is flat (sd {sd})");
        assert!(
            nd < sd * 0.5,
            "{name}: picture looks like noise (neighbour diff {nd}, sd {sd})"
        );
        pics.push(px);
    }
    assert_ne!(pics[1], pics[2], "guidance must change the picture");
    eprintln!("PNGs written to {}", out.display());
}

/// NNS-7 pre-step skip: a skipped step runs no U-Net and reuses the previous guided prediction; the post hook still
/// sees every step; skipping step 0 is refused; no skip gives the same pixels as `generate`.
#[test]
fn skip_hook_reuses_the_previous_prediction() {
    let Ok(dir) = std::env::var("NEXUS_REAL_SD2_DIR") else {
        eprintln!("skipped: NEXUS_REAL_SD2_DIR not set");
        return;
    };
    let p = SdPipeline::load(std::path::Path::new(&dir)).unwrap();
    let small = SdRequest {
        prompt: "a red apple on a wooden table",
        negative: "",
        width: 256,
        height: 256,
        steps: 4,
        guidance: 7.5,
        scheduler: SdScheduler::Ddim,
        seed: 42,
    };
    let plain = p.generate(&small).unwrap();
    // No skip: identical to the plain path, zero skipped.
    let mut never = |_: usize, _: usize| false;
    let o: SdOutput = p
        .generate_with_hooks(&small, Some(&mut never), None)
        .unwrap();
    assert_eq!(
        (o.pixels.as_slice(), o.skipped_steps),
        (plain.as_slice(), 0)
    );
    // Skip steps 1 and 3: two U-Net passes saved, the post hook sees all four steps, and at step 1 it gets exactly
    // the step-0 prediction.
    let mut odd = |i: usize, _: usize| i % 2 == 1;
    let mut eps_seen: Vec<Vec<f32>> = Vec::new();
    let mut post = |_: usize, _: usize, _x: &candle_core::Tensor, eps: &candle_core::Tensor| {
        eps_seen.push(eps.flatten_all().unwrap().to_vec1::<f32>().unwrap());
        Ok(None)
    };
    let t0 = Instant::now();
    let o = p
        .generate_with_hooks(&small, Some(&mut odd), Some(&mut post))
        .unwrap();
    eprintln!(
        "4 steps with 2 skipped: {:.1} s",
        t0.elapsed().as_secs_f64()
    );
    assert_eq!(o.skipped_steps, 2);
    assert_eq!(eps_seen.len(), 4);
    assert_eq!(
        eps_seen[0], eps_seen[1],
        "a skipped step reuses the previous prediction"
    );
    assert_ne!(
        eps_seen[1], eps_seen[2],
        "a computed step makes a new prediction"
    );
    assert_ne!(o.pixels, plain, "skipping changes the trajectory");
    // Skipping step 0 has nothing to reuse.
    let mut first = |i: usize, _: usize| i == 0;
    assert_eq!(
        p.generate_with_hooks(&small, Some(&mut first), None)
            .unwrap_err(),
        "step-skip-without-previous"
    );
}
