// =============================================================================
// File: crates/nexus-runtime/examples/ogec_video_loop.rs
// Purpose: OGEC-9 measurement harness (docs/roadmap/OMNIMODAL-GENERATIVE-CORTEX-PLAN.md):
//          video-to-video on a source clip with SD-Turbo image-to-image.
//          Modes:
//            predict  - no model; reports how predictable each source frame is
//                       after block-motion warping (claim OGEC-C7);
//            loop     - ogec_video::run_loop: keyframe, then refine only the
//                       changed part of each frame;
//            perframe - baseline: refine every frame whole.
// Synopsis: ogec_video_loop <mode> <sd-turbo-dir|-> <clip.rgb> <w> <h> <frames> <steps> <strength> <out.rgb> -- <prompt>
// Inputs:  a raw RGB24 clip (w*h*3 bytes per frame, made by ffmpeg in the
//          harness), the SD-Turbo folder (licence opt-in) and one fixed,
//          benign test prompt.
// Outputs: the output clip as raw RGB24 (loop / perframe) and JSON lines on
//          stdout: one per frame and one summary.
// Security: development tool, never shipped. Sizes checked by ogec_video::Frame
//          (side <= 2048) and here (frames 1..=240, steps 1..=4, strength
//          0.05..=1, file length must match exactly, CWE-20 / CWE-400); the
//          prompt is not written to files.
// Dependencies: the crate itself.
// =============================================================================

use std::io::Write;
use std::path::Path;
use std::time::Instant;

use nexus_runtime::image_diffusion_candle::SdTurbo;
use nexus_runtime::ogec_video::{self, Frame, VideoSpec};

fn die(msg: &str) -> ! {
    eprintln!("error: {msg}");
    std::process::exit(2)
}

fn num<T: std::str::FromStr>(s: &str, what: &str) -> T {
    s.parse().unwrap_or_else(|_| die(what))
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let sep = args
        .iter()
        .position(|a| a == "--")
        .unwrap_or_else(|| die("missing -- <prompt>"));
    if sep != 10 || args.len() != 12 {
        die("usage: ogec_video_loop <mode> <sd-dir|-> <clip.rgb> <w> <h> <frames> <steps> <strength> <out.rgb> -- <prompt>");
    }
    let mode = args[1].as_str();
    let (w, h): (usize, usize) = (num(&args[4], "w"), num(&args[5], "h"));
    let n: usize = num(&args[6], "frames");
    let steps: u32 = num(&args[7], "steps");
    let strength: f64 = num(&args[8], "strength");
    let prompt = &args[11];
    // SECURITY: bounded work (CWE-400) and exact file size (CWE-20).
    if !(1..=240).contains(&n) || !(1..=4).contains(&steps) || !(0.05..=1.0).contains(&strength) {
        die("frames 1..=240, steps 1..=4, strength 0.05..=1");
    }
    let raw = std::fs::read(&args[3]).unwrap_or_else(|_| die("clip unreadable"));
    if raw.len() != w * h * 3 * n {
        die("clip size does not match w*h*3*frames");
    }
    let source: Vec<Frame> = raw
        .chunks_exact(w * h * 3)
        .map(|c| Frame::new(w, h, c.to_vec()).unwrap_or_else(|e| die(&e)))
        .collect();
    // OGEC_VIDEO_MIN_BOX: smallest refine box (multiple of 64; checked by VideoSpec::validate).
    let min_box = std::env::var("OGEC_VIDEO_MIN_BOX")
        .ok()
        .map(|v| num::<usize>(&v, "OGEC_VIDEO_MIN_BOX"))
        .unwrap_or(ogec_video::ALIGN);
    let spec = VideoSpec {
        min_box,
        ..VideoSpec::default()
    };
    spec.validate().unwrap_or_else(|e| die(&e));

    if mode == "predict" {
        let mut sum = 0f32;
        for i in 1..n {
            let (_, _, p) = ogec_video::changed_patches(&source[i - 1], &source[i], &spec);
            sum += p.predictable;
            println!(
                "{{\"frame\":{i},\"predictable\":{:.4},\"mean_error\":{:.2}}}",
                p.predictable, p.mean_error
            );
        }
        println!(
            "{{\"summary\":\"predict\",\"mean_predictable\":{:.4}}}",
            sum / (n.max(2) - 1) as f32
        );
        return;
    }

    let t_load = Instant::now();
    let sd = SdTurbo::load(Path::new(&args[2])).unwrap_or_else(|e| die(&e));
    let load_s = t_load.elapsed().as_secs_f64();
    // The same seed on every frame keeps the noise steady between frames.
    let seed = 42u64;
    let mut refine = |f: &Frame, _i: usize| -> Result<Frame, String> {
        let px = sd.generate_img2img(
            prompt, f.w as u32, f.h as u32, steps, seed, &f.rgb, strength,
        )?;
        Frame::new(f.w, f.h, px)
    };
    let t = Instant::now();
    let (outs, reports) = match mode {
        "loop" => ogec_video::run_loop(&source, &spec, &mut refine).unwrap_or_else(|e| die(&e)),
        "perframe" => {
            let mut outs = Vec::new();
            let mut reps = Vec::new();
            for (i, f) in source.iter().enumerate() {
                let t1 = Instant::now();
                outs.push(refine(f, i).unwrap_or_else(|e| die(&e)));
                reps.push(ogec_video::FrameReport {
                    index: i,
                    key: true,
                    refined_share: 1.0,
                    changed_share: 1.0,
                    predictable: 0.0,
                    ms: t1.elapsed().as_secs_f64() * 1000.0,
                });
            }
            (outs, reps)
        }
        _ => die("mode is predict, loop or perframe"),
    };
    let total = t.elapsed().as_secs_f64();
    for r in &reports {
        println!(
            "{{\"frame\":{},\"key\":{},\"refined_share\":{:.4},\"changed_share\":{:.4},\"predictable\":{:.4},\"ms\":{:.0}}}",
            r.index, r.key, r.refined_share, r.changed_share, r.predictable, r.ms
        );
    }
    let mut f = std::fs::File::create(&args[9]).unwrap_or_else(|_| die("output not writable"));
    for o in &outs {
        f.write_all(&o.rgb).unwrap_or_else(|_| die("write failed"));
    }
    let refined: f32 = reports.iter().map(|r| r.refined_share).sum::<f32>() / n as f32;
    let fidelity: f64 = outs
        .iter()
        .zip(&source)
        .map(|(o, s)| ogec_video::psnr(o, s).min(99.0))
        .sum::<f64>()
        / n as f64;
    println!(
        "{{\"summary\":\"{mode}\",\"frames\":{n},\"load_s\":{load_s:.1},\"total_s\":{total:.1},\"fps\":{:.4},\"mean_refined_share\":{refined:.4},\"keyframes\":{},\"temporal_psnr_db\":{:.2},\"psnr_vs_source_db\":{fidelity:.2}}}",
        n as f64 / total,
        reports.iter().filter(|r| r.key).count(),
        ogec_video::temporal_psnr(&source, &outs, &spec)
    );
}
