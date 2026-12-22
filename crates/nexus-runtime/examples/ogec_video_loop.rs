// =============================================================================
// Security references in this file: CWE-20, CWE-400 (cited in the comments below).
//
// File: crates/nexus-runtime/examples/ogec_video_loop.rs
// Purpose: OGEC-9 measurement harness (docs/roadmap/OMNIMODAL-GENERATIVE-CORTEX-PLAN.md):
//          video-to-video on a source clip with SD-Turbo image-to-image.
//          Modes:
//            predict  - no model; reports how predictable each source frame is
//                       after block-motion warping (claim OGEC-C7);
//            loop     - ogec_video::run_loop: keyframe, then refine only the
//                       changed part of each frame;
//            perframe - baseline: refine every frame whole;
//            proxy    - no model: the loop with a fixed per-pixel style as
//                       the "model", scored against the style of each source
//                       frame (finds trails and stale patches, OGEC-9b).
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

/// The proxy "model": a fixed per-pixel style (4 levels per channel). It is
/// idempotent (styling a styled pixel changes nothing), like a model that
/// keeps a painting it is handed.
/// Per-pixel, so refining a crop gives the same pixels as refining the frame.
fn proxy_style(f: &Frame) -> Frame {
    Frame {
        w: f.w,
        h: f.h,
        rgb: f.rgb.iter().map(|v| v / 64 * 64 + 32).collect(),
    }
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
    // OGEC_VIDEO_OUTLIER: outlier share per patch (0..=1; 1 = OGEC-9 behaviour, checked by validate).
    let outlier_share = std::env::var("OGEC_VIDEO_OUTLIER")
        .ok()
        .map(|v| num::<f32>(&v, "OGEC_VIDEO_OUTLIER"))
        .unwrap_or(VideoSpec::default().outlier_share);
    // OGEC_VIDEO_MEMORY=1 turns the OGEC-9b background memory on (off by default).
    let memory = std::env::var("OGEC_VIDEO_MEMORY")
        .map(|v| v == "1")
        .unwrap_or(VideoSpec::default().memory);
    // OGEC_VIDEO_SETTLE: settle radius in patches (0 = off, at most 8).
    let settle_radius = std::env::var("OGEC_VIDEO_SETTLE")
        .ok()
        .map(|v| num::<usize>(&v, "OGEC_VIDEO_SETTLE"))
        .unwrap_or(VideoSpec::default().settle_radius);
    // OGEC_VIDEO_PAINTED=1 cuts refine boxes from the current painting (off by default).
    let painted_context = std::env::var("OGEC_VIDEO_PAINTED")
        .map(|v| v == "1")
        .unwrap_or(VideoSpec::default().painted_context);
    // OGEC_VIDEO_PLATE: OGEC-9c look-ahead window in frames (0 = off, at most 64).
    let plate_window = std::env::var("OGEC_VIDEO_PLATE")
        .ok()
        .map(|v| num::<usize>(&v, "OGEC_VIDEO_PLATE"))
        .unwrap_or(VideoSpec::default().plate_window);
    let spec = VideoSpec {
        plate_window,
        painted_context,
        settle_radius,
        min_box,
        outlier_share,
        memory,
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

    if mode == "proxy" {
        // Model-free check of the loop itself: the "model" is a fixed per-pixel
        // style (4 levels per channel), so a perfect loop equals the style of
        // every source frame and every difference is a loop fault (trail,
        // seam, stale patch). Reports PSNR per frame against that target.
        let mut refine = |f: &Frame, _i: usize| -> Result<Frame, String> { Ok(proxy_style(f)) };
        let t = Instant::now();
        let (outs, reports) =
            ogec_video::run_loop(&source, &spec, &mut refine).unwrap_or_else(|e| die(&e));
        let total = t.elapsed().as_secs_f64();
        let mut worst = f64::INFINITY;
        let mut sum = 0f64;
        for (r, (o, s)) in reports.iter().zip(outs.iter().zip(&source)) {
            let target = proxy_style(s);
            let p = ogec_video::psnr(o, &target).min(99.0);
            let bad = o
                .rgb
                .as_chunks::<3>()
                .0
                .iter()
                .zip(target.rgb.as_chunks::<3>().0)
                .filter(|(a, b)| a.iter().zip(b.iter()).any(|(x, y)| x.abs_diff(*y) > 48))
                .count() as f64
                / (w * h) as f64;
            worst = worst.min(p);
            sum += p;
            println!(
                "{{\"frame\":{},\"key\":{},\"refined_share\":{:.4},\"changed_share\":{:.4},\"psnr_vs_target_db\":{p:.2},\"wrong_pixels\":{bad:.4},\"restored_share\":{:.4},\"settled_share\":{:.4},\"plate_share\":{:.4},\"ms\":{:.0}}}",
                r.index, r.key, r.refined_share, r.changed_share, r.restored_share, r.settled_share, r.plate_share, r.ms
            );
        }
        let mut f = std::fs::File::create(&args[9]).unwrap_or_else(|_| die("output not writable"));
        for o in &outs {
            f.write_all(&o.rgb).unwrap_or_else(|_| die("write failed"));
        }
        let refined: f32 = reports.iter().map(|r| r.refined_share).sum::<f32>() / n as f32;
        println!(
            "{{\"summary\":\"proxy\",\"frames\":{n},\"total_s\":{total:.2},\"mean_refined_share\":{refined:.4},\"keyframes\":{},\"mean_psnr_vs_target_db\":{:.2},\"worst_psnr_vs_target_db\":{worst:.2}}}",
            reports.iter().filter(|r| r.key).count(),
            sum / n as f64
        );
        return;
    }

    let t_load = Instant::now();
    let sd = SdTurbo::load(Path::new(&args[2])).unwrap_or_else(|e| die(&e));
    let load_s = t_load.elapsed().as_secs_f64();
    // The same seed on every frame keeps the noise steady between frames.
    let seed = 42u64;
    // OGEC_VIDEO_BOX_STRENGTH (0.05..=1): strength for refine boxes smaller
    // than the frame; whole frames keep `strength`. Default 0.2 (or `strength`
    // when lower): measured in OGEC-9b (plan 9.15), it halves the trail behind
    // moving objects and steadies pans at the same cost as 0.5.
    let box_strength = std::env::var("OGEC_VIDEO_BOX_STRENGTH")
        .ok()
        .map(|v| num::<f64>(&v, "OGEC_VIDEO_BOX_STRENGTH"))
        .unwrap_or(strength.min(0.2));
    // SECURITY: bounded like `strength` (CWE-20).
    if !(0.05..=1.0).contains(&box_strength) {
        die("OGEC_VIDEO_BOX_STRENGTH 0.05..=1");
    }
    let mut refine = |f: &Frame, _i: usize| -> Result<Frame, String> {
        let st = if f.w == w && f.h == h {
            strength
        } else {
            box_strength
        };
        let px = sd.generate_img2img(prompt, f.w as u32, f.h as u32, steps, seed, &f.rgb, st)?;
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
                    restored_share: 0.0,
                    settled_share: 0.0,
                    plate_share: 0.0,
                    ms: t1.elapsed().as_secs_f64() * 1000.0,
                });
            }
            (outs, reps)
        }
        _ => die("mode is predict, proxy, loop or perframe"),
    };
    let total = t.elapsed().as_secs_f64();
    for r in &reports {
        println!(
            "{{\"frame\":{},\"key\":{},\"refined_share\":{:.4},\"changed_share\":{:.4},\"predictable\":{:.4},\"restored_share\":{:.4},\"settled_share\":{:.4},\"plate_share\":{:.4},\"ms\":{:.0}}}",
            r.index, r.key, r.refined_share, r.changed_share, r.predictable, r.restored_share, r.settled_share, r.plate_share, r.ms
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
    // OGEC-9b trail measure (meaningful for a still camera): among pixels whose
    // source is the same as in frame 0 (largest channel difference <= 8), the
    // share whose output differs from output 0 by more than 48. A trail left
    // behind a moving object shows up here; a steady loop keeps it near 0.
    let mut same = 0u64;
    let mut moved = 0u64;
    for (o, sf) in outs.iter().zip(&source).skip(1) {
        for k in 0..w * h {
            let i = k * 3;
            let ds = (0..3)
                .map(|c| sf.rgb[i + c].abs_diff(source[0].rgb[i + c]))
                .max()
                .unwrap_or(0);
            if ds <= 8 {
                same += 1;
                let d = (0..3)
                    .map(|c| o.rgb[i + c].abs_diff(outs[0].rgb[i + c]))
                    .max()
                    .unwrap_or(0);
                if d > 48 {
                    moved += 1;
                }
            }
        }
    }
    let trail = moved as f64 / same.max(1) as f64;
    println!(
        "{{\"summary\":\"{mode}\",\"trail_share\":{trail:.5},\"frames\":{n},\"load_s\":{load_s:.1},\"total_s\":{total:.1},\"fps\":{:.4},\"mean_refined_share\":{refined:.4},\"keyframes\":{},\"temporal_psnr_db\":{:.2},\"psnr_vs_source_db\":{fidelity:.2}}}",
        n as f64 / total,
        reports.iter().filter(|r| r.key).count(),
        ogec_video::temporal_psnr(&source, &outs, &spec)
    );
}
