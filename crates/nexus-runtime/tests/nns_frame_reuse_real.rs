//! @security NIST SP 800-53 SI-10 / SC-5, OWASP ASVS L2 V5.1, CWE-20, CWE-400.
//! tests/nns_frame_reuse_real.rs -- NNS-11 (video part): near-duplicate frame reuse on real vision models.
//!
//! Purpose: for a fixed clip (a folder of PNG frames in order), measures how many frames reuse a neighbour's soft
//! tokens at each tolerance, the encoder time saved, how close the reused tokens are to the frame's own tokens (mean
//! cosine similarity per token), and whether a short greedy caption of each frame changes. Prints one
//! `NNS_FRAME_REUSE` JSON line per model. Skipped unless `NEXUS_NNS_FRAME_MODELS` (comma-separated GGUF files; the
//! `mmproj-*.gguf` next to each is picked up) and `NEXUS_NNS_FRAMES` (the frame folder) are set.
//! Inputs: model files and frames (read only, PNG through the bounded decoder); `NEXUS_NNS_FRAME_TOLS` (default
//! `2,4,8`, each parsed with the runtime's strict grammar); `NEXUS_NNS_FRAME_CAPTIONS=0` skips the captions.
//! Security: no network, no secrets; prints numbers and the model's short captions of the clip only.

use nexus_ollama::{open_direct, DirectLoadOptions};
use nexus_runtime::image_codec::{decode_png_rgb, Rgb};
use nexus_runtime::neuro_frame_reuse::parse_tolerance;
use nexus_runtime::{ChatMessageInput, GenParams, NexusEngine};
use std::time::Instant;

fn cosine(a: &[f32], b: &[f32]) -> f64 {
    let (mut d, mut na, mut nb) = (0f64, 0f64, 0f64);
    for (x, y) in a.iter().zip(b) {
        d += f64::from(*x) * f64::from(*y);
        na += f64::from(*x) * f64::from(*x);
        nb += f64::from(*y) * f64::from(*y);
    }
    if na == 0.0 || nb == 0.0 {
        0.0
    } else {
        d / (na.sqrt() * nb.sqrt())
    }
}

/// Mean per-token cosine of two token blocks; 0 when the shapes differ.
fn block_cosine(a: &[Vec<f32>], b: &[Vec<f32>]) -> f64 {
    if a.len() != b.len() || a.is_empty() {
        return 0.0;
    }
    a.iter().zip(b).map(|(x, y)| cosine(x, y)).sum::<f64>() / a.len() as f64
}

fn caption(engine: &NexusEngine, img: &Rgb) -> String {
    let msgs = vec![ChatMessageInput {
        role: "user".into(),
        content: "Describe this picture in one short sentence.".into(),
    }];
    let params = GenParams {
        max_tokens: 16,
        temperature: 0.0,
        repetition_penalty: 1.0,
        ..GenParams::default()
    };
    engine
        .generate_chat_images(&msgs, &[(0, img.clone())], &params, |_, _| true)
        .map(|r| r.text)
        .unwrap_or_default()
}

#[test]
fn real_frame_reuse_table() {
    let (Ok(models), Ok(dir)) = (
        std::env::var("NEXUS_NNS_FRAME_MODELS"),
        std::env::var("NEXUS_NNS_FRAMES"),
    ) else {
        eprintln!("skipped: NEXUS_NNS_FRAME_MODELS or NEXUS_NNS_FRAMES not set");
        return;
    };
    let tols: Vec<f32> = std::env::var("NEXUS_NNS_FRAME_TOLS")
        .unwrap_or_else(|_| "2,4,8".into())
        .split(',')
        .map(|t| {
            parse_tolerance(t)
                .expect("valid tolerance")
                .expect("tolerance, not off")
        })
        .collect();
    let captions = std::env::var("NEXUS_NNS_FRAME_CAPTIONS")
        .map(|v| v != "0")
        .unwrap_or(true);
    let mut names: Vec<_> = std::fs::read_dir(&dir)
        .unwrap()
        .filter_map(|e| e.ok())
        .map(|e| e.path())
        .filter(|p| p.extension().is_some_and(|x| x == "png"))
        .collect();
    names.sort();
    let frames: Vec<Rgb> = names
        .iter()
        .map(|p| decode_png_rgb(&std::fs::read(p).unwrap()).unwrap())
        .collect();
    assert!(!frames.is_empty(), "no PNG frames in the folder");
    for path in models.split(',').filter(|p| !p.is_empty()) {
        let file = open_direct(std::path::Path::new(path), &DirectLoadOptions::default()).unwrap();
        let engine = NexusEngine::from_direct_file(file, None).unwrap();
        let name = std::path::Path::new(path)
            .file_name()
            .unwrap()
            .to_string_lossy()
            .to_string();
        engine.set_frame_reuse(None);
        let _ = engine.encode_image(&frames[0]).unwrap(); // build the encoder outside the timings
                                                          // Reference: every frame encoded.
        let t0 = Instant::now();
        let reference: Vec<Vec<Vec<f32>>> = frames
            .iter()
            .map(|f| engine.encode_image(f).unwrap())
            .collect();
        let base_s = t0.elapsed().as_secs_f64();
        let base_caps: Vec<String> = if captions {
            frames.iter().map(|f| caption(&engine, f)).collect()
        } else {
            vec![]
        };
        eprintln!("{name}: {} frames, all encoded {base_s:.1} s", frames.len());
        let mut rows =
            vec![serde_json::json!({"tolerance": "off", "seconds": base_s, "reused": 0})];
        for &tol in &tols {
            engine.set_frame_reuse(Some(tol));
            let before = engine.frame_reuse_stats();
            let t0 = Instant::now();
            let got: Vec<Vec<Vec<f32>>> = frames
                .iter()
                .map(|f| engine.encode_image(f).unwrap())
                .collect();
            let secs = t0.elapsed().as_secs_f64();
            let reused = engine.frame_reuse_stats().reused - before.reused;
            let sims: Vec<f64> = got
                .iter()
                .zip(&reference)
                .map(|(g, r)| block_cosine(g, r))
                .collect();
            let reused_sims: Vec<f64> = sims.iter().copied().filter(|&s| s < 1.0 - 1e-9).collect();
            let min_sim = sims.iter().copied().fold(1.0f64, f64::min);
            let mean_reused = if reused_sims.is_empty() {
                1.0
            } else {
                reused_sims.iter().sum::<f64>() / reused_sims.len() as f64
            };
            // Captions with reuse on, frames in clip order (a reused frame captions from its neighbour's tokens).
            let (mut same, mut caps) = (0usize, Vec::new());
            if captions {
                engine.set_frame_reuse(None);
                engine.set_frame_reuse(Some(tol));
                for (f, want) in frames.iter().zip(&base_caps) {
                    let c = caption(&engine, f);
                    same += usize::from(&c == want);
                    caps.push(c);
                }
            }
            engine.set_frame_reuse(None);
            eprintln!(
                "{name}: tol {tol:>4}: reused {reused:2}/{}  {secs:6.1} s ({:.2}x)  cosine min {min_sim:.4} mean-of-reused {mean_reused:.4}  captions same {same}/{}",
                frames.len(), base_s / secs, base_caps.len()
            );
            rows.push(serde_json::json!({"tolerance": tol, "seconds": secs, "speedup": base_s / secs, "reused": reused,
                "cosine_min": min_sim, "cosine_mean_reused": mean_reused, "captions_same": same,
                "captions": caps}));
        }
        println!(
            "NNS_FRAME_REUSE {}",
            serde_json::json!({"model": name, "frames": frames.len(), "frame_folder":
            std::path::Path::new(&dir).file_name().unwrap().to_string_lossy(), "base_captions": base_caps, "rows": rows})
        );
    }
}
