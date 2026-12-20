//! tests/nns_token_reuse_real.rs -- NNS-11 (video part 2): patch-level reuse inside the SigLIP vision encoder on a
//! real model (SmolVLM / Gemma 3).
//!
//! Purpose: for a clip (a folder of PNG frames in order), measures per relative tolerance: encoder time against
//! encoding every frame in full, the share of patch-layer rows recomputed, how close the tokens stay to full
//! encoding (mean and minimum per-frame token cosine), and whether a short greedy caption of each frame changes.
//! Also checks that a repeated identical frame keeps every row and gives exactly the full-encoding tokens.
//! Prints one `NNS_TOKEN_REUSE` JSON line per model. Skipped unless `NEXUS_NNS_FRAME_MODELS` (GGUF files with their
//! `mmproj-*.gguf` next to them) and `NEXUS_NNS_FRAMES` (the frame folder) are set.
//! Inputs: model files and frames (read only, PNG through the bounded decoder); `NEXUS_NNS_TOKEN_TOLS` (default
//! `0.02,0.05,0.1`, strict grammar); `NEXUS_NNS_FRAME_CAPTIONS=0` skips the captions.
//! Security: no network, no secrets; prints numbers and the model's short captions only.
//!
//! Security: test-only code, never shipped in a binary or package (NIST SP 800-218 PW.8 developer testing).

use nexus_ollama::{open_direct, DirectLoadOptions};
use nexus_runtime::image_codec::{decode_png_rgb, Rgb};
use nexus_runtime::neuro_token_reuse::parse_tolerance;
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
fn real_token_reuse_table() {
    let (Ok(models), Ok(dir)) = (
        std::env::var("NEXUS_NNS_FRAME_MODELS"),
        std::env::var("NEXUS_NNS_FRAMES"),
    ) else {
        eprintln!("skipped: NEXUS_NNS_FRAME_MODELS or NEXUS_NNS_FRAMES not set");
        return;
    };
    let tols: Vec<f32> = std::env::var("NEXUS_NNS_TOKEN_TOLS")
        .unwrap_or_else(|_| "0.02,0.05,0.1".into())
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
    assert!(frames.len() >= 2, "need at least two PNG frames");
    for path in models.split(',').filter(|p| !p.is_empty()) {
        let file = open_direct(std::path::Path::new(path), &DirectLoadOptions::default()).unwrap();
        let engine = NexusEngine::from_direct_file(file, None).unwrap();
        let name = std::path::Path::new(path)
            .file_name()
            .unwrap()
            .to_string_lossy()
            .to_string();
        engine.set_frame_reuse(None);
        engine.set_reuse_caches(false);
        engine.set_token_reuse(None).unwrap();
        let _ = engine.encode_image(&frames[0]).unwrap();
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

        // A repeated identical frame keeps every row and is exact.
        engine.set_token_reuse(Some(0.05)).unwrap();
        let a = engine.encode_image(&frames[0]).unwrap();
        let s0 = engine.token_reuse_stats();
        let b = engine.encode_image(&frames[0]).unwrap();
        let s1 = engine.token_reuse_stats();
        assert_eq!(
            a, reference[0],
            "first frame with reuse on is a full encode"
        );
        assert_eq!(b, reference[0], "an identical frame gives the same tokens");
        assert_eq!(
            s1.rows_recomputed, s0.rows_recomputed,
            "an identical frame recomputes nothing"
        );

        let mut rows = vec![serde_json::json!({"tolerance": "off", "seconds": base_s})];
        for &tol in &tols {
            engine.set_token_reuse(Some(tol)).unwrap();
            let before = engine.token_reuse_stats();
            let t0 = Instant::now();
            let got: Vec<Vec<Vec<f32>>> = frames
                .iter()
                .map(|f| engine.encode_image(f).unwrap())
                .collect();
            let secs = t0.elapsed().as_secs_f64();
            let st = engine.token_reuse_stats();
            let (rc, kept) = (
                st.rows_recomputed - before.rows_recomputed,
                st.rows_kept - before.rows_kept,
            );
            let share = rc as f64 / (rc + kept).max(1) as f64;
            let sims: Vec<f64> = got
                .iter()
                .zip(&reference)
                .map(|(g, r)| block_cosine(g, r))
                .collect();
            let min_sim = sims.iter().copied().fold(1.0f64, f64::min);
            let mean_sim = sims.iter().sum::<f64>() / sims.len() as f64;
            let (mut same, mut caps) = (0usize, Vec::new());
            if captions {
                engine.set_token_reuse(None).unwrap();
                engine.set_token_reuse(Some(tol)).unwrap();
                for (f, want) in frames.iter().zip(&base_caps) {
                    let c = caption(&engine, f);
                    same += usize::from(&c == want);
                    caps.push(c);
                }
            }
            engine.set_token_reuse(None).unwrap();
            eprintln!(
                "{name}: tol {tol:>5}: recomputed {:5.1} % rows  {secs:6.1} s ({:.2}x)  cosine mean {mean_sim:.4} min {min_sim:.4}  captions same {same}/{}",
                share * 100.0, base_s / secs, base_caps.len()
            );
            rows.push(
                serde_json::json!({"tolerance": tol, "seconds": secs, "speedup": base_s / secs,
                "rows_recomputed_share": share, "cosine_mean": mean_sim, "cosine_min": min_sim,
                "captions_same": same, "captions": caps}),
            );
        }
        println!(
            "NNS_TOKEN_REUSE {}",
            serde_json::json!({"model": name, "frames": frames.len(), "frame_folder":
            std::path::Path::new(&dir).file_name().unwrap().to_string_lossy(), "base_captions": base_caps, "rows": rows})
        );
    }
}
