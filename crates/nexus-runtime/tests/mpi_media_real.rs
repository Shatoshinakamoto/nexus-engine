// =============================================================================
// File: crates/nexus-runtime/tests/mpi_media_real.rs
// Purpose: Mid-prompt injection for media generators (docs/roadmap/MID-PROMPT-INJECTION-PLAN.md, MPI-7..9).
//   Always (no weights): the media inject route refuses malformed and unknown ids alike, and the flag is refused on
//   the non-streamed music route.
//   With NEXUS_REAL_MEDIA_DIR set to a folder holding `sd-turbo`, `musicgen-small` and/or `parler-tts-tiny`
//   (scripts/real/fetch_models.py), each present model is checked on real weights:
//     - MPI-7 SD-Turbo: a prompt switch before step 0 equals generating with the new prompt; a switch at step 2 of
//       4 gives a picture that differs from both prompts' pictures.
//     - MPI-8 MusicGen: with the same seed, every chunk emitted before the switch is identical to the run without
//       one, and the clip differs after it.
//     - MPI-9 Parler-TTS over HTTP: a streamed request with `nexus_inject` gets an id on its start line; an
//       `append` edit sent after the first chunk is spoken in the same stream (longer clip, one clip clock, edit
//       listed on the done line); the id closes with the stream.
// Inputs / trust: operator-supplied local model folder; fixed prompts; loopback HTTP only.
// Outputs: `MPI-MEDIA` lines on stderr for the HistoryTest archive. Weights are never stored in the repository.
// Security exercised: capability ids (CWE-639, CWE-204, CWE-613), edits pass the media content gate (OGEC-SR-1).
// Dependencies: nexus_runtime, reqwest + tokio (existing dev-dependencies).
// =============================================================================

use nexus_runtime::audio_musicgen_candle::{MusicGen, StreamPlan};
use nexus_runtime::image_diffusion_candle::SdTurbo;
use nexus_runtime::{build_router, RuntimeAppState};
use std::path::{Path, PathBuf};
use std::sync::Arc;

fn media_dir() -> Option<PathBuf> {
    std::env::var("NEXUS_REAL_MEDIA_DIR")
        .ok()
        .map(PathBuf::from)
}

async fn serve(models: &Path) -> String {
    let state = Arc::new(RuntimeAppState::new(models, Some(512)));
    let app = build_router(state);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    format!("http://{addr}")
}

fn lines(body: &str) -> Vec<serde_json::Value> {
    body.lines()
        .filter_map(|l| serde_json::from_str(l).ok())
        .collect()
}

/// The route answers malformed and unknown ids with the same 404 and checks the body; the plain music route refuses
/// the flag. Runs without any weights.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn media_inject_route_refuses_unknown_ids_and_bad_bodies() {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("mpi_media_{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let base = serve(&dir).await;
    let c = nexus_tls::http_client();
    let body = serde_json::json!({"kind": "prompt", "content": "jazz"});
    for id in [
        "0123456789abcdef0123456789abcdef",
        "..%2F..%2Fetc",
        "ABCDEF0123456789abcdef0123456789",
    ] {
        let r = c
            .post(format!("{base}/v1/nexus/media/{id}/inject"))
            .json(&body)
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), 404, "{id}");
    }
    let r = c
        .post(format!(
            "{base}/v1/nexus/media/0123456789abcdef0123456789abcdef/inject"
        ))
        .json(&serde_json::json!({"kind": "prompt", "content": "jazz", "extra": 1}))
        .send()
        .await
        .unwrap();
    assert!(r.status().is_client_error(), "unknown fields are refused");
    let r = c
        .post(format!("{base}/v1/nexus/audio/generate"))
        .json(
            &serde_json::json!({"task": "text-to-audio", "prompt": "piano", "nexus_inject": true}),
        )
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 400, "edits need the streamed route");
    let _ = std::fs::remove_dir_all(&dir);
}

fn mean_abs_diff(a: &[u8], b: &[u8]) -> f64 {
    a.iter()
        .zip(b)
        .map(|(x, y)| (*x as f64 - *y as f64).abs())
        .sum::<f64>()
        / a.len().max(1) as f64
}

/// MPI-7 on real SD-Turbo.
#[test]
fn sd_turbo_prompt_switch_mid_sampling() {
    let Some(dir) = media_dir()
        .map(|d| d.join("sd-turbo"))
        .filter(|d| d.is_dir())
    else {
        eprintln!("SKIP: NEXUS_REAL_MEDIA_DIR/sd-turbo not present");
        return;
    };
    let sd = SdTurbo::load(&dir).expect("load sd-turbo");
    let (a, b) = (
        "a red fox sitting in a snowy forest, photo",
        "a bowl of fruit on a wooden table, still life",
    );
    let (w, h, steps, seed) = (512, 512, 4, 7);
    let img_a = sd.generate(a, w, h, steps, seed).unwrap();
    let img_b = sd.generate(b, w, h, steps, seed).unwrap();
    // A switch before step 0 is exactly "generate with the new prompt".
    let (at0, applied0) = sd
        .generate_with_prompt_edits(a, w, h, steps, seed, &mut |i| {
            (i == 0).then(|| b.to_string())
        })
        .unwrap();
    assert_eq!(applied0, vec![0]);
    assert_eq!(
        at0, img_b,
        "switch at step 0 must equal the new prompt's picture"
    );
    // A switch at step 2 of 4 lands between the two.
    let (at2, applied2) = sd
        .generate_with_prompt_edits(a, w, h, steps, seed, &mut |i| {
            (i == 2).then(|| b.to_string())
        })
        .unwrap();
    assert_eq!(applied2, vec![2]);
    let (da, db) = (mean_abs_diff(&at2, &img_a), mean_abs_diff(&at2, &img_b));
    eprintln!("MPI-MEDIA sd-turbo switch_at=2/4 diff_vs_first={da:.2} diff_vs_second={db:.2} (0..255 per channel)");
    assert!(
        da > 1.0 && db > 1.0,
        "a mid-sampling switch must change the picture and differ from the new prompt's"
    );
    if let Some(out) = std::env::var_os("NEXUS_REAL_MEDIA_OUT") {
        let out = PathBuf::from(out);
        for (name, px) in [("first", &img_a), ("second", &img_b), ("switch_at_2", &at2)] {
            let png = nexus_runtime::image_diffusion_candle::encode_png_rgb(px, w, h).unwrap();
            std::fs::write(out.join(format!("sd_{name}.png")), png).unwrap();
        }
    }
}

/// MPI-8 on real MusicGen small.
#[test]
fn musicgen_prompt_switch_keeps_the_clip_before_it() {
    let Some(dir) = media_dir()
        .map(|d| d.join("musicgen-small"))
        .filter(|d| d.is_dir())
    else {
        eprintln!("SKIP: NEXUS_REAL_MEDIA_DIR/musicgen-small not present");
        return;
    };
    let mut mg = MusicGen::load(&dir).expect("load musicgen");
    let plan = StreamPlan {
        chunk_frames: 25,
        context_frames: 25,
        lookahead_frames: 3,
    };
    let (secs, seed, switch_frame) = (6.0, 42, 150usize);
    let (a, b) = (
        "calm piano melody with soft strings",
        "upbeat electronic dance track with heavy drums",
    );
    let run = |mg: &mut MusicGen, switch: bool| {
        let mut chunks: Vec<(usize, Vec<i16>)> = Vec::new();
        let mut switched_after: Option<usize> = None;
        // Chunks emitted so far, shared by both callbacks.
        let sent = std::cell::Cell::new(0usize);
        let mut on_chunk = |c: nexus_runtime::audio_musicgen_candle::AudioChunk| {
            chunks.push((c.first_frame, c.samples));
            sent.set(sent.get() + 1);
            true
        };
        let mut edit = |frame: usize| {
            if switch && switched_after.is_none() && frame >= switch_frame {
                switched_after = Some(sent.get());
                Some(b.to_string())
            } else {
                None
            }
        };
        mg.generate_streaming_with_edits(a, secs, seed, 1.0, 250, plan, &mut on_chunk, &mut edit)
            .unwrap();
        (chunks, switched_after)
    };
    let (plain, _) = run(&mut mg, false);
    let (edited, before) = run(&mut mg, true);
    let before = before.expect("the switch was applied");
    assert!(before > 0 && before < plain.len());
    for i in 0..before {
        assert_eq!(
            plain[i], edited[i],
            "chunk {i}, sent before the switch, must be unchanged"
        );
    }
    let changed = (before..plain.len())
        .filter(|&i| plain[i] != edited[i])
        .count();
    eprintln!(
        "MPI-MEDIA musicgen switch_frame={switch_frame} chunks={} identical_before_switch={before} changed_after={changed}",
        plain.len()
    );
    assert!(changed > 0, "the clip must change after the switch");
}

/// MPI-9 on real Parler-TTS tiny, through the HTTP stream.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn speech_stream_speaks_an_appended_sentence() {
    let Some(models) = media_dir().filter(|d| d.join("parler-tts-tiny").is_dir()) else {
        eprintln!("SKIP: NEXUS_REAL_MEDIA_DIR/parler-tts-tiny not present");
        return;
    };
    let base = serve(&models).await;
    let c = nexus_tls::http_client();
    let req = |inject: bool| {
        // OGEC-6c: `engine: parler` keeps this test on Parler (VITS is chosen by default when installed and has its
        // own live check, tests/real/production/live_ogec_vits_speech.py).
        serde_json::json!({"input": "Hello there.", "seed": 3, "temperature": 1.0, "max_seconds": 8.0,
                           "nexus_inject": inject, "engine": "parler"})
    };
    // Baseline without edits.
    let body = c
        .post(format!("{base}/v1/nexus/speech/generate/stream"))
        .json(&req(false))
        .send()
        .await
        .unwrap();
    assert_eq!(body.status(), 200);
    let plain = lines(&body.text().await.unwrap());
    let plain_chunks: Vec<_> = plain
        .iter()
        .filter(|v| v["type"] == "chunk")
        .cloned()
        .collect();
    let plain_samples = nexus_runtime::ogec_output::check_audio_chunks(&plain_chunks).unwrap();
    assert!(plain[0].get("nexus_session").is_none());

    let mut resp = c
        .post(format!("{base}/v1/nexus/speech/generate/stream"))
        .json(&req(true))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    let mut text = String::new();
    // Wait for the start line and the first chunk, then append a sentence.
    while lines(&text).iter().filter(|v| v["type"] == "chunk").count() == 0 {
        let chunk = resp.chunk().await.unwrap().expect("stream ended early");
        text.push_str(&String::from_utf8_lossy(&chunk));
    }
    let start = lines(&text).into_iter().next().unwrap();
    assert_eq!(start["type"], "start");
    let sid = start["nexus_session"]
        .as_str()
        .expect("id on the start line")
        .to_string();
    assert_eq!(
        start["nexus_inject_kinds"],
        serde_json::json!(["append", "describe"])
    );
    let bad = c
        .post(format!("{base}/v1/nexus/media/{sid}/inject"))
        .json(&serde_json::json!({"kind": "prompt", "content": "jazz"}))
        .send()
        .await
        .unwrap();
    assert_eq!(bad.status(), 400, "speech takes no prompt edits");
    let inj = c
        .post(format!("{base}/v1/nexus/media/{sid}/inject"))
        .json(&serde_json::json!({"kind": "append", "content": "This sentence was added while I was speaking."}))
        .send()
        .await
        .unwrap();
    assert_eq!(inj.status(), 202);
    while let Some(chunk) = resp.chunk().await.unwrap() {
        text.push_str(&String::from_utf8_lossy(&chunk));
    }
    let all = lines(&text);
    let done = all.last().unwrap();
    assert_eq!(done["type"], "done", "{done}");
    let chunks: Vec<_> = all
        .iter()
        .filter(|v| v["type"] == "chunk")
        .cloned()
        .collect();
    let samples =
        nexus_runtime::ogec_output::check_audio_chunks(&chunks).expect("one continuous clip");
    let applied = done["nexus_edits_applied"]
        .as_array()
        .expect("edits on the done line");
    assert_eq!(applied.len(), 1);
    assert_eq!(applied[0]["kind"], "append");
    eprintln!(
        "MPI-MEDIA parler plain_samples={plain_samples} with_append_samples={samples} applied={applied:?} (44.1 kHz)"
    );
    assert!(
        samples > plain_samples + 22_050,
        "the appended sentence adds at least half a second"
    );
    let after = c
        .post(format!("{base}/v1/nexus/media/{sid}/inject"))
        .json(&serde_json::json!({"kind": "append", "content": "again"}))
        .send()
        .await
        .unwrap();
    assert_eq!(after.status(), 404, "the id closes with the stream");
}
