// =============================================================================
// @security NIST SP 800-53 SI-10 / SC-5, OWASP ASVS L2 V5.1, CWE-20, CWE-400.
// File: crates/nexus-runtime/tests/vad_real_speech.rs
// Purpose: Measures the voice-activity detector (`speech_vad.rs`) on REAL
//          recorded human speech, not on synthetic tones. TEST CODE: not
//          shipped, not read by product code.
// Inputs:  `NEXUS_VAD_CORPUS`: a folder of 16 kHz mono WAV utterances (the run
//          used the first 12 LibriSpeech dev-clean utterances from the public
//          `hf-internal-testing/librispeech_asr_dummy` set, CC-BY-4.0, converted
//          with ffmpeg). Without it the test prints SKIPPED: a skip is never a
//          pass (the HistoryTest run says so).
// Method:  Each utterance is placed after a 1.5 s gap of background; the
//          reference "speech" frames are the frames of the CLEAN utterance
//          within 35 dB of its loudest frame (an oracle from the clean signal).
//          Background is added at three levels (near-silent, about 20 dB SNR
//          and about 10 dB SNR white noise). Measured: recall of reference
//          speech frames, false alarms in the core of each gap (the gap minus
//          the 300 ms padding and 200 ms after the previous end), and whether
//          every utterance got a segment.
// Output:  One `VAD {json}` line per condition for the archive.
// Security: reads only the named folder; no network.
// =============================================================================

use nexus_runtime::speech_vad::{detect, VadParams, SAMPLE_RATE};
use serde_json::json;
use std::path::PathBuf;

fn noise(n: usize, amp: f32, seed: u64) -> Vec<f32> {
    let mut x = seed | 1;
    (0..n)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            ((x >> 11) as f32 / (1u64 << 53) as f32 * 2.0 - 1.0) * amp
        })
        .collect()
}

fn rms(s: &[f32]) -> f32 {
    (s.iter().map(|v| v * v).sum::<f32>() / s.len().max(1) as f32).sqrt()
}

#[test]
fn vad_on_real_recorded_speech() {
    let Some(dir) = std::env::var_os("NEXUS_VAD_CORPUS").map(PathBuf::from) else {
        println!("VAD SKIPPED: NEXUS_VAD_CORPUS not set (a skip is not a pass)");
        return;
    };
    let mut utts: Vec<Vec<f32>> = Vec::new();
    let mut names: Vec<_> = std::fs::read_dir(&dir)
        .unwrap()
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.extension().map(|x| x == "wav").unwrap_or(false))
        .collect();
    names.sort();
    for p in &names {
        let b = std::fs::read(p).unwrap();
        utts.push(
            nexus_runtime::speech_asr_candle::decode_wav_to_mono_16k(&b)
                .unwrap()
                .samples,
        );
    }
    assert!(utts.len() >= 5, "need at least 5 utterances");
    let speech_rms = rms(&utts.concat());
    let gap = SAMPLE_RATE * 3 / 2;
    let hop = 160usize;
    let mut summary = Vec::new();
    for (label, snr_db) in [
        ("near-silent", 60.0f32),
        ("snr-20db", 20.0),
        ("snr-10db", 10.0),
    ] {
        let amp = speech_rms / 10f32.powf(snr_db / 20.0) * 3f32.sqrt(); // uniform noise rms = amp/sqrt(3)
        let mut sig = Vec::new();
        let mut reference = Vec::new(); // per 10 ms frame: speech?
        let mut gaps = Vec::new(); // (start, end) samples
        let mut spans = Vec::new();
        for u in &utts {
            gaps.push((sig.len(), sig.len() + gap));
            sig.extend(vec![0.0; gap]);
            reference.extend(vec![false; gap / hop]);
            spans.push((sig.len(), sig.len() + u.len()));
            let peak = u.chunks(hop).map(rms).fold(0f32, f32::max);
            for c in u.chunks(hop) {
                reference.push(20.0 * (rms(c) / peak).max(1e-9).log10() > -35.0);
            }
            // keep frame grid aligned
            let pad = (hop - u.len() % hop) % hop;
            sig.extend(u);
            sig.extend(vec![0.0; pad]);
        }
        sig.extend(vec![0.0; gap]);
        reference.extend(vec![false; gap / hop]);
        let nz = noise(sig.len(), amp, 7);
        for (s, n) in sig.iter_mut().zip(nz) {
            *s += n;
        }
        let t = std::time::Instant::now();
        let r = detect(&sig, &VadParams::default()).unwrap();
        let ms = t.elapsed().as_millis();
        let covered = |sample: usize| {
            let m = (sample as u64 * 1000) / SAMPLE_RATE as u64;
            r.segments.iter().any(|g| g.start_ms <= m && m < g.end_ms)
        };
        let (mut hit, mut tot) = (0usize, 0usize);
        for (i, &is) in reference.iter().enumerate() {
            if is {
                tot += 1;
                hit += covered(i * hop + hop / 2) as usize;
            }
        }
        let (mut fa, mut core) = (0usize, 0usize);
        for &(a, b) in &gaps {
            let (a, b) = (a + SAMPLE_RATE / 5, b.saturating_sub(SAMPLE_RATE * 3 / 10));
            let mut i = a;
            while i < b {
                core += 1;
                fa += covered(i) as usize;
                i += hop;
            }
        }
        let found = spans
            .iter()
            .filter(|&&(a, b)| (a..b).step_by(hop).any(covered))
            .count();
        let recall = hit as f64 / tot as f64;
        let far = fa as f64 / core as f64;
        let line = json!({"condition": label, "utterances": utts.len(), "found": found,
            "speech_frame_recall": (recall * 1000.0).round() / 1000.0,
            "gap_false_alarm_rate": (far * 1000.0).round() / 1000.0,
            "segments": r.segments.len(), "audio_secs": sig.len() / SAMPLE_RATE,
            "noise_floor_db": r.noise_floor_db, "detect_ms": ms});
        println!("VAD {line}");
        summary.push((label, recall, far, found));
    }
    for (label, recall, far, found) in summary {
        assert_eq!(found, utts.len(), "{label}: every utterance gets a segment");
        let (min_recall, max_far) = match label {
            "snr-10db" => (0.85, 0.10),
            _ => (0.95, 0.05),
        };
        assert!(recall >= min_recall, "{label}: recall {recall}");
        assert!(far <= max_far, "{label}: gap false alarms {far}");
    }
}

fn wav16(samples: &[f32]) -> Vec<u8> {
    let data: Vec<u8> = samples
        .iter()
        .flat_map(|v| ((v.clamp(-1.0, 1.0) * 32767.0) as i16).to_le_bytes())
        .collect();
    let mut w = Vec::new();
    w.extend(b"RIFF");
    w.extend(((36 + data.len()) as u32).to_le_bytes());
    w.extend(b"WAVEfmt ");
    w.extend(16u32.to_le_bytes());
    w.extend(1u16.to_le_bytes());
    w.extend(1u16.to_le_bytes());
    w.extend(16000u32.to_le_bytes());
    w.extend(32000u32.to_le_bytes());
    w.extend(2u16.to_le_bytes());
    w.extend(16u16.to_le_bytes());
    w.extend(b"data");
    w.extend((data.len() as u32).to_le_bytes());
    w.extend(data);
    w
}

/// The route: a WAV in, segments out; bad settings and a non-WAV body are
/// refused by name. With the corpus it posts a real utterance.
#[tokio::test]
async fn vad_route_answers_segments_and_refuses_bad_input() {
    let models = std::env::temp_dir().join(format!("nexus_vad_route_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&models);
    std::fs::create_dir_all(&models).unwrap();
    let state = std::sync::Arc::new(nexus_runtime::RuntimeAppState::new(&models, Some(512)));
    let app = nexus_runtime::build_router(state);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let c = nexus_tls::http_client();
    // 1 s quiet, then the real utterance (or 2 s of voiced tone), then 1 s quiet.
    let mut sig = noise(SAMPLE_RATE, 0.002, 3);
    let body: Vec<f32> = match std::env::var_os("NEXUS_VAD_CORPUS") {
        Some(d) => {
            let mut p: Vec<_> = std::fs::read_dir(d)
                .unwrap()
                .flatten()
                .map(|e| e.path())
                .filter(|p| p.extension().map(|x| x == "wav").unwrap_or(false))
                .collect();
            p.sort();
            nexus_runtime::speech_asr_candle::decode_wav_to_mono_16k(&std::fs::read(&p[0]).unwrap())
                .unwrap()
                .samples
        }
        None => (0..SAMPLE_RATE * 2)
            .map(|i| {
                let t = i as f32 / SAMPLE_RATE as f32;
                (1..=10)
                    .map(|h| (2.0 * std::f32::consts::PI * 150.0 * h as f32 * t).sin() / h as f32)
                    .sum::<f32>()
                    * 0.2
            })
            .collect(),
    };
    let speech_ms = body.len() as u64 * 1000 / SAMPLE_RATE as u64;
    sig.extend(body);
    sig.extend(noise(SAMPLE_RATE, 0.002, 4));
    let r = c
        .post(format!("{base}/v1/nexus/audio/vad"))
        .header("content-type", "audio/wav")
        .body(wav16(&sig))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status().as_u16(), 200);
    let v: serde_json::Value = r.json().await.unwrap();
    println!("VAD {}", json!({"test": "route", "answer": v}));
    let segs = v["report"]["segments"].as_array().unwrap();
    assert!(!segs.is_empty());
    let first = segs[0]["start_ms"].as_u64().unwrap();
    let last = segs.last().unwrap()["end_ms"].as_u64().unwrap();
    assert!((400..=1300).contains(&first), "{v}");
    assert!(
        last >= 1000 + speech_ms - 600 && last <= 1000 + speech_ms + 300,
        "{v}"
    );
    // Bad settings, unknown keys and a non-WAV body are refused.
    for q in ["threshold=2", "silence_duration_ms=1", "bogus=1"] {
        let r = c
            .post(format!("{base}/v1/nexus/audio/vad?{q}"))
            .header("content-type", "audio/wav")
            .body(wav16(&sig))
            .send()
            .await
            .unwrap();
        assert_eq!(r.status().as_u16(), 400, "{q}");
    }
    let r = c
        .post(format!("{base}/v1/nexus/audio/vad"))
        .header("content-type", "audio/wav")
        .body(b"not a wav file at all, just text pretending".to_vec())
        .send()
        .await
        .unwrap();
    assert_eq!(r.status().as_u16(), 400);
    server.abort();
    let _ = std::fs::remove_dir_all(&models);
}
