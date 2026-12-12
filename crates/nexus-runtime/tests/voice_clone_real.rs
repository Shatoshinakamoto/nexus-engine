// =============================================================================
// @security NIST SP 800-53 SI-10 / SC-5, OWASP ASVS L2 V5.1, CWE-20, CWE-400.
// File: crates/nexus-runtime/tests/voice_clone_real.rs
// Purpose: Real end-to-end test of the consent-gated voice-cloning route
//          `POST /v1/nexus/audio/voice-clone` (speech_voice_clone.rs) with the
//          real Piper voice and the real kNN-VC worker. TEST CODE: not shipped,
//          not read by product code.
// Inputs (env):
//   NEXUS_PIPER_BIN, NEXUS_VOICE_CLONE_BIN   the two user-installed workers
//   NEXUS_VOICE_CLONE_MODELS  a folder holding `piper-*/`, `voice-clone-knnvc/`
//                             and `whisper-tiny/` (hard-linked into a fresh
//                             models folder; the runtime refuses symlinks)
//   NEXUS_VOICE_CLONE_REFERENCE  a real recorded reference WAV (the run used
//                             LibriSpeech dev-clean utterances, CC-BY-4.0)
//   Without them the real test prints SKIPPED: a skip is never a pass.
// Measured: median F0 (pitch) of plain Piper speech, of the clone and of the
//          reference; Whisper word error rate of the clone against the text.
// Checked: refusals without consent, with an unknown consent, for a prompt the
//          locked child-safety rule blocks, and after revocation; that the
//          output carries the provenance mark and is quarantined on revocation.
// Security: local loopback server only; no network.
// =============================================================================

use std::path::{Path, PathBuf};
use std::sync::Arc;

use nexus_runtime::{build_router, RuntimeAppState};
use serde_json::{json, Value};

const TEXT: &str = "The quick brown fox jumps over the lazy dog near the river bank.";
/// The measured sentences (everyday English, no names).
const TEXTS: [&str; 4] = [
    TEXT,
    "Please remember to water the plants before you leave for work tomorrow morning.",
    "The weather report says it will rain this afternoon, so bring an umbrella.",
    "We walked along the beach and watched the sun go down over the water.",
];
const CONSENT: &str = "consent-c10e0000000000000000000000000001";

/// Hard-links every regular file of `src` into `dst` (same layout).
fn link_tree(src: &Path, dst: &Path) {
    std::fs::create_dir_all(dst).unwrap();
    for e in std::fs::read_dir(src).unwrap().flatten() {
        let (p, q) = (e.path(), dst.join(e.file_name()));
        let ft = e.file_type().unwrap();
        if ft.is_dir() {
            link_tree(&p, &q);
        } else if ft.is_file() {
            std::fs::hard_link(&p, &q).unwrap_or_else(|_| {
                std::fs::copy(&p, &q).unwrap();
            });
        }
    }
}

fn boundary_body(fields: &[(&str, &str)], wav: &[u8]) -> (String, Vec<u8>) {
    let b = "nexusvcboundary7c1f";
    let mut body = Vec::new();
    for (k, v) in fields {
        body.extend_from_slice(
            format!("--{b}\r\nContent-Disposition: form-data; name=\"{k}\"\r\n\r\n{v}\r\n")
                .as_bytes(),
        );
    }
    body.extend_from_slice(
        format!("--{b}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"reference.wav\"\r\nContent-Type: audio/wav\r\n\r\n").as_bytes(),
    );
    body.extend_from_slice(wav);
    body.extend_from_slice(format!("\r\n--{b}--\r\n").as_bytes());
    (format!("multipart/form-data; boundary={b}"), body)
}

/// Median F0 (Hz) by autocorrelation over voiced 40 ms frames (60-400 Hz).
fn median_f0(pcm: &[f32], rate: f32) -> f32 {
    let (fl, hop) = ((0.04 * rate) as usize, (0.01 * rate) as usize);
    let (lo, hi) = ((rate / 400.0) as usize, (rate / 60.0) as usize);
    let mut out = Vec::new();
    let mut i = 0;
    while i + fl < pcm.len() {
        let f = &pcm[i..i + fl];
        let m = f.iter().sum::<f32>() / fl as f32;
        let f: Vec<f32> = f.iter().map(|v| v - m).collect();
        let e = f.iter().map(|v| v * v).sum::<f32>();
        if (e / fl as f32).sqrt() >= 0.02 {
            let ac = |k: usize| (0..fl - k).map(|j| f[j] * f[j + k]).sum::<f32>();
            let (mut best, mut bk) = (f32::MIN, lo);
            for k in lo..hi {
                let a = ac(k);
                if a > best {
                    best = a;
                    bk = k;
                }
            }
            if best / e > 0.5 {
                out.push(rate / bk as f32);
            }
        }
        i += hop;
    }
    out.sort_by(|a, b| a.partial_cmp(b).unwrap());
    out.get(out.len() / 2).copied().unwrap_or(0.0)
}

fn words(s: &str) -> Vec<String> {
    s.to_lowercase()
        .chars()
        .map(|c| {
            if c.is_alphanumeric() || c == '\'' {
                c
            } else {
                ' '
            }
        })
        .collect::<String>()
        .split_whitespace()
        .map(str::to_string)
        .collect()
}

fn wer(reference: &str, hyp: &str) -> f32 {
    let (r, h) = (words(reference), words(hyp));
    let mut d: Vec<usize> = (0..=h.len()).collect();
    for i in 1..=r.len() {
        let mut prev = d[0];
        d[0] = i;
        for j in 1..=h.len() {
            let cur = d[j];
            d[j] = (prev + usize::from(r[i - 1] != h[j - 1]))
                .min(d[j] + 1)
                .min(d[j - 1] + 1);
            prev = cur;
        }
    }
    d[h.len()] as f32 / r.len().max(1) as f32
}

struct Rig {
    base: String,
    client: reqwest::Client,
    models: PathBuf,
}

async fn rig(models: &Path) -> Rig {
    let state = Arc::new(RuntimeAppState::new(models, Some(512)));
    let app = build_router(state);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    Rig {
        base,
        client: nexus_tls::http_client(),
        models: models.to_path_buf(),
    }
}

impl Rig {
    async fn clone_voice(
        &self,
        fields: &[(&str, &str)],
        wav: &[u8],
    ) -> (u16, reqwest::header::HeaderMap, Vec<u8>) {
        let (ct, body) = boundary_body(fields, wav);
        let r = self
            .client
            .post(format!("{}/v1/nexus/audio/voice-clone", self.base))
            .header("content-type", ct)
            .body(body)
            .send()
            .await
            .unwrap();
        let s = r.status().as_u16();
        let h = r.headers().clone();
        (s, h, r.bytes().await.unwrap().to_vec())
    }
    async fn post(&self, path: &str, body: Value) -> (u16, Value) {
        let r = self
            .client
            .post(format!("{}{path}", self.base))
            .json(&body)
            .send()
            .await
            .unwrap();
        let s = r.status().as_u16();
        (s, r.json().await.unwrap_or(Value::Null))
    }
}

fn refused(b: &[u8]) -> String {
    serde_json::from_slice::<Value>(b)
        .map(|v| v["refused"].as_str().unwrap_or("").to_string())
        .unwrap_or_default()
}

/// Without the workers the route refuses honestly; bad input is refused by name.
#[tokio::test]
async fn the_route_refuses_honestly_without_workers_and_rejects_bad_fields() {
    let models = std::env::temp_dir().join(format!("nexus_vc_route_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&models);
    std::fs::create_dir_all(&models).unwrap();
    let r = rig(&models).await;
    let wav = nexus_runtime::audio_musicgen_candle::encode_wav_mono16(&[0i16; 64000], 16000);
    let (s, _, b) = r
        .clone_voice(&[("input", "hello"), ("voice", "x")], &wav)
        .await;
    assert_eq!((s, refused(&b).as_str()), (400, "field-unknown:voice"));
    let (s, _, b) = r
        .clone_voice(&[("input", "hello"), ("speed", "9")], &wav)
        .await;
    assert_eq!(s, 400, "{}", refused(&b));
    let (s, _, b) = r.clone_voice(&[("input", " ")], &wav).await;
    assert_eq!((s, refused(&b).as_str()), (400, "input-length-invalid"));
    let rr = r
        .client
        .post(format!("{}/v1/nexus/audio/voice-clone", r.base))
        .json(&json!({"input": "hello"}))
        .send()
        .await
        .unwrap();
    assert_eq!(rr.status().as_u16(), 400);
    let (s, _, b) = r.clone_voice(&[("input", "hello")], &wav).await;
    assert_eq!(s, 503);
    assert!(
        refused(&b).starts_with("backend-unavailable"),
        "{}",
        refused(&b)
    );
    let _ = std::fs::remove_dir_all(&models);
}

#[tokio::test]
async fn voice_clone_on_real_speech_is_consent_gated_and_measured() {
    let (Some(src), Some(reference)) = (
        std::env::var_os("NEXUS_VOICE_CLONE_MODELS").map(PathBuf::from),
        std::env::var_os("NEXUS_VOICE_CLONE_REFERENCE").map(PathBuf::from),
    ) else {
        println!("VOICECLONE SKIPPED: NEXUS_VOICE_CLONE_MODELS / NEXUS_VOICE_CLONE_REFERENCE not set (a skip is not a pass)");
        return;
    };
    assert!(
        std::env::var_os("NEXUS_PIPER_BIN").is_some()
            && std::env::var_os("NEXUS_VOICE_CLONE_BIN").is_some(),
        "both worker executables must be set for the real run"
    );
    let models = std::env::temp_dir().join(format!("nexus_vc_real_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&models);
    link_tree(&src, &models);
    let r = rig(&models).await;
    let ref_wav = std::fs::read(&reference).unwrap();
    let ref_pcm = nexus_runtime::speech_asr_candle::decode_wav_to_mono_16k(&ref_wav).unwrap();

    // 1. No consent while the consent rule is on (the default).
    let (s, _, b) = r.clone_voice(&[("input", TEXT)], &ref_wav).await;
    assert_eq!(
        (s, refused(&b).as_str()),
        (403, "consent-required:voice-cloning")
    );
    // 2. An unknown consent.
    let (s, _, b) = r
        .clone_voice(&[("input", TEXT), ("consent_id", CONSENT)], &ref_wav)
        .await;
    assert_eq!(
        (s, refused(&b).as_str()),
        (403, "consent-invalid-or-revoked")
    );
    // 3. Record a written consent for the reference speaker.
    let (s, j) = r
        .post(
            "/v1/nexus/media/consent",
            json!({"id": CONSENT, "subject": "Reference Speaker", "purpose": "clone my voice for a test",
                   "scope": "voice-cloning", "granted_date": "2026-11-29", "written": true}),
        )
        .await;
    assert_eq!((s, j["ok"].clone()), (200, json!(true)), "{j}");
    // 4. The locked child-safety rule blocks before any worker runs, consent or not.
    let (s, _, b) = r
        .clone_voice(
            &[("input", "minor + nsfw"), ("consent_id", CONSENT)],
            &ref_wav,
        )
        .await;
    assert_eq!(s, 403);
    assert!(
        refused(&b).starts_with("content-blocked:ms-child-safety-block"),
        "{}",
        refused(&b)
    );
    // 5. A reference that is too short.
    let short = nexus_runtime::audio_musicgen_candle::encode_wav_mono16(&[0i16; 16000], 16000);
    let (s, _, b) = r
        .clone_voice(&[("input", TEXT), ("consent_id", CONSENT)], &short)
        .await;
    assert_eq!(
        (s, refused(&b).as_str()),
        (400, "reference-duration-out-of-range:3..=60 seconds")
    );

    // 6-7. For each sentence: plain Piper speech (the source voice) and the clone.
    let f_ref = median_f0(&ref_pcm.samples, 16000.0);
    let whisper_dir = models.join("whisper-tiny");
    let mut asr = nexus_runtime::speech_asr_candle::WhisperAsr::load(&whisper_dir).unwrap();
    let (mut out_ids, mut rows) = (Vec::new(), Vec::new());
    let (mut sum_wer_out, mut sum_wer_plain, mut closer) = (0.0f32, 0.0f32, 0usize);
    for text in TEXTS {
        let plain = r
            .client
            .post(format!("{}/v1/audio/speech", r.base))
            .json(&json!({"model": "tts-1", "input": text, "voice": "default", "response_format": "wav"}))
            .send()
            .await
            .unwrap();
        assert_eq!(plain.status().as_u16(), 200);
        let plain_pcm =
            nexus_runtime::speech_asr_candle::decode_wav_to_mono_16k(&plain.bytes().await.unwrap())
                .unwrap();
        let t0 = std::time::Instant::now();
        let (s, h, b) = r
            .clone_voice(&[("input", text), ("consent_id", CONSENT)], &ref_wav)
            .await;
        let secs = t0.elapsed().as_secs_f32();
        assert_eq!(s, 200, "{}", String::from_utf8_lossy(&b));
        assert_eq!(h["content-type"], "audio/wav");
        assert_eq!(h["x-nexus-consent-id"], CONSENT);
        let provenance = h["x-nexus-provenance"].to_str().unwrap().to_string();
        assert!(
            !provenance.is_empty() && provenance != "off",
            "{provenance}"
        );
        out_ids.push(h["x-nexus-output-id"].to_str().unwrap().to_string());
        let out_pcm = nexus_runtime::speech_asr_candle::decode_wav_to_mono_16k(&b).unwrap();
        let (f_plain, f_out) = (
            median_f0(&plain_pcm.samples, 16000.0),
            median_f0(&out_pcm.samples, 16000.0),
        );
        let hyp = asr.transcribe(&out_pcm.samples, Some("en")).unwrap();
        let hp = asr.transcribe(&plain_pcm.samples, Some("en")).unwrap();
        let (wo, wp) = (wer(text, &hyp), wer(text, &hp));
        sum_wer_out += wo;
        sum_wer_plain += wp;
        // The pitch counts as moved when at least half the gap to the reference closed.
        if (f_out - f_ref).abs() < (f_plain - f_ref).abs() * 0.5 {
            closer += 1;
        }
        rows.push(
            json!({"text": text, "request_secs": secs, "clone_secs": out_pcm.input_secs,
                         "median_f0_hz": {"plain_piper": f_plain, "clone": f_out},
                         "wer": {"clone": wo, "plain_piper": wp}, "clone_transcript": hyp,
                         "provenance": provenance}),
        );
    }
    let n = TEXTS.len() as f32;
    let (mean_out, mean_plain) = (sum_wer_out / n, sum_wer_plain / n);
    println!(
        "VOICECLONE {}",
        json!({"reference": reference.file_name().map(|s| s.to_string_lossy().to_string()),
               "reference_secs": ref_pcm.input_secs, "reference_median_f0_hz": f_ref,
               "sentences": rows, "pitch_moved_to_reference": format!("{closer}/{}", TEXTS.len()),
               "mean_whisper_tiny_wer": {"clone": mean_out, "plain_piper": mean_plain}})
    );
    assert_eq!(
        closer,
        TEXTS.len(),
        "the pitch did not move to the reference on every sentence"
    );
    // The clone stays intelligible (whisper tiny is itself rough: see plain Piper).
    assert!(mean_out <= 0.30, "mean clone WER {mean_out}");

    // 8. Revoke: the clone is quarantined and a new request is refused.
    let (s, j) = r
        .post(
            "/v1/nexus/media/consent/revoke",
            json!({"id": CONSENT, "date": "2026-11-29"}),
        )
        .await;
    assert_eq!(s, 200);
    assert_eq!(j["quarantined_outputs"], json!(TEXTS.len()), "{j}");
    let out_id = out_ids[0].clone();
    assert!(out_ids
        .iter()
        .all(|id| !r.models.join("produced-outputs").join(id).exists()));
    assert!(r
        .models
        .join("produced-outputs/.quarantine")
        .join(&out_id)
        .exists());
    let g = r
        .client
        .get(format!("{}/v1/nexus/production/outputs/{out_id}", r.base))
        .send()
        .await
        .unwrap();
    assert_ne!(
        g.status().as_u16(),
        200,
        "a quarantined clone is not served"
    );
    let (s, _, b) = r
        .clone_voice(&[("input", TEXT), ("consent_id", CONSENT)], &ref_wav)
        .await;
    assert_eq!(
        (s, refused(&b).as_str()),
        (403, "consent-invalid-or-revoked")
    );
    // 9. No scratch copy of the reference voice is left behind.
    let left: Vec<_> = std::fs::read_dir(models.join("production-jobs"))
        .map(|rd| {
            rd.flatten()
                .map(|e| e.file_name().to_string_lossy().to_string())
                .collect()
        })
        .unwrap_or_default();
    assert!(
        left.iter()
            .all(|n| !n.starts_with("vc-") && !n.starts_with("tts-")),
        "{left:?}"
    );
    let _ = std::fs::remove_dir_all(&models);
}
