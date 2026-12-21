// =============================================================================
// File: crates/nexus-runtime/tests/gemma3n_audio_native.rs
// Purpose: PRC-21b real-model check of the native Gemma 3n audio tower
//          (`audio_gemma3n.rs`): a Gemma 3n GGUF placed inside (or next to) the
//          model's Hugging Face checkpoint picks up the audio weights; the
//          log-mel features, the 189 soft vectors and the text model's logits
//          over the whole audio prompt are compared with a float64 Hugging Face
//          reference (`gemma3n_audio_ref.py` + `gemma3n_ref.py --embeds`); then
//          a greedy transcription of a real speech clip.
// Inputs:  NEXUS_REAL_GEMMA3N_AUDIO_GGUF (GGUF inside a folder that also holds
//          the HF checkpoint), NEXUS_REAL_AUDIO (16 kHz mono WAV), optional
//          NEXUS_GEMMA3N_AUDIO_REF (reference folder). Skips when unset.
// Security: test-only; reads local files named by the operator.
// =============================================================================
// Security: test-only code, never shipped in a binary or package (NIST SP 800-218 PW.8 developer testing).

use nexus_ollama::{open_gguf_direct, DirectLoadOptions};
use nexus_runtime::speech_asr_candle::decode_wav_to_mono_16k;
use nexus_runtime::{ChatMessageInput, GenParams, NexusEngine};

fn argmax(v: &[f32]) -> usize {
    v.iter()
        .enumerate()
        .fold(
            (0, f32::NEG_INFINITY),
            |b, (i, &x)| if x > b.1 { (i, x) } else { b },
        )
        .0
}

fn read_le<const N: usize>(p: &std::path::Path) -> Vec<[u8; N]> {
    std::fs::read(p).unwrap().as_chunks::<N>().0.to_vec()
}

#[test]
fn gemma3n_audio_matches_reference_and_listens() {
    let Ok(path) = std::env::var("NEXUS_REAL_GEMMA3N_AUDIO_GGUF") else {
        eprintln!("skipped: NEXUS_REAL_GEMMA3N_AUDIO_GGUF not set");
        return;
    };
    let t0 = std::time::Instant::now();
    let file = open_gguf_direct(
        std::path::Path::new(&path),
        None,
        &DirectLoadOptions::default(),
    )
    .unwrap();
    let engine = NexusEngine::from_direct_file(file, None).unwrap();
    eprintln!("loaded in {:.1} s", t0.elapsed().as_secs_f64());
    let a = engine
        .manifest()
        .architecture
        .variant
        .audio
        .clone()
        .expect("audio tower attached from the checkpoint");
    assert_eq!(a.projector, "gemma3na");
    assert!(engine.has_audio_encoder());
    let wav = std::env::var("NEXUS_REAL_AUDIO").expect("NEXUS_REAL_AUDIO names a 16 kHz mono WAV");
    let pcm = decode_wav_to_mono_16k(&std::fs::read(wav).unwrap())
        .unwrap()
        .samples;
    assert_eq!(engine.audio_token_count(pcm.len()).unwrap(), 189);
    assert!(
        engine.audio_token_count(30 * 16_000 + 1).is_err(),
        "over 30 s is refused"
    );

    let question = std::env::var("NEXUS_GEMMA3N_AUDIO_Q")
        .unwrap_or_else(|_| "Transcribe this audio clip exactly.".into());
    let msgs = vec![ChatMessageInput {
        role: "user".into(),
        content: question.clone(),
    }];
    let t1 = std::time::Instant::now();
    let (ids, spans) = engine
        .chat_prompt_with_audio(&msgs, &[(0, pcm.clone())])
        .unwrap();
    eprintln!(
        "prompt {} ids, encoder {:.1} s",
        ids.len(),
        t1.elapsed().as_secs_f64()
    );
    assert_eq!(spans.len(), 1);
    let at = spans[0].start;
    let got = &spans[0].embeds;
    assert_eq!(got.len(), 189);

    if let Ok(dir) = std::env::var("NEXUS_GEMMA3N_AUDIO_REF") {
        let dir = std::path::Path::new(&dir);
        let meta: serde_json::Value =
            serde_json::from_slice(&std::fs::read(dir.join("meta.json")).unwrap()).unwrap();
        assert_eq!(meta["question"].as_str().unwrap(), question);
        // Prompt ids: the processor's, with ids past the GGUF vocabulary (placeholders, <end_of_audio>) as 0.
        let want_ids: Vec<u32> = meta["prompt_ids"]
            .as_array()
            .unwrap()
            .iter()
            .map(|x| x.as_u64().unwrap() as u32)
            .map(|i| if i >= 262_144 { 0 } else { i })
            .collect();
        assert_eq!(ids, want_ids, "prompt ids differ from Gemma3nProcessor");
        assert_eq!(at, meta["audio_at"].as_u64().unwrap() as usize);

        // Log-mel features vs Gemma3nAudioFeatureExtractor.
        let (mel, frames) = engine.audio_features(&pcm).unwrap();
        let want_mel: Vec<f32> = read_le::<4>(&dir.join("mel.f32"))
            .into_iter()
            .map(f32::from_le_bytes)
            .collect();
        assert_eq!(frames, meta["mel_frames"].as_u64().unwrap() as usize);
        assert_eq!(mel.len(), want_mel.len());
        let md = mel
            .iter()
            .zip(&want_mel)
            .map(|(a, b)| (a - b).abs())
            .fold(0f32, f32::max);
        let mr = want_mel.iter().fold(0f32, |m, x| m.max(x.abs()));
        eprintln!("log-mel {frames} frames: max |diff| {md:.3e} (range {mr:.2})");
        assert!(md < 1e-3, "log-mel differs by {md}");

        // Soft vectors vs float64 Gemma3nAudioEncoder + Gemma3nMultimodalEmbedder on the same bf16 weights.
        let want: Vec<f64> = read_le::<8>(&dir.join("tokens.f64"))
            .into_iter()
            .map(f64::from_le_bytes)
            .collect();
        let w = want.len() / 189;
        let (mut d, mut range, mut worst_cos) = (0f64, 0f64, 1f64);
        for (i, row) in got.iter().enumerate() {
            let r = &want[i * w..(i + 1) * w];
            let (mut dot, mut na, mut nb) = (0f64, 0f64, 0f64);
            for (x, y) in row.iter().zip(r) {
                d = d.max((*x as f64 - y).abs());
                range = range.max(y.abs());
                dot += *x as f64 * y;
                na += (*x as f64).powi(2);
                nb += y * y;
            }
            worst_cos = worst_cos.min(dot / (na.sqrt() * nb.sqrt()));
        }
        eprintln!(
            "189 soft vectors ({} from speech): max |diff| {d:.3e}, range {range:.3}, worst cosine {worst_cos:.8}",
            meta["encoder_valid"]
        );
        // Bars stated before the run: the Voxtral / Qwen2-Audio bar (1e-2 of the range, cosine > 0.9999).
        assert!(
            d < 1e-2 * range,
            "soft vectors differ from the reference by {d}"
        );
        assert!(worst_cos > 0.9999, "worst cosine {worst_cos}");

        // Text-model logits over the whole audio prompt vs gemma3n_ref.py fed the reference soft vectors.
        if let Ok(text_ref) = std::fs::read(dir.join("ref_text_audio.json")) {
            let r: serde_json::Value = serde_json::from_slice(&text_ref).unwrap();
            let n = ids.len();
            let mut state = engine.new_state().unwrap();
            let t2 = std::time::Instant::now();
            let mut logits: Vec<Option<Vec<f32>>> = vec![None; n];
            for (p, l) in engine
                .forward_chain(&ids[..at], 0, &mut state, true)
                .unwrap()
                .into_iter()
                .enumerate()
            {
                logits[p] = Some(l);
            }
            logits[at + 188] = Some(
                engine
                    .forward_embeddings_block(got, at, &mut state, false)
                    .unwrap(),
            );
            for (p, l) in engine
                .forward_chain(&ids[at + 189..], at + 189, &mut state, true)
                .unwrap()
                .into_iter()
                .enumerate()
            {
                logits[at + 189 + p] = Some(l);
            }
            eprintln!("{n} positions in {:.1} s", t2.elapsed().as_secs_f64());
            let tops = r["pos_top_ids"].as_array().unwrap();
            let topv = r["pos_top_logits"].as_array().unwrap();
            let (mut worst, mut same, mut checked) = (0f64, 0usize, 0usize);
            for (pos, l) in logits.iter().enumerate() {
                let Some(l) = l else { continue };
                checked += 1;
                let want_ids: Vec<usize> = tops[pos]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|x| x.as_u64().unwrap() as usize)
                    .collect();
                let want_v: Vec<f64> = topv[pos]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|x| x.as_f64().unwrap())
                    .collect();
                if argmax(l) == want_ids[0] {
                    same += 1;
                } else {
                    eprintln!(
                        "position {pos}: argmax {} vs reference {} (margin {})",
                        argmax(l),
                        want_ids[0],
                        r["margin"][pos]
                    );
                }
                for (i, &id) in want_ids.iter().enumerate() {
                    worst = worst.max((l[id] as f64 - want_v[i]).abs());
                }
            }
            let last = r["last_logits"].as_array().unwrap();
            let last_l = logits[n - 1].as_ref().unwrap();
            let last_d = last
                .iter()
                .enumerate()
                .map(|(i, x)| (last_l[i] as f64 - x.as_f64().unwrap()).abs())
                .fold(0f64, f64::max);
            eprintln!("logits: same argmax {same}/{checked}; worst top-16 |diff| {worst:.3e}; last position all-vocab {last_d:.3e}");
            assert_eq!(same, checked, "argmax differs from the float64 reference");
            // Same bar as the text check (2e-2 absolute on logits soft-capped at 30).
            assert!(
                worst < 2e-2 && last_d < 2e-2,
                "logits differ by {worst} / {last_d}"
            );
        }
    }

    let params = GenParams {
        max_tokens: 64,
        temperature: 0.0,
        ..GenParams::default()
    };
    let t3 = std::time::Instant::now();
    let r = engine
        .generate_chat_audio(&msgs, &[(0, pcm)], &params, |_, _| true)
        .unwrap();
    eprintln!(
        "{question:?} -> {:?} ({} tokens, {:.1} s)",
        r.text,
        r.token_ids.len(),
        t3.elapsed().as_secs_f64()
    );
    if let Ok(out) = std::env::var("NEXUS_GEMMA3N_AUDIO_DUMP") {
        let j = serde_json::json!({ "question": question, "prompt_ids": ids, "generated": r.token_ids, "text": r.text });
        std::fs::write(out, serde_json::to_vec(&j).unwrap()).unwrap();
    }
    let t = r.text.to_lowercase();
    let hits = ["country", "ask", "what you can do"]
        .iter()
        .filter(|w| t.contains(*w))
        .count();
    assert!(hits >= 2, "{t}");
}
