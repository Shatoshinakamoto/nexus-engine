// =============================================================================
// File: crates/nexus-runtime/tests/ltx_media_licence_gate.rs
// Purpose: LTX-E34 through the real web routes: with NEXUS_LICENCE_ACCEPTED set, a picture, video, music, speech,
//          transcription, picture-search, text-recognition or vision model whose licence is not in the list is
//          refused before a weight is read; one whose licence fits goes on to its engine.
// Inputs/Outputs: model folders made here with the right file names and one byte of "weights" each, so a request
//          that passes the gate fails later with the engine's own error, which is how the test tells the two apart.
// Security controls exercised: operator allow-list, deny by default for unknown licences (NIST AC-3, CWE-863),
//          refusals without paths (CWE-200, CWE-209), a security event per refusal (NIST AU-2).
// Dependencies: tokio, reqwest, serde_json (dev-dependencies already used by the runtime tests).
// The policy is read once per process: this file holds one test, so no other test can read it first.
// =============================================================================

use std::path::Path;
use std::sync::Arc;

use nexus_runtime::media_content_gate::{ContentGate, LabelledStubClassifier};
use nexus_runtime::server::{build_router, RuntimeAppState};
use serde_json::{json, Value};

/// The files of a diffusers SD 2 folder.
const SD2: [&str; 7] = [
    "text_encoder/model.safetensors",
    "tokenizer/vocab.json",
    "tokenizer/merges.txt",
    "unet/config.json",
    "unet/diffusion_pytorch_model.safetensors",
    "vae/diffusion_pytorch_model.safetensors",
    "scheduler/scheduler_config.json",
];
/// The files of a plain Hugging Face folder.
const HF: [&str; 3] = ["config.json", "tokenizer.json", "model.safetensors"];

/// Makes a model folder: one-byte files, and the configs its detector asks for.
fn folder(root: &Path, name: &str, files: &[&str], configs: &[(&str, Value)]) {
    let dir = root.join(name);
    for f in files {
        let p = dir.join(f);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, b"x").unwrap();
    }
    for (f, c) in configs {
        std::fs::write(dir.join(f), c.to_string()).unwrap();
    }
}

/// Writes (or removes) what the folder says of its licence.
fn say(root: &Path, name: &str, licence: Option<&str>) {
    let record = root.join(name).join(".verified.json");
    match licence {
        Some(l) => {
            std::fs::write(record, json!({ "licence": l, "files": [] }).to_string()).unwrap()
        }
        None => {
            let _ = std::fs::remove_file(record);
        }
    }
}

/// A safetensors LoRA adapter without tensors whose header names `licence`.
fn adapter(root: &Path, name: &str, licence: &str) {
    let header = json!({ "__metadata__": { "modelspec.license": licence } }).to_string();
    let mut bytes = (header.len() as u64).to_le_bytes().to_vec();
    bytes.extend_from_slice(header.as_bytes());
    let dir = root.join("image-adapters");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join(format!("{name}.safetensors")), bytes).unwrap();
}

#[tokio::test]
async fn media_models_follow_the_operators_licence_list() {
    std::env::set_var("NEXUS_LICENCE_ACCEPTED", "mit,apache-2.0");
    std::env::remove_var("NEXUS_LICENCE_ALLOW_UNKNOWN");
    std::env::set_var("NEXUS_SANA", "1");
    let root = std::env::temp_dir().join(format!("nexus-medialic-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let unet = ("unet/config.json", json!({ "cross_attention_dim": 1024 }));
    let turbo = json!({ "timestep_spacing": "trailing" });
    let turbo = [unet.clone(), ("scheduler/scheduler_config.json", turbo)];
    let sd21 = json!({ "timestep_spacing": "leading" });
    let sd21 = [unet, ("scheduler/scheduler_config.json", sd21)];
    let trocr = json!({ "model_type": "vision-encoder-decoder", "decoder": { "model_type": "trocr" }, "encoder": { "model_type": "vit" } });
    let vits = [
        "config.json",
        "vocab.json",
        "model.safetensors",
        "cmudict.dict",
    ];
    let ocr = ["config.json", "vocab.json", "model.safetensors"];
    folder(&root, "sd-turbo", &SD2, &turbo);
    folder(&root, "sd21-base", &SD2, &sd21);
    folder(&root, "musicgen-small", &HF, &[]);
    folder(&root, "whisper-tiny", &HF, &[]);
    folder(
        &root,
        "clip-small",
        &HF,
        &[("config.json", json!({ "model_type": "clip" }))],
    );
    folder(&root, "trocr-small", &ocr, &[("config.json", trocr)]);
    folder(&root, "vits-ljs", &vits, &[]);
    folder(
        &root,
        "mirage-x",
        &["config.json", "mirage.safetensors"],
        &[],
    );

    let state = Arc::new(RuntimeAppState::new(&root, Some(512)));
    // The content gate refuses every picture job without a picture classifier; this one finds nothing.
    let stand_in = Arc::new(LabelledStubClassifier {
        id: "finds-nothing".into(),
        markers: Vec::new(),
        fail_with: None,
    });
    *state.content_gate.write().await = ContentGate::new().with_image_classifier(stand_in);
    let app = build_router(state.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let c = nexus_tls::http_client();
    let post = |path: &str, body: &Value| c.post(format!("{base}{path}")).json(body).send();
    let picture = nexus_runtime::image_produce::base64_encode(
        &nexus_runtime::image_diffusion_candle::encode_png_rgb(&[200u8; 32 * 32 * 3], 32, 32)
            .unwrap(),
    );
    let sketch = |steps: u32| json!({ "task": "text-to-image", "prompt": "a red apple", "width": 256, "height": 256, "steps": steps });
    let clip = json!({ "task": "text-to-video", "prompt": "a red apple", "width": 256, "height": 256, "frames": 4, "fps": 4.0, "steps": 4 });

    // (folder, route, request, status of a refusal). Each model answers three times: without a licence, with one
    // that is not in the list, and with one that is.
    let routes = [
        ("sd-turbo", "/v1/nexus/image/generate", sketch(1), 403),
        ("sd21-base", "/v1/nexus/image/generate", sketch(20), 403),
        ("sd21-base", "/v1/nexus/video/generate", clip, 403),
        (
            "musicgen-small",
            "/v1/nexus/audio/generate",
            json!({ "task": "text-to-audio", "prompt": "calm piano", "duration_secs": 1.0 }),
            403,
        ),
        (
            "vits-ljs",
            "/v1/audio/speech",
            json!({ "model": "x", "voice": "default", "input": "Good morning.", "response_format": "wav" }),
            403,
        ),
        (
            "clip-small",
            "/v1/nexus/vision/embed",
            json!({ "text": "a red apple" }),
            422,
        ),
        (
            "trocr-small",
            "/v1/nexus/ocr",
            json!({ "image": picture }),
            422,
        ),
        (
            "mirage-x",
            "/v1/nexus/vision/mirage",
            json!({ "image": picture }),
            422,
        ),
    ];
    for (name, path, body, refused) in &routes {
        for (licence, says) in [
            (None, Some("licence-gate-refused:licence_unknown:unknown")),
            (
                Some("cc-by-nc-4.0"),
                Some("licence-gate-refused:licence_denied:cc-by-nc-4.0"),
            ),
            (Some("mit"), None),
        ] {
            say(&root, name, licence);
            let r = post(path, body).await.unwrap();
            let status = r.status().as_u16();
            let text = r.text().await.unwrap();
            match says {
                Some(says) => {
                    assert!(text.contains(says), "{name} {path} {licence:?}: {text}");
                    assert_eq!(status, *refused, "{name} {path}: {text}");
                }
                // The engine was asked and gave up on the one-byte weights.
                None => {
                    assert!(!text.contains("licence"), "{name} {path}: {text}");
                    assert!(status >= 400, "{name} {path}: {text}");
                }
            }
            // SECURITY: an answer names a licence, never a place on this machine (CWE-200).
            assert!(
                !text.contains(root.to_str().unwrap()),
                "{name} {path}: {text}"
            );
        }
    }

    // An adapter has a licence of its own, whatever its base model says.
    for (licence, refused) in [("CC-BY-NC-4.0", true), ("MIT", false)] {
        adapter(&root, "style", licence);
        let mut body = sketch(20);
        body["model"] = json!("sd21-base");
        body["parts"] =
            json!([{ "role": "lora", "name": "style", "fits_bases": ["sd21-base"], "weight": 1.0 }]);
        let r = post("/v1/nexus/image/generate", &body).await.unwrap();
        let text = r.text().await.unwrap();
        assert_eq!(
            text.contains("licence-gate-refused:licence_denied:cc-by-nc-4.0"),
            refused,
            "{licence}: {text}"
        );
    }

    // Transcription, through the function behind the route.
    let sound = nexus_runtime::audio_musicgen_candle::encode_wav_mono16(&[0i16; 16_000], 16_000);
    for (licence, status) in [("cc-by-nc-4.0", 403), ("mit", 500)] {
        say(&root, "whisper-tiny", Some(licence));
        let task = nexus_runtime::speech_asr_candle::Task::Transcribe;
        let r = nexus_runtime::speech_transcribe::transcribe_wav(
            &state,
            "whisper-tiny",
            "en",
            "json",
            sound.clone(),
            task,
        );
        assert_eq!(r.await.unwrap().status().as_u16(), status, "{licence}");
    }

    // Sana: its own files are Apache-2.0, the text model inside is Gemma, and Gemma is not in the list.
    let sana = [
        "transformer/diffusion_pytorch_model.safetensors",
        "vae/diffusion_pytorch_model.safetensors",
        "vae/config.json",
        "text_encoder/config.json",
        "tokenizer/tokenizer.json",
        "transformer/config.json",
    ];
    let transformer = json!({
        "_class_name": "SanaTransformer2DModel", "attention_bias": false, "attention_head_dim": 32,
        "caption_channels": 2304, "cross_attention_dim": 1152, "cross_attention_head_dim": 72,
        "guidance_embeds": true, "in_channels": 32, "interpolation_scale": null, "mlp_ratio": 2.5,
        "norm_elementwise_affine": false, "norm_eps": 1e-6, "num_attention_heads": 36,
        "num_cross_attention_heads": 16, "num_layers": 28, "out_channels": 32, "patch_size": 1,
        "qk_norm": "rms_norm_across_heads", "timestep_scale": 1.0
    });
    folder(
        &root,
        "sana-sprint",
        &sana,
        &[("transformer/config.json", transformer)],
    );
    say(&root, "sana-sprint", Some("apache-2.0"));
    let body = json!({ "task": "text-to-image", "prompt": "a red apple", "width": 1024, "height": 1024, "steps": 2 });
    let r = post("/v1/nexus/image/generate", &body).await.unwrap();
    assert_eq!(r.status().as_u16(), 403);
    let text = r.text().await.unwrap();
    assert!(
        text.contains("licence-gate-refused:licence_denied:gemma"),
        "{text}"
    );

    // Every refusal left a security event that names the kind of model and the licence, and no path (NIST AU-2).
    let events = serde_json::to_string(&nexus_runtime::security_events::snapshot()).unwrap();
    for kind in [
        "picture-model",
        "picture-adapter",
        "video-model",
        "music-model",
        "speech-model",
        "transcription-model",
        "picture-search-model",
        "text-recognition-model",
        "vision-model",
    ] {
        assert!(events.contains(kind), "{kind}: {events}");
    }
    assert!(!events.contains(root.to_str().unwrap()));
    std::fs::remove_dir_all(&root).ok();
}
