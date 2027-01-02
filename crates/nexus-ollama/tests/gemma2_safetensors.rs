// =============================================================================
// File: crates/nexus-ollama/tests/gemma2_safetensors.rs
// @security CWE-20 / CWE-754 (an unusable config or another Gemma generation is refused), CWE-377 (temp folders)
// Purpose: LTX-E31 / MA-23. A Gemma 2 checkpoint in Hugging Face layout must convert to the same model as its GGUF.
//          The test writes a tiny random Gemma 2 GGUF, rewrites its tensors the way Hugging Face stores them (other
//          names, norms as `w` instead of `1 + w`), converts both and compares the description and every tensor.
// Inputs:  synthetic tensors in a temp folder per test (no network, no model files).
// Outputs: assertions only; the folders are removed at the end.
// Dependencies: serde_json (already a crate dependency).
// =============================================================================

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use nexus_ollama::gguf::GgufFile;
use nexus_ollama::synth::{build_synthetic_variant_gguf, write_safetensors_file};
use nexus_ollama::{compile_auto, CompileOptions, NexusFile, QuantPolicy};

/// A fresh folder for one test.
fn folder(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("nexus-gemma2-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// The Hugging Face name of a GGUF tensor of Gemma 2.
fn hugging_face_name(gguf: &str) -> String {
    match gguf {
        "token_embd.weight" => return "embed_tokens.weight".into(),
        "output_norm.weight" => return "norm.weight".into(),
        "output.weight" => return "lm_head.weight".into(),
        _ => {}
    }
    let (index, tail) = gguf
        .strip_prefix("blk.")
        .and_then(|r| r.split_once('.'))
        .unwrap();
    let tail = match tail {
        "attn_norm.weight" => "input_layernorm.weight",
        "post_attention_norm.weight" => "post_attention_layernorm.weight",
        "ffn_norm.weight" => "pre_feedforward_layernorm.weight",
        "post_ffw_norm.weight" => "post_feedforward_layernorm.weight",
        "attn_q.weight" => "self_attn.q_proj.weight",
        "attn_k.weight" => "self_attn.k_proj.weight",
        "attn_v.weight" => "self_attn.v_proj.weight",
        "attn_output.weight" => "self_attn.o_proj.weight",
        "ffn_gate.weight" => "mlp.gate_proj.weight",
        "ffn_up.weight" => "mlp.up_proj.weight",
        "ffn_down.weight" => "mlp.down_proj.weight",
        other => panic!("tensor without a Hugging Face name: {other}"),
    };
    format!("layers.{index}.{tail}")
}

/// Writes `gguf` as a Hugging Face folder; `prefix` goes in front of every name but the head's.
fn write_folder(gguf: &GgufFile, dir: &Path, prefix: &str, config: &serde_json::Value) {
    let tensors: Vec<(String, Vec<usize>, Vec<u8>)> = gguf
        .tensors
        .iter()
        .map(|t| {
            let mut values = gguf.read_tensor_f32(&t.name).unwrap();
            if t.name.ends_with("norm.weight") {
                values.iter_mut().for_each(|v| *v -= 1.0);
            }
            let name = hugging_face_name(&t.name);
            let name = if name.starts_with("lm_head") {
                name
            } else {
                format!("{prefix}{name}")
            };
            let bytes = values.iter().flat_map(|v| v.to_le_bytes()).collect();
            (name, t.row_major_shape.clone(), bytes)
        })
        .collect();
    let entries: Vec<_> = tensors
        .iter()
        .map(|(n, s, b)| (n.as_str(), "F32", s.clone(), b.clone()))
        .collect();
    std::fs::create_dir_all(dir).unwrap();
    write_safetensors_file(&dir.join("model.safetensors"), &BTreeMap::new(), &entries).unwrap();
    std::fs::write(dir.join("config.json"), config.to_string()).unwrap();
}

/// The config of the synthetic GGUF in Hugging Face's words.
fn config(gguf: &GgufFile) -> serde_json::Value {
    let u = |k: &str| gguf.get_meta(&format!("gemma2.{k}")).unwrap().as_usize();
    let f = |k: &str| gguf.get_meta(&format!("gemma2.{k}")).unwrap().as_f32();
    let (hidden, heads) = (
        u("embedding_length").unwrap(),
        u("attention.head_count").unwrap(),
    );
    serde_json::json!({
        "model_type": "gemma2",
        "vocab_size": gguf.tensor_info("token_embd.weight").unwrap().row_major_shape[0],
        "hidden_size": hidden,
        "num_hidden_layers": u("block_count"),
        "num_attention_heads": heads,
        "num_key_value_heads": u("attention.head_count_kv"),
        "head_dim": hidden / heads,
        "intermediate_size": u("feed_forward_length"),
        "max_position_embeddings": u("context_length"),
        "rms_norm_eps": f("attention.layer_norm_rms_epsilon"),
        "rope_theta": f("rope.freq_base"),
        "hidden_activation": "gelu_pytorch_tanh",
        "attn_logit_softcapping": f("attn_logit_softcapping"),
        "final_logit_softcapping": f("final_logit_softcapping"),
        "sliding_window": u("attention.sliding_window"),
        "query_pre_attn_scalar": hidden / heads,
        "tie_word_embeddings": false
    })
}

fn convert(source: &Path, out: &Path) -> nexus_ollama::Result<NexusFile> {
    let options = CompileOptions {
        policy: QuantPolicy::F16,
        ..CompileOptions::default()
    };
    compile_auto(source.to_str().unwrap(), None, out, &options)?;
    NexusFile::open(out)
}

#[test]
fn a_hugging_face_gemma_2_converts_to_the_same_model_as_its_gguf() {
    let dir = folder("same");
    let path = build_synthetic_variant_gguf(&dir.join("g.gguf"), "gemma2").unwrap();
    let gguf = GgufFile::open(&path).unwrap();
    let want = convert(&path, &dir.join("gguf.nexus")).unwrap();
    // With and without the chat head's prefix: a text encoder is the bare model.
    for prefix in ["", "model."] {
        let source = dir.join(format!("hf-{}", prefix.len()));
        write_folder(&gguf, &source, prefix, &config(&gguf));
        let got = convert(&source, &dir.join(format!("hf-{}.nexus", prefix.len()))).unwrap();
        let (a, b) = (&got.manifest().architecture, &want.manifest().architecture);
        assert_eq!(a.variant, b.variant);
        assert!(a.variant.embed_scale.is_some() && a.variant.attn_softcap.is_some());
        assert!(a.variant.sliding_window.is_some());
        assert_eq!(got.manifest().layers, want.manifest().layers);
        assert_eq!(
            (a.head_dim, a.num_kv_heads, a.tie_word_embeddings),
            (b.head_dim, b.num_kv_heads, b.tie_word_embeddings)
        );
        let names = |f: &NexusFile| -> Vec<String> {
            let mut n: Vec<_> = f
                .manifest()
                .tensors
                .iter()
                .map(|t| t.name.clone())
                .collect();
            n.sort();
            n
        };
        assert_eq!(names(&got), names(&want));
        for name in names(&want) {
            let (x, y) = (
                got.read_tensor_f32(&name).unwrap(),
                want.read_tensor_f32(&name).unwrap(),
            );
            assert_eq!(x.len(), y.len(), "{name}");
            let far = x.iter().zip(&y).map(|(p, q)| (p - q).abs());
            // Half precision keeps 11 bits; the GGUF's packed tensors are copied as they are.
            assert!(far.fold(0.0, f32::max) < 1e-3, "{name}");
        }
    }
    std::fs::remove_dir_all(&dir).unwrap();
}

/// SECURITY: CWE-754 - what the converter can't honour is refused, never replaced by a default.
#[test]
fn another_generation_or_an_unusable_config_is_refused() {
    let dir = folder("refused");
    let path = build_synthetic_variant_gguf(&dir.join("g.gguf"), "gemma2").unwrap();
    let gguf = GgufFile::open(&path).unwrap();
    let with = |key: &str, value: serde_json::Value| {
        let mut c = config(&gguf);
        c[key] = value;
        c
    };
    let cases = [
        with("model_type", "gemma3_text".into()),
        with("model_type", "gemma".into()),
        with("hidden_activation", "silu".into()),
        with("hidden_activation", serde_json::Value::Null),
        with("attn_logit_softcapping", (-1.0).into()),
        with("final_logit_softcapping", "30".into()),
        with("query_pre_attn_scalar", 0.into()),
    ];
    for (i, config) in cases.iter().enumerate() {
        let source = dir.join(format!("hf-{i}"));
        write_folder(&gguf, &source, "model.", config);
        assert!(
            convert(&source, &dir.join(format!("{i}.nexus"))).is_err(),
            "case {i}"
        );
    }
    std::fs::remove_dir_all(&dir).unwrap();
}
