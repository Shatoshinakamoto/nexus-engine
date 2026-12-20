// =============================================================================
// File: crates/nexus-runtime/tests/nxdb_projector_real.rs
// Scope: NXDB-50 (nexus-database plan: "vision and audio projectors" from NXDB model folders).
// Purpose: On a real vision GGUF with its `mmproj*.gguf` beside it, prove that an NXDB model folder keeps the
//          projector and gives the same model as the GGUF pair:
//            - `convert_repack::import_gguf_as_nxdb` stores the projector as `<folder>/projector/`;
//            - the folder loads zero-copy (`nxdb-direct`, every chunk hashed) with the same vision spec, the same
//              tensor bytes (text and vision) and bit-identical text logits as a direct load of the GGUF pair;
//            - a chat about a picture gives the same answer from both loads (greedy decoding);
//            - without its projector folder the model loads text-only (no vision spec).
//          Skipped when `NEXUS_REAL_VISION_GGUF` is not set.
// Inputs: `NEXUS_REAL_VISION_GGUF` (a model GGUF with exactly one `mmproj*.gguf` next to it). The picture is
//         generated in the test (no external file).
// Trust boundaries: local model files opened read-only; the NXDB folder is written to a scratch folder under
//          CARGO_TARGET_TMPDIR and removed on drop.
// Security controls exercised: CWE-345 / NIST SI-7 (verify_digest on every partition chunk), CWE-20 / CWE-754
//          (projector fit checked like a projector file), CWE-459 (scratch removed).
// Dependencies: nexus_runtime, nexus_ollama (existing).
// =============================================================================

use nexus_ollama::{open_direct, DirectLoadOptions, NexusFile};
use nexus_runtime::image_codec::Rgb;
use nexus_runtime::{ChatMessageInput, GenParams, NexusEngine};
use std::path::PathBuf;

struct Scratch(PathBuf);
impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Every tensor's bytes, by name, sorted.
fn tensors(f: &NexusFile) -> Vec<(String, Vec<u8>)> {
    let mut v: Vec<(String, Vec<u8>)> = f
        .manifest()
        .tensors
        .iter()
        .map(|t| (t.name.clone(), f.tensor_bytes(t).unwrap().to_vec()))
        .collect();
    v.sort_by(|a, b| a.0.cmp(&b.0));
    v
}

/// A 224x224 picture: a red square on a blue background with a green stripe (deterministic).
fn picture() -> Rgb {
    let (w, h) = (224u32, 224u32);
    let mut pixels = Vec::with_capacity((w * h * 3) as usize);
    for y in 0..h {
        for x in 0..w {
            let px = if (60..160).contains(&x) && (60..160).contains(&y) {
                [220, 30, 30]
            } else if (180..200).contains(&y) {
                [30, 200, 60]
            } else {
                [40, 60, 210]
            };
            pixels.extend_from_slice(&px);
        }
    }
    Rgb {
        width: w,
        height: h,
        pixels,
    }
}

fn answer(engine: &NexusEngine) -> String {
    let msgs = vec![ChatMessageInput {
        role: "user".into(),
        content: "Describe this image briefly.".into(),
    }];
    let params = GenParams {
        max_tokens: 24,
        temperature: 0.0,
        ..GenParams::default()
    };
    engine
        .generate_chat_images(&msgs, &[(0, picture())], &params, |_, _| true)
        .unwrap()
        .text
}

fn logits(engine: &NexusEngine) -> Vec<Vec<f32>> {
    let mut st = engine.new_state().unwrap();
    [5u32, 9, 3, 17]
        .iter()
        .enumerate()
        .map(|(pos, &t)| engine.forward_token(t, pos, &mut st).unwrap())
        .collect()
}

#[test]
fn an_nxdb_folder_keeps_the_vision_projector() {
    let Ok(src) = std::env::var("NEXUS_REAL_VISION_GGUF") else {
        eprintln!("skipped: NEXUS_REAL_VISION_GGUF not set");
        return;
    };
    let src = PathBuf::from(src);
    assert!(
        nexus_ollama::sibling_mmproj(&src).is_some(),
        "exactly one mmproj*.gguf must sit next to the model"
    );
    let s = Scratch(
        PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
            .join(format!("nxdb_projector_{}", std::process::id())),
    );
    let _ = std::fs::remove_dir_all(&s.0);
    std::fs::create_dir_all(&s.0).unwrap();
    let out = s.0.join("vlm.nxdbm");
    nexus_runtime::convert_repack::import_gguf_as_nxdb(&src, &out, &s.0.join("staged")).unwrap();
    assert!(
        nexus_runtime::direct_load::projector_folder(&out).is_some(),
        "the projector was imported beside the model"
    );

    let opts = DirectLoadOptions {
        verify_digest: true,
        ..DirectLoadOptions::default()
    };
    let nx = nexus_runtime::direct_load::open_nxdb_model(&out, &opts).unwrap();
    assert_eq!(nx.manifest().source.format, "nxdb-direct", "zero-copy path");
    let gg = open_direct(&src, &DirectLoadOptions::default()).unwrap();
    let (vn, vg) = (
        nx.manifest().architecture.variant.vision.clone(),
        gg.manifest().architecture.variant.vision.clone(),
    );
    assert!(vg.is_some(), "the GGUF pair has a vision spec");
    assert_eq!(
        serde_json::to_string(&vn).unwrap(),
        serde_json::to_string(&vg).unwrap(),
        "same vision spec"
    );
    let (tn, tg) = (tensors(&nx), tensors(&gg));
    assert_eq!(tn.len(), tg.len());
    assert!(tn == tg, "every tensor byte (text and vision) is the same");
    eprintln!(
        "tensors {} (vision {})",
        tn.len(),
        tn.iter()
            .filter(|(n, _)| n.starts_with("v.") || n.starts_with("mm."))
            .count()
    );

    let en = NexusEngine::from_direct_file(nx, None).unwrap();
    let eg = NexusEngine::from_direct_file(gg, None).unwrap();
    assert!(logits(&en) == logits(&eg), "text logits bit-identical");
    let (an, ag) = (answer(&en), answer(&eg));
    eprintln!("picture answer: {an:?}");
    assert_eq!(an, ag, "the same answer about the picture");
    assert!(!an.trim().is_empty());
    drop((en, eg));

    // Without its projector folder the model is text-only, as a GGUF without its mmproj.
    std::fs::remove_dir_all(out.join(nexus_runtime::direct_load::NXDB_PROJECTOR_DIR)).unwrap();
    let text_only = nexus_runtime::direct_load::open_nxdb_model(&out, &opts).unwrap();
    assert!(text_only.manifest().architecture.variant.vision.is_none());
}
