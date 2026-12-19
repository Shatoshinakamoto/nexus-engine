// =============================================================================
// rtm4_nxm_model_card.rs — RTM-4 / PRC-42: a fit model card embedded in a `.nxm` v2 file
// =============================================================================
//
// Purpose: proves the whole path on a synthetic model: `nexus-fit`-style model card -> `compile-nxm --fit-card`
//          (SEG 0 key `fit_card`) -> `fit_card::nxm_model_card` reads it back from Page 0 + SEG 0 only ->
//          `fit_facts::model_facts` on the `.nxm` returns the card's numbers (basis `nxm-card`).
// Security checks covered: the file's own integrity check still passes with a card (SEG 0 is hashed like every
//          other key); a signed card edited before embedding is refused (NIST SI-7); a non-card object is refused
//          at compile time (CWE-20); a `.nxm` without a card answers "no card", not an error.
// Inputs: synthetic GGUF from `nexus_ollama::build_synthetic_transformer_gguf`; scratch dir under CARGO_TARGET_TMPDIR.
// =============================================================================

use nexus_ollama::compile_nxm_v2::{
    compile_gguf_to_nxm_v2_with_card, verify_nxm_v2_preimage_sha256, MAX_EMBEDDED_FIT_CARD_BYTES,
};
use nexus_ollama::{build_synthetic_transformer_gguf, CompileOptions, QuantPolicy};
use nexus_runtime::fit_card::{nxm_model_card, CardBody, FitCard, ModelCard};
use nexus_runtime::fit_facts::{facts_basis, model_facts, RuntimeLayout};
use nexus_runtime::media_signing::SigningKey;
use std::fs;
use std::path::PathBuf;

struct Scratch(PathBuf);

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn scratch(tag: &str) -> Scratch {
    let p = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("rtm4_{tag}_{}", std::process::id()));
    let _ = fs::remove_dir_all(&p);
    fs::create_dir_all(&p).unwrap();
    Scratch(p)
}

fn opts() -> CompileOptions {
    CompileOptions {
        policy: QuantPolicy::Q8_0,
        group_size: 32,
        verify_digest: false,
    }
}

/// Model card for the synthetic GGUF, filled from header facts the way `nexus-fit --card model` does.
fn card_for(src: &std::path::Path) -> FitCard {
    let f = model_facts(src, RuntimeLayout::Nexus).unwrap();
    FitCard::new(CardBody::Model(ModelCard {
        model_sha256: "ab".repeat(32),
        hash_scope: "file".into(),
        file_bytes: fs::metadata(src).unwrap().len(),
        architecture: f.arch.clone(),
        params: f.params,
        dtype_bytes: f.dtype_bytes.clone(),
        resident_bytes: f.resident_bytes,
        active_bytes_per_token: f.active_bytes_per_token,
        kv_bytes_per_token: f.kv_bytes_per_token,
        moe_experts: f.moe,
    }))
}

#[test]
fn embedded_card_round_trips_and_feeds_fit_facts() {
    let s = scratch("rt");
    let src = s.0.join("dense.gguf");
    build_synthetic_transformer_gguf(&src).unwrap();
    let card = card_for(&src);
    card.validate().unwrap();
    let v = serde_json::to_value(&card).unwrap();
    let out = s.0.join("dense.nxm");
    compile_gguf_to_nxm_v2_with_card(&src, &out, &opts(), 64 << 20, Some(&v)).unwrap();

    // The file's own whole-file integrity check still holds with the card inside SEG 0.
    assert!(verify_nxm_v2_preimage_sha256(&fs::read(&out).unwrap()).unwrap());

    let (back, key) = nxm_model_card(&out).unwrap().expect("card present");
    assert_eq!(back, card);
    assert!(key.is_none(), "unsigned card");

    let facts = model_facts(&out, RuntimeLayout::Nexus).unwrap();
    let CardBody::Model(m) = &card.card else {
        unreachable!()
    };
    assert_eq!(facts.resident_bytes, m.resident_bytes);
    assert_eq!(facts.kv_bytes_per_token, m.kv_bytes_per_token);
    assert_eq!(facts.active_bytes_per_token, m.active_bytes_per_token);
    assert_eq!(facts_basis(&out), "nxm-card");
}

#[test]
fn signed_card_verifies_and_an_edited_one_is_refused() {
    let s = scratch("sig");
    let src = s.0.join("dense.gguf");
    build_synthetic_transformer_gguf(&src).unwrap();
    let k = SigningKey::load_or_create_at(&s.0.join("ed25519.pk8")).unwrap();
    let mut card = card_for(&src);
    card.sign(&k).unwrap();

    let good = s.0.join("good.nxm");
    compile_gguf_to_nxm_v2_with_card(
        &src,
        &good,
        &opts(),
        64 << 20,
        Some(&serde_json::to_value(&card).unwrap()),
    )
    .unwrap();
    let (_, key) = nxm_model_card(&good).unwrap().unwrap();
    assert!(key.is_some(), "signed card reports its key id");

    // SECURITY: a signed card whose numbers were changed before embedding must not verify (NIST SI-7).
    let mut edited = serde_json::to_value(&card).unwrap();
    edited["card"]["body"]["resident_bytes"] = serde_json::json!(1u64);
    let bad = s.0.join("bad.nxm");
    compile_gguf_to_nxm_v2_with_card(&src, &bad, &opts(), 64 << 20, Some(&edited)).unwrap();
    assert!(nxm_model_card(&bad).is_err());
    // fit facts then fall back (error), so the route answers by file size instead of trusting the card.
    assert!(model_facts(&bad, RuntimeLayout::Nexus).is_err());
}

#[test]
fn compile_refuses_non_cards_and_plain_nxm_has_no_card() {
    let s = scratch("neg");
    let src = s.0.join("dense.gguf");
    build_synthetic_transformer_gguf(&src).unwrap();
    // SECURITY: arbitrary JSON and oversized cards are refused before anything is written (CWE-20, CWE-400).
    let not_card = serde_json::json!({"format": "something-else"});
    let out = s.0.join("x.nxm");
    assert!(
        compile_gguf_to_nxm_v2_with_card(&src, &out, &opts(), 64 << 20, Some(&not_card)).is_err()
    );
    let huge = serde_json::json!({"format": "nexus-fit-card-v1", "pad": "x".repeat(MAX_EMBEDDED_FIT_CARD_BYTES)});
    assert!(compile_gguf_to_nxm_v2_with_card(&src, &out, &opts(), 64 << 20, Some(&huge)).is_err());
    assert!(!out.exists());

    compile_gguf_to_nxm_v2_with_card(&src, &out, &opts(), 64 << 20, None).unwrap();
    assert!(nxm_model_card(&out).unwrap().is_none());
    // PRC-39b: no card, so the facts come from the `.nexus` payload the `.nxm` embeds and equal the `.nexus` facts.
    let nxm = model_facts(&out, RuntimeLayout::Nexus).unwrap();
    assert_eq!(facts_basis(&out), "nxm-manifest");
    let nexus = s.0.join("dense.nexus");
    nexus_ollama::compile_gguf(&src, &nexus, &opts()).unwrap();
    let nx = model_facts(&nexus, RuntimeLayout::Nexus).unwrap();
    assert_eq!(
        (nxm.resident_bytes, nxm.kv_bytes_per_token, nxm.params),
        (nx.resident_bytes, nx.kv_bytes_per_token, nx.params)
    );
    assert!(nxm.resident_bytes > 0);
}
