// =============================================================================
// File: crates/nexus-runtime/tests/nns_nxn.rs
// Scope: Neuro-Synaptic plan task NNS-6 (`.nxn` profile container, docs/roadmap/NEURO-SYNAPTIC-PLAN.md).
// Purpose: Checks the engine half of `.nxn` on a deterministic synthetic model (always run):
//            - a profile calibrated on the model, signed and loaded back, installs the per-layer keeps but leaves
//              the gate OFF (NNS-D3), so logits are unchanged until the caller turns the gate on;
//            - the same file is refused by a different model (base digest binding) and by an untrusted key;
//            - `profile_model` restores the gate to off and returns a suggestion inside the allowed range;
//            - `NEXUS_NNS_NXN=auto` loads a trusted sidecar with the model (gate still off) and a tampered sidecar
//              only warns: the model loads without the profile.
//          The byte-level parser tests (every byte flip, hostile tables, fuzz pass) are unit tests in `src/nxn.rs`.
// Trust boundaries: model files and keys are created here in a per-test temporary folder.
// Security controls exercised: CWE-345 (signature, trusted keys), base binding, NNS-D3 (no silent gate change).
// Dependencies: nexus_runtime, nexus_ollama (synthetic fixture).
// =============================================================================

use std::collections::BTreeSet;
use std::path::PathBuf;

use nexus_ollama::{build_synthetic_transformer_gguf, compile_gguf, CompileOptions, QuantPolicy};
use nexus_runtime::media_signing::SigningKey;
use nexus_runtime::neuro_gate::{ActivationGate, GateMode};
use nexus_runtime::nxn::{self, Suggestion};
use nexus_runtime::NexusEngine;

fn synthetic(label: &str, policy: QuantPolicy) -> (NexusEngine, PathBuf) {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("nxn_{label}_{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let (src, out) = (dir.join("s.gguf"), dir.join("m.nexus"));
    build_synthetic_transformer_gguf(&src).unwrap();
    compile_gguf(
        &src,
        &out,
        &CompileOptions {
            policy,
            group_size: 32,
            verify_digest: false,
        },
    )
    .unwrap();
    (NexusEngine::load(&out, None).unwrap(), dir)
}

fn logits(engine: &NexusEngine, ids: &[u32]) -> Vec<f32> {
    let mut st = engine.new_state().unwrap();
    let mut last = Vec::new();
    for (p, &t) in ids.iter().enumerate() {
        last = engine.forward_token(t, p, &mut st).unwrap();
    }
    last
}

const SEQ: [u32; 12] = [1, 17, 42, 5, 99, 3, 64, 8, 23, 77, 12, 50];

#[test]
fn signed_profile_round_trips_binds_to_its_model_and_leaves_the_gate_off() {
    let (engine, dir) = synthetic("rt", QuantPolicy::Q8_0);
    let base = engine
        .base_payload_sha256()
        .expect("compiler records a payload digest");
    let key = SigningKey::load_or_create_at(&dir.join("key/ed25519.pk8")).unwrap();
    let trusted = BTreeSet::from([key.key_id()]);
    let before = logits(&engine, &SEQ);

    let profile = engine.calibrate_gate(&SEQ, 0.05, 0.9).unwrap();
    let bytes = nxn::build(
        base,
        &profile,
        Suggestion::Sffn { keep: 0.75 },
        Some(10.0),
        Some(10.2),
        &key,
    )
    .unwrap();
    let loaded = engine.load_nxn(&bytes, &trusted).unwrap();
    assert_eq!(loaded.gate, profile);
    assert_eq!(loaded.suggestion.gate_setting(), "sffn=0.75");
    // NNS-D3: loading a profile never turns the gate on; the output is bit-identical.
    assert_eq!(engine.activation_gate(), ActivationGate::default());
    assert_eq!(logits(&engine, &SEQ), before);
    // Turning on the profile mode uses the loaded keeps (output may change), and off restores it exactly.
    engine.set_activation_gate(ActivationGate {
        mode: GateMode::Profile,
        profile: false,
    });
    let _ = logits(&engine, &SEQ);
    engine.set_activation_gate(ActivationGate::default());
    assert_eq!(logits(&engine, &SEQ), before);

    // An untrusted key and another model are refused by name.
    let err = engine
        .load_nxn(&bytes, &BTreeSet::new())
        .unwrap_err()
        .to_string();
    assert!(err.contains("nxn-key-not-trusted"), "{err}");
    let (other, dir2) = synthetic("other", QuantPolicy::F16);
    let err = other.load_nxn(&bytes, &trusted).unwrap_err().to_string();
    assert!(err.contains("nxn-base-mismatch"), "{err}");
    let _ = std::fs::remove_dir_all(dir);
    let _ = std::fs::remove_dir_all(dir2);
}

#[test]
fn profile_model_restores_the_gate_and_suggests_a_valid_level() {
    let (engine, dir) = synthetic("pm", QuantPolicy::Q8_0);
    let r = nxn::profile_model(&engine, &SEQ, &SEQ, 0.05, 0.9, 0.03).unwrap();
    assert_eq!(engine.activation_gate(), ActivationGate::default());
    assert!(r.ppl_off.is_finite() && r.ppl_off > 0.0);
    assert_eq!(r.measured.len(), 8, "off, six sffn levels and the profile");
    match r.suggestion {
        Suggestion::Sffn { keep } => assert!((0.5..=0.9).contains(&keep)),
        Suggestion::None | Suggestion::Profile => {}
        Suggestion::Sdown { .. } => panic!("profile_model never suggests sdown"),
    }
    // Whatever was chosen must be writable and readable.
    let key = SigningKey::load_or_create_at(&dir.join("key/ed25519.pk8")).unwrap();
    let base = engine.base_payload_sha256().unwrap();
    let bytes = nxn::build(
        base,
        &r.gate,
        r.suggestion,
        Some(r.ppl_off as f32),
        r.ppl_suggested.map(|p| p as f32),
        &key,
    )
    .unwrap();
    assert!(engine
        .load_nxn(&bytes, &BTreeSet::from([key.key_id()]))
        .is_ok());
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn sidecar_autoload_installs_a_trusted_profile_and_skips_a_tampered_one() {
    let (engine, dir) = synthetic("auto", QuantPolicy::Q8_0);
    let key = SigningKey::load_or_create_at(&dir.join("key/ed25519.pk8")).unwrap();
    let profile = engine.calibrate_gate(&SEQ, 0.05, 0.9).unwrap();
    let bytes = nxn::build(
        engine.base_payload_sha256().unwrap(),
        &profile,
        Suggestion::Sffn { keep: 0.7 },
        None,
        None,
        &key,
    )
    .unwrap();
    drop(engine);
    let (model, sidecar) = (dir.join("m.nexus"), dir.join("m.nexus.nxn"));
    std::fs::write(&sidecar, &bytes).unwrap();
    // Environment variables are process-wide; the other tests in this file load models from their own folders, where
    // no sidecar exists, so at most they print a warning.
    std::env::set_var(nxn::ENV_NXN, "auto");
    std::env::set_var(nxn::ENV_NXN_TRUST, key.key_id());
    let loaded = NexusEngine::load(&model, None).unwrap();
    assert_eq!(
        loaded.gate_profile(),
        Some(profile.clone()),
        "trusted sidecar installed"
    );
    assert_eq!(
        loaded.activation_gate(),
        ActivationGate::default(),
        "NNS-D3: the gate stays off"
    );
    drop(loaded);
    // SECURITY: one flipped byte: the model still loads, without the profile (fail safe, NNS-SR-3).
    let mut bad = bytes.clone();
    let n = bad.len();
    bad[n / 2] ^= 1;
    std::fs::write(&sidecar, &bad).unwrap();
    let loaded = NexusEngine::load(&model, None).unwrap();
    assert_eq!(loaded.gate_profile(), None, "tampered sidecar refused");
    // An untrusted signer is refused too.
    std::fs::write(&sidecar, &bytes).unwrap();
    std::env::set_var(nxn::ENV_NXN_TRUST, "0000000000000000");
    let loaded = NexusEngine::load(&model, None).unwrap();
    std::env::remove_var(nxn::ENV_NXN);
    std::env::remove_var(nxn::ENV_NXN_TRUST);
    assert_eq!(loaded.gate_profile(), None, "untrusted signer refused");
    let _ = std::fs::remove_dir_all(dir);
}

/// Stable-toolchain stand-in for `fuzz/fuzz_targets/fuzz_nxn.rs` (cargo-fuzz needs nightly): replays the committed
/// `fuzz_nxn` corpus, then 20,000 deterministic pseudo-random inputs through the same two modes (raw bytes, and
/// fuzzer-chosen sections signed with a throwaway key). Every reader call must return, never panic.
///
/// Security: CWE-20 / CWE-400 / CWE-345: hostile flags, kinds, lengths and bodies after a valid signature.
#[test]
fn nxn_fuzz_corpus_and_random_inputs_never_panic() {
    let dir =
        PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("nxn_fuzz_{}", std::process::id()));
    let key = SigningKey::load_or_create_at(&dir.join("key/ed25519.pk8")).unwrap();
    let trusted = BTreeSet::from([key.key_id()]);
    let base = [0xabu8; 32];
    let read_all = |b: &[u8], t: &BTreeSet<String>| {
        let _ = nxn::parse_and_verify(b, &base, t);
        let _ = nxn::parse_efferent(b, &base, t);
        let _ = nxn::parse_and_verify(b, &[0u8; 32], t);
    };
    let mut accepted = 0usize;
    let mut one = |data: &[u8]| {
        let Some((&mode, rest)) = data.split_first() else {
            return;
        };
        if mode & 1 == 0 {
            read_all(rest, &BTreeSet::new());
            read_all(rest, &trusted);
            return;
        }
        if rest.len() < 2 {
            return;
        }
        let (flags, count) = (rest[0] as u32 & 0x0f, (rest[1] as usize % 4) + 1);
        let mut cur = &rest[2..];
        let mut sections = Vec::new();
        for _ in 0..count {
            if cur.len() < 3 {
                break;
            }
            let len = (u16::from_le_bytes([cur[1], cur[2]]) as usize).min(cur.len() - 3);
            sections.push(((cur[0] % 9) as u32, cur[3..3 + len].to_vec()));
            cur = &cur[3 + len..];
        }
        if let Ok(file) = nxn::build_sections(base, flags, &sections, &key) {
            if nxn::parse_and_verify(&file, &base, &trusted).is_ok()
                || nxn::parse_efferent(&file, &base, &trusted).is_ok()
            {
                accepted += 1;
            }
            read_all(&file, &trusted);
        }
    };
    let corpus = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../fuzz/corpus/fuzz_nxn");
    let mut seeds: Vec<Vec<u8>> = std::fs::read_dir(&corpus)
        .unwrap()
        .map(|e| std::fs::read(e.unwrap().path()).unwrap())
        .collect();
    assert!(seeds.len() >= 10, "corpus missing: {}", corpus.display());
    seeds.sort();
    for s in &seeds {
        one(s);
    }
    // Deterministic mutations of the seeds (xorshift; no external crate).
    let mut x: u64 = 0x9e37_79b9_7f4a_7c15;
    let mut rnd = || {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        x
    };
    for _ in 0..20_000 {
        let mut d = seeds[(rnd() as usize) % seeds.len()].clone();
        for _ in 0..(rnd() % 6 + 1) {
            match rnd() % 4 {
                0 if !d.is_empty() => {
                    let i = (rnd() as usize) % d.len();
                    d[i] = rnd() as u8;
                }
                1 if !d.is_empty() => d.truncate((rnd() as usize) % d.len()),
                2 => d.push(rnd() as u8),
                _ if d.len() > 1 => {
                    let i = 1 + (rnd() as usize) % (d.len() - 1);
                    d[i] = d[i].wrapping_add(1);
                }
                _ => {}
            }
        }
        one(&d);
    }
    assert!(
        accepted > 0,
        "no mutated file was ever accepted, so the post-signature checks were not reached"
    );
}
