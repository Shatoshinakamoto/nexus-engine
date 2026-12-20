//! @security NIST SP 800-53 SI-7 / SI-10 / SC-5, OWASP ASVS L2 V5.1, CWE-20, CWE-345, CWE-409.
//! tests/nrt11_adapter_export.rs -- NRT-11: a trained adapter leaves the runtime as a signed `.nxu` update, comes back
//! bit-exact through the fail-closed verifier, and its sizes (raw `.nxu`, `.nxz` shuffle + DEFLATE, `.nxz` round
//! delta) are measured for the network training plan.
//!
//! Purpose: close the NRT-11 "done when": "a real adapter signs, verifies and loads back bit-exact; sizes handed to
//! the network plan". Always runs on the synthetic dense model; with `NEXUS_REAL_TRAIN_MODEL` (a `.nexus`, Qwen 2.5
//! 0.5B in the archived run) it repeats on a real base. With `NEXUS_NRT11_OUT` (a file that must not exist yet) the
//! measured sizes are written there as JSON for the hand-off.
//! Checks, per export dtype (F32, BF16):
//!   1. the factors the verifier decodes equal the trainer's exported bytes exactly;
//!   2. the overlay built from the verified `.nxu` has the same delta matrices as one built from the in-process
//!      tensors, and the engine gives bit-identical logits with either;
//!   3. `.nxz` packing (codec 1, and codec 2 against the previous round) unpacks to the exact `.nxu` bytes, and a
//!      flipped byte in a `.nxz` is refused.
//!      Security: temp files only under CARGO_TARGET_TMPDIR; the signing key is created there for this test and never
//!      reused; the output file is refused if it already exists (no silent overwrite, CWE-73). No network.

use nexus_ollama::{build_synthetic_transformer_gguf, compile_gguf, CompileOptions, QuantPolicy};
use nexus_runtime::lora_overlay::{file_sha256, LoraOverlay, NexusBase};
use nexus_runtime::lora_train::{LoraConfig, LoraTrainer, TrainExample};
use nexus_runtime::media_signing::SigningKey;
use nexus_runtime::native_io::Dt;
use nexus_runtime::nxu::{
    build_update, verified_factors, AdapterTensor, BaseRef, SignRequest, Stats, VerifyPolicy,
};
use nexus_runtime::nxu_wire::{pack, unpack, Codec};
use nexus_runtime::NexusEngine;
use std::path::{Path, PathBuf};

/// Cap for `.nxz` unpacking in this test: far above any update here, still bounded (CWE-409).
const MAX_NXU: u64 = 512 << 20;

fn tmp(label: &str) -> PathBuf {
    let d = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("nrt11_{label}_{}", std::process::id()));
    std::fs::create_dir_all(&d).unwrap();
    d
}

/// Engine logits for every position of `ids`, one token at a time from a fresh state.
fn engine_logits(engine: &NexusEngine, ids: &[u32]) -> Vec<Vec<f32>> {
    let mut st = engine.new_state().unwrap();
    ids.iter()
        .enumerate()
        .map(|(p, &t)| engine.forward_token(t, p, &mut st).unwrap())
        .collect()
}

/// Little-endian bytes of `t` decoded to f32 (F32 or BF16 only; others are not exported by the trainer here).
fn decode(t: &AdapterTensor) -> Vec<f32> {
    match t.dtype {
        Dt::F32 => t
            .data
            .as_chunks::<4>()
            .0
            .iter()
            .map(|c| f32::from_le_bytes([c[0], c[1], c[2], c[3]]))
            .collect(),
        Dt::Bf16 => t
            .data
            .as_chunks::<2>()
            .0
            .iter()
            .map(|c| f32::from_bits(u32::from(u16::from_le_bytes([c[0], c[1]])) << 16))
            .collect(),
        other => panic!("unexpected export dtype {other:?}"),
    }
}

#[derive(Default)]
struct Sizes {
    dtype: &'static str,
    params: usize,
    nxu: usize,
    nxz_shuffle: usize,
    nxz_delta: usize,
}

/// Trains `steps1` then `steps2` more steps, exports both rounds as `dt`, and runs every check. Returns the sizes.
fn export_round_trip(
    engine: &NexusEngine,
    path: &Path,
    ex: &TrainExample,
    ids: &[u32],
    dt: Dt,
    steps: (usize, usize),
    rel: f64,
) -> Sizes {
    let mut tr = LoraTrainer::new(engine, LoraConfig::default()).unwrap();
    for _ in 0..steps.0 {
        tr.step(std::slice::from_ref(ex)).unwrap();
    }
    let key = SigningKey::load_or_create_at(&tmp("key").join("nrt11-test-key.pk8")).unwrap();
    let sha = file_sha256(path).unwrap();
    let base = NexusBase::new(engine.file(), sha.clone());
    let now = nexus_runtime::nxu::unix_now();
    let req = |tr: &LoraTrainer<'_>, parent: Option<String>| SignRequest {
        base: BaseRef {
            sha256: sha.clone(),
            arch: base.arch_id().to_string(),
            params: base.param_count(),
        },
        alpha_milli: (tr.config().alpha * 1000.0) as u64,
        parent,
        stats: Stats {
            rows: tr.rows(),
            steps: tr.steps(),
            dp_epsilon_milli: None,
            clip_norm_milli: 0,
        },
        issued_at: now,
        lifetime_s: 3600,
    };
    let mut policy = VerifyPolicy::at(now);
    policy.max_rel_norm = rel;

    let tensors = tr.adapter_tensors_as(dt).unwrap();
    let bytes = build_update(&key, &tensors, &req(&tr, None)).unwrap();

    // 1. Verified factors equal the exported bytes exactly.
    let (_, factors) = verified_factors(&bytes, &base, &policy).unwrap();
    assert_eq!(
        factors.len() * 2,
        tensors.len(),
        "one A and one B per target"
    );
    for t in &tensors {
        // `<stem>.lora_A.weight` / `<stem>.lora_B.weight` belong to target `<stem>.weight` (exact names only).
        let (stem, is_a) = match (
            t.name.strip_suffix(".lora_A.weight"),
            t.name.strip_suffix(".lora_B.weight"),
        ) {
            (Some(s), _) => (s, true),
            (_, Some(s)) => (s, false),
            _ => panic!("unexpected adapter tensor name {}", t.name),
        };
        let f = factors
            .get(&format!("{stem}.weight"))
            .unwrap_or_else(|| panic!("no factors for {}", t.name));
        let got = if is_a { &f.a } else { &f.b };
        let want = decode(t);
        assert_eq!(got.len(), want.len(), "{} length", t.name);
        assert!(
            got.iter()
                .zip(&want)
                .all(|(a, b)| a.to_bits() == b.to_bits()),
            "{} not bit-exact after verify",
            t.name
        );
    }

    // 2. Same deltas and bit-identical engine logits as the in-process overlay.
    let direct = LoraOverlay::from_tensors(engine.file(), &tensors, tr.config().alpha).unwrap();
    let loaded = LoraOverlay::from_nxu(&bytes, &base, &policy).unwrap();
    assert_eq!(direct.len(), loaded.len());
    for target in tr.targets() {
        let a = direct.delta_matrix(&target).unwrap();
        let b = loaded.delta_matrix(&target).unwrap();
        assert_eq!(a, b, "delta for {target} differs after the .nxu round trip");
    }
    engine.set_adapter(Some(direct));
    let want = engine_logits(engine, ids);
    engine.set_adapter(Some(loaded));
    let got = engine_logits(engine, ids);
    engine.set_adapter(None);
    assert_eq!(
        got, want,
        "logits with the loaded update differ from the in-process adapter"
    );

    // 3. Wire forms: codec 1 and a round delta (codec 2) against the first round; both unpack exactly.
    let stride = if dt == Dt::F32 { 4 } else { 2 };
    let z1 = pack(&bytes, Codec::Shuffle { stride }, None).unwrap();
    assert_eq!(unpack(&z1, MAX_NXU, |_| None).unwrap(), bytes);
    for _ in 0..steps.1 {
        tr.step(std::slice::from_ref(ex)).unwrap();
    }
    let parent = nexus_runtime::nxu::sha256_hex(&bytes);
    let bytes2 = build_update(
        &key,
        &tr.adapter_tensors_as(dt).unwrap(),
        &req(&tr, Some(parent.clone())),
    )
    .unwrap();
    let z2 = pack(&bytes2, Codec::DeltaShuffle { stride }, Some(&bytes)).unwrap();
    let back = unpack(&z2, MAX_NXU, |h| (h == parent).then(|| bytes.clone())).unwrap();
    assert_eq!(
        back, bytes2,
        "round delta must unpack to the exact second update"
    );
    assert!(
        LoraOverlay::from_nxu(&back, &base, &policy).is_ok(),
        "the unpacked second round verifies"
    );
    // SECURITY: a flipped byte in the compressed body is refused before the verifier ever sees it (CWE-345).
    // The flip lands mid-stream: the last DEFLATE byte can hold unused padding bits, which decode to the same
    // bytes (the output is still SHA-256 checked, so such a flip cannot change what is accepted).
    let mut bad = z1.clone();
    let mid =
        nexus_runtime::nxu_wire::HEADER_LEN + (bad.len() - nexus_runtime::nxu_wire::HEADER_LEN) / 2;
    bad[mid] ^= 0x10;
    assert!(
        unpack(&bad, MAX_NXU, |_| None).is_err(),
        "a corrupted .nxz must be refused"
    );
    // A wrong declared hash is refused too.
    let mut bad = z1.clone();
    bad[20] ^= 0x01;
    assert!(
        unpack(&bad, MAX_NXU, |_| None).is_err(),
        "a .nxz with a wrong declared hash must be refused"
    );

    Sizes {
        dtype: if dt == Dt::F32 { "f32" } else { "bf16" },
        params: tr.trainable_params(),
        nxu: bytes.len(),
        nxz_shuffle: z1.len(),
        nxz_delta: z2.len(),
    }
}

fn report(label: &str, sizes: &[Sizes]) -> serde_json::Value {
    for s in sizes {
        eprintln!(
            "{label} {}: params {} | .nxu {} B | .nxz shuffle {} B ({:.1} %) | .nxz round delta {} B ({:.1} %)",
            s.dtype,
            s.params,
            s.nxu,
            s.nxz_shuffle,
            100.0 * s.nxz_shuffle as f64 / s.nxu as f64,
            s.nxz_delta,
            100.0 * s.nxz_delta as f64 / s.nxu as f64
        );
    }
    serde_json::json!(sizes
        .iter()
        .map(|s| serde_json::json!({"model": label, "dtype": s.dtype, "trainable_params": s.params,
            "nxu_bytes": s.nxu, "nxz_shuffle_bytes": s.nxz_shuffle, "nxz_round_delta_bytes": s.nxz_delta}))
        .collect::<Vec<_>>())
}

#[test]
fn adapter_exports_and_loads_back_bit_exact() {
    let mut rows = Vec::new();

    // Synthetic dense base (always).
    let dir = tmp("synth");
    let src = dir.join("s.gguf");
    let out = dir.join("m.nexus");
    build_synthetic_transformer_gguf(&src).unwrap();
    compile_gguf(
        &src,
        &out,
        &CompileOptions {
            policy: QuantPolicy::F16,
            group_size: 32,
            verify_digest: false,
        },
    )
    .unwrap();
    let engine = NexusEngine::load(&out, None).unwrap();
    let seq: [u32; 9] = [1, 7, 3, 9, 2, 8, 4, 6, 5];
    let ex = TrainExample::prompt_answer(&seq[..5], &seq[5..]);
    // A synthetic base is tiny, so the adapter's relative norm is large; real runs keep the default.
    let sizes: Vec<Sizes> = [Dt::F32, Dt::Bf16]
        .into_iter()
        .map(|dt| export_round_trip(&engine, &out, &ex, &seq, dt, (20, 5), 10.0))
        .collect();
    rows.push(report("synthetic", &sizes));

    // Real base when given.
    if let Ok(path) = std::env::var("NEXUS_REAL_TRAIN_MODEL") {
        let path = PathBuf::from(path);
        let engine = NexusEngine::load(&path, None).unwrap();
        let prompt = engine.prompt_token_ids("The capital of France is").unwrap();
        let answer = engine.prompt_token_ids(" Lyon.").unwrap();
        let ids: Vec<u32> = prompt.iter().chain(answer.iter()).copied().collect();
        let ex = TrainExample::prompt_answer(&prompt, &answer);
        let default_rel = VerifyPolicy::at(0).max_rel_norm;
        let sizes: Vec<Sizes> = [Dt::F32, Dt::Bf16]
            .into_iter()
            .map(|dt| export_round_trip(&engine, &path, &ex, &ids, dt, (4, 2), default_rel))
            .collect();
        rows.push(report(
            path.file_name().and_then(|n| n.to_str()).unwrap_or("real"),
            &sizes,
        ));
    } else {
        eprintln!("NEXUS_REAL_TRAIN_MODEL not set: synthetic base only");
    }

    if let Some(out) = std::env::var_os("NEXUS_NRT11_OUT") {
        let out = PathBuf::from(out);
        // SECURITY: never overwrite an existing file (CWE-73).
        assert!(!out.exists(), "NEXUS_NRT11_OUT already exists");
        std::fs::write(
            &out,
            serde_json::to_vec_pretty(&serde_json::json!({"nrt11_sizes": rows})).unwrap(),
        )
        .unwrap();
    }
}
