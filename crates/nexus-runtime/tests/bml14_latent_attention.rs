// =============================================================================
// File: crates/nexus-runtime/tests/bml14_latent_attention.rs
// Purpose: BML-14 with whole models. The attention step for DeepSeek-type models (`latent_attention.rs`) may only
//          change speed and memory, so on small random models:
//          1. Every logit has the bits of the earlier code path (`NEXUS_MLA_BLOCK=0`, run in a second process because
//             the switch is read once), for each cache format, for plain and for packed weights.
//          2. A prompt gives the same bits token by token, in blocks of any size and beside another sequence.
//          3. Packed weights are read from the file, without a decoded copy; the earlier path makes that copy.
//          The step itself is compared with the one-head function in the unit tests of `latent_attention.rs`.
// Inputs/Outputs: small DeepSeek-V2 and V3 shaped GGUF files with random weights and one file of logits, all in the
//          build's own temp folder and removed afterwards. No network.
// Trust boundaries: the models go through the same loader and size checks as downloaded ones.
// Security controls exercised: equal bits beside another sequence mean that an answer does not depend on the other
//          requests in a batch (NIST SC-4, information in shared resources).
// Dependencies: `nexus_ollama` (file builder, loader), `nexus_runtime`, `nexus_ternary_kernels` (processor features).
// =============================================================================

use nexus_ollama::{
    build_synthetic_deepseek2_gguf, build_synthetic_deepseek2_packed_gguf, open_gguf_direct,
    DirectLoadOptions, GgmlType,
};
use nexus_runtime::kv_store::KvStore;
use nexus_runtime::{BatchToken, NexusEngine};
use std::path::PathBuf;

/// Where the second process writes its logits. Only set by the test that starts it.
const OUT: &str = "NEXUS_TEST_BML14_OUT";

/// A path of this process in the build's temp folder.
fn temp(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("bml14_{name}_{}", std::process::id()))
}

/// The model `v3` (DeepSeek-V3 shaped, else V2) with key and value weights in blocks of `packed`, else as `f32`.
fn model(v3: bool, packed: Option<GgmlType>) -> NexusEngine {
    let kind = packed.map_or("f32", |ty| ty.name());
    let path = temp(&format!("{}_{kind}_{:?}", v3, std::thread::current().id()));
    match packed {
        Some(ty) => build_synthetic_deepseek2_packed_gguf(&path, v3, ty).unwrap(),
        None => build_synthetic_deepseek2_gguf(&path, v3).unwrap(),
    };
    let file = open_gguf_direct(&path, None, &DirectLoadOptions::default()).unwrap();
    // The mapping keeps the data on Unix; elsewhere the file may still be in use and stays in the build's temp folder.
    let _ = std::fs::remove_file(&path);
    NexusEngine::from_direct_file(file, None).unwrap()
}

/// The models of these tests.
fn models() -> [(bool, Option<GgmlType>); 4] {
    [
        (false, None),
        (true, None),
        (false, Some(GgmlType::Q4_K)),
        (true, Some(GgmlType::Q6_K)),
    ]
}

/// `n` token ids inside the vocabulary of the models.
fn prompt(n: usize, seed: u32) -> Vec<u32> {
    (0..n as u32).map(|i| 1 + (i * 37 + seed) % 120).collect()
}

fn bits(logits: &[f32]) -> Vec<u32> {
    logits.iter().map(|x| x.to_bits()).collect()
}

/// The logits after every token of `ids`, read one at a time.
fn one_by_one(engine: &NexusEngine, ids: &[u32]) -> Vec<Vec<u32>> {
    let mut state = engine.new_state().unwrap();
    ids.iter()
        .enumerate()
        .map(|(pos, &t)| bits(&engine.forward_token(t, pos, &mut state).unwrap()))
        .collect()
}

/// Bytes of decoded key and value weights of a model with two layers, 4 heads of 8 + 8 rows and a latent of 256.
const COPY: usize = 2 * 4 * 16 * 256 * 4;

/// All logits of all models and cache formats, and the bytes of decoded weights that each model kept.
fn answers() -> (Vec<u32>, Vec<usize>) {
    let (mut logits, mut copies) = (Vec::new(), Vec::new());
    for (v3, packed) in models() {
        let engine = model(v3, packed);
        for store in [KvStore::F32, KvStore::F16, KvStore::Int8Centered] {
            engine.set_kv_store(store);
            logits.extend(one_by_one(&engine, &prompt(40, 0)).concat());
        }
        copies.push(engine.latent_weight_copy_bytes());
    }
    (logits, copies)
}

/// Not a check of its own: the second process of the test below. It writes what the earlier path answers.
#[test]
fn earlier_path_in_a_second_process() {
    let Some(out) = std::env::var_os(OUT) else {
        return;
    };
    let (logits, copies) = answers();
    assert_eq!(copies[2..], [COPY; 2], "the earlier path decodes a copy");
    let bytes: Vec<u8> = logits.iter().flat_map(|b| b.to_le_bytes()).collect();
    std::fs::write(out, bytes).unwrap();
}

#[test]
fn logits_have_the_bits_of_the_earlier_path() {
    if std::env::var_os(OUT).is_some() {
        return; // this is the second process
    }
    let out = temp("logits");
    let run = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "earlier_path_in_a_second_process"])
        .env(OUT, &out)
        .env("NEXUS_MLA_BLOCK", "0")
        .output()
        .unwrap();
    assert!(
        run.status.success(),
        "{}",
        String::from_utf8_lossy(&run.stdout)
    );
    let bytes = std::fs::read(&out).unwrap();
    std::fs::remove_file(&out).unwrap();
    let earlier: Vec<u32> = bytes
        .as_chunks::<4>()
        .0
        .iter()
        .map(|b| u32::from_le_bytes(*b))
        .collect();
    let (now, copies) = answers();
    // 4 models, 3 formats, 40 tokens, 128 logits each.
    assert_eq!(now.len(), 4 * 3 * 40 * 128);
    assert!(earlier == now, "the two paths differ");
    if nexus_ternary_kernels::fast_kernels::features_ok() {
        assert_eq!(copies[2..], [0; 2], "packed weights were decoded to a copy");
    }
}

#[test]
fn a_prompt_gives_the_same_bits_in_blocks_and_beside_another() {
    for (v3, packed) in models() {
        let engine = model(v3, packed);
        for store in [KvStore::F32, KvStore::Int8Centered] {
            engine.set_kv_store(store);
            let (a, b) = (prompt(70, 0), prompt(45, 11));
            let (want_a, want_b) = (one_by_one(&engine, &a), one_by_one(&engine, &b));
            for size in [2, 5, 64] {
                let mut state = engine.new_state().unwrap();
                let mut got = Vec::new();
                for (k, part) in a.chunks(size).enumerate() {
                    got.extend(
                        engine
                            .forward_chain(part, k * size, &mut state, true)
                            .unwrap(),
                    );
                }
                let got: Vec<Vec<u32>> = got.iter().map(|l| bits(l)).collect();
                assert!(got == want_a, "blocks of {size}, {store:?}, v3 {v3}");
            }
            // Both sequences in one pass, their tokens taking turns.
            let mut items: Vec<BatchToken> = Vec::new();
            for (state, ids) in [&a, &b].into_iter().enumerate() {
                items.extend(ids.iter().enumerate().map(|(pos, &token)| BatchToken {
                    state,
                    token,
                    pos,
                    want_logits: true,
                }));
            }
            items.sort_by_key(|t| (t.pos, t.state));
            let mut states = [engine.new_state().unwrap(), engine.new_state().unwrap()];
            let [first, second] = &mut states;
            let got = engine.forward_batch(&mut [first, second], &items).unwrap();
            for (t, l) in items.iter().zip(got) {
                let want = [&want_a, &want_b][t.state];
                assert!(
                    bits(&l.unwrap()) == want[t.pos],
                    "token {} of sequence {}, {store:?}, v3 {v3}",
                    t.pos,
                    t.state
                );
            }
        }
    }
}
