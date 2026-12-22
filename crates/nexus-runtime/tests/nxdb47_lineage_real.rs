// =============================================================================
// File: crates/nexus-runtime/tests/nxdb47_lineage_real.rs
// Standards: NIST SI-7 / CWE-345 (partitions and lineage roots verified), CWE-532 (counts only); see Security below.
// Purpose: NXDB-47 on REAL models (nexus-database plan row NXDB-47, "a grown model (depth ...) and a merge
//          (linear ...) read from the store give the same logits"; PC checks PC-NXDB-47-1 and PC-NXDB-47-2).
//          The runtime loads the models the STORE built (`nexus_nxdb::lineage::grow_depth` / `merge_linear`, which
//          keep unchanged partitions by reference in the source folders) through the new
//          `direct_load::open_nxdb_composed`, and their logits are compared with an INDEPENDENT reference:
//            47-1 depth grow: the store's grow of Qwen2.5-0.5B-Instruct Q8_0 (layers [0,24) + [12,24) = 36 layers)
//                 against the engine's own depth grow (`grow_native::run_grow`, a separate implementation) of the
//                 same GGUF with the same segments. Logits at every position of 5 prompts must be bit-identical.
//            47-2 linear merge: SmolLM2-135M-Instruct F16 merged 0.6 / 0.4 with a "fine-tuned sibling" of itself
//                 (every F16 weight scaled by 1 +- 2 %, a seeded sign per element, written by this test: no public
//                 F16 sibling with identical metadata exists). The reference GGUF is blended by this test from the
//                 two GGUF files with the rule the plan documents (f64 accumulate, f32, round-to-nearest-even f16,
//                 bitwise-equal elements copied). Merged tensor bytes and logits must be identical, and the merge must
//                 differ from both sources (so the test cannot pass on an un-merged model).
// Inputs:  NEXUS_REAL_QWEN2_GGUF (qwen2.5-0.5b-instruct-q8_0.gguf), NEXUS_REAL_LLAMA_F16_GGUF
//          (SmolLM2-135M-Instruct-f16.gguf); both from scripts/real/fetch_models.py, Apache-2.0. Each part is skipped
//          when its variable is unset. Optional NEXUS_NXDB47_OUT (scratch folder; about 2.5 GB is written).
// Security: every partition read is SHA-256 verified and composed models are root-checked against their lineage
//          record (NIST SI-7, CWE-345); the GGUFs this test writes live only under the scratch folder, which is
//          removed at the end; no prompt or output text is printed, only counts (CWE-532). CPU only (no GPU work).
// Dependencies: workspace crates + `half` (already a nexus-runtime dependency) for the reference f16 rounding.
// =============================================================================

use nexus_nxdb::growth_caps::GrowthCaps;
use nexus_nxdb::lineage::{grow_depth, merge_linear, DepthSeg, Limits};
use nexus_ollama::gguf::GgufFile;
use nexus_ollama::DirectLoadOptions;
use nexus_runtime::direct_load::open_nxdb_composed;
use nexus_runtime::grow_native::{run_grow, GrowMethod, GrowPlan, RouterInit, Segment};
use nexus_runtime::NexusEngine;
use std::path::{Path, PathBuf};
use std::time::Instant;

/// The test set: short real prompts of different kinds.
const PROMPTS: [&str; 5] = [
    "The capital of France is",
    "def fibonacci(n):\n    \"\"\"Return the n-th Fibonacci number.\"\"\"\n",
    "Translate to German: The weather is nice today.",
    "Q: What is 12 times 7?\nA:",
    "List three primary colours:",
];

/// GGML type ids this test reads.
const T_F32: u32 = 0;
const T_F16: u32 = 1;

fn opts() -> DirectLoadOptions {
    DirectLoadOptions {
        verify_digest: true,
        ..DirectLoadOptions::default()
    }
}

/// Logits at every position of every prompt, and the greedy next token after each prompt.
fn answers(engine: &NexusEngine) -> (Vec<Vec<f32>>, Vec<u32>) {
    let mut all = Vec::new();
    let mut next = Vec::new();
    for p in PROMPTS {
        let ids = engine.tokenizer().encode(p, true);
        assert!(!ids.is_empty() && ids.len() < 128, "prompt tokens");
        let mut st = engine.new_state().unwrap();
        let mut last = Vec::new();
        for (pos, &t) in ids.iter().enumerate() {
            last = engine.forward_token(t, pos, &mut st).unwrap();
            all.push(last.clone());
        }
        let arg = last
            .iter()
            .enumerate()
            .max_by(|a, b| a.1.total_cmp(b.1))
            .map(|(i, _)| i as u32)
            .unwrap();
        next.push(arg);
    }
    (all, next)
}

/// Answers of a GGUF file loaded directly.
fn answers_gguf(path: &Path) -> (Vec<Vec<f32>>, Vec<u32>) {
    let f = nexus_ollama::open_gguf_direct(path, None, &opts()).unwrap();
    answers(&NexusEngine::from_direct_file(f, None).unwrap())
}

/// Answers of a model the store composed from `sources`.
fn answers_composed(dest: &Path, sources: &[&Path]) -> (Vec<Vec<f32>>, Vec<u32>) {
    let f = open_nxdb_composed(dest, sources, &opts()).expect("open_nxdb_composed");
    answers(&NexusEngine::from_direct_file(f, None).unwrap())
}

/// (positions, positions whose logits differ in any bit, largest absolute difference).
fn compare(a: &[Vec<f32>], b: &[Vec<f32>]) -> (usize, usize, f32) {
    assert_eq!(a.len(), b.len(), "same number of positions");
    let mut diff = 0;
    let mut max = 0f32;
    for (x, y) in a.iter().zip(b) {
        assert_eq!(x.len(), y.len(), "same vocabulary");
        if x.iter().zip(y).any(|(p, q)| p.to_bits() != q.to_bits()) {
            diff += 1;
        }
        for (p, q) in x.iter().zip(y) {
            max = max.max((p - q).abs());
        }
    }
    (a.len(), diff, max)
}

fn scratch(tag: &str) -> PathBuf {
    let root = std::env::var("NEXUS_NXDB47_OUT")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from(env!("CARGO_TARGET_TMPDIR")))
        .join(format!("nxdb47-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).unwrap();
    root
}

fn limits(caps: &GrowthCaps) -> Limits<'_> {
    Limits {
        caps,
        existing_bytes: 0,
        free_override: None,
    }
}

/// PC-NXDB-47-1: a depth grow built by the store answers like the engine's own depth grow of the same GGUF.
#[test]
fn depth_grow_from_store_matches_engine_grow() {
    let Ok(src) = std::env::var("NEXUS_REAL_QWEN2_GGUF") else {
        eprintln!("skipped: NEXUS_REAL_QWEN2_GGUF not set");
        return;
    };
    let src = std::fs::canonicalize(src).unwrap();
    let root = scratch("grow");
    let qwen = root.join("qwen");
    let t = Instant::now();
    nexus_nxdb::model::import_gguf(&src, &qwen).expect("import_gguf");
    eprintln!("imported in {:.1} s", t.elapsed().as_secs_f64());
    let layers = GgufFile::open(&src)
        .unwrap()
        .get_meta("qwen2.block_count")
        .and_then(|v| v.as_u64())
        .expect("block_count") as u32;
    let half = layers / 2;

    // The store's grow: layers [0, n) then [n/2, n) again; unchanged partitions stay in the source folder.
    let caps = GrowthCaps {
        min_free_disk_bytes: 1 << 30,
        ..GrowthCaps::default()
    };
    let grown = root.join("grown");
    let t = Instant::now();
    let rep = grow_depth(
        &[qwen.as_path()],
        &[
            DepthSeg {
                source: 0,
                from: 0,
                to: layers,
            },
            DepthSeg {
                source: 0,
                from: half,
                to: layers,
            },
        ],
        &grown,
        &limits(&caps),
    )
    .expect("grow_depth");
    eprintln!(
        "store grow: {} layers, wrote {} bytes ({} tensor bytes), shared {} bytes in {} parts, full copy {} bytes, {:.1} s",
        rep.layers,
        rep.bytes_written,
        rep.tensor_bytes_written,
        rep.bytes_shared,
        rep.shared_parts,
        rep.full_copy_bytes,
        t.elapsed().as_secs_f64()
    );
    assert_eq!(rep.layers, layers + (layers - half));
    assert_eq!(
        rep.tensor_bytes_written, 0,
        "a depth grow writes no tensor bytes"
    );

    // The engine's own depth grow of the same file (an independent implementation).
    let s = src.to_string_lossy().into_owned();
    let plan = GrowPlan {
        method: GrowMethod::Depth,
        base: s.clone(),
        segments: vec![
            Segment {
                model: s.clone(),
                from: 0,
                to: layers as usize,
            },
            Segment {
                model: s,
                from: half as usize,
                to: layers as usize,
            },
        ],
        ffn_sources: Vec::new(),
        experts: Vec::new(),
        experts_per_token: 2,
        router: RouterInit::Random,
        router_tokens: Vec::new(),
        seed: 7,
        name: None,
        allow_unrelated: false,
    };
    let engine_out = root.join("engine-grown.gguf");
    let t = Instant::now();
    let erep = run_grow(&plan, &engine_out, 8 << 30, &|| None).expect("run_grow");
    eprintln!(
        "engine grow: {} layers, {} bytes, function_preserving {}, {:.1} s",
        erep.layers,
        erep.output_bytes,
        erep.function_preserving,
        t.elapsed().as_secs_f64()
    );
    assert_eq!(erep.layers as u32, rep.layers);

    let t = Instant::now();
    let (a, na) = answers_composed(&grown, &[qwen.as_path()]);
    let ta = t.elapsed().as_secs_f64();
    let t = Instant::now();
    let (b, nb) = answers_gguf(&engine_out);
    let tb = t.elapsed().as_secs_f64();
    let (n, diff, max) = compare(&a, &b);
    let same_next = na.iter().zip(&nb).filter(|(x, y)| x == y).count();
    eprintln!(
        "47-1 depth: {n} positions, {diff} differ (max |d| {max:e}), next tokens {same_next}/{}, store {ta:.1} s, engine grow file {tb:.1} s",
        na.len()
    );
    // The grown model must not be the source model in disguise.
    let (c, _) = answers_gguf(&src);
    let (_, diff_src, _) = compare(&a, &c);
    eprintln!("47-1 control: grown vs source differ at {diff_src}/{n} positions");
    assert!(
        diff_src > 0,
        "the grown model answers exactly like its source: the grow did nothing"
    );
    assert_eq!(
        diff, 0,
        "store-grown logits must equal the engine-grown logits bit for bit"
    );
    assert_eq!(same_next, na.len());
    let _ = std::fs::remove_dir_all(&root);
}

/// Splits a 64-bit hash into a sign (+1 / -1) for element `j` of tensor `t` (SplitMix64; a fixed seed so the PC and
/// the cloud build the same sibling).
fn sign(t: usize, j: usize) -> f32 {
    let mut z = (t as u64)
        .wrapping_mul(0x9E37_79B9_7F4A_7C15)
        .wrapping_add(j as u64)
        .wrapping_add(0x47);
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^= z >> 31;
    if z & 1 == 0 {
        1.0
    } else {
        -1.0
    }
}

/// Writes `out` = `src` with each F16 tensor's payload replaced by `f(tensor index, tensor bytes)`.
fn rewrite_f16(src: &Path, out: &Path, f: &dyn Fn(usize, &GgufFile, usize) -> Option<Vec<u8>>) {
    let g = GgufFile::open(src).unwrap();
    let mut bytes = std::fs::read(src).unwrap();
    for (i, t) in g.tensors.iter().enumerate() {
        if let Some(new) = f(i, &g, i) {
            assert_eq!(new.len(), t.byte_len);
            let at = t.abs_offset as usize;
            bytes[at..at + t.byte_len].copy_from_slice(&new);
        }
    }
    std::fs::write(out, bytes).unwrap();
}

fn decode(ty: u32, b: &[u8]) -> f64 {
    match ty {
        T_F32 => f32::from_le_bytes([b[0], b[1], b[2], b[3]]) as f64,
        _ => half::f16::from_bits(u16::from_le_bytes([b[0], b[1]])).to_f32() as f64,
    }
}

/// PC-NXDB-47-2: a linear merge built by the store answers like a reference merge blended outside the store.
#[test]
fn linear_merge_from_store_matches_reference_blend() {
    let Ok(src) = std::env::var("NEXUS_REAL_LLAMA_F16_GGUF") else {
        eprintln!("skipped: NEXUS_REAL_LLAMA_F16_GGUF not set");
        return;
    };
    let src = std::fs::canonicalize(src).unwrap();
    let root = scratch("merge");

    // The sibling: every F16 weight scaled by 1 +- 2 % (seeded sign), F32 tensors (norms) unchanged.
    let sib = root.join("sibling-f16.gguf");
    rewrite_f16(&src, &sib, &|i, g, _| {
        let t = &g.tensors[i];
        if t.ggml_type_id != T_F16 {
            return None;
        }
        let b = g.tensor_bytes(t).unwrap();
        let mut out = Vec::with_capacity(b.len());
        for (j, c) in b.as_chunks::<2>().0.iter().enumerate() {
            let x = half::f16::from_bits(u16::from_le_bytes([c[0], c[1]])).to_f32();
            let y = half::f16::from_f32(x * (1.0 + 0.02 * sign(i, j)));
            out.extend_from_slice(&y.to_bits().to_le_bytes());
        }
        Some(out)
    });

    // Both into the store, then the store's merge.
    let a_dir = root.join("a");
    let b_dir = root.join("b");
    nexus_nxdb::model::import_gguf(&src, &a_dir).expect("import a");
    nexus_nxdb::model::import_gguf(&sib, &b_dir).expect("import b");
    let caps = GrowthCaps {
        min_free_disk_bytes: 1 << 30,
        ..GrowthCaps::default()
    };
    let merged = root.join("merged");
    let w = [0.6f64, 0.4];
    let t = Instant::now();
    let rep = merge_linear(
        &[a_dir.as_path(), b_dir.as_path()],
        &w,
        &merged,
        &limits(&caps),
    )
    .expect("merge_linear");
    eprintln!(
        "store merge: wrote {} tensor bytes of {}, shared {} parts, {:.1} s",
        rep.tensor_bytes_written,
        rep.tensor_bytes_total,
        rep.shared_parts,
        t.elapsed().as_secs_f64()
    );

    // The reference blend, from the two GGUF files, outside the store.
    let reference = root.join("reference-merge.gguf");
    let gb = GgufFile::open(&sib).unwrap();
    rewrite_f16(&src, &reference, &|i, ga, _| {
        let t = &ga.tensors[i];
        if t.ggml_type_id != T_F16 && t.ggml_type_id != T_F32 {
            return None;
        }
        let es = if t.ggml_type_id == T_F32 { 4 } else { 2 };
        let xa = ga.tensor_bytes(t).unwrap();
        let xb = gb.tensor_bytes(&gb.tensors[i]).unwrap();
        let mut out = Vec::with_capacity(xa.len());
        for (ca, cb) in xa.chunks_exact(es).zip(xb.chunks_exact(es)) {
            if ca == cb {
                out.extend_from_slice(ca);
                continue;
            }
            let mut acc = 0f64;
            acc += w[0] * decode(t.ggml_type_id, ca);
            acc += w[1] * decode(t.ggml_type_id, cb);
            let r = acc as f32;
            if es == 4 {
                out.extend_from_slice(&r.to_le_bytes());
            } else {
                out.extend_from_slice(&half::f16::from_f32(r).to_bits().to_le_bytes());
            }
        }
        Some(out)
    });

    // Byte-level check first: the store's merged model rebuilt to GGUF vs the reference, tensor by tensor.
    let (model, _) =
        nexus_nxdb::lineage::open_composed(&merged, &[a_dir.as_path(), b_dir.as_path()]).unwrap();
    let rebuilt = root.join("store-merge.gguf");
    model.export_gguf(&rebuilt).expect("export");
    let gs = GgufFile::open(&rebuilt).unwrap();
    let gr = GgufFile::open(&reference).unwrap();
    let mut tensors_differ = 0;
    for t in &gr.tensors {
        let s = gs.tensor_info(&t.name).expect("same tensor names");
        if gs.tensor_bytes(s).unwrap() != gr.tensor_bytes(t).unwrap() {
            tensors_differ += 1;
        }
    }
    eprintln!(
        "47-2 bytes: {tensors_differ}/{} tensors differ from the reference blend",
        gr.tensors.len()
    );
    drop((gs, gr, model));
    let _ = std::fs::remove_file(&rebuilt);

    let t = Instant::now();
    let (m, nm) = answers_composed(&merged, &[a_dir.as_path(), b_dir.as_path()]);
    let tm = t.elapsed().as_secs_f64();
    let (r, nr) = answers_gguf(&reference);
    let (n, diff, max) = compare(&m, &r);
    let same_next = nm.iter().zip(&nr).filter(|(x, y)| x == y).count();
    eprintln!(
        "47-2 merge: {n} positions, {diff} differ (max |d| {max:e}), next tokens {same_next}/{}, store {tm:.1} s",
        nm.len()
    );
    // Controls: the merge differs from both of its sources.
    let (a, _) = answers_gguf(&src);
    let (b, _) = answers_gguf(&sib);
    let (_, da, _) = compare(&m, &a);
    let (_, db, _) = compare(&m, &b);
    eprintln!("47-2 control: merge vs a differs at {da}/{n}, vs b at {db}/{n}");
    assert!(
        da > 0 && db > 0,
        "the merge answers exactly like one source: nothing was blended"
    );
    assert_eq!(
        tensors_differ, 0,
        "merged tensor bytes must equal the reference blend"
    );
    assert_eq!(
        diff, 0,
        "store-merged logits must equal the reference logits bit for bit"
    );
    assert_eq!(same_next, nm.len());
    let _ = std::fs::remove_dir_all(&root);
}
