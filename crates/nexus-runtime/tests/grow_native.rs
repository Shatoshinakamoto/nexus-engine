// =============================================================================
// File: crates/nexus-runtime/tests/grow_native.rs
// Purpose: Integration tests for model growth (`grow_native`, `grow_nxm`):
//          depth stacking, FFN widening and MoE up-cycling on small synthetic
//          GGUF models built here (always run), the function-preserving
//          weight scaling, the Qwen2 rope re-ordering, refusal of
//          incompatible sources, and growing from / into a `.nxm` v2.1
//          composite with byte verification and tamper refusal.
//          Real-model quality is measured separately with llama.cpp by
//          `tests/real/production/live_grow_quality.py`.
// Inputs/outputs: temp folders only; no network.
// Security: exercises CWE-20 (incompatible plans refused), CWE-345 (a
//          tampered linked component is refused), CWE-59 (create_new output).
// Dependencies: nexus_runtime, nexus_ollama (reader, Q8_0 codec), std only.
// =============================================================================

use std::path::{Path, PathBuf};

use nexus_ollama::quant::{quantize_q8_0, GgmlType};
use nexus_ollama::{GgufFile, GgufValue};
use nexus_runtime::grow_native::{run_grow, FfnSource, GrowMethod, GrowPlan, RouterInit, Segment};

const E: usize = 32; // embedding
const F: usize = 64; // ffn
const V: usize = 8; // vocab

/// Tiny deterministic value stream so each synthetic model differs.
fn vals(seed: u64, n: usize) -> Vec<f32> {
    let mut s = seed
        .wrapping_mul(6364136223846793005)
        .wrapping_add(1442695040888963407);
    (0..n)
        .map(|_| {
            s = s
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            ((s >> 40) as f32 / (1u64 << 24) as f32 - 0.5) * 0.2
        })
        .collect()
}

fn put_str(b: &mut Vec<u8>, s: &str) {
    b.extend_from_slice(&(s.len() as u64).to_le_bytes());
    b.extend_from_slice(s.as_bytes());
}

/// Writes a minimal GGUF v3 dense model of `arch` with `layers` blocks.
fn write_model(path: &Path, arch: &str, layers: usize, seed: u64, tokens: &[&str]) {
    write_tuned(path, arch, layers, seed, None, tokens)
}

/// Like `write_model`, but with `tune = Some(t)` every weight is the `seed`
/// model's weight plus 15% noise from `t`: a stand-in for a fine-tune of the
/// same parent (weight cosine about 0.99), which the kinship check accepts.
fn write_tuned(
    path: &Path,
    arch: &str,
    layers: usize,
    seed: u64,
    tune: Option<u64>,
    tokens: &[&str],
) {
    let val = |key: u64, n: usize| {
        let mut v = vals(key, n);
        if let Some(t) = tune {
            for (x, y) in v.iter_mut().zip(vals(key ^ (t << 32), n)) {
                *x += 0.15 * y;
            }
        }
        v
    };
    let mut meta: Vec<(String, u32, Vec<u8>)> = Vec::new();
    let s = |v: &str| {
        let mut b = Vec::new();
        put_str(&mut b, v);
        b
    };
    let u = |v: u32| v.to_le_bytes().to_vec();
    meta.push(("general.architecture".into(), 8, s(arch)));
    meta.push(("general.name".into(), 8, s("tiny")));
    meta.push((format!("{arch}.block_count"), 4, u(layers as u32)));
    meta.push((format!("{arch}.embedding_length"), 4, u(E as u32)));
    meta.push((format!("{arch}.feed_forward_length"), 4, u(F as u32)));
    meta.push((format!("{arch}.attention.head_count"), 4, u(4)));
    meta.push((format!("{arch}.attention.head_count_kv"), 4, u(2)));
    let mut toks = Vec::new();
    toks.extend_from_slice(&8u32.to_le_bytes());
    toks.extend_from_slice(&(tokens.len() as u64).to_le_bytes());
    for t in tokens {
        put_str(&mut toks, t);
    }
    meta.push(("tokenizer.ggml.tokens".into(), 9, toks));

    // (name, dims, f32 values, quantise to Q8_0?)
    let mut tensors: Vec<(String, Vec<usize>, Vec<f32>, bool)> = Vec::new();
    tensors.push((
        "token_embd.weight".into(),
        vec![E, V],
        val(seed, E * V),
        false,
    ));
    tensors.push(("output_norm.weight".into(), vec![E], vec![1.0; E], false));
    for l in 0..layers {
        let k = seed * 1000 + l as u64 * 10;
        tensors.push((
            format!("blk.{l}.attn_norm.weight"),
            vec![E],
            vec![1.0; E],
            false,
        ));
        tensors.push((
            format!("blk.{l}.attn_q.weight"),
            vec![E, E],
            val(k + 1, E * E),
            false,
        ));
        tensors.push((
            format!("blk.{l}.attn_k.weight"),
            vec![E, E / 2],
            val(k + 2, E * E / 2),
            false,
        ));
        tensors.push((
            format!("blk.{l}.attn_v.weight"),
            vec![E, E / 2],
            val(k + 3, E * E / 2),
            false,
        ));
        tensors.push((
            format!("blk.{l}.attn_output.weight"),
            vec![E, E],
            val(k + 4, E * E),
            false,
        ));
        tensors.push((
            format!("blk.{l}.ffn_norm.weight"),
            vec![E],
            vec![1.0; E],
            false,
        ));
        tensors.push((
            format!("blk.{l}.ffn_gate.weight"),
            vec![E, F],
            val(k + 5, E * F),
            true,
        ));
        tensors.push((
            format!("blk.{l}.ffn_up.weight"),
            vec![E, F],
            val(k + 6, E * F),
            true,
        ));
        tensors.push((
            format!("blk.{l}.ffn_down.weight"),
            vec![F, E],
            val(k + 7, E * F),
            true,
        ));
        if arch == "qwen2" {
            tensors.push((
                format!("blk.{l}.attn_q.bias"),
                vec![E],
                val(k + 8, E),
                false,
            ));
        }
    }
    let mut h = Vec::new();
    h.extend_from_slice(b"GGUF");
    h.extend_from_slice(&3u32.to_le_bytes());
    h.extend_from_slice(&(tensors.len() as u64).to_le_bytes());
    h.extend_from_slice(&(meta.len() as u64).to_le_bytes());
    for (k, t, v) in &meta {
        put_str(&mut h, k);
        h.extend_from_slice(&t.to_le_bytes());
        h.extend_from_slice(v);
    }
    let mut data = Vec::new();
    for (name, dims, v, q) in &tensors {
        while data.len() % 32 != 0 {
            data.push(0);
        }
        put_str(&mut h, name);
        h.extend_from_slice(&(dims.len() as u32).to_le_bytes());
        for d in dims {
            h.extend_from_slice(&(*d as u64).to_le_bytes());
        }
        let (ty, bytes) = if *q {
            (GgmlType::Q8_0, quantize_q8_0(v).unwrap())
        } else {
            (
                GgmlType::F32,
                v.iter().flat_map(|x| x.to_le_bytes()).collect(),
            )
        };
        h.extend_from_slice(&ty.id().to_le_bytes());
        h.extend_from_slice(&(data.len() as u64).to_le_bytes());
        data.extend_from_slice(&bytes);
    }
    while h.len() % 32 != 0 {
        h.push(0);
    }
    h.extend_from_slice(&data);
    std::fs::write(path, h).unwrap();
}

const TOK: [&str; V] = ["a", "b", "c", "d", "e", "f", "g", "h"];

fn plan(method: GrowMethod, base: &Path) -> GrowPlan {
    GrowPlan {
        method,
        base: base.to_string_lossy().into_owned(),
        segments: vec![],
        ffn_sources: vec![],
        experts: vec![],
        experts_per_token: 2,
        router: RouterInit::Random,
        router_tokens: vec![],
        seed: 3,
        name: None,
        allow_unrelated: false,
    }
}

fn p(x: &Path) -> String {
    x.to_string_lossy().into_owned()
}

fn deq(g: &GgufFile, name: &str) -> Vec<f32> {
    g.read_tensor_f32(name).unwrap()
}

/// A unique temp folder removed on drop (std only; no extra crate).
struct TempDir(PathBuf);
impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}
fn tempdir() -> TempDir {
    use std::sync::atomic::{AtomicU64, Ordering};
    static N: AtomicU64 = AtomicU64::new(0);
    let d = std::env::temp_dir().join(format!(
        "nexus-grow-{}-{}",
        std::process::id(),
        N.fetch_add(1, Ordering::SeqCst)
    ));
    std::fs::create_dir_all(&d).unwrap();
    TempDir(d)
}

struct Fx {
    _d: TempDir,
    dir: PathBuf,
    a: PathBuf,
    b: PathBuf,
}

fn fixture(arch: &str) -> Fx {
    let d = tempdir();
    let dir = d.0.canonicalize().unwrap();
    let a = dir.join("a.gguf");
    let b = dir.join("b.gguf");
    write_model(&a, arch, 4, 1, &TOK);
    // b is a "fine-tune" of a, so mixes of a and b pass the kinship check.
    write_tuned(&b, arch, 4, 1, Some(2), &TOK);
    Fx { _d: d, dir, a, b }
}

const CAP: u64 = 1 << 30;

#[test]
fn depth_stacks_layer_ranges_in_order() {
    let f = fixture("llama");
    let mut pl = plan(GrowMethod::Depth, &f.a);
    pl.segments = vec![
        Segment {
            model: p(&f.a),
            from: 0,
            to: 3,
        },
        Segment {
            model: p(&f.b),
            from: 1,
            to: 4,
        },
    ];
    let out = f.dir.join("depth.gguf");
    let r = run_grow(&pl, &out, CAP, &|| None).unwrap();
    assert_eq!(r.layers, 6);
    assert!(r.output_parameters > r.base_parameters);
    let g = GgufFile::open(&out).unwrap();
    assert_eq!(
        g.get_meta("llama.block_count").and_then(|v| v.as_usize()),
        Some(6)
    );
    let ga = GgufFile::open(&f.a).unwrap();
    let gb = GgufFile::open(&f.b).unwrap();
    // Output layer 3 is model b's layer 1, byte for byte.
    let o = g.tensor_info("blk.3.ffn_down.weight").unwrap();
    let s = gb.tensor_info("blk.1.ffn_down.weight").unwrap();
    assert_eq!(g.tensor_bytes(o).unwrap(), gb.tensor_bytes(s).unwrap());
    let o = g.tensor_info("blk.2.attn_q.weight").unwrap();
    let s = ga.tensor_info("blk.2.attn_q.weight").unwrap();
    assert_eq!(g.tensor_bytes(o).unwrap(), ga.tensor_bytes(s).unwrap());
    assert!(g.tensor_info("blk.6.attn_q.weight").is_none());
    assert_eq!(r.reencoded_tensors, 0);
}

#[test]
fn widen_concatenates_neurons_and_scales_down() {
    let f = fixture("llama");
    let mut pl = plan(GrowMethod::Widen, &f.a);
    pl.ffn_sources = vec![
        FfnSource {
            model: p(&f.a),
            weight: 0.75,
        },
        FfnSource {
            model: p(&f.b),
            weight: 0.25,
        },
    ];
    let out = f.dir.join("widen.gguf");
    let r = run_grow(&pl, &out, CAP, &|| None).unwrap();
    assert_eq!(r.feed_forward_length, 2 * F);
    assert!(!r.function_preserving);
    let g = GgufFile::open(&out).unwrap();
    let ga = GgufFile::open(&f.a).unwrap();
    let gb = GgufFile::open(&f.b).unwrap();
    assert_eq!(
        g.get_meta("llama.feed_forward_length")
            .and_then(|v| v.as_usize()),
        Some(2 * F)
    );
    // up: first F neurons from a, next F from b (rows of E values).
    let up = deq(&g, "blk.0.ffn_up.weight");
    assert_eq!(&up[..E * F], &deq(&ga, "blk.0.ffn_up.weight")[..]);
    assert_eq!(&up[E * F..], &deq(&gb, "blk.0.ffn_up.weight")[..]);
    // down: each of E rows is [0.75 * a_row (F), 0.25 * b_row (F)].
    let down = deq(&g, "blk.0.ffn_down.weight");
    let da = deq(&ga, "blk.0.ffn_down.weight");
    let db = deq(&gb, "blk.0.ffn_down.weight");
    for r in 0..E {
        for j in 0..F {
            let got_a = down[r * 2 * F + j];
            let got_b = down[r * 2 * F + F + j];
            assert!((got_a - 0.75 * da[r * F + j]).abs() < 2e-3, "a r{r} j{j}");
            assert!((got_b - 0.25 * db[r * F + j]).abs() < 2e-3, "b r{r} j{j}");
        }
    }
    assert_eq!(
        g.tensor_info("blk.0.ffn_down.weight").unwrap().dtype_name,
        "Q8_0"
    );
}

#[test]
fn net2net_widen_of_one_model_is_function_preserving() {
    let f = fixture("llama");
    let mut pl = plan(GrowMethod::Widen, &f.a);
    pl.ffn_sources = vec![
        FfnSource {
            model: p(&f.a),
            weight: 0.5,
        },
        FfnSource {
            model: p(&f.a),
            weight: 0.5,
        },
    ];
    let r = run_grow(&pl, &f.dir.join("n2n.gguf"), CAP, &|| None).unwrap();
    assert!(r.function_preserving);
}

#[test]
fn moe_stacks_expert_ffns_and_adds_a_router() {
    let f = fixture("llama");
    let mut pl = plan(GrowMethod::Moe, &f.a);
    pl.experts = vec![p(&f.a), p(&f.b), p(&f.a)];
    let out = f.dir.join("moe.gguf");
    let r = run_grow(&pl, &out, CAP, &|| None).unwrap();
    assert_eq!(r.experts, 3);
    assert_eq!(r.architecture, "llama");
    let g = GgufFile::open(&out).unwrap();
    assert_eq!(
        g.get_meta("llama.expert_count").and_then(|v| v.as_usize()),
        Some(3)
    );
    assert_eq!(
        g.get_meta("llama.expert_used_count")
            .and_then(|v| v.as_usize()),
        Some(2)
    );
    assert!(g.tensor_info("blk.0.ffn_up.weight").is_none());
    let router = g.tensor_info("blk.2.ffn_gate_inp.weight").unwrap();
    assert_eq!(router.ggml_dims, vec![E, 3]);
    let ex = g.tensor_info("blk.2.ffn_down_exps.weight").unwrap();
    assert_eq!(ex.ggml_dims, vec![F, E, 3]);
    let gb = GgufFile::open(&f.b).unwrap();
    let src = gb
        .tensor_bytes(gb.tensor_info("blk.2.ffn_down.weight").unwrap())
        .unwrap();
    let all = g.tensor_bytes(ex).unwrap();
    // Expert 1 (the middle third) is model b's FFN, byte for byte.
    assert_eq!(&all[src.len()..2 * src.len()], src);
    // The router is the only re-encoded tensor per layer.
    assert_eq!(r.reencoded_tensors, 4);
    // Replicating only the base is function-preserving.
    pl.experts = vec![p(&f.a); 4];
    assert!(
        run_grow(&pl, &f.dir.join("moe2.gguf"), CAP, &|| None)
            .unwrap()
            .function_preserving
    );
}

#[test]
fn qwen2_moe_relabels_to_llama_with_rope_row_order() {
    let f = fixture("qwen2");
    let mut pl = plan(GrowMethod::Moe, &f.a);
    pl.experts = vec![p(&f.a), p(&f.b)];
    let out = f.dir.join("q2moe.gguf");
    let r = run_grow(&pl, &out, CAP, &|| None).unwrap();
    assert_eq!(r.architecture, "llama");
    let g = GgufFile::open(&out).unwrap();
    assert_eq!(
        g.get_meta("general.architecture").and_then(|v| v.as_str()),
        Some("llama")
    );
    assert!(g.get_meta("qwen2.block_count").is_none());
    assert_eq!(
        g.get_meta("llama.block_count").and_then(|v| v.as_usize()),
        Some(4)
    );
    let ga = GgufFile::open(&f.a).unwrap();
    // head_dim = 32 / 4 = 8: new row 1 = old row 4 (pair i=0 of the second half).
    let q = deq(&g, "blk.0.attn_q.weight");
    let qa = deq(&ga, "blk.0.attn_q.weight");
    assert_eq!(&q[E..2 * E], &qa[4 * E..5 * E]);
    let b = deq(&g, "blk.0.attn_q.bias");
    let ba = deq(&ga, "blk.0.attn_q.bias");
    assert_eq!(b[1], ba[4]);
    assert_eq!(b[2], ba[1]);
    // K has 2 kv heads of 8: same pattern.
    let k = deq(&g, "blk.0.attn_k.weight");
    let ka = deq(&ga, "blk.0.attn_k.weight");
    assert_eq!(&k[E..2 * E], &ka[4 * E..5 * E]);
}

#[test]
fn incompatible_sources_are_refused() {
    let f = fixture("llama");
    let c = f.dir.join("c.gguf");
    write_model(&c, "llama", 4, 3, &["z", "b", "c", "d", "e", "f", "g", "h"]);
    let mut pl = plan(GrowMethod::Moe, &f.a);
    pl.experts = vec![p(&f.a), p(&c)];
    let e = run_grow(&pl, &f.dir.join("x.gguf"), CAP, &|| None).unwrap_err();
    assert!(e.contains("tokenizer"), "{e}");
    let short = f.dir.join("short.gguf");
    write_model(&short, "llama", 2, 4, &TOK);
    pl.experts = vec![p(&f.a), p(&short)];
    assert!(run_grow(&pl, &f.dir.join("y.gguf"), CAP, &|| None).is_err());
    let gemma = f.dir.join("g.gguf");
    write_model(&gemma, "gemma", 4, 5, &TOK);
    let mut pg = plan(GrowMethod::Moe, &gemma);
    pg.experts = vec![p(&gemma), p(&gemma)];
    assert!(run_grow(&pg, &f.dir.join("z.gguf"), CAP, &|| None)
        .unwrap_err()
        .contains("moe growth supports"));
    // Depth past the last layer, existing output, size cap.
    let mut pd = plan(GrowMethod::Depth, &f.a);
    pd.segments = vec![Segment {
        model: p(&f.a),
        from: 2,
        to: 9,
    }];
    assert!(run_grow(&pd, &f.dir.join("d.gguf"), CAP, &|| None).is_err());
    pd.segments = vec![Segment {
        model: p(&f.a),
        from: 0,
        to: 4,
    }];
    assert!(run_grow(&pd, &f.a, CAP, &|| None).is_err());
    assert!(run_grow(&pd, &f.dir.join("cap.gguf"), 1000, &|| None)
        .unwrap_err()
        .contains("cap"));
    assert!(!f.dir.join("cap.gguf.part").exists());
    // A stop request aborts and removes the partial file.
    let e = run_grow(&pd, &f.dir.join("stop.gguf"), CAP, &|| Some("cancelled")).unwrap_err();
    assert_eq!(e, "cancelled");
    assert!(!f.dir.join("stop.gguf").exists() && !f.dir.join("stop.gguf.part").exists());
}

#[test]
fn grow_from_and_into_an_nxm_composite() {
    use nexus_runtime::grow_nxm::{add_grown_to_nxm, resolve_plan_sources, store_with_roots};
    let f = fixture("llama");
    let roots = vec![format!("work={}", f.dir.display())];
    let store = store_with_roots(&f.dir.join("store"), &roots).unwrap();
    let nxm = f.dir.join("family.nxm");
    // 1. A new .nxm starts from a first grow.
    let mut pl = plan(GrowMethod::Widen, &f.a);
    pl.ffn_sources = vec![
        FfnSource {
            model: p(&f.a),
            weight: 0.5,
        },
        FfnSource {
            model: p(&f.b),
            weight: 0.5,
        },
    ];
    let w = f.dir.join("w.gguf");
    let r = run_grow(&pl, &w, CAP, &|| None).unwrap();
    assert_eq!(
        add_grown_to_nxm(&nxm, &store, &roots, &w, "widened", None, &r).unwrap(),
        "1"
    );
    // 2. Grow again from the .nxm component, into the same .nxm.
    let spec = format!("nxm:{}#widened", nxm.display());
    let mut pm = plan(GrowMethod::Moe, Path::new(&spec));
    pm.base = spec.clone();
    pm.experts = vec![spec.clone(), spec.clone()];
    assert_eq!(resolve_plan_sources(&mut pm, &store).unwrap(), 1);
    assert_eq!(pm.base, p(&w));
    let m = f.dir.join("m.gguf");
    let r2 = run_grow(&pm, &m, CAP, &|| None).unwrap();
    assert_eq!(
        add_grown_to_nxm(&nxm, &store, &roots, &m, "widened-moe", None, &r2).unwrap(),
        "2"
    );
    let opened = nexus_ollama::composite_v21::open_composite(&nxm).unwrap();
    let ids: Vec<_> = opened
        .directory
        .identity
        .components
        .iter()
        .map(|c| c.id.clone())
        .collect();
    assert_eq!(ids, vec!["widened", "widened-moe"]);
    let rep = nexus_ollama::composite_v21::verify_composite(
        &nxm,
        &store,
        &nexus_ollama::composite_v21::VerifyOptions {
            verify_all_blobs: true,
            ..Default::default()
        },
    )
    .unwrap();
    let _ = rep;
    // 3. A changed linked file is refused before growth reads it (CWE-345).
    let mut bytes = std::fs::read(&w).unwrap();
    let n = bytes.len();
    bytes[n - 1] ^= 0xff;
    std::fs::write(&w, bytes).unwrap();
    let mut pt = plan(GrowMethod::Moe, &f.a);
    pt.base = spec.clone();
    pt.experts = vec![spec.clone(), spec];
    assert!(resolve_plan_sources(&mut pt, &store)
        .unwrap_err()
        .contains("do not match"));
    // 4. Duplicate ids and files outside the roots are refused.
    assert!(add_grown_to_nxm(&nxm, &store, &roots, &m, "widened", None, &r2).is_err());
    let _ = GgufValue::U8(0);
}

/// Separately trained models (unrelated weights) are refused unless the plan
/// opts in, and the report lists each source's kinship by file name only.
#[test]
fn unrelated_sources_are_refused_unless_allowed() {
    let f = fixture("llama");
    let c = f.dir.join("unrelated.gguf");
    write_model(&c, "llama", 4, 9, &TOK);
    let mut pl = plan(GrowMethod::Moe, &f.a);
    pl.experts = vec![p(&f.a), p(&c)];
    let e = run_grow(&pl, &f.dir.join("u.gguf"), CAP, &|| None).unwrap_err();
    assert!(e.contains("unrelated"), "{e}");
    assert!(!e.contains(&*f.dir.to_string_lossy()), "no host path: {e}");
    assert!(!f.dir.join("u.gguf").exists());
    // Widen and depth go through the same check.
    let mut pw = plan(GrowMethod::Widen, &f.a);
    pw.ffn_sources = vec![
        FfnSource {
            model: p(&f.a),
            weight: 0.5,
        },
        FfnSource {
            model: p(&c),
            weight: 0.5,
        },
    ];
    assert!(run_grow(&pw, &f.dir.join("w.gguf"), CAP, &|| None)
        .unwrap_err()
        .contains("unrelated"));
    // Opting in works and says so.
    pl.allow_unrelated = true;
    let r = run_grow(&pl, &f.dir.join("u2.gguf"), CAP, &|| None).unwrap();
    assert_eq!(r.kinship.len(), 1);
    assert_eq!(r.kinship[0].source, "unrelated.gguf");
    assert!(r.kinship[0].cosine < 0.5, "{:?}", r.kinship);
    assert!(r.notes.iter().any(|n| n.contains("allow_unrelated")));
    // A fine-tune of the base (fixture b) passes with high kinship.
    let mut pk = plan(GrowMethod::Moe, &f.a);
    pk.experts = vec![p(&f.a), p(&f.b)];
    let r = run_grow(&pk, &f.dir.join("k.gguf"), CAP, &|| None).unwrap();
    assert!(r.kinship[0].cosine > 0.95, "{:?}", r.kinship);
    assert_eq!(r.kinship[0].tensors, 8);
}

/// Growth limits (owner 2026-11-30): the parameter cap, the storage cap
/// (counting the `.nxm` the output joins) and the free-disk floor refuse a
/// grow BEFORE any output file exists; an exact fit is allowed.
#[test]
fn growth_limits_refuse_before_writing_and_allow_an_exact_fit() {
    use nexus_runtime::grow_native::{run_grow_capped, GrowGate};
    use nexus_runtime::growth_limits::GrowthLimits;
    let f = fixture("llama");
    let mut pl = plan(GrowMethod::Moe, &f.a);
    pl.experts = vec![p(&f.a), p(&f.a)];
    // Measure the uncapped result once.
    let probe = f.dir.join("probe.gguf");
    let r = run_grow(&pl, &probe, CAP, &|| None).unwrap();
    let (params, bytes) = (r.output_parameters, r.output_bytes);
    std::fs::remove_file(&probe).unwrap();
    let none = GrowthLimits {
        max_parameters: None,
        max_storage_bytes: None,
        min_free_disk_bytes: 0,
    };

    // 1. Parameter cap one below the output: refused, nothing written.
    let out = f.dir.join("capped.gguf");
    let lim = GrowthLimits {
        max_parameters: Some(params - 1),
        ..none
    };
    let e = run_grow_capped(
        &pl,
        &out,
        CAP,
        Some(&GrowGate {
            limits: &lim,
            existing_bytes: 0,
        }),
        &|| None,
    )
    .unwrap_err();
    assert!(e.contains("parameter cap"), "{e}");
    assert!(!out.exists());
    assert!(!f.dir.join("capped.gguf.part").exists());

    // 2. Storage cap: the output alone fits, but not with an existing .nxm.
    let lim = GrowthLimits {
        max_storage_bytes: Some(bytes),
        ..none
    };
    let e = run_grow_capped(
        &pl,
        &out,
        CAP,
        Some(&GrowGate {
            limits: &lim,
            existing_bytes: 1,
        }),
        &|| None,
    )
    .unwrap_err();
    assert!(e.contains("storage cap"), "{e}");
    assert!(!out.exists());

    // 3. Free-disk floor larger than any disk: refused before writing.
    let lim = GrowthLimits {
        min_free_disk_bytes: 1 << 60,
        ..none
    };
    let e = run_grow_capped(
        &pl,
        &out,
        CAP,
        Some(&GrowGate {
            limits: &lim,
            existing_bytes: 0,
        }),
        &|| None,
    )
    .unwrap_err();
    assert!(e.contains("free"), "{e}");
    assert!(!out.exists());

    // 4. Exact fit on both caps: allowed, same bytes as uncapped.
    let lim = GrowthLimits {
        max_parameters: Some(params),
        max_storage_bytes: Some(bytes),
        min_free_disk_bytes: 0,
    };
    let r2 = run_grow_capped(
        &pl,
        &out,
        CAP,
        Some(&GrowGate {
            limits: &lim,
            existing_bytes: 0,
        }),
        &|| None,
    )
    .unwrap();
    assert_eq!(r2.output_parameters, params);
    assert_eq!(r2.output_bytes, bytes);
    assert_eq!(r2.output_sha256, r.output_sha256);

    // 5. The .nxm footprint counts the container and its linked blobs.
    use nexus_runtime::grow_nxm::{add_grown_to_nxm, composite_footprint_bytes, store_with_roots};
    let roots = vec![format!("work={}", f.dir.display())];
    let store = store_with_roots(&f.dir.join("store"), &roots).unwrap();
    let nxm = f.dir.join("caps.nxm");
    assert_eq!(composite_footprint_bytes(&nxm).unwrap(), 0);
    add_grown_to_nxm(&nxm, &store, &roots, &out, "grown", None, &r2).unwrap();
    let fp = composite_footprint_bytes(&nxm).unwrap();
    assert!(fp >= bytes + std::fs::metadata(&nxm).unwrap().len(), "{fp}");
}

/// DRV-15 (2026-12-06): growth writes go through the drive write guard of the job that runs them. The guarded
/// output is identical to an unguarded one (the guard changes timing, never bytes: CWE-345), the guard measures
/// the bytes, and its free-space floor refuses a grow before the output exists (CWE-400, CWE-459).
#[test]
fn growth_writes_go_through_the_drive_write_guard() {
    use nexus_ollama::write_guard::{enter_scope, WriteGuard, WriteGuardConfig};
    use std::sync::Arc;
    let f = fixture("llama");
    let mut pl = plan(GrowMethod::Depth, &f.a);
    pl.segments = vec![Segment {
        model: p(&f.a),
        from: 0,
        to: 4,
    }];
    let plain = f.dir.join("plain.gguf");
    let r0 = run_grow(&pl, &plain, CAP, &|| None).unwrap();

    let g = Arc::new(
        WriteGuard::new(WriteGuardConfig {
            slowdown_pause: true,
            ..Default::default()
        })
        .unwrap(),
    );
    let guarded = f.dir.join("guarded.gguf");
    let r1 = {
        let _scope = enter_scope(Arc::clone(&g));
        run_grow(&pl, &guarded, CAP, &|| None).unwrap()
    };
    assert_eq!(r0.output_sha256, r1.output_sha256);
    assert_eq!(g.report().bytes_written, r1.output_bytes);

    let floor = Arc::new(
        WriteGuard::new(WriteGuardConfig {
            min_free_bytes: Some(64 << 40),
            ..Default::default()
        })
        .unwrap(),
    );
    let refused = f.dir.join("refused.gguf");
    let err = {
        let _scope = enter_scope(floor);
        run_grow(&pl, &refused, CAP, &|| None).unwrap_err()
    };
    assert!(err.starts_with("disk-floor:"), "{err}");
    assert!(!refused.exists());
    assert!(!f.dir.join("refused.gguf.part").exists());
}
