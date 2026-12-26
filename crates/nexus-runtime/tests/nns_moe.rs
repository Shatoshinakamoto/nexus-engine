// =============================================================================
// @security NIST SP 800-53 SI-10 / SC-5, OWASP ASVS L2 V5.1, CWE-20, CWE-400.
// File: crates/nexus-runtime/tests/nns_moe.rs
// Scope: Neuro-Synaptic plan task NNS-2 (gate inside MoE experts, docs/roadmap/NEURO-SYNAPTIC-PLAN.md).
// Purpose: Checks on deterministic synthetic MoE models (always run) that the `sffn` / `sdown` gate now reaches the
//          routed experts:
//            - gate off: logits are bit-identical before and after a gated run (NNS-D3, nothing left behind);
//            - `sffn` and `sdown` change the logits of an MoE model by a bounded amount (the experts are gated);
//            - with separate expert tensors the gate builds input-major copies for the experts it ran;
//            - the copies stay under the engine-wide byte cap;
//            - NNS-3 expert mass: off by default, `mass=1` is bit-identical, lower mass runs fewer experts and out-of-range
//              values are refused.
//          With `NEXUS_NNS_MOE_MODEL` set to a real MoE `.nexus`, `real_moe_model_gate_table` prints perplexity and
//          milliseconds per token for off and several `sffn` / `sdown` levels and expert masses (`NNS_MOE` JSON line,
//          plan sections 7.8 and 7.9). `NEXUS_NNS_EVAL_FILE` / `NEXUS_NNS_EVAL_TOKENS` evaluate a longer text, and
//          `NEXUS_NNS_MOE_ROWS=mass` runs only the off and expert-mass rows.
// Trust boundaries: synthetic model files written to a per-test temporary folder; an optional local model file.
// Security controls exercised: NNS-SR-1 (off by default), CWE-400 (cap on the sparse weight copies).
// Dependencies: nexus_runtime, nexus_ollama (synthetic fixtures).
// =============================================================================

use std::path::PathBuf;
use std::time::Instant;

use nexus_ollama::{
    build_synthetic_moe_safetensors, build_synthetic_packed_moe_gguf, compile_gguf,
    compile_safetensors, CompileOptions, QuantPolicy,
};
use nexus_runtime::neuro_gate::{ActivationGate, GateMode, MAX_INPUT_MAJOR_CACHE_BYTES};
use nexus_runtime::{nxn, NexusEngine};

fn opts() -> CompileOptions {
    CompileOptions {
        policy: QuantPolicy::Q8_0,
        group_size: 32,
        verify_digest: false,
    }
}

fn tmp(label: &str) -> PathBuf {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("nns_moe_{label}_{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn run(engine: &NexusEngine, ids: &[u32]) -> Vec<Vec<f32>> {
    let mut st = engine.new_state().unwrap();
    ids.iter()
        .enumerate()
        .map(|(p, &t)| engine.forward_token(t, p, &mut st).unwrap())
        .collect()
}

/// Largest absolute difference between two runs, relative to the largest dense logit.
fn rel_diff(a: &[Vec<f32>], b: &[Vec<f32>]) -> f32 {
    let scale = a
        .iter()
        .flatten()
        .map(|v| v.abs())
        .fold(0.0f32, f32::max)
        .max(1e-6);
    a.iter()
        .zip(b)
        .flat_map(|(x, y)| x.iter().zip(y).map(|(p, q)| (p - q).abs()))
        .fold(0.0f32, f32::max)
        / scale
}

const IDS: [u32; 8] = [1, 17, 42, 5, 30, 3, 50, 8];

fn check(label: &str, engine: &NexusEngine, expect_copies: bool) {
    assert_eq!(
        engine.activation_gate(),
        ActivationGate::default(),
        "{label}: gate is off by default"
    );
    let dense = run(engine, &IDS);
    for mode in [GateMode::SparseFfn(0.5), GateMode::SparseDown(0.5)] {
        engine.set_activation_gate(ActivationGate {
            mode,
            profile: false,
        });
        let gated = run(engine, &IDS);
        let copies = engine.input_major_bytes();
        engine.set_activation_gate(ActivationGate::default());
        let d = rel_diff(&dense, &gated);
        eprintln!("{label} {mode:?}: rel diff {d:.4}, copies {copies} bytes");
        if expect_copies {
            assert!(copies > 0, "{label}: expert copies were built");
        }
        assert!(copies <= MAX_INPUT_MAJOR_CACHE_BYTES);
        assert_eq!(
            engine.input_major_bytes(),
            0,
            "{label}: the copies are given back when the gate is off"
        );
        assert!(
            gated.iter().flatten().all(|v| v.is_finite()),
            "{label}: finite logits"
        );
        assert!(
            d > 0.0,
            "{label} {mode:?}: the gate must reach the MoE experts"
        );
        assert!(
            d < 1.0,
            "{label} {mode:?}: gated output stays close to dense ({d})"
        );
        assert_eq!(
            run(engine, &IDS),
            dense,
            "{label}: off again is bit-identical"
        );
    }
}

#[test]
fn sffn_and_sdown_gate_moe_experts_with_separate_expert_tensors() {
    let dir = tmp("st");
    let (src, out) = (dir.join("src"), dir.join("m.nexus"));
    std::fs::create_dir_all(&src).unwrap();
    build_synthetic_moe_safetensors(&src).unwrap();
    compile_safetensors(&src, &out, &opts()).unwrap();
    let engine = NexusEngine::load(&out, Some(512)).unwrap();
    check("moe-safetensors", &engine, true);
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn sffn_and_sdown_gate_packed_moe_experts() {
    let dir = tmp("packed");
    let (src, out) = (dir.join("m.gguf"), dir.join("m.nexus"));
    build_synthetic_packed_moe_gguf(&src).unwrap();
    compile_gguf(&src, &out, &opts()).unwrap();
    let engine = NexusEngine::load(&out, Some(512)).unwrap();
    // Packed experts may run the dense kernel on the sparsified input (no copy); the output must still change.
    check("packed-moe", &engine, false);
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn expert_mass_runs_fewer_experts_and_full_mass_changes_nothing() {
    let dir = tmp("mass");
    let (src, out) = (dir.join("src"), dir.join("m.nexus"));
    std::fs::create_dir_all(&src).unwrap();
    build_synthetic_moe_safetensors(&src).unwrap();
    compile_safetensors(&src, &out, &opts()).unwrap();
    let engine = NexusEngine::load(&out, Some(512)).unwrap();
    assert_eq!(engine.expert_mass(), None, "off by default");
    let count = |engine: &NexusEngine| {
        let mut st = engine.new_state().unwrap();
        let l: Vec<Vec<f32>> = IDS
            .iter()
            .enumerate()
            .map(|(p, &t)| engine.forward_token(t, p, &mut st).unwrap())
            .collect();
        (l, st.experts_evaluated)
    };
    let (dense, n_all) = count(&engine);
    engine.set_expert_mass(Some(1.0)).unwrap();
    assert_eq!(
        count(&engine),
        (dense.clone(), n_all),
        "mass=1 is bit-identical"
    );
    engine.set_expert_mass(Some(0.5)).unwrap();
    let (fewer, n_few) = count(&engine);
    eprintln!(
        "experts evaluated: all {n_all}, mass 0.5 {n_few}; rel diff {:.4}",
        rel_diff(&dense, &fewer)
    );
    assert!(n_few < n_all, "lower mass skips experts");
    assert!(fewer.iter().flatten().all(|v| v.is_finite()));
    // SECURITY: out-of-range values are refused and leave the setting unchanged (NNS-SR-2).
    for bad in [0.4f32, 1.5, f32::NAN] {
        assert!(engine.set_expert_mass(Some(bad)).is_err());
    }
    assert_eq!(engine.expert_mass(), Some(0.5));
    engine.set_expert_mass(None).unwrap();
    assert_eq!(
        count(&engine),
        (dense, n_all),
        "off again restores the full output"
    );
    let _ = std::fs::remove_dir_all(dir);
}

/// Held-out English passage for the real-model table (same text as `tests/nns_recover.rs`, first passage).
const PASSAGE: &str = "The library opened at nine every morning, and the first visitors were usually students who \
needed a quiet place to work before their classes began. On the ground floor there were long wooden tables, a row \
of computers, and shelves of newspapers from the last two weeks. The second floor held the history and science \
collections, while the third floor was reserved for maps, old photographs and letters donated by families in the \
town. Most people did not know that the building had once been a railway office. When the railway closed, the town \
bought the building, repaired the roof, and asked volunteers to carry thousands of books up the narrow stairs. \
Today the library lends more than forty thousand books a year. It also runs reading groups for children, evening \
classes in languages and computing, and a small exhibition that changes every season. The head librarian says that \
the most popular service is still the simplest one: a warm room, good light, and a place where anyone can sit and \
read without being asked to buy anything.";

/// Largest evaluation text file read (CWE-400).
const MAX_EVAL_BYTES: u64 = 1 << 20;

/// Evaluation tokens: the built-in passage, or the first `NEXUS_NNS_EVAL_TOKENS` (default 1024, at most 8192) tokens
/// of the plain-text file `NEXUS_NNS_EVAL_FILE` (one paragraph per line, e.g. from `scripts/real/fetch_wikitext_eval.py`).
fn eval_ids(engine: &NexusEngine) -> Vec<u32> {
    let Ok(file) = std::env::var("NEXUS_NNS_EVAL_FILE") else {
        return engine.prompt_token_ids(PASSAGE).unwrap();
    };
    let want: usize = std::env::var("NEXUS_NNS_EVAL_TOKENS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(1024);
    assert!(
        (2..=8192).contains(&want),
        "NEXUS_NNS_EVAL_TOKENS must be 2..=8192"
    );
    // SECURITY: size cap before reading the local text file (CWE-400).
    assert!(
        std::fs::metadata(&file).unwrap().len() <= MAX_EVAL_BYTES,
        "evaluation file larger than 1 MiB"
    );
    let text = std::fs::read_to_string(&file).unwrap();
    let mut ids = Vec::new();
    for para in text.lines().filter(|l| !l.trim().is_empty()) {
        ids.extend(engine.prompt_token_ids(para).unwrap());
        if ids.len() >= want {
            break;
        }
    }
    ids.truncate(want);
    assert!(ids.len() >= 2, "evaluation file gave too few tokens");
    ids
}

/// Real MoE model: perplexity and speed for off and several gate levels. Each gated setting runs once untimed first
/// so the input-major copies of the experts this text routes to are built outside the timing.
#[test]
fn real_moe_model_gate_table() {
    let Ok(path) = std::env::var("NEXUS_NNS_MOE_MODEL") else {
        eprintln!("SKIPPED: NEXUS_NNS_MOE_MODEL is not set");
        return;
    };
    let engine = NexusEngine::load(&path, None).unwrap();
    let ids = eval_ids(&engine);
    // `NEXUS_NNS_MOE_ROWS=mass` runs only the off row and the expert-mass rows (long texts on slow models).
    let mass_only = std::env::var("NEXUS_NNS_MOE_ROWS").is_ok_and(|v| v.trim() == "mass");
    let mut rows = Vec::new();
    let modes = [
        ("off", None),
        ("sffn=0.75", Some(GateMode::SparseFfn(0.75))),
        ("sffn=0.6", Some(GateMode::SparseFfn(0.6))),
        ("sffn=0.5", Some(GateMode::SparseFfn(0.5))),
        ("sdown=0.5", Some(GateMode::SparseDown(0.5))),
    ];
    for (label, mode) in modes {
        if mass_only && mode.is_some() {
            continue;
        }
        let gate = mode
            .map(|m| ActivationGate {
                mode: m,
                profile: false,
            })
            .unwrap_or_default();
        engine.set_activation_gate(gate);
        if mode.is_some() {
            let _ = nxn::perplexity(&engine, &ids).unwrap();
        }
        let t = Instant::now();
        let p = nxn::perplexity(&engine, &ids).unwrap();
        let ms = t.elapsed().as_secs_f64() * 1000.0 / ids.len() as f64;
        eprintln!(
            "{label:>10}: ppl {p:.3}  {ms:.1} ms/token  copies {} MiB",
            engine.input_major_bytes() >> 20
        );
        rows.push(
            serde_json::json!({"setting": label, "ppl": p, "ms_per_token": ms,
            "copies_mib": engine.input_major_bytes() >> 20}),
        );
    }
    engine.set_activation_gate(ActivationGate::default());
    // NNS-3: expert mass levels with the gate off; experts per token from the state counters.
    for mass in [0.95f32, 0.9, 0.8, 0.7] {
        engine.set_expert_mass(Some(mass)).unwrap();
        let mut st = engine.new_state().unwrap();
        let t = Instant::now();
        let mut nll = 0.0f64;
        for (p, &tok) in ids.iter().enumerate() {
            let l = engine.forward_token(tok, p, &mut st).unwrap();
            if let Some(&next) = ids.get(p + 1) {
                let m = l.iter().cloned().fold(f32::NEG_INFINITY, f32::max);
                let lse = m as f64 + l.iter().map(|v| ((v - m) as f64).exp()).sum::<f64>().ln();
                nll += lse - l[next as usize] as f64;
            }
        }
        let ms = t.elapsed().as_secs_f64() * 1000.0 / ids.len() as f64;
        let p = (nll / (ids.len() - 1) as f64).exp();
        let share =
            st.experts_evaluated as f64 / (st.experts_evaluated + st.experts_skipped).max(1) as f64;
        let label = format!("mass={mass}");
        eprintln!(
            "{label:>10}: ppl {p:.3}  {ms:.1} ms/token  experts run {:.1} %",
            100.0 * share
        );
        rows.push(serde_json::json!({"setting": label, "ppl": p, "ms_per_token": ms, "experts_evaluated": st.experts_evaluated,
            "experts_skipped": st.experts_skipped}));
    }
    engine.set_expert_mass(None).unwrap();
    println!(
        "NNS_MOE {}",
        serde_json::json!({"tokens": ids.len(), "rows": rows})
    );
}

/// NNS-9 elastic precision: off by default and bit-identical when off; a budget too small for every expert runs the
/// cold ones from 4-bit copies (bounded change); bad budgets are refused; off again restores the exact output.
#[test]
fn elastic_precision_runs_cold_experts_from_4bit_copies() {
    let dir = tmp("elastic");
    let (src, out) = (dir.join("src"), dir.join("m.nexus"));
    std::fs::create_dir_all(&src).unwrap();
    build_synthetic_moe_safetensors(&src).unwrap();
    compile_safetensors(&src, &out, &opts()).unwrap();
    let engine = NexusEngine::load(&out, Some(512)).unwrap();
    assert!(engine.elastic_stats().is_none(), "off by default");
    let dense = run(&engine, &IDS);
    // A huge budget: every expert stays hot, so the output is bit-identical.
    engine.set_elastic_budget(Some(1 << 30)).unwrap();
    assert_eq!(
        run(&engine, &IDS),
        dense,
        "all-hot elastic run is bit-identical"
    );
    assert_eq!(engine.elastic_stats().unwrap().cold_runs, 0);
    // The smallest budget: most experts run cold from 4-bit copies.
    engine.set_elastic_budget(Some(64 << 10)).unwrap();
    let cold = run(&engine, &IDS);
    let s = engine.elastic_stats().unwrap();
    let d = rel_diff(&dense, &cold);
    eprintln!("elastic 64 KiB: {s:?}, rel diff {d:.4}");
    assert!(s.cold_runs > 0 && s.copies_built > 0, "{s:?}");
    assert!(
        s.copy_bytes <= 32 << 10,
        "copies stay within half the budget: {s:?}"
    );
    assert!(cold.iter().flatten().all(|v| v.is_finite()));
    assert!(
        d > 0.0 && d < 0.5,
        "4-bit experts change the output a little: {d}"
    );
    // SECURITY: out-of-range budgets are refused and leave the setting unchanged (CWE-20).
    for bad in [0u64, 1 << 10, u64::MAX] {
        assert!(engine.set_elastic_budget(Some(bad)).is_err());
    }
    assert!(engine.elastic_stats().is_some());
    engine.set_elastic_budget(None).unwrap();
    assert_eq!(
        run(&engine, &IDS),
        dense,
        "off again restores the full output"
    );
    let _ = std::fs::remove_dir_all(dir);
}

/// NNS-9 2-bit copies: `bits=2` runs cold `Q8_0` experts from `Q2A` copies, and a `Q4_0` model gets `Q2A` copies
/// whatever `bits` says. Both stay finite and bounded, use less copy memory than 4-bit copies, and off again restores
/// the exact output. Bad `bits` values are refused (CWE-20).
#[test]
fn elastic_precision_runs_cold_experts_from_2bit_copies() {
    let dir = tmp("elastic2");
    let src = dir.join("src");
    std::fs::create_dir_all(&src).unwrap();
    build_synthetic_moe_safetensors(&src).unwrap();
    for policy in [QuantPolicy::Q8_0, QuantPolicy::Q4_0] {
        let out = dir.join(format!("{policy:?}.nexus"));
        compile_safetensors(&src, &out, &CompileOptions { policy, ..opts() }).unwrap();
        let engine = NexusEngine::load(&out, Some(512)).unwrap();
        let dense = run(&engine, &IDS);
        engine.set_elastic(Some(64 << 10), 4).unwrap();
        let four = run(&engine, &IDS);
        let s4 = engine.elastic_stats().unwrap();
        engine.set_elastic(Some(64 << 10), 2).unwrap();
        let two = run(&engine, &IDS);
        let s2 = engine.elastic_stats().unwrap();
        let (d4, d2) = (rel_diff(&dense, &four), rel_diff(&dense, &two));
        eprintln!("{policy:?}: bits=4 {s4:?} diff {d4:.4}; bits=2 {s2:?} diff {d2:.4}");
        assert!(s2.cold_runs > 0 && s2.copies_built > 0, "{s2:?}");
        assert!(two.iter().flatten().all(|v| v.is_finite()));
        assert!(
            d2 > 0.0 && d2 < 0.8,
            "{policy:?}: 2-bit experts stay bounded: {d2}"
        );
        if policy == QuantPolicy::Q4_0 {
            // Since 2026-12-21 bits=4 gives Q4_0 experts CQ3 copies when every input width is a whole 128-group;
            // this synthetic model's widths are not, so both settings fall back to the same Q2A copies.
            assert_eq!(
                four, two,
                "Q4_0 experts with non-128 widths get Q2A copies at either setting"
            );
        }
        for bad in [0u8, 1, 3, 8] {
            assert!(engine.set_elastic(Some(64 << 10), bad).is_err());
        }
        engine.set_elastic(None, 4).unwrap();
        assert_eq!(
            run(&engine, &IDS),
            dense,
            "off again restores the full output"
        );
    }
    let _ = std::fs::remove_dir_all(dir);
}

/// NNS-9 part 2: the on-disk 2-bit sidecar. Cold experts read from it give exactly the output of 2-bit copies built
/// in RAM (same bytes, same kernel) with no copy memory; a damaged index, another model, a truncated file, a link
/// and an existing output are refused (CWE-345, CWE-125, CWE-59); `verify` finds a flipped weight byte.
#[test]
fn elastic_sidecar_matches_ram_copies_and_refuses_bad_files() {
    use nexus_runtime::neuro_q2a_sidecar::{build, Q2aSidecar};
    let dir = tmp("sidecar");
    let src = dir.join("src");
    std::fs::create_dir_all(&src).unwrap();
    build_synthetic_moe_safetensors(&src).unwrap();
    let (m8, m4) = (dir.join("q8.nexus"), dir.join("q4.nexus"));
    compile_safetensors(&src, &m8, &opts()).unwrap();
    compile_safetensors(
        &src,
        &m4,
        &CompileOptions {
            policy: QuantPolicy::Q4_0,
            ..opts()
        },
    )
    .unwrap();
    for model in [&m8, &m4] {
        let engine = NexusEngine::load(model, Some(512)).unwrap();
        let out = dir.join(format!(
            "{}.q2a",
            model.file_name().unwrap().to_string_lossy()
        ));
        let rep = build(engine.file(), &out, |_, _| {}).unwrap();
        assert!(rep.experts > 0 && rep.sidecar_bytes > 0, "{rep:?}");
        assert!(
            rep.sidecar_bytes < rep.source_bytes,
            "2-bit is smaller: {rep:?}"
        );
        assert!(
            build(engine.file(), &out, |_, _| {}).is_err(),
            "never overwrites"
        );
        let sc = Q2aSidecar::open(&out, engine.file()).unwrap();
        assert_eq!(sc.len(), rep.experts);
        assert!(sc.verify().is_empty());

        // The sidecar holds exactly the bytes a RAM copy would have (same quantiser), expert by expert.
        for x in nexus_runtime::neuro_q2a_sidecar::routed_experts(engine.file()) {
            let src: Vec<&[u8]> = x
                .names
                .iter()
                .map(|n| {
                    engine
                        .file()
                        .tensor_bytes(engine.file().tensor_entry(n).unwrap())
                        .unwrap()
                })
                .collect();
            let want = nexus_runtime::neuro_elastic::build_copy(
                x.dtype == nexus_ollama::nexus_format::NexusTensorDtype::Q8_0,
                2,
                [src[0], src[1], src[2]],
            )
            .unwrap();
            let got = sc.copy(x.layer, x.expert).unwrap();
            assert_eq!(
                (got.gate(), got.up(), got.down()),
                (want.gate(), want.up(), want.down())
            );
        }

        let dense = run(&engine, &IDS);
        engine.set_elastic(Some(64 << 10), 2).unwrap();
        let ram = run(&engine, &IDS);
        let sr = engine.elastic_stats().unwrap();
        engine.set_elastic_sidecar(Some(&out)).unwrap();
        // Cold start off (the default): the sidecar only replaces RAM copies, byte for byte, so answers match.
        engine.set_elastic_cold_start(false);
        engine.set_elastic(Some(64 << 10), 2).unwrap();
        assert_eq!(run(&engine, &IDS), ram, "sidecar copies equal RAM copies");
        assert_eq!(engine.elastic_stats().unwrap().cold_runs, sr.cold_runs);
        engine.set_elastic_cold_start(true);
        engine.set_elastic(Some(64 << 10), 2).unwrap();
        let disk = run(&engine, &IDS);
        let s = engine.elastic_stats().unwrap();
        eprintln!("{}: {rep:?} {s:?}", model.display());
        // With cold start on, new sidecar experts start cold (NNS-9 part 3), so more runs are 2-bit than with RAM copies.
        assert!(
            s.cold_runs > sr.cold_runs,
            "sidecar experts start cold: {s:?} vs {sr:?}"
        );
        let (dr, dd) = (rel_diff(&dense, &ram), rel_diff(&dense, &disk));
        assert!(
            disk.iter().flatten().all(|v| v.is_finite()) && dd < 0.8,
            "bounded: {dd} (ram {dr})"
        );
        assert!(s.sidecar_runs > 0 && s.sidecar_runs == s.cold_runs, "{s:?}");
        assert_eq!(
            (s.copies_built, s.copy_bytes),
            (0, 0),
            "nothing built in RAM: {s:?}"
        );
        engine.set_elastic(None, 4).unwrap();
        assert_eq!(run(&engine, &IDS), dense);

        // SECURITY: a flipped index byte is refused before any range is used (CWE-345).
        let bytes = std::fs::read(&out).unwrap();
        let bad = dir.join("bad.q2a");
        let mut b = bytes.clone();
        b[60] ^= 1;
        std::fs::write(&bad, &b).unwrap();
        assert!(Q2aSidecar::open(&bad, engine.file())
            .unwrap_err()
            .contains("digest"));
        assert!(engine.set_elastic_sidecar(Some(&bad)).is_err());
        // Truncated data: ranges past the end are refused (CWE-125).
        std::fs::write(&bad, &bytes[..bytes.len() - 1]).unwrap();
        assert!(Q2aSidecar::open(&bad, engine.file()).is_err());
        std::fs::write(&bad, &bytes[..40]).unwrap();
        assert!(Q2aSidecar::open(&bad, engine.file()).is_err());
        // A flipped weight byte opens (the index is intact) but verify names the expert.
        let mut b = bytes.clone();
        let last = b.len() - 1;
        b[last] ^= 0x55;
        std::fs::write(&bad, &b).unwrap();
        assert_eq!(
            Q2aSidecar::open(&bad, engine.file())
                .unwrap()
                .verify()
                .len(),
            1
        );
        #[cfg(unix)]
        {
            let link = dir.join("link.q2a");
            std::os::unix::fs::symlink(&out, &link).unwrap();
            assert!(Q2aSidecar::open(&link, engine.file())
                .unwrap_err()
                .contains("regular"));
            let _ = std::fs::remove_file(&link);
        }
        let _ = std::fs::remove_file(&bad);
    }
    // Built for another model: refused.
    let e8 = NexusEngine::load(&m8, Some(512)).unwrap();
    let other = dir.join("q4.nexus.q2a");
    assert!(Q2aSidecar::open(&other, e8.file())
        .unwrap_err()
        .contains("another model"));
    let _ = std::fs::remove_dir_all(dir);
}

/// NNS-9 on a real MoE model, one budget per process (so the resident size is the budget's own): perplexity, speed,
/// peak and final resident size, and the elastic counters. The budget comes from `NEXUS_NNS_ELASTIC` (`off` or
/// `budget=<GiB>`), read when the engine loads. Prints one `NNS_ELASTIC` JSON line. Skipped unless
/// `NEXUS_NNS_ELASTIC_MODEL` names a MoE `.nexus`. Linux only for the resident-size readings (`/proc/self/status`).
#[test]
fn real_moe_model_elastic_row() {
    let Ok(path) = std::env::var("NEXUS_NNS_ELASTIC_MODEL") else {
        eprintln!("SKIPPED: NEXUS_NNS_ELASTIC_MODEL is not set");
        return;
    };
    let status = |key: &str| -> f64 {
        let s = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
        s.lines()
            .find(|l| l.starts_with(key))
            .and_then(|l| l.split_whitespace().nth(1))
            .and_then(|v| v.parse::<f64>().ok())
            .unwrap_or(0.0)
            / 1024.0
    };
    let engine = NexusEngine::load(std::path::Path::new(&path), Some(2048)).unwrap();
    let rss_loaded = status("VmRSS:");
    let ids = eval_ids(&engine);
    let t0 = Instant::now();
    let p = nxn::perplexity(&engine, &ids).unwrap();
    let secs = t0.elapsed().as_secs_f64();
    let stats = engine.elastic_stats();
    let (rss, hwm) = (status("VmRSS:"), status("VmHWM:"));
    let setting = std::env::var("NEXUS_NNS_ELASTIC").unwrap_or_else(|_| "off".into());
    eprintln!("elastic {setting}: ppl {p:.4}, {:.0} ms/token, RSS loaded {rss_loaded:.0} end {rss:.0} MiB (peak {hwm:.0}), {stats:?}", secs * 1000.0 / ids.len() as f64);
    println!(
        "NNS_ELASTIC {}",
        serde_json::json!({"model": std::path::Path::new(&path).file_name().unwrap().to_string_lossy(),
        "setting": setting, "tokens": ids.len(), "ppl": p, "ms_per_token": secs * 1000.0 / ids.len() as f64,
        "rss_loaded_mib": rss_loaded, "rss_mib": rss, "peak_rss_mib": hwm, "stats": stats})
    );
}

/// NNS-9 safety: experts held in RAM (a direct load that transcodes every tensor) must never have their pages
/// handed back to the OS, which would turn the weights into zeros. With the smallest budget the output stays close
/// to the dense output, and turning elastic precision off afterwards restores it exactly.
#[test]
fn elastic_precision_never_drops_ram_held_experts() {
    let dir = tmp("elastic_ram");
    let src = dir.join("src");
    std::fs::create_dir_all(&src).unwrap();
    build_synthetic_moe_safetensors(&src).unwrap();
    let opts = nexus_ollama::DirectLoadOptions {
        transcode: QuantPolicy::Q8_0,
        zero_copy: false,
        ..nexus_ollama::DirectLoadOptions::default()
    };
    let file = nexus_ollama::open_direct(&src, &opts).unwrap();
    let engine = NexusEngine::from_direct_file(file, Some(512)).unwrap();
    let dense = run(&engine, &IDS);
    engine.set_elastic_budget(Some(64 << 10)).unwrap();
    let cold = run(&engine, &IDS);
    let s = engine.elastic_stats().unwrap();
    assert!(s.cold_runs > 0, "{s:?}");
    assert_eq!(
        s.released_bytes, 0,
        "RAM-held experts must not be released: {s:?}"
    );
    let d = rel_diff(&dense, &cold);
    assert!(d > 0.0 && d < 0.5, "4-bit copies stay close: {d}");
    engine.set_elastic_budget(None).unwrap();
    assert_eq!(
        run(&engine, &IDS),
        dense,
        "weights intact after elastic precision ran"
    );
    let _ = std::fs::remove_dir_all(dir);
}
