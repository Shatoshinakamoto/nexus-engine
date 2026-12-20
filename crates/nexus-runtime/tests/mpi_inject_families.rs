// =============================================================================
// File: crates/nexus-runtime/tests/mpi_inject_families.rs
// Purpose: Mid-prompt injection plan (docs/roadmap/MID-PROMPT-INJECTION-PLAN.md) tasks MPI-2 and MPI-6.
//   MPI-2: for every native architecture family the runtime serves (dense GQA, packed-expert MoE GGUF, MoE
//          safetensors, DeepSeek-V2 and V3 MLA + MoE, Mamba, hybrid attention/SSM) and for models loaded directly
//          from GGUF / safetensors without a `.nexus` compile (NFL-1), tokens injected at a step boundary continue
//          exactly like a prompt that already held them.
//   MPI-6: the same equality holds with the Neuro-Synaptic activation gate (NNS-1, and NNS-2 inside MoE experts)
//          switched on, and with the adaptive expert count (NNS-3), so an injection into a gated session is gated
//          exactly like ordinary prompt tokens.
// Why token by token: the gate acts on the one-token forward path (NNS thread rule), so this binary forces
//   `NEXUS_BATCHED_FORWARD=0` before the first engine is built (the flag is read once per process).
// Inputs/Outputs: deterministic synthetic models written to a per-test scratch folder under CARGO_TARGET_TMPDIR
//   and removed on drop. No network, no real weights.
// Security: exercises no new trust boundary; the injected ids go through the same range / mailbox checks as in
//   cube_inject.rs (CWE-20, CWE-400).
// Dependencies: `nexus_runtime`, `nexus_ollama` synthetic fixture builders.
// =============================================================================

use nexus_ollama::{
    build_synthetic_deepseek2_gguf, build_synthetic_hybrid_safetensors,
    build_synthetic_mamba_safetensors, build_synthetic_moe_safetensors,
    build_synthetic_packed_moe_gguf, build_synthetic_transformer_gguf, compile_gguf,
    compile_safetensors, CompileOptions, QuantPolicy,
};
use nexus_runtime::neuro_gate::{self, ActivationGate, GateMode};
use nexus_runtime::{GenParams, NexusEngine, SpecOptions};
use std::fs;
use std::path::{Path, PathBuf};

/// Per-test scratch folder, deleted on drop.
struct Scratch(PathBuf);

impl Scratch {
    fn new(label: &str) -> Self {
        let p = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
            .join(format!("mpi_fam_{label}_{}", std::process::id()));
        fs::create_dir_all(&p).unwrap();
        Self(p)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn opts() -> CompileOptions {
    CompileOptions {
        policy: QuantPolicy::Q8_0,
        group_size: 32,
        verify_digest: false,
    }
}

/// Every family as (label, engine). Direct loads go through `load_universal` like the server does.
fn engines(dir: &Path) -> Vec<(&'static str, NexusEngine)> {
    let mut out = Vec::new();
    let gguf = |label: &'static str, build: &dyn Fn(&Path)| {
        let src = dir.join(format!("{label}.gguf"));
        build(&src);
        let nx = dir.join(format!("{label}.nexus"));
        compile_gguf(&src, &nx, &opts()).unwrap();
        (src, nx)
    };
    let (dense_src, dense) = gguf("dense", &|p| {
        build_synthetic_transformer_gguf(p).unwrap();
    });
    out.push(("dense", NexusEngine::load(&dense, Some(512)).unwrap()));
    out.push((
        "dense-direct-gguf",
        NexusEngine::load_universal(&dense_src, Some(512)).unwrap(),
    ));
    let (moe_src, moe) = gguf("packed-moe", &|p| {
        build_synthetic_packed_moe_gguf(p).unwrap();
    });
    out.push(("packed-moe", NexusEngine::load(&moe, Some(512)).unwrap()));
    out.push((
        "packed-moe-direct-gguf",
        NexusEngine::load_universal(&moe_src, Some(512)).unwrap(),
    ));
    let (_, ds2) = gguf("deepseek2", &|p| {
        build_synthetic_deepseek2_gguf(p, false).unwrap();
    });
    out.push(("deepseek2-mla", NexusEngine::load(&ds2, Some(512)).unwrap()));
    let (_, ds3) = gguf("deepseek3", &|p| {
        build_synthetic_deepseek2_gguf(p, true).unwrap();
    });
    out.push(("deepseek3-mla", NexusEngine::load(&ds3, Some(512)).unwrap()));
    for (label, build) in [
        (
            "moe-safetensors",
            build_synthetic_moe_safetensors as fn(&Path) -> _,
        ),
        ("mamba", build_synthetic_mamba_safetensors),
        ("hybrid", build_synthetic_hybrid_safetensors),
    ] {
        let s = dir.join(format!("{label}_st"));
        build(&s).unwrap();
        let p = dir.join(format!("{label}.nexus"));
        compile_safetensors(&s, &p, &opts()).unwrap();
        out.push((label, NexusEngine::load(&p, Some(512)).unwrap()));
        if label == "moe-safetensors" {
            out.push((
                "moe-safetensors-direct",
                NexusEngine::load_universal(&s, Some(512)).unwrap(),
            ));
        }
    }
    out
}

fn params(max_tokens: usize) -> GenParams {
    GenParams {
        max_tokens,
        temperature: 0.0,
        repetition_penalty: 1.0,
        ..GenParams::default()
    }
}

/// Greedy-generates up to `steps` tokens (fewer if the session ends).
fn run_steps(s: &mut nexus_runtime::GenSession<'_>, steps: usize) -> Vec<u32> {
    let mut got = Vec::new();
    for _ in 0..steps {
        if s.is_done() {
            break;
        }
        s.step(&mut |t: u32, _: &str| {
            got.push(t);
            true
        })
        .unwrap();
    }
    got
}

/// Injects `delta` after 3 generated tokens and compares with a session whose prompt already held the same
/// context. Returns `None` when the synthetic model ended before the injection point (nothing to compare).
fn compare(engine: &NexusEngine, label: &str) -> Option<usize> {
    let prompt: Vec<u32> = vec![4, 9, 3, 7, 5];
    let delta: Vec<u32> = vec![6, 2, 8];
    let mut a = engine
        .begin_session(prompt.clone(), &params(12), SpecOptions::off())
        .unwrap();
    while a.needs_prefill() {
        a.prefill(64).unwrap();
    }
    let before = run_steps(&mut a, 3);
    if before.len() < 3 || a.is_done() {
        return None;
    }
    a.inject_tokens(&delta).unwrap();
    let after_a = run_steps(&mut a, 9);
    assert_eq!(a.injected_tokens(), delta.len(), "{label}");

    let mut long = prompt;
    long.extend_from_slice(&before);
    long.extend_from_slice(&delta);
    let mut b = engine
        .begin_session(long, &params(9), SpecOptions::off())
        .unwrap();
    while b.needs_prefill() {
        b.prefill(64).unwrap();
    }
    let after_b = run_steps(&mut b, 9);
    assert!(
        !after_a.is_empty(),
        "{label}: nothing generated after the injection"
    );
    assert_eq!(
        after_a, after_b,
        "{label}: injected continuation differs from the long-prompt run"
    );
    Some(after_a.len())
}

/// One test so the process-wide `NEXUS_BATCHED_FORWARD` setting is in place before any engine runs.
#[test]
fn injection_equals_a_longer_prompt_for_every_family_with_and_without_the_gate() {
    // Edition 2021: set_var is safe; no other thread of this binary has started an engine yet.
    std::env::set_var("NEXUS_BATCHED_FORWARD", "0");
    let scratch = Scratch::new("all");
    let mut compared = Vec::new();
    let mut skipped = Vec::new();
    let mut gated = Vec::new();
    for (label, engine) in engines(&scratch.0) {
        // MPI-2: gate off.
        match compare(&engine, label) {
            Some(n) => compared.push(format!("{label}:off:{n}")),
            None => skipped.push(format!("{label}:off")),
        }
        // MPI-6: gate on, set before the sessions start and never switched mid-session.
        for setting in ["sffn=0.6", "keep=0.5"] {
            let mode = ActivationGate::parse_mode(setting).unwrap();
            assert_ne!(mode, GateMode::Off);
            engine.set_activation_gate(ActivationGate {
                mode,
                profile: false,
            });
            neuro_gate::reset_stats();
            let got = compare(&engine, label);
            let st = neuro_gate::stats();
            // The gate must really have acted on these runs, or the gated comparison proves nothing.
            let acted = st.blocks_skipped > 0 || st.elements_zeroed > 0;
            if acted {
                gated.push(format!("{label}:{setting}"));
            }
            match got {
                Some(n) => compared.push(format!("{label}:{setting}:{n}")),
                None => skipped.push(format!("{label}:{setting}")),
            }
        }
        engine.set_activation_gate(ActivationGate::default());
        // NNS-3: adaptive expert count (keep the strongest routed experts up to 60% of router weight). Only MoE
        // families have routed experts; on the others the setting is refused or has no effect.
        if engine.set_expert_mass(Some(0.6)).is_ok() {
            match compare(&engine, label) {
                Some(n) => compared.push(format!("{label}:experts=0.6:{n}")),
                None => skipped.push(format!("{label}:experts=0.6")),
            }
            engine.set_expert_mass(None).unwrap();
        }
    }
    eprintln!("MPI-FAMILIES compared={compared:?} skipped={skipped:?} gate_acted={gated:?}");
    assert!(
        gated.iter().any(|g| g.starts_with("dense:")),
        "the gate never skipped work on the dense model"
    );
    for must in [
        "dense:off",
        "dense:sffn=0.6",
        "dense-direct-gguf:off",
        "packed-moe:off",
        "deepseek2-mla:off",
    ] {
        assert!(
            compared.iter().any(|c| c.starts_with(&format!("{must}:"))),
            "{must} must be compared (compared {compared:?})"
        );
    }
}
