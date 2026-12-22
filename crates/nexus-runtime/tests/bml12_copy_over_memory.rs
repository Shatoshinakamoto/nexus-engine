//! @security NIST SP 800-53 SC-5 / SI-10, OWASP ASVS L2 V5.1, CWE-20, CWE-400, CWE-704.
//! tests/bml12_copy_over_memory.rs -- BML-12: a GGUF whose copy does not fit in memory runs on its stored blocks
//! (`nexus-ollama` `native_weights.rs`, the memory rule).
//!
//! Purpose: a small file of a main type that is copied by default (`Q3_K`), loaded with a memory limit below the size
//! of its copy. The user's cap stands in for the limit of a small computer, because both go through the same rule:
//!   1. the load works, copies nothing, and answers bit for bit like a load with both switches on;
//!   2. a limit that is large enough changes nothing: the file is copied as before;
//!   3. a switch that asks for the copy wins, and the loader then refuses at the cap as before (CWE-400);
//!   4. conversions refuse at the cap as before, so their output files keep the types they had (CWE-704).
//!
//! With `NEXUS_BIG_COPY_MODEL` = a real GGUF whose copy is too big for the computer it runs on, the second test loads
//! that file with the server's own settings and prints the first tokens. Security: no network; files go to the build's
//! own temp folder; the environment is changed inside one test function only.

use nexus_ollama::{
    build_synthetic_lowbit_gguf, open_gguf_direct, DirectLoadOptions, GgmlType, NexusFile,
};
use nexus_runtime::direct_load::DirectLoadSettings;
use nexus_runtime::fit_facts::{model_facts, RuntimeLayout};
use nexus_runtime::NexusEngine;
use std::path::Path;

const LOWBIT: &str = "NEXUS_LOWBIT_NATIVE";
const KQUANT: &str = "NEXUS_KQUANT_NATIVE";

/// The server's own options with a memory limit of `limit` bytes for the copies.
fn limited(limit: u64) -> DirectLoadOptions {
    DirectLoadOptions {
        max_transcoded_bytes: Some(limit),
        ..DirectLoadSettings::default().options()
    }
}

/// Logits of a short fixed prompt, as raw bits.
fn logits(file: NexusFile) -> Vec<u32> {
    let engine = NexusEngine::from_direct_file(file, None).unwrap();
    let mut state = engine.new_state().unwrap();
    let mut out = Vec::new();
    for (pos, token) in [1u32, 40, 7, 99, 15].into_iter().enumerate() {
        let row = engine.forward_token(token, pos, &mut state).unwrap();
        out.extend(row.iter().map(|x| x.to_bits()));
    }
    out
}

#[test]
fn a_file_whose_copy_does_not_fit_runs_on_its_stored_blocks() {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join("bml12_copy_over_memory");
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("main-q3k.gguf");
    build_synthetic_lowbit_gguf(&path, GgmlType::Q3_K).unwrap();
    let load = |opts: &DirectLoadOptions| open_gguf_direct(&path, None, opts);

    // 2. A limit above the copy: the file is copied as before.
    let copied = load(&limited(1 << 30)).unwrap();
    let copy_bytes = copied.owned_bytes();
    assert!(copy_bytes > 0, "a Q3_K file is copied by default");

    // 1. A limit below the copy: nothing is copied, and the blocks are the ones both switches give.
    let in_place = load(&limited(copy_bytes / 2)).unwrap();
    assert_eq!(in_place.owned_bytes(), 0);
    std::env::set_var(LOWBIT, "1");
    std::env::set_var(KQUANT, "1");
    let switched = load(&limited(1 << 30)).unwrap();
    assert_eq!(logits(in_place), logits(switched));

    // 3. Asking for the copy by name wins; the loader then refuses at the cap instead of going over it.
    std::env::set_var(LOWBIT, "0");
    std::env::set_var(KQUANT, "0");
    let refused = load(&limited(copy_bytes / 2)).err().unwrap().to_string();
    assert!(refused.contains("RAM"), "{refused}");
    std::env::remove_var(LOWBIT);
    std::env::remove_var(KQUANT);

    // 4. A conversion with the same cap is refused as well: it never keeps these types.
    let convert = DirectLoadOptions {
        measured_defaults: false,
        ..limited(copy_bytes / 2)
    };
    assert!(load(&convert).is_err());
    let _ = std::fs::remove_dir_all(&dir);
}

/// A real file that is too big for this computer as a copy: it must load without a switch, keep every tensor in place
/// that has a kernel, copy only the rest, agree with the memory prediction and answer. Skipped without
/// `NEXUS_BIG_COPY_MODEL`.
#[test]
fn a_real_model_too_big_for_a_copy_loads_without_a_switch() {
    let Ok(path) = std::env::var("NEXUS_BIG_COPY_MODEL") else {
        eprintln!("skipped: NEXUS_BIG_COPY_MODEL not set");
        return;
    };
    let path = Path::new(&path);
    let start = std::time::Instant::now();
    let file = open_gguf_direct(path, None, &DirectLoadSettings::default().options()).unwrap();
    let load_s = start.elapsed().as_secs_f64();
    let gib = |bytes: u64| bytes as f64 / (1u64 << 30) as f64;
    let tensors = &file.manifest().tensors;
    let held: u64 = tensors.iter().map(|t| t.byte_len).sum();
    // Types that only stay in place because of the memory rule (or a switch): the copy would have turned them to Q8_0.
    let as_stored: u64 = tensors
        .iter()
        .filter(|t| {
            use nexus_ollama::NexusTensorDtype::{LowBit, BF16, Q4_K, Q5_K, Q6_K};
            matches!(t.dtype, Q4_K | Q5_K | Q6_K | BF16 | LowBit(_))
        })
        .map(|t| t.byte_len)
        .sum();
    let owned = file.owned_bytes();
    let predicted = model_facts(path, RuntimeLayout::Nexus).unwrap();
    eprintln!(
        "loaded in {load_s:.1} s: {:.2} GiB of tensors, {:.2} GiB run as stored, {:.2} GiB copied (types without a \
         kernel); predicted {:.2} GiB",
        gib(held),
        gib(as_stored),
        gib(owned),
        gib(predicted.resident_bytes)
    );
    assert!(as_stored > held / 2, "most weights must stay in the file");
    assert!(owned <= held - as_stored);
    assert!(predicted.resident_bytes.abs_diff(held) < held / 50);
    let engine = NexusEngine::from_direct_file(file, None).unwrap();
    let ids = engine.prompt_token_ids("The capital of France is").unwrap();
    let mut state = engine.new_state().unwrap();
    let mut row = Vec::new();
    for (pos, &token) in ids.iter().enumerate() {
        row = engine.forward_token(token, pos, &mut state).unwrap();
    }
    let mut answer = Vec::new();
    for pos in ids.len()..ids.len() + 6 {
        let best = row.iter().enumerate().max_by(|a, b| a.1.total_cmp(b.1));
        let token = best.unwrap().0 as u32;
        answer.push(token);
        row = engine.forward_token(token, pos, &mut state).unwrap();
    }
    eprintln!("answer: {:?}", engine.tokenizer().decode(&answer, true));
}
