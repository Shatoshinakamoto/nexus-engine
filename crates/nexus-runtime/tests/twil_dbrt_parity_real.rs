// =============================================================================
// File: crates/nexus-runtime/tests/twil_dbrt_parity_real.rs
// Purpose: Real-model parity check for the NXDB TwIL-8B track (nexus-database plan rows TWL-2/TWL-3): the
//          TwIL-8B GGUF loaded directly and the same model packed into `.dbrt` (`nexus-ollama dbrt-pack`) must give
//          bit-identical logits over the full vocabulary for a fixed real token sequence. Bit-identical logits mean
//          any benchmark run with the same sampler and seed scores the same on both paths.
// Inputs: env NEXUS_TWIL_GGUF (path to TwIL-8B GGUF) and NEXUS_TWIL_DBRT (path to its `.dbrt`). Both are local,
//         operator-supplied files; the test is #[ignore]d and skips (passes trivially) when either is unset.
// Security: read-only loads through the engine's normal verified loaders (digest checks, CWE-345); no network; the
//           two ~9 GB models are loaded one after the other to stay inside RAM (CWE-400).
// Dependencies: workspace crates only. CPU only (no GPU work).
// =============================================================================

use nexus_ollama::{open_direct, DirectLoadOptions};
use nexus_runtime::NexusEngine;

/// Real TwIL-8B token ids (a chat answer about Fibonacci, produced by `nexus-runtime run`), so the check exercises
/// real embeddings and the template tokens, not synthetic ids.
const TOKENS: [u32; 24] = [
    100274, 100275, 8586, 596, 264, 13325, 734, 430, 4780, 279, 308, 12, 339, 80783, 1396, 25, 198, 198, 74694,
    12958, 198, 755, 76798, 7,
];

/// Full-vocabulary logits for `TOKENS`, one row per position.
fn logits(engine: &NexusEngine) -> Vec<Vec<f32>> {
    let mut st = engine.new_state().unwrap();
    TOKENS.iter().enumerate().map(|(pos, &t)| engine.forward_token(t, pos, &mut st).unwrap()).collect()
}

#[test]
#[ignore = "needs NEXUS_TWIL_GGUF and NEXUS_TWIL_DBRT (real TwIL-8B files, ~9 GB RAM each, loaded one at a time)"]
fn twil_gguf_and_dbrt_logits_are_bit_identical() {
    let (Ok(gguf), Ok(dbrt)) = (std::env::var("NEXUS_TWIL_GGUF"), std::env::var("NEXUS_TWIL_DBRT")) else {
        eprintln!("skipped: set NEXUS_TWIL_GGUF and NEXUS_TWIL_DBRT");
        return;
    };
    let a = {
        let file = open_direct(std::path::Path::new(&gguf), &DirectLoadOptions::default()).unwrap();
        logits(&NexusEngine::from_direct_file(file, None).unwrap())
    }; // engine dropped here, RAM freed before the second load
    let b = logits(&NexusEngine::load(std::path::Path::new(&dbrt), None).unwrap());
    assert_eq!(a.len(), b.len());
    let mut max_abs = 0f32;
    let mut differing = 0usize;
    for (ra, rb) in a.iter().zip(&b) {
        assert_eq!(ra.len(), rb.len(), "vocab size differs");
        for (x, y) in ra.iter().zip(rb) {
            if x.to_bits() != y.to_bits() {
                differing += 1;
                max_abs = max_abs.max((x - y).abs());
            }
        }
    }
    let argmax = |r: &Vec<f32>| r.iter().enumerate().max_by(|p, q| p.1.total_cmp(q.1)).map(|p| p.0).unwrap();
    let greedy_same = a.iter().zip(&b).all(|(ra, rb)| argmax(ra) == argmax(rb));
    println!(
        "positions={} vocab={} differing_values={} max_abs_diff={} greedy_argmax_identical={}",
        a.len(),
        a[0].len(),
        differing,
        max_abs,
        greedy_same
    );
    assert_eq!(differing, 0, "logits are not bit-identical (max abs diff {max_abs})");
}
