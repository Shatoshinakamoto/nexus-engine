//! tests/swa_reclaim.rs -- AR-07: sliding-window KV page reclamation (`NEXUS_KV_SWA_RECLAIM=1`, opt-in).
//!
//! Purpose: prove that freeing the KV pages of sliding-window layers that fall out of the window changes no output
//! bit (prompt chunk + token-by-token decode, synthetic Gemma 2 with window 2 on every other layer), frees memory,
//! and fails closed when a rewind would need a freed token.
//! Inputs: synthetic fixtures built in a temp folder (no network, no real weights).
//! Security: checks the fail-closed paths (CWE-125: no attention over missing history; NIST SI-10).
//! Attribution: idea from Arena `arena-nexus-engine` (NX-07 SWA ring / page reclamation).

use nexus_ollama::build_synthetic_variant_gguf;
use nexus_runtime::{KvLayerCache, NexusEngine, SWA_RECLAIM_MARGIN};

fn engine(dir: &std::path::Path) -> NexusEngine {
    std::fs::create_dir_all(dir).unwrap();
    let src = dir.join("gemma2.gguf");
    build_synthetic_variant_gguf(&src, "gemma2").unwrap();
    NexusEngine::load(&src, Some(512)).unwrap()
}

fn bits(v: &[f32]) -> Vec<u32> {
    v.iter().map(|x| x.to_bits()).collect()
}

/// Prompt chunk, then token-by-token decode feeding back the argmax; returns every logits row as bits and the
/// state's final KV bytes.
fn run(engine: &NexusEngine, prompt: &[u32], decode: usize) -> (Vec<Vec<u32>>, usize, usize) {
    let mut st = engine.new_state().unwrap();
    let mut rows: Vec<Vec<u32>> = engine
        .forward_chain(prompt, 0, &mut st, true)
        .unwrap()
        .iter()
        .map(|l| bits(l))
        .collect();
    let mut pos = prompt.len();
    let vocab_last = |r: &Vec<u32>| {
        r.iter()
            .enumerate()
            .max_by(|a, b| f32::from_bits(*a.1).total_cmp(&f32::from_bits(*b.1)))
            .map(|(i, _)| i as u32)
            .unwrap()
    };
    let mut next = vocab_last(rows.last().unwrap());
    for _ in 0..decode {
        let l = engine.forward_token(next, pos, &mut st).unwrap();
        rows.push(bits(&l));
        next = vocab_last(rows.last().unwrap());
        pos += 1;
    }
    let reclaimed = st
        .kv_caches
        .iter()
        .flatten()
        .map(|c| c.reclaimed_tokens())
        .max()
        .unwrap_or(0);
    (rows, st.kv_cache_bytes(), reclaimed)
}

#[test]
fn reclaim_keeps_every_bit_and_frees_pages() {
    let dir = std::env::temp_dir().join(format!("nexus-swa-reclaim-{}", std::process::id()));
    let engine = engine(&dir);
    let v = &engine.manifest().architecture.variant;
    assert_eq!(
        v.sliding_window,
        Some(2),
        "fixture must use a sliding window"
    );
    let prompt: Vec<u32> = (0..120).map(|i| 4 + (i * 7 % 23)).collect();
    engine.set_swa_reclaim(false);
    let (want, bytes_off, rec_off) = run(&engine, &prompt, 150);
    engine.set_swa_reclaim(true);
    let (got, bytes_on, rec_on) = run(&engine, &prompt, 150);
    engine.set_swa_reclaim(false);
    assert_eq!(rec_off, 0);
    assert!(
        rec_on > 0,
        "pages must be freed after {} tokens",
        prompt.len() + 150
    );
    assert_eq!(got.len(), want.len());
    for (i, (a, b)) in want.iter().zip(&got).enumerate() {
        assert!(a == b, "logits differ at position {i}");
    }
    assert!(
        bytes_on < bytes_off,
        "KV bytes must shrink: {bytes_on} vs {bytes_off}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn deep_rewind_fails_closed() {
    let stride = 8;
    let mut c = KvLayerCache::new(stride);
    c.set_reclaim_window(2);
    let row = vec![0.5f32; stride];
    for _ in 0..(SWA_RECLAIM_MARGIN + 80) {
        c.reclaim();
        c.append(&row, &row).unwrap();
    }
    c.reclaim();
    assert!(c.reclaimed_tokens() > 0);
    // A short step at the end still sees its whole window.
    assert!(c.view_len(c.seq_len, Some(2)).is_ok());
    // A global (unwindowed) read, or a rewind deeper than the margin, needs freed tokens: refused.
    assert!(c.view_len(c.seq_len, None).is_err());
    c.truncate(5);
    assert!(c.view_len(c.seq_len, Some(2)).is_err());
    assert!(
        c.append(&row, &row).is_err(),
        "no valid page to write into after a deep rewind"
    );
    // A zero window never reclaims.
    let mut z = KvLayerCache::new(stride);
    z.set_reclaim_window(0);
    for _ in 0..200 {
        z.append(&row, &row).unwrap();
        z.reclaim();
    }
    assert_eq!(z.reclaimed_tokens(), 0);
}
