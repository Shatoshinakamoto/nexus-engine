//! **Not connected (PRC-78):** no program, route or page uses this module yet; only its tests or examples do.
//!
//! Fourth mode Domain XI deep-expansion engines (CAP-11861..CAP-12860).
//!
//! Security references in this file: CWE-400, CWE-20, CWE-94 (cited in the comments below).
//!
//! Purpose: Domain XI's deep rows are "engine #n x quality column" cells (5 topics x 8 copies x
//! 25 columns). Each of the five topics gets a real primitive behind the generic framed-record
//! engine (`fourth_mode_deep_record::RecordEngine`) so the shared harness
//! (`fourth_mode_deep_grid`) can drive every quality column on it.
//!
//! Topics (a record names one op; the op runs the real primitive):
//! * XI 0 Cognitive Git `fork()/revert()/merge()/diff()`: `CognitiveGitRepo`.
//!   - `fork_merge`: two branches from genesis, `diff`, Fisher-weighted `merge_reporting_conflicts`.
//!   - `revert`: checkout and revert-with-lesson (new child commit, target never edited).
//! * XI 1 Binary Latent Thought Packet bus: `LatentThoughtPacket` (`NXLP\x00\x01`).
//!   - `wire`: encode, decode, and the four tamper refusals (truncation, NaN, magic, zero width).
//!   - `relay`: `hops` decode -> re-encode relays; the bytes must not drift.
//! * XI 2 1B-drafts / 600B-verifies speculative self-drafter: `verify_speculative_self_draft`.
//!   - `verify`: one draft block against the verifier's tokens.
//!   - `rounds`: whole speculative decode of a target sequence (lossless: output == target).
//! * XI 3 Sleep-cycle counterfactual dreaming and idle suspension: `dreaming` primitives and
//!   `idle_suspend::IdlePeriod`.
//!   - `ternary`: counterfactual variants, ternary gradient step, 1.6-bit pack/unpack, line search.
//!   - `idle`: the suspension state machine over a clock/activity event list.
//! * XI 4 6-section ContextPacker and the ~500-word budgeter: `nexus_packer`.
//!   - `budget`: `task_complexity` + `budget_for`.
//!   - `pack`: `ContextPacker::pack_prompt` on an in-memory store at two budgets.
//!
//! Trust boundaries: record inputs are untrusted JSON. Every list/text/size is capped before use
//! (CWE-400), every float must be finite (CWE-20); nothing from a record is executed (CWE-94).
//! The dreaming ops never call `dream_cycle` (no global QoS lane or sandbox child is touched) and
//! never write weights anywhere: they compute a candidate step in memory only.
//!
//! Not claimed: the "100x text speed" and "1B/600B" ratios (they need real models: PC checks), and
//! mmap residency at idle (the real weight release is covered by `idle_suspend` tests).
//!
//! Dependencies: serde_json, sha2, hex, nexus-packer + nexus-store (workspace crates).

use crate::dreaming::{self, Episode, MicroCell};
use crate::error::{Result, RuntimeError};
use crate::fourth_mode::{CognitiveGitRepo, EpistemicEstimate, LatentThoughtPacket};
use crate::fourth_mode_deep_grid::DeepConfig;
use crate::fourth_mode_deep_record::{param, RecordTopic};
use crate::idle_suspend::IdlePeriod;
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

fn bad(m: impl Into<String>) -> RuntimeError {
    RuntimeError::InvalidInput(m.into())
}

/// Most items in any list field (CWE-400).
pub const MAX_ITEMS: usize = 256;
/// Longest text field (bytes, CWE-400).
pub const MAX_TEXT: usize = 16 * 1024;

/// The five XI deep topics, in id order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum XiDeepTopic {
    GitCycle,
    LatentBus,
    SelfDraft,
    Dream,
    Packer,
}

/// All five, in id order.
pub const XI_DEEP_TOPICS: [XiDeepTopic; 5] = [
    XiDeepTopic::GitCycle,
    XiDeepTopic::LatentBus,
    XiDeepTopic::SelfDraft,
    XiDeepTopic::Dream,
    XiDeepTopic::Packer,
];

/// Engine type for the XI deep rows.
pub type XiDeepEngine = crate::fourth_mode_deep_record::RecordEngine<XiDeepTopic>;

fn mix(a: u64, b: u64) -> u64 {
    let mut z = a ^ b.wrapping_mul(0x9E37_79B9_7F4A_7C15);
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}
fn seeded(s: u64, n: usize, scale: f64) -> Vec<f64> {
    (0..n)
        .map(|i| ((mix(s, i as u64) >> 11) as f64 / (1u64 << 53) as f64 * 2.0 - 1.0) * scale)
        .collect()
}

fn get<'a>(v: &'a Value, k: &str) -> Result<&'a Value> {
    v.get(k)
        .ok_or_else(|| bad(format!("record input has no `{k}`")))
}
fn arr<'a>(v: &'a Value, k: &str) -> Result<&'a Vec<Value>> {
    let a = get(v, k)?
        .as_array()
        .ok_or_else(|| bad(format!("`{k}` must be an array")))?;
    // SECURITY: bounded list sizes (CWE-400).
    if a.len() > MAX_ITEMS * 4 {
        return Err(bad(format!("`{k}` has too many items")));
    }
    Ok(a)
}
fn text<'a>(v: &'a Value, k: &str) -> Result<&'a str> {
    let s = get(v, k)?
        .as_str()
        .ok_or_else(|| bad(format!("`{k}` must be a string")))?;
    if s.len() > MAX_TEXT {
        return Err(bad(format!("`{k}` is longer than {MAX_TEXT} bytes")));
    }
    Ok(s)
}
fn num(v: &Value, k: &str) -> Result<f64> {
    get(v, k)?
        .as_f64()
        .filter(|x| x.is_finite() && x.abs() <= 1e6)
        .ok_or_else(|| bad(format!("`{k}` must be a finite number")))
}
fn uint(v: &Value, k: &str, max: u64) -> Result<u64> {
    get(v, k)?
        .as_u64()
        .filter(|x| *x <= max)
        .ok_or_else(|| bad(format!("`{k}` must be a whole number <= {max}")))
}
fn f64s(v: &Value, k: &str, max_len: usize) -> Result<Vec<f64>> {
    let a = arr(v, k)?;
    if a.len() > max_len {
        return Err(bad(format!("`{k}` longer than {max_len}")));
    }
    a.iter()
        .map(|x| {
            x.as_f64()
                .filter(|f| f.is_finite() && f.abs() <= 1e6)
                .ok_or_else(|| bad(format!("`{k}` holds a non-number")))
        })
        .collect()
}
fn u32s(v: &Value, k: &str, max_len: usize) -> Result<Vec<u32>> {
    let a = arr(v, k)?;
    if a.len() > max_len {
        return Err(bad(format!("`{k}` longer than {max_len}")));
    }
    a.iter()
        .map(|x| {
            x.as_u64()
                .filter(|t| *t < 1_000_000)
                .map(|t| t as u32)
                .ok_or_else(|| bad(format!("`{k}` holds a bad token")))
        })
        .collect()
}
fn bindings(v: &Value, k: &str) -> Result<BTreeMap<String, String>> {
    let m = get(v, k)?
        .as_object()
        .ok_or_else(|| bad(format!("`{k}` must be an object")))?;
    if m.len() > 64 {
        return Err(bad("too many bindings"));
    }
    m.iter()
        .map(|(a, b)| {
            b.as_str()
                .map(|s| (a.clone(), s.to_string()))
                .ok_or_else(|| bad("binding values must be strings"))
        })
        .collect()
}
fn check(ok: bool, m: &str) -> Result<()> {
    if ok {
        Ok(())
    } else {
        Err(bad(format!("verify: {m}")))
    }
}
fn close(a: f64, b: f64, tol: f64) -> bool {
    (a - b).abs() <= tol * (1.0 + a.abs().max(b.abs()))
}
fn map_to_json(m: &BTreeMap<String, String>) -> Value {
    Value::Object(
        m.iter()
            .map(|(k, v)| (k.clone(), json!(v)))
            .collect::<Map<String, Value>>(),
    )
}

// -----------------------------------------------------------------------------
// Ops
// -----------------------------------------------------------------------------

/// Runs one op on `input`; deterministic, bounded, no I/O.
pub fn run_op(op: &str, input: &Value) -> Result<Value> {
    match op {
        "fork_merge" => op_fork_merge(input),
        "revert" => op_revert(input),
        "wire" => op_wire(input),
        "relay" => op_relay(input),
        "verify" => op_verify(input),
        "rounds" => op_rounds(input),
        "ternary" => op_ternary(input),
        "idle" => op_idle(input),
        "budget" => op_budget(input),
        "pack" => op_pack(input),
        _ => Err(bad("unknown op")),
    }
}

fn pad(v: &[f64], n: usize) -> Vec<f32> {
    (0..n)
        .map(|i| v.get(i).copied().unwrap_or(0.0) as f32)
        .collect()
}

fn op_fork_merge(v: &Value) -> Result<Value> {
    let da = f64s(v, "delta_a", 64)?;
    let db = f64s(v, "delta_b", 64)?;
    let (ba, bb) = (bindings(v, "bind_a")?, bindings(v, "bind_b")?);
    let w = num(v, "w")?;
    let mut repo = CognitiveGitRepo::new();
    let genesis = repo.head_commit_id.clone();
    let a = repo.fork("branch-a", &pad(&da, da.len()), ba)?;
    // Back to genesis so B forks from the same parent (checkout, no lesson).
    repo.revert(&genesis, None)?;
    let b = repo.fork("branch-b", &pad(&db, db.len()), bb)?;
    let d = repo.diff(&a, &b)?;
    let (m, conflicts) = repo.merge_reporting_conflicts(&a, &b, w as f32)?;
    let mc = repo
        .commits
        .get(&m)
        .ok_or_else(|| bad("merged commit missing"))?;
    let l = da.len().max(db.len());
    Ok(json!({
        "ssm": mc.ssm_state_h.iter().take(l).map(|x| *x as f64).collect::<Vec<f64>>(),
        "diff_l2": d.ssm_l2_distance as f64,
        "diff_conflicts": d.conflicting_keys,
        "conflicts": conflicts,
        "merged_bindings": map_to_json(&mc.entity_bindings),
        "commits": repo.commits.len(),
        "head_is_merged": repo.head_commit_id == m,
        "merged_parent_is_a": mc.parent_commit_id.as_deref() == Some(a.as_str()),
        "ids_distinct": a != b && a != m && b != m,
    }))
}

fn op_revert(v: &Value) -> Result<Value> {
    let delta = f64s(v, "delta", 64)?;
    let lesson = text(v, "lesson")?.to_string();
    let bind = bindings(v, "bind")?;
    let mut repo = CognitiveGitRepo::new();
    let genesis = repo.head_commit_id.clone();
    let work = repo.fork("work", &pad(&delta, delta.len()), bind.clone())?;
    let checkout = repo.revert(&genesis, None)?;
    let head_after_checkout = repo.head_commit_id.clone();
    // Fork the same work again: same content, so the same id (content-addressed, no duplicate).
    let work2 = repo.fork("work", &pad(&delta, delta.len()), bind)?;
    // The same content under the same parent is the same commit, never a duplicate.
    if work2 != work {
        return Err(bad("content addressing: identical fork changed the id"));
    }
    let child = repo.revert(&genesis, Some(lesson.clone()))?;
    let g = repo
        .commits
        .get(&genesis)
        .ok_or_else(|| bad("genesis missing"))?;
    Ok(json!({
        "checkout_is_genesis": checkout.commit_id == genesis && head_after_checkout == genesis,
        "child_parent_is_genesis": child.parent_commit_id.as_deref() == Some(genesis.as_str()),
        "child_ssm_abs_sum": child.ssm_state_h.iter().map(|x| x.abs() as f64).sum::<f64>(),
        "child_bindings": child.entity_bindings.len(),
        "lessons": child.failure_memory_lessons,
        "genesis_lessons": g.failure_memory_lessons.len(),
        "child_ne_genesis": child.commit_id != genesis && child.commit_id != work,
        "head_is_child": repo.head_commit_id == child.commit_id,
        "commits": repo.commits.len(),
    }))
}

fn manual_wire(vec: &[f64], sigma: f64) -> Vec<u8> {
    let mut b = b"NXLP\x00\x01".to_vec();
    b.extend((vec.len() as u32).to_le_bytes());
    for x in vec {
        b.extend((*x as f32).to_le_bytes());
    }
    b.extend((sigma as f32).to_le_bytes());
    b
}

fn packet(vec: &[f64], sigma: f64) -> LatentThoughtPacket {
    LatentThoughtPacket {
        sender_slice_id: "slice-deep".into(),
        anchor_vector_512d: vec.iter().map(|x| *x as f32).collect(),
        epistemic_estimate: EpistemicEstimate {
            sigma_aleatoric: 0.1,
            sigma_epistemic: sigma as f32,
            p_supported: 0.9,
            p_contradicted: 0.0,
            should_abstain_and_ask: false,
        },
        provenance_artifact_ids: vec!["art-deep".into()],
    }
}

fn hex_sha(b: &[u8]) -> String {
    hex::encode(Sha256::digest(b))
}

fn op_wire(v: &Value) -> Result<Value> {
    let vec = f64s(v, "vec", 512)?;
    if vec.is_empty() {
        return Err(bad("`vec` must not be empty"));
    }
    let sigma = num(v, "sigma")?;
    let p = packet(&vec, sigma);
    let wire = p.to_wire_bytes();
    let decoded = LatentThoughtPacket::from_wire_bytes(&wire)?;
    // Tamper copies: each must be refused (fail closed).
    let trunc = LatentThoughtPacket::from_wire_bytes(&wire[..wire.len() - 5]).is_err();
    let mut nan = wire.clone();
    nan[10..14].copy_from_slice(&f32::NAN.to_le_bytes());
    let nan_refused = LatentThoughtPacket::from_wire_bytes(&nan).is_err();
    let mut magic = wire.clone();
    magic[0] ^= 0xFF;
    let magic_refused = LatentThoughtPacket::from_wire_bytes(&magic).is_err();
    let mut zero = wire.clone();
    zero[6..10].copy_from_slice(&0u32.to_le_bytes());
    let zero_refused = LatentThoughtPacket::from_wire_bytes(&zero).is_err();
    Ok(json!({
        "wire_len": wire.len(),
        "sha256": hex_sha(&wire),
        "decoded": decoded.iter().map(|x| *x as f64).collect::<Vec<f64>>(),
        "refused": [trunc, nan_refused, magic_refused, zero_refused],
    }))
}

fn op_relay(v: &Value) -> Result<Value> {
    let vec = f64s(v, "vec", 512)?;
    if vec.is_empty() {
        return Err(bad("`vec` must not be empty"));
    }
    let sigma = num(v, "sigma")?;
    let hops = uint(v, "hops", 16)?.max(1);
    let mut cur = packet(&vec, sigma);
    let first = cur.to_wire_bytes();
    let mut stable = true;
    for _ in 0..hops {
        let wire = cur.to_wire_bytes();
        let dec = LatentThoughtPacket::from_wire_bytes(&wire)?;
        cur.anchor_vector_512d = dec;
        stable &= cur.to_wire_bytes() == wire;
    }
    let last = cur.to_wire_bytes();
    Ok(
        json!({"hops": hops, "stable": stable, "first_sha256": hex_sha(&first), "final_sha256": hex_sha(&last)}),
    )
}

fn op_verify(v: &Value) -> Result<Value> {
    let draft = u32s(v, "draft", 64)?;
    let top = u32s(v, "top", 64)?;
    let (acc, streak) = crate::fourth_mode_domains::verify_speculative_self_draft(&draft, &top);
    Ok(json!({"accepted": acc, "streak": streak}))
}

const VOCAB: u64 = 32_000;

fn target_token(seed: u64, i: usize) -> u32 {
    (mix(seed, i as u64) % VOCAB) as u32
}

fn op_rounds(v: &Value) -> Result<Value> {
    let len = uint(v, "target_len", 256)? as usize;
    let k = uint(v, "k", 16)?.max(1) as usize;
    let err = uint(v, "err_pct", 100)?;
    let seed = uint(v, "seed", 1 << 40)?;
    let mut out: Vec<u32> = Vec::new();
    let (mut rounds, mut accepted_total) = (0usize, 0usize);
    while out.len() < len {
        let pos = out.len();
        let n = k.min(len - pos);
        // The drafter is right except where the seeded error draw fires; the verifier is exact.
        let draft: Vec<u32> = (0..n)
            .map(|j| {
                let t = target_token(seed, pos + j);
                if mix(seed ^ 0xD, (pos + j) as u64) % 100 < err {
                    (t + 1) % VOCAB as u32
                } else {
                    t
                }
            })
            .collect();
        let top: Vec<u32> = (0..n).map(|j| target_token(seed, pos + j)).collect();
        let (acc, streak) = crate::fourth_mode_domains::verify_speculative_self_draft(&draft, &top);
        if acc.is_empty() {
            return Err(bad("speculative round made no progress"));
        }
        rounds += 1;
        accepted_total += streak;
        out.extend(acc);
    }
    out.truncate(len);
    Ok(
        json!({"emitted": out, "rounds": rounds, "accepted_total": accepted_total, "speedup": if rounds == 0 { 1.0 } else { len as f64 / rounds as f64 }}),
    )
}

fn episodes(v: &Value, k: &str, rows: usize, cols: usize) -> Result<Vec<Episode>> {
    let a = arr(v, k)?;
    if a.len() > 16 {
        return Err(bad("at most 16 episodes"));
    }
    a.iter()
        .map(|e| {
            let input = f64s(e, "input", cols)?;
            let target = f64s(e, "target", rows)?;
            if input.len() != cols || target.len() != rows {
                return Err(bad("episode shape"));
            }
            Ok(Episode {
                input: input.iter().map(|x| *x as f32).collect(),
                target: target.iter().map(|x| *x as f32).collect(),
            })
        })
        .collect()
}

fn op_ternary(v: &Value) -> Result<Value> {
    let rows = uint(v, "rows", 8)? as usize;
    let cols = uint(v, "cols", 8)? as usize;
    let w = f64s(v, "w", 64)?;
    let n_cf = uint(v, "n_cf", 6)? as usize;
    let amp = num(v, "amp")?.clamp(0.0, 0.5) as f32;
    let seed = uint(v, "seed", 1 << 40)?;
    if rows == 0 || cols == 0 || w.len() != rows * cols {
        return Err(bad("cell shape"));
    }
    let eps = episodes(v, "eps", rows, cols)?;
    if eps.is_empty() {
        return Err(bad("need at least one episode"));
    }
    let cell = MicroCell {
        name: "deep.cell".into(),
        rows,
        cols,
        weights: w.iter().map(|x| *x as f32).collect(),
    };
    cell.validate()?;
    let mut all = eps.clone();
    for (i, e) in eps.iter().enumerate() {
        all.extend(dreaming::counterfactuals(
            e,
            n_cf,
            amp,
            seed ^ (i as u64).wrapping_mul(0x1000_0001),
        ));
    }
    let codes = dreaming::ternary_step(&cell, &all);
    let packed = dreaming::pack_trits(&codes);
    let round = dreaming::unpack_trits(&packed, codes.len())? == codes;
    let before = dreaming::loss(&cell.weights, rows, cols, &all);
    // Backtracking line search along the ternary direction: halve the step until the loss falls.
    let (mut lr, mut after, mut used) = (0.05f32, before, 0.0f32);
    for _ in 0..14 {
        let cand: Vec<f32> = cell
            .weights
            .iter()
            .zip(&codes)
            .map(|(a, c)| a + lr * *c as f32)
            .collect();
        let l = dreaming::loss(&cand, rows, cols, &all);
        if l < before {
            after = l;
            used = lr;
            break;
        }
        lr *= 0.5;
    }
    Ok(json!({
        "n_all": all.len(),
        "nonzero": codes.iter().filter(|c| **c != 0).count(),
        "packed_hex": hex::encode(&packed),
        "roundtrip": round,
        "loss_before": before,
        "loss_after": after,
        "lr": used as f64,
    }))
}

fn op_idle(v: &Value) -> Result<Value> {
    let after = uint(v, "idle_after_ms", 86_400_000)?;
    let ev = arr(v, "events")?;
    if ev.len() > 64 {
        return Err(bad("at most 64 events"));
    }
    let mut p = IdlePeriod::new(Duration::from_millis(after), 0);
    let (mut due, mut susp) = (Vec::new(), Vec::new());
    for e in ev {
        match text(e, "t")? {
            "advance" => p.advance(uint(e, "ms", 3_600_000)?),
            "note" => p.note(),
            "suspend" => {
                let d = p.due();
                if d {
                    p.mark_suspended(uint(e, "bytes", 1 << 40)?);
                }
                susp.push(d);
            }
            _ => return Err(bad("event must be advance, note or suspend")),
        }
        p.check()?;
        due.push(p.due());
    }
    Ok(
        json!({"due": due, "suspended": susp, "suspensions": p.suspensions, "released": p.released_bytes, "now": p.now_ms, "idle_ms": p.idle_ms()}),
    )
}

fn op_budget(v: &Value) -> Result<Value> {
    let q = text(v, "query")?;
    let wm = text(v, "wm")?;
    let c = nexus_packer::budget::task_complexity(q, wm);
    let (words, tokens) = nexus_packer::budget::budget_for(c);
    Ok(json!({"complexity": c as f64, "words": words, "tokens": tokens}))
}

fn packer_for(words: usize) -> nexus_packer::ContextPacker {
    let cfg = nexus_packer::PackerConfig {
        working_memory_word_budget: words,
        working_memory_token_budget: (words as f64 * 1.3).ceil() as usize,
        ..nexus_packer::PackerConfig::default()
    };
    nexus_packer::ContextPacker::new(cfg)
}

fn op_pack(v: &Value) -> Result<Value> {
    let turns: Vec<String> = arr(v, "turns")?
        .iter()
        .map(|t| {
            t.as_str()
                .filter(|s| s.len() <= MAX_TEXT)
                .map(str::to_string)
                .ok_or_else(|| bad("turn must be a short string"))
        })
        .collect::<Result<_>>()?;
    if turns.is_empty() || turns.len() > 24 {
        return Err(bad("1..=24 turns"));
    }
    let budget = uint(v, "budget_words", 400)?.max(20) as usize;
    let query = text(v, "query")?;
    let run = |words: usize| -> Result<(nexus_packer::PackedPrompt, usize)> {
        let store =
            nexus_store::NexusStore::open_in_memory().map_err(|e| bad(format!("store: {e}")))?;
        let mut p = packer_for(words);
        for (i, t) in turns.iter().enumerate() {
            p.push_message(
                format!("t{i}"),
                if i % 2 == 0 { "user" } else { "assistant" },
                t.clone(),
                None,
            );
        }
        let out = p
            .pack_prompt("deep-xi", query, &store)
            .map_err(|e| bad(format!("pack: {e}")))?;
        let kept = p.working_memory().len();
        Ok((out, kept))
    };
    let (p1, kept1) = run(budget)?;
    let (p2, _) = run(budget * 2)?;
    let heads: Vec<String> = [
        &p1.system_instructions,
        &p1.goal_and_constraints,
        &p1.stable_task_graph_slice,
        &p1.episodic_concepts,
        &p1.available_tool_engrams,
        &p1.dynamic_working_memory,
    ]
    .iter()
    .map(|s| s.lines().next().unwrap_or("").to_string())
    .collect();
    Ok(json!({
        "budget": budget,
        "turns_in": turns.len(),
        "kept": kept1,
        "heads": heads,
        "system": p1.system_instructions,
        "goal": p1.goal_and_constraints,
        "graph": p1.stable_task_graph_slice,
        "dynamic": p1.dynamic_working_memory,
        "full_len": p1.full_prompt.len(),
        "full_sha256": hex_sha(p1.full_prompt.as_bytes()),
        "prefix_hash": p1.prefix_hash,
        "prefix_hash_2x": p2.prefix_hash,
        "wm_words": p1.working_memory_words,
        "wm_words_2x": p2.working_memory_words,
    }))
}

// -----------------------------------------------------------------------------
// Independent checks
// -----------------------------------------------------------------------------

fn out_f64s(o: &Value, k: &str) -> Result<Vec<f64>> {
    o[k].as_array()
        .ok_or_else(|| bad(format!("verify: `{k}` missing")))?
        .iter()
        .map(|x| x.as_f64().ok_or_else(|| bad("verify: non-number")))
        .collect()
}
fn out_strs(o: &Value, k: &str) -> Result<Vec<String>> {
    o[k].as_array()
        .ok_or_else(|| bad(format!("verify: `{k}` missing")))?
        .iter()
        .map(|x| {
            x.as_str()
                .map(str::to_string)
                .ok_or_else(|| bad("verify: non-string"))
        })
        .collect()
}

pub fn verify_op(op: &str, input: &Value, o: &Value) -> Result<()> {
    match op {
        "fork_merge" => {
            let da = f64s(input, "delta_a", 64)?;
            let db = f64s(input, "delta_b", 64)?;
            let (ba, bb) = (bindings(input, "bind_a")?, bindings(input, "bind_b")?);
            let wa = (num(input, "w")? as f32).clamp(0.0, 1.0) as f64;
            let l = da.len().max(db.len());
            let (a, b) = (pad(&da, l), pad(&db, l));
            let ssm = out_f64s(o, "ssm")?;
            check(ssm.len() == l, "merged state width")?;
            for i in 0..l {
                // Reference Fisher-weighted interpolation (genesis state is all zeros).
                check(
                    close(ssm[i], wa * a[i] as f64 + (1.0 - wa) * b[i] as f64, 1e-5),
                    "merged state = w*A + (1-w)*B",
                )?;
            }
            let l2 = (0..l)
                .map(|i| (a[i] as f64 - b[i] as f64).powi(2))
                .sum::<f64>()
                .sqrt();
            check(
                close(o["diff_l2"].as_f64().unwrap_or(f64::NAN), l2, 1e-5),
                "diff L2 distance",
            )?;
            // Conflicts: keys bound in both branches to different values; A wins in the merge.
            let conf: Vec<String> = bb
                .iter()
                .filter(|(k, vb)| ba.get(*k).is_some_and(|va| va != *vb))
                .map(|(k, _)| k.clone())
                .collect();
            check(out_strs(o, "conflicts")? == conf, "conflict list")?;
            let mut merged = ba.clone();
            for (k, vb) in &bb {
                merged.entry(k.clone()).or_insert_with(|| vb.clone());
            }
            check(
                o["merged_bindings"] == map_to_json(&merged),
                "merged bindings: A wins conflicts, B adds the rest",
            )?;
            // genesis + A + B + merged (merged = A when B adds nothing and weights agree is still its own commit).
            check(
                o["ids_distinct"] == json!(true)
                    && o["head_is_merged"] == json!(true)
                    && o["merged_parent_is_a"] == json!(true),
                "commit graph flags",
            )?;
            check(
                o["commits"].as_u64() == Some(4),
                "genesis, A, B and the merge are four commits",
            )
        }
        "revert" => {
            let lesson = text(input, "lesson")?;
            check(
                o["checkout_is_genesis"] == json!(true),
                "checkout returns genesis",
            )?;
            check(
                o["child_parent_is_genesis"] == json!(true)
                    && o["head_is_child"] == json!(true)
                    && o["child_ne_genesis"] == json!(true),
                "lesson revert makes a new child",
            )?;
            check(
                o["child_ssm_abs_sum"].as_f64() == Some(0.0),
                "reverted state is the genesis state",
            )?;
            check(
                o["child_bindings"].as_u64() == Some(0),
                "reverted bindings are the genesis bindings",
            )?;
            check(
                out_strs(o, "lessons")? == vec![lesson.to_string()],
                "exactly the one lesson",
            )?;
            check(
                o["genesis_lessons"].as_u64() == Some(0),
                "the target commit is never edited",
            )?;
            check(
                o["commits"].as_u64() == Some(3),
                "genesis, work and the lesson child",
            )
        }
        "wire" => {
            let vec = f64s(input, "vec", 512)?;
            let want = manual_wire(&vec, num(input, "sigma")?);
            check(
                o["wire_len"].as_u64() == Some(10 + 4 * vec.len() as u64 + 4),
                "wire length is 10 + 4d + 4",
            )?;
            check(
                o["wire_len"].as_u64() == Some(want.len() as u64)
                    && o["sha256"].as_str() == Some(&hex_sha(&want)),
                "bytes equal an independent encoder",
            )?;
            let dec = out_f64s(o, "decoded")?;
            check(
                dec.len() == vec.len()
                    && dec
                        .iter()
                        .zip(&vec)
                        .all(|(d, x)| close(*d, (*x as f32) as f64, 1e-10)),
                "decode returns the f32 values exactly",
            )?;
            check(
                o["refused"] == json!([true, true, true, true]),
                "truncated, NaN, bad-magic and zero-width packets are refused",
            )
        }
        "relay" => {
            let vec = f64s(input, "vec", 512)?;
            let want = hex_sha(&manual_wire(&vec, num(input, "sigma")?));
            check(o["stable"] == json!(true), "no byte drifts on a relay hop")?;
            check(
                o["first_sha256"].as_str() == Some(&want)
                    && o["final_sha256"].as_str() == Some(&want),
                "final bytes equal the first encoding",
            )
        }
        "verify" => {
            let (d, t) = (u32s(input, "draft", 64)?, u32s(input, "top", 64)?);
            let n = d.len().min(t.len());
            let p = (0..n).take_while(|i| d[*i] == t[*i]).count();
            let (want, streak) = if p == n {
                (d[..n].to_vec(), n)
            } else {
                (t[..=p].to_vec(), p)
            };
            let acc: Vec<u32> = o["accepted"]
                .as_array()
                .ok_or_else(|| bad("verify: accepted"))?
                .iter()
                .map(|x| x.as_u64().unwrap_or(u64::MAX) as u32)
                .collect();
            check(
                acc == want && o["streak"].as_u64() == Some(streak as u64),
                "accepted prefix + correction token",
            )?;
            // Every accepted token is a verifier token: nothing the verifier did not choose survives.
            check(
                acc.iter().zip(&t).all(|(a, b)| a == b),
                "output tokens equal the verifier's tokens",
            )
        }
        "rounds" => {
            let len = uint(input, "target_len", 256)? as usize;
            let (k, seed) = (
                uint(input, "k", 16)?.max(1) as usize,
                uint(input, "seed", 1 << 40)?,
            );
            let em: Vec<u32> = o["emitted"]
                .as_array()
                .ok_or_else(|| bad("verify: emitted"))?
                .iter()
                .map(|x| x.as_u64().unwrap_or(u64::MAX) as u32)
                .collect();
            check(
                em.len() == len
                    && em
                        .iter()
                        .enumerate()
                        .all(|(i, t)| *t == target_token(seed, i)),
                "speculative decoding is lossless: output == target",
            )?;
            let rounds = o["rounds"].as_u64().unwrap_or(0) as usize;
            check(
                rounds >= len.div_ceil(k) && rounds <= len.max(1),
                "round count between ceil(L/K) and L",
            )?;
            check(
                close(
                    o["speedup"].as_f64().unwrap_or(0.0),
                    if rounds == 0 {
                        1.0
                    } else {
                        len as f64 / rounds as f64
                    },
                    1e-9,
                ),
                "speedup = L / rounds",
            )?;
            check(
                o["accepted_total"].as_u64().unwrap_or(u64::MAX) as usize <= len,
                "accepted drafts cannot exceed the length",
            )
        }
        "ternary" => {
            let (rows, cols) = (
                uint(input, "rows", 8)? as usize,
                uint(input, "cols", 8)? as usize,
            );
            let w: Vec<f64> = f64s(input, "w", 64)?
                .iter()
                .map(|x| (*x as f32) as f64)
                .collect();
            let eps = episodes(input, "eps", rows, cols)?;
            let (n_cf, amp, seed) = (
                uint(input, "n_cf", 6)? as usize,
                num(input, "amp")?.clamp(0.0, 0.5) as f32,
                uint(input, "seed", 1 << 40)?,
            );
            check(
                o["n_all"].as_u64() == Some((eps.len() * (1 + n_cf)) as u64),
                "episode count = base x (1 + variants)",
            )?;
            let mut all = eps.clone();
            for (i, e) in eps.iter().enumerate() {
                let cf = dreaming::counterfactuals(
                    e,
                    n_cf,
                    amp,
                    seed ^ (i as u64).wrapping_mul(0x1000_0001),
                );
                check(
                    cf.iter().all(|c| c.target == e.target),
                    "counterfactuals keep the verified target",
                )?;
                all.extend(cf);
            }
            let packed = hex::decode(o["packed_hex"].as_str().unwrap_or(""))
                .map_err(|_| bad("verify: hex"))?;
            let n = rows * cols;
            let codes = dreaming::unpack_trits(&packed, n)?;
            check(
                o["roundtrip"] == json!(true) && packed.len() == n.div_ceil(5),
                "1.6-bit packing: 5 codes per byte",
            )?;
            check(
                o["nonzero"].as_u64() == Some(codes.iter().filter(|c| **c != 0).count() as u64),
                "nonzero count",
            )?;
            // f64 reference gradient of the summed squared residual.
            let mut g = vec![0f64; n];
            for e in &all {
                for i in 0..rows {
                    let y: f64 = (0..cols).map(|j| w[i * cols + j] * e.input[j] as f64).sum();
                    let r = y - e.target[i] as f64;
                    for j in 0..cols {
                        g[i * cols + j] += r * e.input[j] as f64;
                    }
                }
            }
            let mean = g.iter().map(|x| x.abs()).sum::<f64>() / n as f64;
            for (c, gi) in codes.iter().zip(&g) {
                let near = (gi.abs() - mean).abs() <= 1e-3 * (1.0 + mean);
                if near {
                    continue;
                }
                if gi.abs() > mean && mean > 0.0 {
                    check(
                        *c as f64 == -gi.signum(),
                        "selected entries step against the gradient",
                    )?;
                } else {
                    check(*c == 0, "entries below the mean gradient stay zero")?;
                }
            }
            let lr = o["lr"].as_f64().unwrap_or(f64::NAN);
            let loss = |ww: &[f64]| -> f64 {
                let mut s = 0.0;
                for e in &all {
                    let mut t = 0.0;
                    for i in 0..rows {
                        let y: f64 = (0..cols)
                            .map(|j| ww[i * cols + j] * e.input[j] as f64)
                            .sum();
                        t += (y - e.target[i] as f64).powi(2);
                    }
                    s += t / rows as f64;
                }
                s / all.len() as f64
            };
            let (b0, a0) = (loss(&w), o["loss_after"].as_f64().unwrap_or(f64::NAN));
            check(
                close(o["loss_before"].as_f64().unwrap_or(f64::NAN), b0, 1e-4),
                "loss before recomputed in f64",
            )?;
            let cand: Vec<f64> = w
                .iter()
                .zip(&codes)
                .map(|(x, c)| ((*x as f32) + (lr as f32) * *c as f32) as f64)
                .collect();
            check(
                loss(&cand) <= b0 + 1e-6 * (1.0 + b0),
                "the ternary step does not raise the loss (f64 re-check)",
            )?;
            check(
                a0 <= o["loss_before"].as_f64().unwrap_or(f64::NAN) + 1e-12,
                "reported loss does not rise",
            )
        }
        "idle" => {
            let after = uint(input, "idle_after_ms", 86_400_000)?;
            let (mut now, mut last, mut mark, mut count, mut rel) =
                (0u64, 0u64, None::<u64>, 0u64, 0u64);
            let (mut due, mut susp) = (Vec::new(), Vec::new());
            for e in arr(input, "events")? {
                match text(e, "t")? {
                    "advance" => now += uint(e, "ms", 3_600_000)?,
                    "note" => last = now,
                    _ => {
                        let d = now - last >= after && mark != Some(last);
                        if d {
                            mark = Some(last);
                            count += 1;
                            rel += uint(e, "bytes", 1 << 40)?;
                        }
                        susp.push(d);
                    }
                }
                due.push(now - last >= after && mark != Some(last));
            }
            check(
                o["due"] == json!(due) && o["suspended"] == json!(susp),
                "due and suspended flags equal the reference state machine",
            )?;
            check(
                o["suspensions"].as_u64() == Some(count)
                    && o["released"].as_u64() == Some(rel)
                    && o["now"].as_u64() == Some(now)
                    && o["idle_ms"].as_u64() == Some(now - last),
                "counters",
            )
        }
        "budget" => {
            let c = o["complexity"].as_f64().unwrap_or(f64::NAN);
            check((0.0..=1.0).contains(&c), "complexity in [0, 1]")?;
            let words = o["words"].as_u64().unwrap_or(0) as usize;
            let want = if c < 0.05 {
                250.0
            } else {
                (250.0 + c * 1750.0).round()
            };
            check(
                (words as f64 - want).abs() <= 1.0,
                "words = 250 + c x 1750 (dead zone below 0.05)",
            )?;
            check(
                (250..=2000).contains(&words),
                "budget clamped to 250..=2000 words",
            )?;
            check(
                o["tokens"].as_u64() == Some((words as f64 * 1.3).ceil() as u64),
                "tokens = ceil(1.3 x words)",
            )?;
            // Monotone: a query that is a strict superset of asks never scores lower.
            let longer = format!("{}\n- refactor across the codebase end to end\n- migrate every file in src/a.rs src/b.rs src/c.rs", text(input, "query")?);
            check(
                nexus_packer::budget::task_complexity(&longer, text(input, "wm")?) as f64 >= c,
                "adding asks and paths never lowers complexity",
            )
        }
        "pack" => {
            let turns: Vec<&str> = arr(input, "turns")?
                .iter()
                .filter_map(Value::as_str)
                .collect();
            let heads = out_strs(o, "heads")?;
            let want = [
                "[SYSTEM_INSTRUCTIONS]",
                "[GOAL_AND_CONSTRAINTS]",
                "[STABLE_TASK_GRAPH_SLICE]",
                "[EPISODIC_CONCEPTS]",
                "[AVAILABLE_TOOL_ENGRAMS]",
                "[DYNAMIC_WORKING_MEMORY]",
            ];
            check(heads == want, "six sections in strict order")?;
            // Prefix hash recomputed from sections 1-3 (KV-cache prefix stability).
            let canon = format!(
                "{}\n{}\n{}",
                text(o, "system")?,
                text(o, "goal")?,
                text(o, "graph")?
            );
            check(
                o["prefix_hash"].as_str() == Some(&hex_sha(canon.as_bytes())),
                "prefix_hash = SHA-256 of sections 1-3",
            )?;
            check(
                o["prefix_hash"] == o["prefix_hash_2x"],
                "the prefix hash does not move with the working-memory budget",
            )?;
            // Dynamic section: kept turns are an in-order subset of the input and the newest is kept.
            let dynamic = text(o, "dynamic")?;
            let lines: Vec<&str> = dynamic
                .lines()
                .skip(1)
                .filter(|l| l.starts_with("- ["))
                .collect();
            let mut at = 0usize;
            let mut words = 0usize;
            let mut kept_inputs = 0usize;
            for l in &lines {
                let content = l.split_once("]: ").map(|x| x.1).unwrap_or("");
                words += content.split_whitespace().count();
                if l.contains("id=wm-preserved-signals") {
                    continue;
                }
                kept_inputs += 1;
                let pos = turns[at..]
                    .iter()
                    .position(|t| {
                        content == *t
                            || t.starts_with(content.split(" ... ").next().unwrap_or(content))
                    })
                    .map(|p| p + at);
                match pos {
                    Some(p) => at = p + 1,
                    None => return Err(bad("verify: kept turn is not an in-order input turn")),
                }
            }
            check(
                o["wm_words"].as_u64() == Some(words as u64),
                "working-memory word count matches the section text",
            )?;
            check(
                kept_inputs >= 1 && kept_inputs <= turns.len(),
                "at least the newest turn is kept",
            )?;
            check(
                at == turns.len()
                    || turns.last().is_some_and(|t| {
                        lines
                            .iter()
                            .any(|l| l.contains(t.split_whitespace().next().unwrap_or("")))
                    }),
                "newest turn is kept",
            )?;
            let budget = o["budget"].as_u64().unwrap_or(0);
            check(
                kept_inputs <= 1 || o["wm_words"].as_u64().unwrap_or(u64::MAX) <= budget,
                "more than one kept turn fits the word budget",
            )?;
            check(
                o["wm_words_2x"].as_u64().unwrap_or(0)
                    >= o["wm_words"].as_u64().unwrap_or(u64::MAX),
                "doubling the budget never keeps less",
            )
        }
        _ => Err(bad("unknown op")),
    }
}

// -----------------------------------------------------------------------------
// Topic wiring
// -----------------------------------------------------------------------------

impl RecordTopic for XiDeepTopic {
    fn domain_topic(self) -> (u8, u8) {
        (
            11,
            XI_DEEP_TOPICS.iter().position(|t| *t == self).unwrap_or(0) as u8,
        )
    }
    fn slug(self) -> &'static str {
        match self {
            Self::GitCycle => "xi_0_cog_git",
            Self::LatentBus => "xi_1_latent_bus",
            Self::SelfDraft => "xi_2_self_draft",
            Self::Dream => "xi_3_dream_idle",
            Self::Packer => "xi_4_packer",
        }
    }
    fn ops(self) -> &'static [&'static str] {
        match self {
            Self::GitCycle => &["fork_merge", "revert"],
            Self::LatentBus => &["wire", "relay"],
            Self::SelfDraft => &["verify", "rounds"],
            Self::Dream => &["ternary", "idle"],
            Self::Packer => &["budget", "pack"],
        }
    }
    fn config(self, copy: u8) -> Result<DeepConfig> {
        if !(1..=8).contains(&copy) {
            return Err(bad("deep: copy must be 1..=8"));
        }
        let c = copy as f64;
        let mut p = BTreeMap::new();
        p.insert("gain".to_string(), 0.5 + 0.02 * c);
        p.insert("size".to_string(), 3.0 + c);
        p.insert("scale".to_string(), 0.5 + 0.25 * c);
        p.insert("tau".to_string(), 0.05 * c);
        let (d, t) = self.domain_topic();
        Ok(DeepConfig {
            copy,
            seed: (d as u64) << 32 | (t as u64) << 16 | copy as u64,
            params: p,
        })
    }
    fn run_op(self, op: &str, input: &Value) -> Result<Value> {
        run_op(op, input)
    }
    fn record(self, cfg: &DeepConfig, k: u64) -> Result<Value> {
        let ops = self.ops();
        let op = ops[(k as usize) % ops.len()];
        let s = mix(cfg.seed, k + 1);
        let size = param(cfg, "size")? as usize;
        let scale = param(cfg, "scale")?;
        let pick = |i: u64, n: u64| mix(s, i) % n;
        let v = match op {
            "fork_merge" => {
                let l = size + 2;
                let keys = ["goal", "file", "mode", "owner", "lang"];
                let mk = |off: u64| -> Value {
                    Value::Object(
                        (0..3u64)
                            .map(|i| {
                                (
                                    keys[pick(off + i, 5) as usize].to_string(),
                                    json!(format!("v{}", pick(off + 10 + i, 3))),
                                )
                            })
                            .collect(),
                    )
                };
                let (mut ba, bb) = (mk(100), mk(200));
                let wsel = [0.25f64, 0.5, 0.75, 1.0][pick(1, 4) as usize];
                ba["rec"] = json!(format!("k{k}")); // every record differs (harness tombstone column)
                json!({"delta_a": seeded(s, l, scale), "delta_b": seeded(mix(s, 7), l - 1, scale), "bind_a": ba, "bind_b": bb, "w": wsel})
            }
            "revert" => {
                json!({"delta": seeded(s, size + 1, scale), "lesson": format!("do not retry plan {k}: step {} failed", pick(2, 50)), "bind": {format!("note{k}"): "x"}})
            }
            "wire" | "relay" => {
                let d = 8 * (size + 4);
                let mut j =
                    json!({"vec": seeded(s, d, scale * 3.0), "sigma": pick(3, 100) as f64 / 100.0});
                if op == "relay" {
                    j["hops"] = json!(1 + pick(4, 6));
                }
                j
            }
            "verify" => {
                let n = size + 4;
                let top: Vec<u64> = (0..n as u64).map(|i| pick(10 + i, 30_000) + k).collect();
                let miss = pick(5, n as u64 + 2) as usize; // == n means a clean block
                let draft: Vec<u64> = top
                    .iter()
                    .enumerate()
                    .map(|(i, t)| if i == miss { t + 1 } else { *t })
                    .collect();
                json!({"draft": draft, "top": top})
            }
            "rounds" => {
                let errsel = [0u64, 10, 30, 60][pick(7, 4) as usize];
                json!({"target_len": 24 + 8 * size, "k": 2 + pick(6, 6), "err_pct": errsel, "seed": mix(s, 8) >> 30})
            }
            "ternary" => {
                let (rows, cols) = (2 + size % 3, 3 + size % 3);
                let eps: Vec<Value> = (0..2u64).map(|e| json!({"input": seeded(mix(s, 20 + e), cols, scale), "target": seeded(mix(s, 30 + e), rows, scale)})).collect();
                json!({"rows": rows, "cols": cols, "w": seeded(mix(s, 40), rows * cols, scale), "eps": eps, "n_cf": 1 + pick(9, 4), "amp": 0.05 + 0.05 * pick(11, 4) as f64, "seed": mix(s, 12) >> 30})
            }
            "idle" => {
                let after = 500 + pick(13, 5) * 500;
                let mut ev = vec![
                    json!({"t": "advance", "ms": after - 1}),
                    json!({"t": "suspend", "bytes": 1000 + k}),
                ];
                ev.extend([
                    json!({"t": "advance", "ms": 1}),
                    json!({"t": "suspend", "bytes": 4096 + k}),
                    json!({"t": "suspend", "bytes": 1}),
                    json!({"t": "note"}),
                    json!({"t": "advance", "ms": after}),
                    json!({"t": "suspend", "bytes": 77 + k}),
                ]);
                json!({"idle_after_ms": after, "events": ev})
            }
            "budget" => {
                let simple = pick(14, 2) == 0;
                let query = if simple {
                    format!("what is the capital of country number {k}?")
                } else {
                    format!("refactor src/a{k}.rs and src/b.rs across the codebase\n- migrate crates/x/lib.rs\n- rename every symbol\n```rust\nfn f() {{}}\n```")
                };
                json!({"query": query, "wm": format!("turn notes {k} see src/c.rs")})
            }
            "pack" => {
                let n = 4 + size;
                let turns: Vec<String> = (0..n as u64)
                    .map(|i| {
                        format!(
                            "turn {i} of record {k}: {}",
                            (0..(10 + pick(40 + i, 30)))
                                .map(|j| format!("w{}", pick(100 + i * 50 + j, 90)))
                                .collect::<Vec<_>>()
                                .join(" ")
                        )
                    })
                    .collect();
                json!({"turns": turns, "budget_words": 60 + 20 * pick(15, 6), "query": format!("summarise record {k}")})
            }
            _ => return Err(bad("unknown op")),
        };
        Ok(json!({"op": op, "in": v}))
    }
    fn verify(self, op: &str, input: &Value, output: &Value) -> Result<()> {
        // Re-run equality first (the output is the primitive's), then the independent check.
        let again = crate::fourth_mode_world_swe_profiles::canonical_floats(run_op(op, input)?);
        if &again != output {
            return Err(bad("verify: re-run differs"));
        }
        verify_op(op, input, output)
    }
}

/// Distinct kinds of unique-per-record markers are not needed here; kept for symmetry with other deep modules.
#[allow(dead_code)]
fn _unused(_: BTreeSet<u8>) {}
