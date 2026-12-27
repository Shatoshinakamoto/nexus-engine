//! **Not connected (PRC-78):** no program, route or page uses this module yet; only its tests or examples do.
// =============================================================================
// File: crates/nexus-runtime/src/decode_loop.rs
// Security: NIST SP 800-53 SI-10, CWE-20, CWE-400 (bounded steps/requests/prompts, fail-closed config validation).
// Purpose: Decode-loop rehearsal (`DL-01`, `N3`): compose the shipped paged-KV
//          stack end to end - `BatchScheduler` (`CB-01`) for admission,
//          preemption and finish, `PagedKvCache` (`PKV-01`) for page
//          bookkeeping, and the `paged_attention` reference kernel (`PA-01`)
//          for the per-step scoring - driven by a deterministic synthetic
//          scorer instead of model weights.
//
// What this proves, and what it does not:
//   - It proves the bookkeeping composes: pages allocated, shared, copied on
//     write, freed and re-used across a multi-request loop with preemption and
//     recomputation, and that the page tables the reference kernel gathers
//     through stay in sync with the cache's block tables.
//   - The per-step decode runs through the `PA-02` lane-blocked execution
//     kernel (`attention_lanes`), which is bit-identical to the reference for
//     any lane width - so the rehearsal exercises the execution shape too.
//   - It does NOT prove anything about model quality or speed: the scorer is a
//     fixed arithmetic function of position and token id, no weights are
//     loaded, no target-specific SIMD path runs, and no tokens/second number
//     is claimed. The
//     `N3` exit gate (measured tok/s against llama.cpp) stays open. This is a
//     wiring rehearsal, the engine equivalent of a integration test with a
//     synthetic model, not a serving loop.
//
// Security posture:
//   - CWE-400: hard caps on steps per run and on request counts; the loop
//     cannot run away (a run that does not finish by the cap reports honestly
//     instead of hanging).
//   - CWE-20: every id, prompt and configuration value is validated fail
//     closed with fixed messages.
//   - Determinism: same requests in, same tokens out - including across
//     preemption and recompute, which a unit test asserts.
// Dependencies: crate::batch (CB-01), crate::paged_kv (PKV-01),
//   crate::paged_attention (PA-01), serde (already pinned).
// =============================================================================

//! Decode-loop rehearsal over the paged KV stack (`DL-01`).

use serde::{Deserialize, Serialize};

use crate::batch::{BatchConfig, BatchScheduler};
use crate::paged_attention::{PageTable, PagedAttentionConfig, PagedKvPages};
use crate::paged_attention_kernel::attention_lanes;
use crate::paged_kv::{PagedKvCache, PagedKvConfig, KV_MAX_ID_CHARS};

/// Largest prompt the rehearsal accepts (`CWE-400`).
pub const DL_MAX_PROMPT: u32 = 512;
/// Largest `max_new` the rehearsal accepts (`CWE-400`).
pub const DL_MAX_NEW: u32 = 64;
/// Largest number of requests per run (`CWE-400`).
pub const DL_MAX_REQUESTS: usize = 32;
/// Largest number of scheduler steps per run; a run that needs more reports
/// `incomplete` honestly instead of looping forever (`CWE-400`, liveness).
pub const DL_MAX_STEPS: u32 = 4096;
/// Vocabulary of the synthetic scorer (small on purpose).
pub const DL_VOCAB: u32 = 256;
/// Lane width the rehearsal's decode uses through the `PA-02` execution
/// kernel (bit-exact to the reference for any width, by the kernel's contract).
pub const DL_KERNEL_LANES: usize = 4;

/// Rehearsal configuration. Validated fail closed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DecodeLoopConfig {
    /// Scheduler configuration (running cap, queue cap, watermark, victims).
    pub batch: BatchConfig,
    /// Page geometry: page size 1..=256, page count 1..=16384.
    pub page_size: u32,
    pub max_pages: u32,
    /// Steps after which the run reports `incomplete` instead of hanging.
    pub max_steps: u32,
}

impl Default for DecodeLoopConfig {
    fn default() -> Self {
        Self {
            batch: BatchConfig::default(),
            page_size: 8,
            max_pages: 64,
            max_steps: 512,
        }
    }
}

impl DecodeLoopConfig {
    /// Refuses every out-of-range value with a fixed message (`CWE-20`).
    pub fn validate(&self) -> Result<(), String> {
        self.batch.validate()?;
        if self.page_size == 0 || self.page_size > 256 {
            return Err("page_size must be 1..=256".to_string());
        }
        if self.max_pages == 0 || self.max_pages > 16384 {
            return Err("max_pages must be 1..=16384".to_string());
        }
        if self.max_steps == 0 || self.max_steps > DL_MAX_STEPS {
            return Err(format!("max_steps must be 1..={DL_MAX_STEPS}"));
        }
        Ok(())
    }
}

/// One request of the rehearsal.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DecodeLoopRequest {
    /// Id (1..=64 chars, unique among active requests).
    pub id: String,
    /// Prompt token ids, each below `DL_VOCAB`.
    pub prompt: Vec<u32>,
    /// Stop after this many generated tokens.
    pub max_new: u32,
    /// Priority for the scheduler's victim policy.
    pub priority: u8,
}

/// The generated result of one request.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct GenerationRecord {
    pub id: String,
    /// Generated token ids in order.
    pub tokens: Vec<u32>,
    /// How often this request was preempted before it finished.
    pub preempted_before: u32,
    /// False when the run hit `max_steps` before this request finished.
    pub complete: bool,
}

/// The whole run's report.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct DecodeLoopReport {
    pub generations: Vec<GenerationRecord>,
    pub steps_used: u32,
    pub incomplete: bool,
    /// Cache snapshot after the run (should show zero used pages when every
    /// request finished).
    pub pages_used_after: u32,
}

/// The deterministic synthetic scorer: position `p` with token id `t` gets
/// K row `[f(p), g(t)]` and V row `[h(t), f(p)]`, all small fixed integers, so
/// the attention output (and therefore the next token) is an arithmetic
/// function of the context - stable across recomputation by construction.
fn kv_rows(pos: u32, token: u32) -> ([f64; 2], [f64; 2]) {
    let p = f64::from(pos % 64);
    let t = f64::from(token % DL_VOCAB);
    let k = [p / 8.0, ((t % 16.0) - 8.0) / 8.0];
    let v = [(t % 8.0) / 4.0 - 1.0, p / 16.0];
    (k, v)
}

/// The next token: attention over the sequence's own context with the query
/// derived from the last token, then argmax-free arithmetic mapping - a fixed
/// affine map of the attention output into the vocabulary, deterministic.
fn next_token(pages: &PagedKvPages, table: &PageTable, last: u32) -> Result<u32, String> {
    let t = f64::from(last % DL_VOCAB);
    let q = [(t % 16.0 - 8.0) / 8.0, (t % 8.0) / 4.0 - 1.0];
    let out = attention_lanes(pages, table, &q, DL_KERNEL_LANES)?;
    // Deterministic map into [0, DL_VOCAB): fixed-point of the output.
    let a = out[0].rem_euclid(1.0);
    let b = out[1].rem_euclid(1.0);
    let token = ((a * 16.0).floor() as u32) * 16 + ((b * 16.0).floor() as u32);
    Ok(token % DL_VOCAB)
}

/// Runs the rehearsal: admission, per-step decode through the reference
/// attention, preemption with recompute, and finish, over one shared cache.
pub fn run(
    cfg: DecodeLoopConfig,
    requests: Vec<DecodeLoopRequest>,
) -> Result<DecodeLoopReport, String> {
    cfg.validate()?;
    if requests.is_empty() || requests.len() > DL_MAX_REQUESTS {
        return Err(format!("requests must be 1..={DL_MAX_REQUESTS}"));
    }
    for r in &requests {
        if r.id.is_empty() || r.id.chars().count() > KV_MAX_ID_CHARS {
            return Err(format!(
                "request id must be 1..={KV_MAX_ID_CHARS} characters"
            ));
        }
        if r.prompt.is_empty() || r.prompt.len() as u64 > u64::from(DL_MAX_PROMPT) {
            return Err(format!("prompt length must be 1..={DL_MAX_PROMPT}"));
        }
        if r.prompt.iter().any(|t| *t >= DL_VOCAB) {
            return Err(format!("token ids must be 0..={DL_VOCAB}"));
        }
        if r.max_new == 0 || r.max_new > DL_MAX_NEW {
            return Err(format!("max_new must be 1..={DL_MAX_NEW}"));
        }
    }
    let ids: Vec<&str> = requests.iter().map(|r| r.id.as_str()).collect();
    if ids.iter().collect::<std::collections::BTreeSet<_>>().len() != ids.len() {
        return Err("request ids must be unique".to_string());
    }

    let cache = PagedKvCache::new(PagedKvConfig {
        page_size: cfg.page_size,
        max_pages: cfg.max_pages,
        max_sequences: 64,
    })?;
    let mut sched = BatchScheduler::new(cfg.batch.clone(), cache)?;
    let att_cfg = PagedAttentionConfig {
        page_size: cfg.page_size as usize,
        head_dim: 2,
        max_pages: cfg.max_pages as usize,
    };
    let mut pages = PagedKvPages::new(att_cfg)?;

    let max_new_by_id: std::collections::BTreeMap<String, u32> =
        requests.iter().map(|r| (r.id.clone(), r.max_new)).collect();
    let prompt_by_id: std::collections::BTreeMap<String, Vec<u32>> = requests
        .iter()
        .map(|r| (r.id.clone(), r.prompt.clone()))
        .collect();
    let mut last: std::collections::BTreeMap<String, u32> = std::collections::BTreeMap::new();
    let mut generated: std::collections::BTreeMap<String, Vec<u32>> =
        std::collections::BTreeMap::new();
    let mut finished: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();

    for r in &requests {
        sched.enqueue(crate::batch::BatchRequest {
            id: r.id.clone(),
            prompt_tokens: r.prompt.len() as u32,
            max_new: r.max_new,
            priority: r.priority,
        })?;
    }

    // Writes one token's KV rows through both the cache bookkeeping and the
    // page storage, so the block table and the kernel's gather stay in sync.
    fn write_token(
        sched: &mut BatchScheduler,
        pages: &mut PagedKvPages,
        id: &str,
        token: u32,
        pos: u32,
    ) -> Result<(), String> {
        sched.cache_mut().append(id, 1)?;
        write_rows_at(sched, pages, id, token, pos)
    }

    // Writes the KV rows for one position without touching the cache length:
    // used for prompt seeding, because admission already appended the whole
    // prompt to the cache. Without this split the rehearsal would double-count
    // the prompt and the gather would read phantom positions.
    fn write_rows_at(
        sched: &mut BatchScheduler,
        pages: &mut PagedKvPages,
        id: &str,
        token: u32,
        pos: u32,
    ) -> Result<(), String> {
        let (page, offset) = sched
            .cache_mut()
            .page_of(id, pos)
            .map_err(|e| format!("page lookup failed: {e}"))?;
        let (k, v) = kv_rows(pos, token);
        if pages.k_page(page).is_none() {
            pages.ensure_page(page)?;
        }
        pages.write_row(true, page, offset as usize, &k)?;
        pages.write_row(false, page, offset as usize, &v)?;
        Ok(())
    }

    // Seeds (or re-seeds, after a recompute preemption) one sequence's prompt
    // rows. Recompute resets the generation: the attempt starts over. Rows go
    // to the positions the cache already holds from admission - no appends.
    fn seed_prompt(
        sched: &mut BatchScheduler,
        pages: &mut PagedKvPages,
        id: &str,
        prompt: &[u32],
        last: &mut std::collections::BTreeMap<String, u32>,
        generated: &mut std::collections::BTreeMap<String, Vec<u32>>,
    ) -> Result<(), String> {
        generated.insert(id.to_string(), Vec::new());
        for (pos, t) in prompt.iter().enumerate() {
            let pos = pos as u32;
            last.insert(id.to_string(), *t);
            write_rows_at(sched, pages, id, *t, pos)?;
        }
        Ok(())
    }

    let mut steps_used: u32 = 0;
    let mut incomplete = false;
    while finished.len() < requests.len() {
        if steps_used >= cfg.max_steps {
            incomplete = true;
            break;
        }
        // One scheduler tick. A sequence that appears in the cache set now but
        // did not before is (re-)admitted: seed its prompt, resetting any
        // earlier attempt (recompute semantics).
        let before: Vec<String> = sched
            .cache_mut()
            .stats()
            .seqs
            .iter()
            .map(|s| s.seq_id.clone())
            .collect();
        // Service (preemption + admission) only: the loop drives the token
        // appends itself, so the scheduler must not decode blindly.
        let _report = sched.service()?;
        let after: Vec<String> = sched
            .cache_mut()
            .stats()
            .seqs
            .iter()
            .map(|s| s.seq_id.clone())
            .collect();
        for id in &after {
            if !before.contains(id) {
                let prompt = prompt_by_id
                    .get(id)
                    .ok_or_else(|| "internal: unknown admitted id".to_string())?;
                seed_prompt(
                    &mut sched,
                    &mut pages,
                    id,
                    prompt,
                    &mut last,
                    &mut generated,
                )?;
            }
        }
        steps_used += 1;

        // Decode one token per still-running sequence through the reference
        // kernel over its own page table, then write the new token's rows.
        let running: Vec<String> = sched
            .cache_mut()
            .stats()
            .seqs
            .iter()
            .map(|s| s.seq_id.clone())
            .collect();
        for id in &running {
            // A pool exhausted between the scheduler tick and this append is
            // resolved the same way `step` resolves it: preempt by recompute.
            // If this sequence is the victim, it skips this round.
            if !sched
                .cache_mut()
                .stats()
                .seqs
                .iter()
                .any(|s| s.seq_id == *id)
            {
                continue;
            }
            if sched.cache_mut().stats().pages_free == 0 {
                let _ = sched.ensure_decode_headroom();
                if !sched
                    .cache_mut()
                    .stats()
                    .seqs
                    .iter()
                    .any(|s| s.seq_id == *id)
                {
                    continue;
                }
            }
            let pos = sched
                .cache_mut()
                .stats()
                .seqs
                .iter()
                .find(|s| s.seq_id == *id)
                .map(|s| s.seq_len)
                .unwrap_or(0);
            let cur = match last.get(id) {
                Some(t) => *t,
                None => continue,
            };
            let page_size = sched.cache_mut().page_size();
            let mut entries = Vec::with_capacity((pos as usize).div_ceil(page_size as usize));
            for p in (0..pos).step_by(page_size as usize) {
                let (pg, _) = sched.cache_mut().page_of(id, p)?;
                entries.push(pg);
            }
            let table = PageTable {
                entries,
                seq_len: pos,
            };
            let token = next_token(&pages, &table, cur)?;
            last.insert(id.clone(), token);
            generated.entry(id.clone()).or_default().push(token);
            write_token(&mut sched, &mut pages, id, token, pos)?;
            let max_new = *max_new_by_id.get(id).unwrap_or(&u32::MAX);
            if generated.get(id).map(|g| g.len() as u32).unwrap_or(0) >= max_new {
                sched.retire(id)?;
                finished.insert(id.clone());
            }
        }
    }

    let generations = requests
        .iter()
        .map(|r| GenerationRecord {
            id: r.id.clone(),
            tokens: generated.get(&r.id).cloned().unwrap_or_default(),
            preempted_before: sched.preempt_count(&r.id),
            complete: finished.contains(&r.id),
        })
        .collect();
    let pages_used_after = sched.stats().1.pages_used;
    Ok(DecodeLoopReport {
        generations,
        steps_used,
        incomplete,
        pages_used_after,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::batch::VictimPolicy;

    fn cfg(max_pages: u32, watermark: u32) -> DecodeLoopConfig {
        DecodeLoopConfig {
            batch: BatchConfig {
                max_running: 8,
                max_queued: 16,
                watermark_pages: watermark,
                victim: VictimPolicy::Fifo,
            },
            page_size: 4,
            max_pages,
            max_steps: 1024,
        }
    }

    fn req(id: &str, prompt: Vec<u32>, max_new: u32) -> DecodeLoopRequest {
        DecodeLoopRequest {
            id: id.to_string(),
            prompt,
            max_new,
            priority: 0,
        }
    }

    #[test]
    fn config_and_requests_are_refused_not_clamped() {
        let mut bad = cfg(64, 2);
        bad.page_size = 0;
        assert!(bad.validate().err().unwrap().contains("page_size"));
        bad = cfg(64, 2);
        bad.max_steps = 0;
        assert!(bad.validate().err().unwrap().contains("max_steps"));
        let good = cfg(64, 2);
        assert!(run(good.clone(), vec![]).is_err(), "no requests");
        let mut long_prompt: Vec<u32> = Vec::new();
        for i in 0..(DL_MAX_PROMPT + 1) {
            long_prompt.push(i % DL_VOCAB);
        }
        assert!(
            run(good.clone(), vec![req("a", long_prompt, 1)]).is_err(),
            "prompt cap"
        );
        assert!(
            run(good.clone(), vec![req("a", vec![DL_VOCAB], 1)]).is_err(),
            "token range"
        );
        assert!(
            run(good.clone(), vec![req("a", vec![1], 0)]).is_err(),
            "max_new"
        );
        assert!(
            run(good, vec![req("a", vec![1], 1), req("a", vec![1], 1)]).is_err(),
            "dup ids"
        );
    }

    #[test]
    fn generation_is_deterministic_and_synced() {
        let c = cfg(64, 2);
        let requests = vec![req("a", vec![3, 17, 200], 6), req("b", vec![99, 1], 4)];
        let r1 = run(c.clone(), requests.clone()).expect("run 1");
        let r2 = run(c, requests).expect("run 2");
        assert_eq!(r1, r2, "same requests, same tokens");
        assert!(!r1.incomplete);
        for g in &r1.generations {
            assert_eq!(g.tokens.len(), if g.id == "a" { 6 } else { 4 });
            assert!(g.complete);
            assert!(g.tokens.iter().all(|t| *t < DL_VOCAB));
        }
        assert_eq!(
            r1.pages_used_after, 0,
            "finished requests freed their pages"
        );
    }

    #[test]
    fn preemption_and_recompute_reach_the_same_output() {
        // A wide prompt in a tight pool: the request is preempted at least
        // once and recomputed; its final tokens must equal a run in a roomy
        // pool (same scorer, same prompt => same tokens), which is exactly the
        // recompute guarantee.
        let wide = vec![5, 40, 130, 7, 250, 60];
        let tight = DecodeLoopConfig {
            batch: BatchConfig {
                max_running: 4,
                max_queued: 16,
                watermark_pages: 1,
                victim: VictimPolicy::Fifo,
            },
            page_size: 4,
            max_pages: 10,
            max_steps: 1024,
        };
        let roomy = DecodeLoopConfig {
            batch: BatchConfig {
                max_running: 4,
                max_queued: 16,
                watermark_pages: 1,
                victim: VictimPolicy::Fifo,
            },
            page_size: 4,
            max_pages: 512,
            max_steps: 1024,
        };
        let a = vec![
            req("p1", wide.clone(), 8),
            req("p2", vec![9, 88, 3, 140], 8),
            req("p3", vec![2, 2, 2], 8),
        ];
        let tight_run = run(tight, a.clone()).expect("tight run");
        let roomy_run = run(roomy, a).expect("roomy run");
        // Recompute determinism is about tokens: the tight pool's preemptions
        // change the schedule (and the per-request preemption counts), never
        // the generated tokens.
        let tight_tokens: Vec<(String, Vec<u32>)> = tight_run
            .generations
            .iter()
            .map(|g| (g.id.clone(), g.tokens.clone()))
            .collect();
        let roomy_tokens: Vec<(String, Vec<u32>)> = roomy_run
            .generations
            .iter()
            .map(|g| (g.id.clone(), g.tokens.clone()))
            .collect();
        assert_eq!(
            tight_tokens, roomy_tokens,
            "recompute preemption must not change outputs"
        );
        assert!(tight_run.generations.iter().all(|g| g.complete));
        // The tight pool really did preempt (the test must not pass vacuously).
        assert!(
            tight_run
                .generations
                .iter()
                .any(|g| g.preempted_before >= 1),
            "expected at least one preemption in the tight pool"
        );
        assert!(roomy_run
            .generations
            .iter()
            .all(|g| g.preempted_before == 0));
    }

    #[test]
    fn step_cap_reports_incomplete_honestly() {
        let c = DecodeLoopConfig {
            batch: BatchConfig {
                max_running: 2,
                max_queued: 4,
                watermark_pages: 0,
                victim: VictimPolicy::Fifo,
            },
            page_size: 2,
            max_pages: 8,
            max_steps: 3,
        };
        let r = run(
            c,
            vec![
                req("a", vec![1, 2, 3, 4], DL_MAX_NEW),
                req("b", vec![5, 6], DL_MAX_NEW),
            ],
        )
        .expect("run");
        assert!(r.incomplete, "3 steps cannot finish two 64-token runs");
        assert!(r.generations.iter().any(|g| !g.complete));
        assert!(r.steps_used <= 3, "steps bounded by the cap, never past it");
    }
}
