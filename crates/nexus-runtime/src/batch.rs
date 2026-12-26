// =============================================================================
// File: crates/nexus-runtime/src/batch.rs
// Security: NIST SP 800-53 SI-10, CWE-20, CWE-190, CWE-400 (bounded running/queue caps, checked page math).
// Purpose: Continuous batching scheduler over the paged KV cache (`CB-01`, the
//          next `N3` slice after `PKV-01`): a deterministic scheduler that
//          admits queued requests into a bounded running set under a free-page
//          watermark, advances every running sequence one decode token per
//          step, preempts by recompute when pages run out, and releases the
//          pages of finished sequences.
//
// Design references (paraphrased; no code copied):
//   - vLLM V1 scheduler (`vllm/v1/core/sched/scheduler.py`, Apache 2.0):
//     a FIFO waiting queue drained into a bounded running set; allocation is
//     gated on free capacity before a request is admitted; when capacity runs
//     out, a victim is preempted - in priority mode the one with the largest
//     priority value and latest arrival, in FIFO mode the latest arrival - its
//     KV blocks are freed, its computed-token count resets to zero and it
//     re-enters the front of the waiting queue (recompute preemption); its
//     preemption count is reported.
//   - PagedAttention (arXiv:2309.06180, Kwon et al., SOSP 2023): block tables,
//     near-zero KV waste and flexible sharing, which `PKV-01` provides as
//     `PagedKvCache`.
//
// Honest scope: this schedules cache pages and token slots; it runs no model,
//   so it makes no throughput or latency claim and the `N3` exit gate (measured
//   tokens/second) stays open. Whole prompts are admitted or refused; chunked
//   prefill (vLLM's shared per-step token budget across partial prefills) is
//   deliberately not implemented. The callers that run a
//   model with it are the shared passes of `serving.rs` (`serve --max-sessions`)
//   and `decode_loop.rs`.
//
// Security posture:
//   - CWE-20: configuration and requests are validated fail closed with fixed
//     messages; nothing is clamped or partially served.
//   - CWE-400: hard caps on the running set, the queue, `max_new`, the finished
//     ring and the sequence ceiling inherited from `PagedKvConfig`.
//   - CWE-190: no arithmetic on token counts beyond comparisons; page math is
//     the audited code of `PagedKvCache`.
//   - R9 (default since 2026-12-07; `NEXUS_BATCH_ADMIT=fifo` restores FIFO):
//     admission takes the queued request with the shortest prompt instead of
//     the front; a request bypassed `ADMIT_MAX_SKIPS` times is admitted next,
//     so no request starves (CWE-400). Measured: short requests queued behind
//     long prompts finish 6.5x sooner, long ones and total time unchanged.
//   - Determinism: the running set is kept in arrival order, the queue is FIFO
//     (or shortest-first with the bounded bypass above),
//     and victim choice is a deterministic max over `(priority, arrival)`, so
//     the same request stream always produces the same schedule.
// Dependencies: crate::paged_kv (PKV-01), serde (already pinned).
// =============================================================================

//! Continuous batching scheduler over the paged KV cache (`CB-01`).

use std::collections::{BTreeMap, VecDeque};

use serde::{Deserialize, Serialize};

use crate::paged_kv::{KvCacheStats, PagedKvCache, PagedKvConfig, KV_MAX_ID_CHARS};

/// Largest running set (`CWE-400`).
pub const BATCH_MAX_RUNNING: usize = 128;
/// Largest waiting queue (`CWE-400`).
pub const BATCH_MAX_QUEUED: usize = 1024;
/// Largest `max_new` per request (`CWE-400`).
pub const BATCH_MAX_NEW: u32 = 4096;
/// Finished records kept for the report; the oldest is dropped beyond this.
pub const BATCH_FINISHED_RING: usize = 64;

/// Which running sequence is preempted first when pages run out.
///
/// `Fifo` preempts the latest arrival (vLLM's default). `Priority` preempts the
/// largest `priority` value first (larger = less important), ties broken by the
/// latest arrival, matching vLLM's `max(running, key=(priority, arrival_time))`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum VictimPolicy {
    /// Latest arrival first.
    Fifo,
    /// Largest priority value, then latest arrival.
    Priority,
}

/// R9: a queued request bypassed this many times by shortest-first admission is admitted next (no starvation).
pub const ADMIT_MAX_SKIPS: u32 = 8;

/// R9: shortest-prompt-first admission is the default; `NEXUS_BATCH_ADMIT=fifo` selects plain FIFO.
fn admit_shortest_from_env() -> bool {
    !std::env::var("NEXUS_BATCH_ADMIT").is_ok_and(|v| v.trim().eq_ignore_ascii_case("fifo"))
}

/// Scheduler configuration. Validated fail closed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BatchConfig {
    /// Sequences decoded per step.
    pub max_running: usize,
    /// Waiting requests allowed before new ones are refused.
    pub max_queued: usize,
    /// Admission stops while `pages_free <= watermark_pages`, so a step always
    /// leaves decode headroom (vLLM's watermark, applied to pages).
    pub watermark_pages: u32,
    /// Who is preempted first when the cache is exhausted.
    pub victim: VictimPolicy,
}

impl Default for BatchConfig {
    fn default() -> Self {
        Self {
            max_running: 8,
            max_queued: 128,
            watermark_pages: 2,
            victim: VictimPolicy::Fifo,
        }
    }
}

impl BatchConfig {
    /// Refuses every out-of-range value with a fixed message (`CWE-20`).
    pub fn validate(&self) -> Result<(), String> {
        if self.max_running == 0 || self.max_running > BATCH_MAX_RUNNING {
            return Err(format!("max_running must be 1..={BATCH_MAX_RUNNING}"));
        }
        if self.max_queued == 0 || self.max_queued > BATCH_MAX_QUEUED {
            return Err(format!("max_queued must be 1..={BATCH_MAX_QUEUED}"));
        }
        if self.watermark_pages > u32::from(u16::MAX) {
            return Err("watermark_pages must be at most 65535".to_string());
        }
        Ok(())
    }
}

/// One queued or running generation request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BatchRequest {
    /// Caller-chosen id (1..=64 chars; reuse is allowed once it is inactive).
    pub id: String,
    /// Prompt length in tokens (whole prompt admitted or refused).
    pub prompt_tokens: u32,
    /// Stop after this many generated tokens.
    pub max_new: u32,
    /// Larger is preempted sooner (`VictimPolicy::Priority` only).
    pub priority: u8,
}

#[derive(Debug, Clone, PartialEq)]
struct Running {
    id: String,
    prompt_len: u32,
    priority: u8,
    arrival: u64,
    generated: u32,
    max_new: u32,
}

/// One finished generation, as the report keeps it.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct FinishedRecord {
    pub id: String,
    pub generated: u32,
    /// How often this request was preempted before it finished.
    pub preempted_before: u32,
}

/// What one `step` did.
#[derive(Debug, Clone, Default, Serialize)]
pub struct StepReport {
    /// Ids admitted from the queue this step, in admission order.
    pub admitted: Vec<String>,
    /// Ids preempted (pages freed, requeued for recompute) this step.
    pub preempted: Vec<String>,
    /// Ids that finished this step.
    pub finished: Vec<String>,
    /// Decode tokens appended this step.
    pub decode_tokens: usize,
    /// Running set size after the step.
    pub running: usize,
    /// Queue length after the step.
    pub queued: usize,
}

/// Cumulative counters for the honesty report.
#[derive(Debug, Clone, Default, Serialize)]
pub struct BatchStats {
    pub admitted_total: u64,
    pub preempted_total: u64,
    pub finished_total: u64,
    pub running: usize,
    pub queued: usize,
    pub finished_ring: usize,
}

/// The scheduler. It owns the cache, so page accounting cannot drift.
#[derive(Debug, Clone, PartialEq)]
pub struct BatchScheduler {
    cfg: BatchConfig,
    cache: PagedKvCache,
    queue: VecDeque<BatchRequest>,
    running: Vec<Running>,
    finished: VecDeque<FinishedRecord>,
    preempt_counts: BTreeMap<String, u32>,
    /// R9: shortest-prompt-first admission (opt-in) and how often each queued request was bypassed.
    admit_shortest: bool,
    skips: BTreeMap<String, u32>,
    arrival_counter: u64,
    admitted_total: u64,
    preempted_total: u64,
    finished_total: u64,
}

impl BatchScheduler {
    /// Attaches the scheduler to a cache. The watermark is checked against the
    /// cache's real page count here, not just against the type bound (`CWE-20`).
    pub fn new(cfg: BatchConfig, cache: PagedKvCache) -> Result<Self, String> {
        cfg.validate()?;
        if cfg.watermark_pages >= cache.stats().pages_total {
            return Err("watermark_pages must be smaller than the cache page count".to_string());
        }
        Ok(Self {
            cfg,
            cache,
            queue: VecDeque::new(),
            running: Vec::new(),
            finished: VecDeque::new(),
            preempt_counts: BTreeMap::new(),
            admit_shortest: admit_shortest_from_env(),
            skips: BTreeMap::new(),
            arrival_counter: 0,
            admitted_total: 0,
            preempted_total: 0,
            finished_total: 0,
        })
    }

    /// R9 (arena `07-research-portfolio` R9, NX-14): turns shortest-prompt-first admission on or off for this
    /// scheduler (default on; `NEXUS_BATCH_ADMIT=fifo` at creation turns it off).
    pub fn set_admit_shortest(&mut self, on: bool) {
        self.admit_shortest = on;
    }

    /// Index of the queued request to admit next: the front in FIFO mode. In shortest-first mode, the earliest
    /// preempted request or request already bypassed [`ADMIT_MAX_SKIPS`] times, else the one with the shortest
    /// prompt (earliest on ties).
    fn next_admit(&self) -> Option<usize> {
        if self.queue.is_empty() {
            return None;
        }
        if !self.admit_shortest {
            return Some(0);
        }
        // A preempted request (put back at the front for recompute) or one bypassed too often goes first, in queue
        // order: otherwise shorter arrivals could keep a victim out until it hits MAX_PREEMPTIONS.
        if let Some(i) = self.queue.iter().position(|r| {
            self.preempt_counts.get(&r.id).copied().unwrap_or(0) > 0
                || self.skips.get(&r.id).copied().unwrap_or(0) >= ADMIT_MAX_SKIPS
        }) {
            return Some(i);
        }
        self.queue
            .iter()
            .enumerate()
            .min_by_key(|(i, r)| (r.prompt_tokens, *i))
            .map(|(i, _)| i)
    }

    fn check_id(&self, id: &str) -> Result<(), String> {
        if id.is_empty() || id.chars().count() > KV_MAX_ID_CHARS {
            return Err(format!(
                "request id must be 1..={KV_MAX_ID_CHARS} characters"
            ));
        }
        if self.running.iter().any(|r| r.id == id) || self.queue.iter().any(|r| r.id == id) {
            return Err("request id is already active".to_string());
        }
        Ok(())
    }

    /// Queues a request. The whole request is refused on any violation; nothing
    /// is partially queued (`CWE-20`).
    pub fn enqueue(&mut self, req: BatchRequest) -> Result<(), String> {
        self.check_id(&req.id)?;
        if self.queue.len() >= self.cfg.max_queued {
            return Err(format!(
                "queue is full (max_queued={})",
                self.cfg.max_queued
            ));
        }
        let ceiling = self.cache.max_sequence_tokens();
        if req.prompt_tokens == 0 || u64::from(req.prompt_tokens) > ceiling {
            return Err(format!("prompt_tokens must be 1..={ceiling}"));
        }
        if req.max_new == 0 || req.max_new > BATCH_MAX_NEW {
            return Err(format!("max_new must be 1..={BATCH_MAX_NEW}"));
        }
        self.preempt_counts.insert(req.id.clone(), 0);
        self.queue.push_back(req);
        Ok(())
    }

    /// Victim choice: the latest arrival in FIFO mode; the largest priority
    /// value, ties broken by the latest arrival, in priority mode.
    /// Deterministic in both.
    fn victim_index(&self) -> Option<usize> {
        match self.cfg.victim {
            VictimPolicy::Fifo => self.running.len().checked_sub(1),
            VictimPolicy::Priority => {
                let mut best: Option<(u8, u64, usize)> = None;
                for (i, r) in self.running.iter().enumerate() {
                    let key = (r.priority, r.arrival, i);
                    match best {
                        Some(b) if key.0 < b.0 || (key.0 == b.0 && key.1 < b.1) => {}
                        _ => best = Some(key),
                    }
                }
                best.map(|(_, _, i)| i)
            }
        }
    }

    /// Preempts victims until at least one page is free or nobody is left.
    /// Recompute semantics: the victim's pages are freed, its per-id preemption
    /// count grows, and it re-enters the front of the queue with its full
    /// original prompt (a later step re-prefills it from zero computed tokens).
    fn preempt_until_free(&mut self, report: &mut StepReport) {
        while self.cache.stats().pages_free == 0 {
            let Some(idx) = self.victim_index() else {
                break;
            };
            let victim = self.running.remove(idx);
            // SECURITY: the pool is scheduler-owned; a failed free here is a
            // bug, so the step refuses loudly instead of continuing with a
            // corrupt pool.
            if let Err(e) = self.cache.free_sequence(&victim.id) {
                debug_assert!(false, "free of a scheduler-owned sequence failed: {e}");
                break;
            }
            *self.preempt_counts.entry(victim.id.clone()).or_insert(0) += 1;
            self.queue.push_front(BatchRequest {
                id: victim.id.clone(),
                prompt_tokens: victim.prompt_len,
                max_new: victim.max_new,
                priority: victim.priority,
            });
            report.preempted.push(victim.id);
            self.preempted_total += 1;
        }
    }

    /// One scheduler tick without the decode: preemption and admission only.
    /// For callers that drive token appends themselves (the decode-loop
    /// rehearsal writes KV rows per generated token, so the scheduler must not
    /// append blindly); `step` is this plus the internal decode pass.
    pub fn service(&mut self) -> Result<StepReport, String> {
        let mut report = StepReport::default();
        self.preempt_until_free(&mut report);

        // Admission: FIFO from the queue, gated by the running cap, the free
        // page count and the watermark. A request that does not fit stops
        // admission (no reordering, no partial state).
        while self.running.len() < self.cfg.max_running {
            let Some(at) = self.next_admit() else {
                break;
            };
            let front = self.queue[at].clone();
            let stats = self.cache.stats();
            let pages_needed = front.prompt_tokens.div_ceil(self.cache.page_size());
            // SECURITY: admit only with one decode-token page of headroom, so a
            // freshly admitted sequence cannot thrash (get preempted before its
            // first decode) in a pool that fits its prompt exactly.
            let fits = stats.pages_free > self.cfg.watermark_pages
                && stats.pages_free >= pages_needed.saturating_add(1)
                && u64::from(front.prompt_tokens) <= self.cache.max_sequence_tokens();
            if !fits {
                break;
            }
            self.cache.allocate_sequence(&front.id)?;
            self.cache.append(&front.id, front.prompt_tokens)?;
            // R9: every request ahead of the admitted one was bypassed once (bounded by ADMIT_MAX_SKIPS).
            for r in self.queue.iter().take(at) {
                *self.skips.entry(r.id.clone()).or_insert(0) += 1;
            }
            self.skips.remove(&front.id);
            self.queue.remove(at);
            self.arrival_counter += 1;
            self.running.push(Running {
                id: front.id.clone(),
                prompt_len: front.prompt_tokens,
                priority: front.priority,
                arrival: self.arrival_counter,
                generated: 0,
                max_new: front.max_new,
            });
            report.admitted.push(front.id);
            self.admitted_total += 1;
        }
        report.running = self.running.len();
        report.queued = self.queue.len();
        Ok(report)
    }

    /// One scheduler tick: preempt if the pool is exhausted, admit from the
    /// queue, decode one token per running sequence (preempting mid-decode if
    /// the pool drains), finish sequences that reach `max_new`.
    pub fn step(&mut self) -> Result<StepReport, String> {
        let mut report = self.service()?;

        // Decode: one token per running sequence, over a snapshot of the ids in
        // arrival order. A sequence preempted earlier in the same loop is
        // skipped (its pages were freed and it was requeued). Before each
        // append, an exhausted pool triggers preemption, which may preempt the
        // sequence about to decode - exactly the victim a latest-arrival policy
        // picks - and the loop then skips it.
        let ids: Vec<String> = self.running.iter().map(|r| r.id.clone()).collect();
        let mut finished_ids: Vec<String> = Vec::new();
        for id in &ids {
            if !self.running.iter().any(|r| r.id == *id) {
                continue; // preempted earlier in this decode loop
            }
            if self.cache.stats().pages_free == 0 {
                self.preempt_until_free(&mut report);
                if !self.running.iter().any(|r| r.id == *id) {
                    continue; // this sequence was the victim
                }
            }
            self.cache.append(id, 1)?;
            report.decode_tokens += 1;
            let (generated, max_new) = {
                let entry = self
                    .running
                    .iter_mut()
                    .find(|r| r.id == *id)
                    .expect("checked above");
                entry.generated += 1;
                (entry.generated, entry.max_new)
            };
            if generated >= max_new {
                finished_ids.push(id.clone());
            }
        }
        for id in finished_ids {
            let Some(pos) = self.running.iter().position(|r| r.id == id) else {
                continue;
            };
            let entry = self.running.remove(pos);
            if let Err(e) = self.cache.free_sequence(&id) {
                return Err(format!("failed to free a finished sequence: {e}"));
            }
            let record = FinishedRecord {
                id: id.clone(),
                generated: entry.generated,
                preempted_before: self.preempt_counts.get(&id).copied().unwrap_or(0),
            };
            while self.finished.len() >= BATCH_FINISHED_RING {
                self.finished.pop_front();
            }
            self.finished.push_back(record);
            report.finished.push(id);
            self.finished_total += 1;
        }

        report.running = self.running.len();
        report.queued = self.queue.len();
        Ok(report)
    }

    /// Scheduler counters plus the cache snapshot, for the honesty report.
    pub fn stats(&self) -> (BatchStats, KvCacheStats) {
        (
            BatchStats {
                admitted_total: self.admitted_total,
                preempted_total: self.preempted_total,
                finished_total: self.finished_total,
                running: self.running.len(),
                queued: self.queue.len(),
                finished_ring: self.finished.len(),
            },
            self.cache.stats(),
        )
    }

    /// NTI-131: removes a request that is still waiting in the queue (its caller has gone), so it never takes a
    /// running slot or KV pages. Returns `false` when the id is not queued (running requests end through
    /// [`Self::retire`]). Holds no pages, so nothing else needs freeing (CWE-400).
    pub fn withdraw(&mut self, id: &str) -> bool {
        let Some(pos) = self.queue.iter().position(|r| r.id == id) else {
            return false;
        };
        self.queue.remove(pos);
        self.preempt_counts.remove(id);
        self.skips.remove(id);
        true
    }

    /// The queue, in FIFO order (read-only copy for tests and reports).
    pub fn queued_ids(&self) -> Vec<String> {
        self.queue.iter().map(|r| r.id.clone()).collect()
    }

    /// Mutable access to the owned cache, for callers that write KV rows
    /// alongside the scheduler's page bookkeeping (the decode-loop rehearsal).
    /// The scheduler stays authoritative for admission and preemption.
    pub fn cache_mut(&mut self) -> &mut PagedKvCache {
        &mut self.cache
    }

    /// Marks a running request finished from the outside: releases its pages
    /// and records it in the finished ring with its preemption count. Refused
    /// when the id is not running (`CWE-20`).
    pub fn retire(&mut self, id: &str) -> Result<(), String> {
        let Some(pos) = self.running.iter().position(|r| r.id == id) else {
            return Err("request is not running".to_string());
        };
        let entry = self.running.remove(pos);
        self.cache.free_sequence(id)?;
        let record = FinishedRecord {
            id: id.to_string(),
            generated: entry.generated,
            preempted_before: self.preempt_counts.get(id).copied().unwrap_or(0),
        };
        while self.finished.len() >= BATCH_FINISHED_RING {
            self.finished.pop_front();
        }
        self.finished.push_back(record);
        self.finished_total += 1;
        Ok(())
    }

    /// How often a request id was preempted so far (0 for unknown ids).
    pub fn preempt_count(&self, id: &str) -> u32 {
        self.preempt_counts.get(id).copied().unwrap_or(0)
    }

    /// Preempts until at least one page is free (or nothing is running), for
    /// external decoders about to append a token. Returns the preempted ids in
    /// preemption order; a caller must treat a preempted id it was about to
    /// decode as skipped this round (recompute re-seeds it on re-admission).
    pub fn ensure_decode_headroom(&mut self) -> Vec<String> {
        let mut report = StepReport::default();
        self.preempt_until_free(&mut report);
        report.preempted
    }

    /// The finished ring, oldest first (read-only copy for tests and reports).
    pub fn finished_records(&self) -> Vec<FinishedRecord> {
        self.finished.iter().cloned().collect()
    }
}

/// Default cache sizing for tests and for callers that want the scheduler's
/// own `PagedKvConfig::default()` cache.
pub fn default_cache() -> Result<PagedKvCache, String> {
    PagedKvCache::new(PagedKvConfig::default())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sched(max_pages: u32, watermark: u32, victim: VictimPolicy) -> BatchScheduler {
        let cache = PagedKvCache::new(PagedKvConfig {
            page_size: 8,
            max_pages,
            max_sequences: 16,
        })
        .expect("cache");
        BatchScheduler::new(
            BatchConfig {
                max_running: 4,
                max_queued: 8,
                watermark_pages: watermark,
                victim,
            },
            cache,
        )
        .expect("scheduler")
    }

    fn req(id: &str, prompt: u32, max_new: u32) -> BatchRequest {
        BatchRequest {
            id: id.to_string(),
            prompt_tokens: prompt,
            max_new,
            priority: 0,
        }
    }

    /// R9: shortest-first admission takes short prompts ahead of a long front request, and a request bypassed
    /// ADMIT_MAX_SKIPS times is admitted next even while shorter ones keep arriving (no starvation).
    #[test]
    fn shortest_first_admission_is_bounded() {
        let mut s = sched(256, 1, VictimPolicy::Fifo);
        assert!(
            s.admit_shortest || std::env::var("NEXUS_BATCH_ADMIT").is_ok(),
            "shortest-first by default"
        );
        s.enqueue(req("long", 100, 1)).unwrap();
        s.enqueue(req("s1", 5, 1)).unwrap();
        s.enqueue(req("s2", 3, 1)).unwrap();
        // max_running 4: all fit; admitted order is shortest first.
        let rep = s.service().unwrap();
        assert_eq!(
            rep.admitted,
            vec!["s2".to_string(), "s1".to_string(), "long".to_string()]
        );
        for id in ["s2", "s1", "long"] {
            s.retire(id).unwrap();
        }
        // Starvation bound: one slot free at a time, shorter requests keep arriving.
        s.enqueue(req("big", 100, 1)).unwrap();
        for k in 0..3 {
            s.enqueue(req(&format!("fill{k}"), 4, 1)).unwrap();
        }
        let first = s.service().unwrap().admitted; // 3 fills + big (4 slots)
        assert_eq!(first.last().map(String::as_str), Some("big"));
        for id in &first {
            s.retire(id).unwrap();
        }
        let mut s = sched(256, 1, VictimPolicy::Fifo);
        s.set_admit_shortest(true);
        s.enqueue(req("big", 100, 1)).unwrap();
        let mut admitted_big_after = None;
        for round in 0..20u32 {
            s.enqueue(req(&format!("x{round}"), 4, 1)).unwrap();
            // Keep exactly one slot free: fill the other three with long-lived requests first time only.
            if round == 0 {
                for k in 0..3 {
                    s.enqueue(req(&format!("hold{k}"), 2, 1)).unwrap();
                }
            }
            let got = s.service().unwrap().admitted;
            if got.iter().any(|g| g == "big") {
                admitted_big_after = Some(round);
                break;
            }
            for g in got.iter().filter(|g| g.starts_with('x')) {
                s.retire(g).unwrap();
            }
        }
        let round = admitted_big_after.expect("big must not starve");
        assert!(
            round <= ADMIT_MAX_SKIPS,
            "big admitted after {round} rounds"
        );
    }

    #[allow(clippy::field_reassign_with_default)] // RRB-071: style lint accepted, rewriting this code is out of scope for a formatting pass
    #[test]
    fn config_is_refused_out_of_range() {
        let cache = default_cache().expect("cache");
        let mut bad = BatchConfig::default();
        bad.max_running = 0;
        assert!(BatchScheduler::new(bad, cache.clone())
            .err()
            .unwrap()
            .contains("max_running"));
        bad = BatchConfig::default();
        bad.max_queued = 0;
        assert!(BatchScheduler::new(bad, cache)
            .err()
            .unwrap()
            .contains("max_queued"));
    }

    #[test]
    fn watermark_must_be_below_real_page_count() {
        let cache = PagedKvCache::new(PagedKvConfig {
            page_size: 8,
            max_pages: 4,
            max_sequences: 4,
        })
        .expect("cache");
        let cfg = BatchConfig {
            watermark_pages: 4,
            ..BatchConfig::default()
        };
        assert!(BatchScheduler::new(cfg, cache)
            .err()
            .unwrap()
            .contains("smaller than the cache page count"));
    }

    #[test]
    fn admission_is_fifo_under_the_running_cap() {
        let mut s = sched(16, 0, VictimPolicy::Fifo);
        for (i, id) in ["a", "b", "c"].iter().enumerate() {
            s.enqueue(req(id, 8, 3 + i as u32)).expect("enqueue");
        }
        let r = s.step().expect("step");
        assert_eq!(r.admitted, vec!["a", "b", "c"]);
        let r2 = s.step().expect("step2");
        assert!(r2.admitted.is_empty(), "nothing new to admit");
        let (st, _) = s.stats();
        assert_eq!(st.running, 3);
    }

    #[test]
    fn watermark_gates_admission() {
        // 8 pages; a 1-token prompt takes 1 page. With watermark 7, admission
        // needs free strictly above 7: the first request admits (8 > 7), after
        // which free is 7, which is not > 7, so the second stays queued.
        let mut s = sched(8, 7, VictimPolicy::Fifo);
        s.enqueue(req("a", 1, 4)).expect("enqueue");
        s.enqueue(req("b", 1, 4)).expect("enqueue");
        let r = s.step().expect("step");
        assert_eq!(r.admitted, vec!["a"]);
        assert_eq!(r.queued, 1);
        assert_eq!(s.queued_ids(), vec!["b"]);
    }

    #[test]
    fn requests_are_refused_not_clamped() {
        let mut s = sched(8, 0, VictimPolicy::Fifo);
        assert!(s.enqueue(req("", 1, 1)).is_err(), "empty id");
        let long = "x".repeat(KV_MAX_ID_CHARS + 1);
        assert!(s.enqueue(req(&long, 1, 1)).is_err(), "long id");
        s.enqueue(req("a", 1, 1)).expect("first");
        assert!(s.enqueue(req("a", 1, 1)).is_err(), "duplicate active id");
        assert!(s.enqueue(req("b", 0, 1)).is_err(), "zero prompt");
        assert!(
            s.enqueue(req("b", u32::MAX, 1)).is_err(),
            "prompt above ceiling"
        );
        assert!(s.enqueue(req("b", 1, 0)).is_err(), "zero max_new");
        assert!(
            s.enqueue(req("b", 1, BATCH_MAX_NEW + 1)).is_err(),
            "max_new cap"
        );
        // Admit "a" so the queue is empty, then fill it to the cap.
        let _ = s.step().expect("admit a");
        for i in 0..8 {
            s.enqueue(req(&format!("q{i}"), 1, 1)).expect("fill queue");
        }
        assert!(s.enqueue(req("overflow", 1, 1)).is_err(), "queue cap");
    }

    #[test]
    fn finishing_releases_pages_and_keeps_a_record() {
        let mut s = sched(8, 0, VictimPolicy::Fifo);
        s.enqueue(req("a", 8, 2)).expect("enqueue");
        // Admission and the first decode happen in the same step.
        let r = s.step().expect("admit step");
        assert_eq!(r.admitted, vec!["a"]);
        assert_eq!(r.decode_tokens, 1);
        let (_, cache) = s.stats();
        assert_eq!(cache.pages_used, 2);
        // The second decode reaches max_new and finishes in that step.
        let r2 = s.step().expect("finish step");
        assert_eq!(r2.finished, vec!["a"]);
        let (_, cache2) = s.stats();
        assert_eq!(cache2.pages_used, 0, "pages released on finish");
        let (st, _) = s.stats();
        assert_eq!(st.finished_total, 1);
        assert_eq!(st.finished_ring, 1);
        assert_eq!(s.finished_records()[0].generated, 2);
        // The id is reusable once it is inactive.
        s.enqueue(req("a", 8, 1)).expect("reuse after finish");
    }

    #[test]
    fn preemption_requeues_the_victim_for_recompute() {
        // Two sequences on a four-page pool: both fill one prompt page and grow
        // to two pages, which exhausts the pool mid-decode; the latest arrival
        // is preempted (FIFO victim), its pages are freed and it is requeued at
        // the front for a later recompute, and the next step re-admits it.
        let mut s = sched(4, 0, VictimPolicy::Fifo);
        s.enqueue(req("first", 8, 4)).expect("enqueue first");
        s.enqueue(req("second", 8, 4)).expect("enqueue second");
        let r = s.step().expect("admit and decode");
        assert_eq!(r.admitted, vec!["first", "second"]);
        assert_eq!(r.decode_tokens, 2, "both decoded once");
        assert!(r.preempted.is_empty());
        // Second step: the pool is exhausted; the victim is the latest arrival.
        let r2 = s.step().expect("preempt step");
        assert_eq!(r2.preempted, vec!["second"], "latest arrival preempted");
        let (st, cache) = s.stats();
        assert_eq!(st.preempted_total, 1);
        assert!(cache.pages_used <= cache.pages_total);
        // Run to completion: both finish; the records carry the preemption
        // counts (first was never the victim, second was each time the pool
        // drained while both grow).
        let mut first_rec = None;
        let mut second_rec = None;
        for _ in 0..256 {
            let _ = s.step().expect("run to completion");
            for rec in s.finished_records() {
                if rec.id == "first" {
                    first_rec = Some(rec);
                } else if rec.id == "second" {
                    second_rec = Some(rec);
                }
            }
            if first_rec.is_some() && second_rec.is_some() {
                break;
            }
        }
        let first_rec = first_rec.expect("first finished");
        let second_rec = second_rec.expect("second finished");
        assert_eq!(first_rec.generated, 4);
        let (st, _) = s.stats();
        assert_eq!(st.finished_total, 2);
        assert!(
            second_rec.preempted_before >= 1,
            "the victim was preempted at least once"
        );
        let (_, cache) = s.stats();
        assert_eq!(cache.pages_used, 0, "both released their pages");
    }

    #[test]
    fn priority_victim_is_the_least_important_latest_arrival() {
        // A three-page pool admits both (the admission gate keeps one decode
        // page of headroom), and the first decode exhausts it: the victim is
        // the largest priority value, not the latest arrival.
        let mut s = sched(3, 0, VictimPolicy::Priority);
        let mut hi = req("important", 8, 64);
        hi.priority = 1;
        let mut lo = req("expendable", 8, 64);
        lo.priority = 9;
        s.enqueue(hi).expect("enqueue hi");
        s.enqueue(lo).expect("enqueue lo");
        let r = s.step().expect("admit and decode");
        assert_eq!(r.admitted, vec!["important", "expendable"]);
        assert_eq!(
            r.preempted,
            vec!["expendable"],
            "largest priority preempted"
        );
        assert_eq!(r.decode_tokens, 1, "the important sequence decoded");
    }

    #[test]
    fn service_admits_without_decoding() {
        let mut s = sched(16, 0, VictimPolicy::Fifo);
        s.enqueue(req("a", 8, 4)).expect("enqueue");
        let r = s.service().expect("service");
        assert_eq!(r.admitted, vec!["a"]);
        assert_eq!(r.decode_tokens, 0, "service never decodes");
        let (_, cache) = s.stats();
        let seq = cache
            .seqs
            .iter()
            .find(|q| q.seq_id == "a")
            .expect("sequence");
        assert_eq!(seq.seq_len, 8, "exactly the prompt, nothing appended");
        // The decode pass stays available separately.
        let r2 = s.step().expect("step");
        assert_eq!(r2.decode_tokens, 1);
    }

    #[test]
    fn step_report_counters_track_the_set() {
        let mut s = sched(16, 0, VictimPolicy::Fifo);
        s.enqueue(req("a", 8, 1)).expect("enqueue");
        // Admission, one decode and the finish all land on the first step
        // (max_new = 1).
        let r = s.step().expect("step");
        assert_eq!(r.admitted.len(), 1);
        assert_eq!(r.decode_tokens, 1);
        assert_eq!(r.finished, vec!["a"]);
        assert_eq!(r.running, 0);
        assert_eq!(r.queued, 0);
        let r2 = s.step().expect("empty step");
        assert_eq!(r2.running, 0);
        assert_eq!(r2.decode_tokens, 0);
    }

    /// NTI-131: a queued request can be withdrawn (it never takes a slot or pages); a running or unknown one cannot.
    #[test]
    fn a_queued_request_can_be_withdrawn_but_not_a_running_one() {
        let mut s = BatchScheduler::new(
            BatchConfig {
                max_running: 1,
                ..BatchConfig::default()
            },
            default_cache().unwrap(),
        )
        .unwrap();
        for id in ["a", "b", "c"] {
            s.enqueue(req(id, 8, 8)).unwrap();
        }
        let r = s.service().unwrap();
        assert_eq!(r.admitted, vec!["a".to_string()]);
        assert!(!s.withdraw("a"), "running requests end through retire");
        assert!(!s.withdraw("zzz"));
        assert!(s.withdraw("b"));
        assert_eq!(s.queued_ids(), vec!["c".to_string()]);
        s.retire("a").unwrap();
        assert_eq!(s.service().unwrap().admitted, vec!["c".to_string()]);
    }
}
