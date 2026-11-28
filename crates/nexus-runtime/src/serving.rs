// =============================================================================
// File: crates/nexus-runtime/src/serving.rs
// Purpose: Continuous-batching front end for one loaded engine (RRW1-09, `CB-01` wired into serving).
//          One scheduler thread owns a `BatchScheduler` over a `PagedKvCache` page budget and many `GenSession`s.
//          Every tick it admits queued requests under the KV budget, prefills new prompts in small chunks,
//          advances each running request by one token (iteration-level scheduling, as in vLLM / Orca), preempts
//          the latest arrival by recompute when KV pages run out, and releases pages of finished requests.
//          Callers (HTTP handlers on blocking threads) submit a request and receive tokens over a channel, so
//          `NexusEngine::generate*` keeps its blocking, streaming signature.
// Inputs/Outputs/Trust: prompts and sampling parameters already validated by the server; no network or file I/O.
// Security controls:
//   - CWE-400 / NIST SC-5: hard KV page budget, bounded running set and bounded queue; a request that can never
//     fit is refused at submit time instead of waiting forever; a full queue is refused (back-pressure).
//   - CWE-20: sequence ids are generated here (never caller text); sizes are checked before admission.
//   - CWE-362: all KV accounting happens on the single scheduler thread; callers only hold channels.
//   - CWE-754: a panic or error in one session is reported to that request only; other requests continue.
//   - Determinism: a preempted request is recomputed from scratch with the same seed and already-streamed tokens
//     are not sent twice, so output equals an uninterrupted serial run (asserted by tests).
// Honest scope: this is *iteration-level* batching. Each forward pass still handles one sequence (there is no
//   batched multi-sequence weight pass), so total throughput is not higher than serial decoding; the gains are a
//   hard memory budget, fair interleaving, back-pressure and preemption. Prefix sharing is not wired.
// Dependencies: crate::batch, crate::paged_kv (page accounting), crate::engine (sessions), std only.
// =============================================================================

//! Continuous batching in the served path.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{channel, Receiver, Sender};
use std::sync::{Arc, Weak};

use crate::batch::{BatchConfig, BatchRequest, BatchScheduler, VictimPolicy, BATCH_MAX_NEW};
use crate::engine::{
    BatchToken, GenSession, GenerationResult, InferenceState, NexusEngine, SpecOptions, StepPlan,
    KV_PAGE_TOKENS,
};
use crate::error::{Result, RuntimeError};
use crate::paged_kv::{PagedKvCache, PagedKvConfig};
use crate::sampler::GenParams;
use crate::MAX_BATCH_ITEMS;

/// Recompute preemptions after which a request is failed instead of retried (`CWE-400`).
pub const MAX_PREEMPTIONS: u32 = 4;

/// Upper bound for the configured KV token budget (`CWE-400`).
pub const MAX_BATCH_KV_TOKENS: u64 = 4 * 1024 * 1024;

/// Batching configuration. Off unless `NEXUS_BATCHING=1`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BatchingConfig {
    /// Master switch.
    pub enabled: bool,
    /// Requests decoded per tick.
    pub max_running: usize,
    /// Waiting requests allowed before new ones are refused.
    pub max_queued: usize,
    /// Total KV budget in tokens across all running requests (rounded to whole pages).
    pub kv_tokens: u64,
    /// Prompt tokens prefilled per request per tick.
    pub prefill_chunk: usize,
}

impl Default for BatchingConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            max_running: 8,
            max_queued: 128,
            kv_tokens: 65_536,
            prefill_chunk: 32,
        }
    }
}

impl BatchingConfig {
    #[allow(clippy::field_reassign_with_default)] // RRB-071: style lint accepted, rewriting this code is out of scope for a formatting pass
    /// Reads `NEXUS_BATCHING` (`1`/`true` enables) and `NEXUS_BATCH_MAX_RUNNING`, `NEXUS_BATCH_MAX_QUEUED`,
    /// `NEXUS_BATCH_KV_TOKENS`, `NEXUS_BATCH_PREFILL_CHUNK`. Invalid values keep the defaults (`CWE-20`).
    pub fn from_env() -> Self {
        let mut c = Self::default();
        c.enabled = matches!(
            std::env::var("NEXUS_BATCHING").as_deref(),
            Ok("1") | Ok("true")
        );
        let get = |k: &str| {
            std::env::var(k)
                .ok()
                .and_then(|v| v.trim().parse::<u64>().ok())
        };
        if let Some(v) = get("NEXUS_BATCH_MAX_RUNNING") {
            c.max_running = v as usize;
        }
        if let Some(v) = get("NEXUS_BATCH_MAX_QUEUED") {
            c.max_queued = v as usize;
        }
        if let Some(v) = get("NEXUS_BATCH_KV_TOKENS") {
            c.kv_tokens = v;
        }
        if let Some(v) = get("NEXUS_BATCH_PREFILL_CHUNK") {
            c.prefill_chunk = v as usize;
        }
        if c.validate().is_err() {
            let enabled = c.enabled;
            c = Self::default();
            c.enabled = enabled;
        }
        c
    }

    /// Fails closed on out-of-range values.
    pub fn validate(&self) -> std::result::Result<(), String> {
        self.batch_config().validate()?;
        if self.kv_tokens < 4 * KV_PAGE_TOKENS as u64 || self.kv_tokens > MAX_BATCH_KV_TOKENS {
            return Err(format!(
                "kv_tokens must be {}..={MAX_BATCH_KV_TOKENS}",
                4 * KV_PAGE_TOKENS
            ));
        }
        if self.prefill_chunk == 0 || self.prefill_chunk > 4096 {
            return Err("prefill_chunk must be 1..=4096".into());
        }
        Ok(())
    }

    fn batch_config(&self) -> BatchConfig {
        BatchConfig {
            max_running: self.max_running,
            max_queued: self.max_queued,
            watermark_pages: 1,
            victim: VictimPolicy::Fifo,
        }
    }

    fn pages(&self) -> u32 {
        (self.kv_tokens.div_ceil(KV_PAGE_TOKENS as u64)) as u32
    }
}

#[allow(clippy::large_enum_variant)] // RRB-071: style lint accepted, rewriting this code is out of scope for a formatting pass
enum Event {
    Token(u32, String),
    Done(Result<GenerationResult>),
}

struct Submission {
    id: String,
    prompt_ids: Vec<u32>,
    params: GenParams,
    tx: Sender<Event>,
    cancel: Arc<AtomicBool>,
}

/// Cumulative scheduler counters (read by tests and diagnostics).
#[derive(Debug, Default)]
pub struct BatchingStats {
    pub admitted: AtomicU64,
    pub preempted: AtomicU64,
    pub finished: AtomicU64,
    pub refused: AtomicU64,
    pub peak_running: AtomicU64,
}

impl BatchingStats {
    /// Plain-number snapshot for JSON.
    pub fn snapshot(&self) -> serde_json::Value {
        let g = |a: &AtomicU64| a.load(Ordering::Relaxed);
        serde_json::json!({
            "admitted": g(&self.admitted), "preempted": g(&self.preempted), "finished": g(&self.finished),
            "refused": g(&self.refused), "peak_running": g(&self.peak_running),
        })
    }
}

/// Handle held by the engine; dropping the engine drops the sender and stops the scheduler thread.
pub struct BatchHandle {
    tx: Sender<Submission>,
    next_id: AtomicU64,
    stats: Arc<BatchingStats>,
}

impl BatchHandle {
    /// Counters of the scheduler thread.
    pub fn stats(&self) -> &BatchingStats {
        &self.stats
    }

    /// Submits a request and blocks (calling `on_token` on this thread) until the scheduler finishes it.
    /// `on_token` returning `false` cancels the request exactly like the serial path.
    pub fn run<F: FnMut(u32, &str) -> bool>(
        &self,
        prompt_ids: Vec<u32>,
        params: &GenParams,
        mut on_token: F,
    ) -> Result<GenerationResult> {
        let (etx, erx): (Sender<Event>, Receiver<Event>) = channel();
        let cancel = Arc::new(AtomicBool::new(false));
        // SECURITY: ids are generated, never taken from request text (CWE-20); they are unique per process.
        let id = format!("r{}", self.next_id.fetch_add(1, Ordering::Relaxed));
        self.tx
            .send(Submission {
                id,
                prompt_ids,
                params: params.clone(),
                tx: etx,
                cancel: Arc::clone(&cancel),
            })
            .map_err(|_| RuntimeError::InvalidInput("batching scheduler is not running".into()))?;
        loop {
            match erx.recv() {
                Ok(Event::Token(t, piece)) => {
                    if !on_token(t, &piece) {
                        cancel.store(true, Ordering::Relaxed);
                    }
                }
                Ok(Event::Done(r)) => return r,
                Err(_) => {
                    return Err(RuntimeError::InvalidInput(
                        "batching scheduler stopped".into(),
                    ));
                }
            }
        }
    }
}

struct Pending {
    prompt_ids: Vec<u32>,
    params: GenParams,
    tx: Sender<Event>,
    cancel: Arc<AtomicBool>,
    /// Callbacks already delivered to the caller; replayed ones are suppressed after a preemption.
    delivered: usize,
}

struct Active<'e> {
    session: GenSession<'e>,
    /// Callbacks produced by this incarnation of the session so far.
    produced: usize,
}

impl NexusEngine {
    /// Counters of the batching scheduler, `None` when batching is off.
    pub fn batching_stats(&self) -> Option<&BatchingStats> {
        self.batcher.get().map(BatchHandle::stats)
    }

    /// Attaches a continuous-batching scheduler to this engine. Afterwards `generate`/`generate_chat` are served
    /// through it. Call once per engine, right after wrapping it in an `Arc`.
    ///
    /// # Security
    /// The configuration is validated (`CWE-20`); the scheduler thread only holds a `Weak` reference while idle,
    /// so unloading the engine stops it (no leak, `CWE-404`).
    pub fn enable_batching(self: &Arc<Self>, cfg: BatchingConfig) -> Result<()> {
        cfg.validate().map_err(RuntimeError::InvalidInput)?;
        let cache = PagedKvCache::new(PagedKvConfig {
            page_size: KV_PAGE_TOKENS as u32,
            max_pages: cfg.pages(),
            max_sequences: cfg.max_running + cfg.max_queued + 8,
        })
        .map_err(RuntimeError::InvalidInput)?;
        let sched =
            BatchScheduler::new(cfg.batch_config(), cache).map_err(RuntimeError::InvalidInput)?;
        let (tx, rx) = channel::<Submission>();
        let stats = Arc::new(BatchingStats::default());
        let handle = BatchHandle {
            tx,
            next_id: AtomicU64::new(1),
            stats: Arc::clone(&stats),
        };
        if self.batcher.set(handle).is_err() {
            return Err(RuntimeError::InvalidInput(
                "batching already enabled for this engine".into(),
            ));
        }
        let weak = Arc::downgrade(self);
        std::thread::Builder::new()
            .name("nexus-batch".into())
            .spawn(move || scheduler_thread(weak, rx, sched, cfg, stats))
            .map_err(|e| {
                RuntimeError::InvalidInput(format!("cannot start scheduler thread: {e}"))
            })?;
        Ok(())
    }
}

fn scheduler_thread(
    weak: Weak<NexusEngine>,
    rx: Receiver<Submission>,
    mut sched: BatchScheduler,
    cfg: BatchingConfig,
    stats: Arc<BatchingStats>,
) {
    let mut pending: HashMap<String, Pending> = HashMap::new();
    loop {
        // Idle: block without holding the engine so it can be dropped.
        let first = match rx.recv() {
            Ok(s) => s,
            Err(_) => return,
        };
        let Some(engine) = weak.upgrade() else { return };
        let mut backlog = vec![first];
        let mut active: Vec<(String, Active<'_>)> = Vec::new();
        loop {
            // 1. Intake: everything that arrived since the last tick.
            while let Ok(s) = rx.try_recv() {
                backlog.push(s);
            }
            for s in backlog.drain(..) {
                intake(&engine, &mut sched, &mut pending, s, &stats);
            }
            // 2. Preemption and admission under the KV budget.
            let report = match sched.service() {
                Ok(r) => r,
                Err(e) => {
                    fail_all(
                        &mut pending,
                        &mut active,
                        &format!("scheduler failure: {e}"),
                    );
                    break;
                }
            };
            for id in &report.preempted {
                // Recompute preemption: drop the session; the scheduler already re-queued the request.
                active.retain(|(a, _)| a != id);
                stats.preempted.fetch_add(1, Ordering::Relaxed);
            }
            for id in &report.admitted {
                // SECURITY: a request that keeps being preempted can never finish inside this KV budget
                // (its own prompt + output exceed it): fail it instead of recomputing forever (CWE-400).
                if sched.preempt_count(id) >= MAX_PREEMPTIONS {
                    if let Some(p) = pending.remove(id) {
                        let _ = p.tx.send(Event::Done(Err(RuntimeError::InvalidInput(
                            "request does not fit the batching KV budget (preempted repeatedly)"
                                .into(),
                        ))));
                    }
                    let _ = sched.retire(id);
                    stats.refused.fetch_add(1, Ordering::Relaxed);
                    continue;
                }
                let Some(p) = pending.get(id) else { continue };
                match engine.begin_session(p.prompt_ids.clone(), &p.params, SpecOptions::off()) {
                    Ok(session) => {
                        active.push((
                            id.clone(),
                            Active {
                                session,
                                produced: 0,
                            },
                        ));
                        stats.admitted.fetch_add(1, Ordering::Relaxed);
                    }
                    Err(e) => {
                        if let Some(p) = pending.remove(id) {
                            let _ = p.tx.send(Event::Done(Err(e)));
                        }
                        let _ = sched.retire(id);
                    }
                }
            }
            stats
                .peak_running
                .fetch_max(active.len() as u64, Ordering::Relaxed);
            // 3. One iteration. Prefill chunks run per request (each is already one batched weight pass over its
            //    chunk); every decoding request then joins ONE batched forward over all of them, so the weights
            //    are read once per tick instead of once per request (the CPU form of continuous batching).
            let ids: Vec<String> = active.iter().map(|(i, _)| i.clone()).collect();
            let mut plans: Vec<(String, StepPlan)> = Vec::new();
            let mut finished: Vec<(String, std::result::Result<(), RuntimeError>)> = Vec::new();
            for id in ids {
                let Some(pos) = active.iter().position(|(i, _)| *i == id) else {
                    continue;
                };
                let needs_prefill = active[pos].1.session.needs_prefill();
                if !needs_prefill && !active[pos].1.session.is_done() {
                    // Decode needs one KV token of headroom; preempt (latest arrival first) if the pool is dry.
                    for victim in sched.ensure_decode_headroom() {
                        active.retain(|(a, _)| *a != victim);
                        plans.retain(|(i, _)| *i != victim);
                        stats.preempted.fetch_add(1, Ordering::Relaxed);
                    }
                    if !active.iter().any(|(i, _)| *i == id) {
                        continue; // this request was the victim; it is queued for recompute
                    }
                    if sched.cache_mut().append(&id, 1).is_err() {
                        continue; // no page this tick; retry next tick (headroom check above prevents spinning)
                    }
                }
                let pos = active.iter().position(|(i, _)| *i == id).expect("checked");
                let Some(p) = pending.get_mut(&id) else {
                    continue;
                };
                let (_, act) = &mut active[pos];
                let Active { session, produced } = act;
                let mut cb = |tok: u32, piece: &str| -> bool {
                    *produced += 1;
                    if *produced <= p.delivered {
                        return !p.cancel.load(Ordering::Relaxed); // replay after preemption: already sent
                    }
                    p.delivered += 1;
                    if p.tx.send(Event::Token(tok, piece.to_string())).is_err() {
                        return false;
                    }
                    !p.cancel.load(Ordering::Relaxed)
                };
                let outcome = if needs_prefill {
                    session.prefill(cfg.prefill_chunk).map(|_| ())
                } else {
                    match session.begin_step(&mut cb) {
                        Ok(Some(plan)) => {
                            plans.push((id.clone(), plan));
                            continue;
                        }
                        Ok(None) => Ok(()),
                        Err(e) => Err(e),
                    }
                };
                match outcome {
                    Err(e) => finished.push((id, Err(e))),
                    Ok(()) if session.is_done() => finished.push((id, Ok(()))),
                    Ok(()) => {}
                }
            }
            // 3b. One batched weight pass for every planned decode step, in groups bounded by MAX_BATCH_ITEMS
            //     (SECURITY: bounded work per call, CWE-400).
            let mut start = 0;
            while start < plans.len() {
                let mut end = start;
                let mut items = 0usize;
                while end < plans.len()
                    && (end == start || items + plans[end].1.tokens.len() <= MAX_BATCH_ITEMS)
                {
                    items += plans[end].1.tokens.len();
                    end += 1;
                }
                let group = &plans[start..end];
                let mut batch: Vec<BatchToken> = Vec::with_capacity(items);
                for (k, (_, plan)) in group.iter().enumerate() {
                    for (i, &t) in plan.tokens.iter().enumerate() {
                        batch.push(BatchToken {
                            state: k,
                            token: t,
                            pos: plan.pos + i,
                            want_logits: true,
                        });
                    }
                }
                let group_ids: Vec<&String> = group.iter().map(|(i, _)| i).collect();
                let mut states: Vec<&mut InferenceState> = Vec::with_capacity(group.len());
                // Pick each group member's state in group order (iteration order of `active` may differ).
                let mut by_id: HashMap<&str, &mut InferenceState> = active
                    .iter_mut()
                    .filter(|(i, _)| group_ids.contains(&i))
                    .map(|(i, a)| (i.as_str(), a.session.state_mut()))
                    .collect();
                for gid in &group_ids {
                    match by_id.remove(gid.as_str()) {
                        Some(st) => states.push(st),
                        None => break,
                    }
                }
                let result = if states.len() == group.len() {
                    engine.forward_batch(&mut states, &batch)
                } else {
                    Err(RuntimeError::InvalidInput(
                        "batched step lost a session".into(),
                    ))
                };
                drop(states);
                drop(by_id);
                match result {
                    Err(e) => {
                        let msg = e.to_string();
                        for (id, _) in group {
                            finished
                                .push((id.clone(), Err(RuntimeError::InvalidInput(msg.clone()))));
                        }
                    }
                    Ok(mut logits) => {
                        let mut off = 0usize;
                        for (id, plan) in group {
                            let n = plan.tokens.len();
                            let chain: Vec<Vec<f32>> = logits[off..off + n]
                                .iter_mut()
                                .map(|l| l.take().unwrap_or_default())
                                .collect();
                            off += n;
                            let Some(p) = pending.get_mut(id) else {
                                continue;
                            };
                            let Some((_, act)) = active.iter_mut().find(|(i, _)| i == id) else {
                                continue;
                            };
                            let Active { session, produced } = act;
                            let mut cb = |tok: u32, piece: &str| -> bool {
                                *produced += 1;
                                if *produced <= p.delivered {
                                    return !p.cancel.load(Ordering::Relaxed);
                                }
                                p.delivered += 1;
                                if p.tx.send(Event::Token(tok, piece.to_string())).is_err() {
                                    return false;
                                }
                                !p.cancel.load(Ordering::Relaxed)
                            };
                            match session.complete_step(plan.clone(), chain, &mut cb) {
                                Err(e) => finished.push((id.clone(), Err(e))),
                                Ok(()) if session.is_done() => finished.push((id.clone(), Ok(()))),
                                Ok(()) => {}
                            }
                        }
                    }
                }
                start = end;
            }
            // 3c. Retire finished or failed requests.
            for (id, res) in finished {
                let Some(pos) = active.iter().position(|(i, _)| *i == id) else {
                    continue;
                };
                let (_, act) = active.remove(pos);
                let Some(p) = pending.remove(&id) else {
                    continue;
                };
                let msg = match res {
                    Err(e) => Event::Done(Err(e)),
                    Ok(()) => {
                        let delivered = p.delivered;
                        let mut produced = act.produced;
                        let mut cb = |tok: u32, piece: &str| -> bool {
                            produced += 1;
                            if produced > delivered {
                                let _ = p.tx.send(Event::Token(tok, piece.to_string()));
                            }
                            true
                        };
                        Event::Done(Ok(act.session.finish(&mut cb)))
                    }
                };
                // Count before the caller can see the result, so a reader that has its answer also sees the counter.
                stats.finished.fetch_add(1, Ordering::Relaxed);
                let _ = sched.retire(&id);
                let _ = p.tx.send(msg);
            }
            if active.is_empty() && sched.queued_ids().is_empty() && backlog.is_empty() {
                // Idle again: drop the engine reference and block for the next request.
                if rx.try_recv().map(|s| backlog.push(s)).is_err() {
                    break;
                }
            }
        }
        drop(active);
    }
}

fn intake(
    engine: &NexusEngine,
    sched: &mut BatchScheduler,
    pending: &mut HashMap<String, Pending>,
    s: Submission,
    stats: &BatchingStats,
) {
    let max_new = s.params.max_tokens.clamp(1, BATCH_MAX_NEW as usize) as u32;
    let page = KV_PAGE_TOKENS as u64;
    let req = BatchRequest {
        id: s.id.clone(),
        prompt_tokens: s.prompt_ids.len().max(1) as u32,
        max_new,
        priority: 0,
    };
    // SECURITY: a prompt that could never fit the whole budget is refused now (CWE-400), not queued forever.
    let (_, kv) = sched.stats();
    let need = (s.prompt_ids.len() as u64).div_ceil(page) + 2;
    let err = if need > u64::from(kv.pages_total) {
        Some(format!(
            "prompt of {} tokens does not fit the batching KV budget ({} tokens)",
            s.prompt_ids.len(),
            u64::from(kv.pages_total) * page
        ))
    } else {
        sched.enqueue(req).err()
    };
    match err {
        Some(msg) => {
            stats.refused.fetch_add(1, Ordering::Relaxed);
            let _ = s.tx.send(Event::Done(Err(RuntimeError::InvalidInput(msg))));
        }
        None => {
            let _ = engine; // sessions are created at admission
            pending.insert(
                s.id,
                Pending {
                    prompt_ids: s.prompt_ids,
                    params: s.params,
                    tx: s.tx,
                    cancel: s.cancel,
                    delivered: 0,
                },
            );
        }
    }
}

fn fail_all(
    pending: &mut HashMap<String, Pending>,
    active: &mut Vec<(String, Active<'_>)>,
    msg: &str,
) {
    active.clear();
    for (_, p) in pending.drain() {
        let _ = p.tx.send(Event::Done(Err(RuntimeError::InvalidInput(
            msg.to_string(),
        ))));
    }
}
