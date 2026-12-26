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
// Scope: batching is off unless `NEXUS_BATCHING=1` or `serve --max-sessions N` turns it on. In every tick the running
//   requests that decode share one forward pass (`NexusEngine::forward_batch`), which reads each weight matrix once
//   for all of them; models that pass does not support (`batched_forward_supported`) run their items one by one.
//   Prompts are read in chunks, one request at a time. The prefix cache is off while batching is on, unless
//   `NEXUS_PREFIX_CACHE` turns it on; then requests share the pages of an equal prompt start.
// Dependencies: crate::batch, crate::paged_kv (page accounting), crate::engine (sessions), std only.
// =============================================================================

//! Continuous batching in the served path.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::mpsc::{channel, Receiver, Sender};
use std::sync::{Arc, Mutex, Weak};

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

/// Batching configuration. Off unless `NEXUS_BATCHING=1` or `serve --max-sessions N`.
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
    /// AR-18 (opt-in): prompt tokens prefilled per tick across ALL requests, first come first served; `0` = no
    /// global budget (each prefilling request gets `prefill_chunk` every tick, the old behaviour).
    pub prefill_budget: usize,
}

impl Default for BatchingConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            max_running: 8,
            max_queued: 128,
            kv_tokens: 65_536,
            prefill_chunk: 32,
            prefill_budget: 0,
        }
    }
}

/// Largest value `serve --max-sessions` accepts (the scheduler's `max_running`). Also the desktop's limit.
pub const MAX_CLI_SESSIONS: usize = 64;

/// Set once by `serve --max-sessions N`; read by [`BatchingConfig::from_env`] for every model loaded afterwards.
static CLI_MAX_SESSIONS: std::sync::OnceLock<usize> = std::sync::OnceLock::new();

/// Turns continuous batching on for this process with `n` requests running at once (RCR-13).
///
/// Call it once, before the server loads a model. `n` must be 1..=[`MAX_CLI_SESSIONS`].
///
/// # Errors
/// `InvalidInput` when `n` is out of range or a value was already set.
///
/// # Security
/// Range-checked (CWE-20, CWE-400): the KV page budget still bounds memory; this only sets how many requests share
/// a weight pass. Set-once, so nothing can change it while requests run (CWE-362).
pub fn set_cli_max_sessions(n: usize) -> std::result::Result<(), crate::RuntimeError> {
    if !(1..=MAX_CLI_SESSIONS).contains(&n) {
        return Err(crate::RuntimeError::InvalidInput(format!(
            "--max-sessions must be 1 to {MAX_CLI_SESSIONS}"
        )));
    }
    CLI_MAX_SESSIONS
        .set(n)
        .map_err(|_| crate::RuntimeError::InvalidInput("--max-sessions was already set".into()))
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
        if let Some(v) = get("NEXUS_BATCH_PREFILL_BUDGET") {
            c.prefill_budget = v as usize;
        }
        // RCR-13: `serve --max-sessions N` (set once at start) turns batching on with N running requests and wins
        // over the environment, so the desktop can switch it on through an ordinary runtime argument.
        if let Some(n) = CLI_MAX_SESSIONS.get() {
            c.enabled = true;
            c.max_running = *n;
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
        // SECURITY: bounded work per tick (CWE-400); 0 keeps the per-request chunk only.
        if self.prefill_budget > 65_536 {
            return Err("prefill_budget must be 0..=65536".into());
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
    mailbox: Arc<Mailbox>,
    /// RCR-5: this request's own LoRA adapter, if any.
    adapter: Option<Arc<crate::lora_overlay::LoraOverlay>>,
}

/// Most injections one request may queue between two scheduler ticks (`CWE-400`, RCR-4).
pub const MAX_QUEUED_INJECTIONS: usize = 16;

/// Most tokens a `when: "boundary"` injection waits for a sentence or line end before entering anyway (`MPX-6`, `CWE-400`).
pub const MAX_BOUNDARY_WAIT_TOKENS: usize = 32;

/// Bounded tail window of decoded text inspected for sentence/line boundaries (`MPX-6`, `CWE-400`).
const MAX_BOUNDARY_SEEN_BYTES: usize = 256;

/// MPX-6: true once a waiting `when: "boundary"` injection should enter before the next decode step: either
/// `waited_tokens` reached [`MAX_BOUNDARY_WAIT_TOKENS`] (32), or the text emitted since the injection was queued
/// hit a line end or sentence punctuation (`.`, `!`, `?`, avoiding decimals like `3.14`).
pub fn is_boundary_ready(seen_text: &str, waited_tokens: usize) -> bool {
    if waited_tokens >= MAX_BOUNDARY_WAIT_TOKENS {
        return true;
    }
    if seen_text.contains('\n') {
        return true;
    }
    if seen_text.contains(". ")
        || seen_text.contains("! ")
        || seen_text.contains("? ")
        || seen_text.contains(".\t")
        || seen_text.contains("!\t")
        || seen_text.contains("?\t")
    {
        return true;
    }
    let trimmed = seen_text.trim_end_matches([' ', '\t', '\r', '"', '\'', ')', ']']);
    trimmed.ends_with('.') || trimmed.ends_with('!') || trimmed.ends_with('?')
}

/// Pops all injections at the front of `q` that are ready to apply now (preserving FIFO order behind any waiting
/// `Boundary` injection). Cleared boundary metadata ensures preemption replay applies at the exact recorded step.
fn take_ready_queued(q: &mut Vec<Queued>) -> Vec<Queued> {
    let mut ready = 0usize;
    while ready < q.len() {
        let e = &q[ready];
        if !e.boundary || is_boundary_ready(&e.seen_text, e.waited) {
            ready += 1;
        } else {
            break;
        }
    }
    let mut out: Vec<Queued> = q.drain(..ready).collect();
    for e in &mut out {
        e.boundary = false;
        e.waited = 0;
        e.seen_text.clear();
    }
    out
}

/// Records one emitted token piece for every waiting `Boundary` injection in `q` (bounded window, `CWE-400`).
fn observe_queued_piece(q: &mut [Queued], piece: &str) {
    for e in q.iter_mut() {
        if !e.boundary {
            continue;
        }
        e.waited = e.waited.saturating_add(1);
        e.seen_text.push_str(piece);
        if e.seen_text.len() > MAX_BOUNDARY_SEEN_BYTES {
            let mut cut = e.seen_text.len() - MAX_BOUNDARY_SEEN_BYTES;
            while cut < e.seen_text.len() && !e.seen_text.is_char_boundary(cut) {
                cut += 1;
            }
            e.seen_text.drain(..cut);
        }
    }
}

/// Charges `n` injected tokens of sequence `id` to the shared paged-KV ledger; `0` (an MPX-9 parameter update)
/// charges nothing, since the ledger treats a zero append as a caller bug.
fn kv_charge(
    cache: &mut crate::paged_kv::PagedKvCache,
    id: &str,
    n: usize,
) -> std::result::Result<(), String> {
    if n == 0 {
        return Ok(());
    }
    // SECURITY: `n` is at most MAX_INJECT_TOKENS (checked at queue time), so the cast cannot truncate (CWE-681).
    cache.append(id, n as u32).map(|_| ())
}

/// When an injection enters the running generation (MPX-1, MPX-6).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum InjectWhen {
    /// At the next step boundary (MPI, the default): the answer is interrupted or extended right away.
    #[default]
    Now,
    /// MPX-6 (V5): hold in the mailbox until the answer reaches a sentence or line end, or after
    /// [`MAX_BOUNDARY_WAIT_TOKENS`] (32) tokens, so the interruption never cuts a word or code line.
    Boundary,
    /// Queue until the answer ends on its stop token, then attach it and answer it in the same stream. Several
    /// follow-ups are applied one per finished answer, in order. Needs an injection that closes the assistant turn
    /// (a user turn or a context update).
    AfterAnswer,
}

/// What an injection's ids are (MPX-3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum InjectKind {
    /// Raw tokens inside the running answer (`as: "text"`).
    #[default]
    Text,
    /// A turn: closes the answer and opens a new one (`as: "user_turn"`, follow-ups).
    Turn,
    /// A context update: a turn after which the answer written so far is carried into the new answer, so the
    /// model continues it (`as: "context"`).
    ContextTurn,
}

/// How an injection changes the answer's token budget (MPX-2, MPX-3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct InjectBudget {
    /// Extra tokens the answer may write from here (0..=`MAX_EXTEND_TOKENS`).
    pub extend_tokens: usize,
    /// Give the answer a fresh budget of the request's `max_tokens` from here (context updates; follow-ups always
    /// get one).
    pub fresh: bool,
}

/// One queued injection: token ids, and picture runs inside them (MPI-3 over HTTP; empty for text).
#[derive(Clone)]
pub(crate) struct Queued {
    pub(crate) ids: Vec<u32>,
    pub(crate) images: Vec<crate::engine::ImageSpan>,
    /// MPX-1: a follow-up that re-opens a session ended on its stop token before it is applied.
    pub(crate) follow_up: bool,
    /// MPX-2/3: budget change applied with it.
    pub(crate) budget: InjectBudget,
    /// MPX-3: `ids` close the answer and open a new one (a user turn, context update or follow-up).
    pub(crate) turn: bool,
    /// MPX-3: carry the answer written so far into the new answer (context update: continue, not restart).
    pub(crate) carry_answer: bool,
    /// MPX-6: hold until a sentence or line boundary (or `MAX_BOUNDARY_WAIT_TOKENS`).
    pub(crate) boundary: bool,
    /// MPX-6: tokens emitted since this boundary injection was queued.
    pub(crate) waited: usize,
    /// MPX-6: bounded tail of decoded text emitted since this boundary injection was queued.
    pub(crate) seen_text: String,
    /// MPX-9: a live parameter update instead of tokens (`ids` is then empty and takes no KV rows).
    pub(crate) params: Option<crate::sampler::LiveParams>,
    /// MPX-11: `ids` is a whole new prompt: the answer starts over for it (rewind and replace).
    pub(crate) rewind: bool,
}

/// MPX-11: most prompt tokens a rewind may carry (the session also bounds it by the context window).
pub const MAX_REWIND_TOKENS: usize = 131_072;
/// MPX-11: most branch requests that may wait for the next step boundary of one stream.
pub const MAX_BRANCH_WAITERS: usize = 4;

/// MPX-11: the point a branch starts from: a lingering session id, its tokens (context so far) and the request's
/// own parameters.
#[derive(Debug, Clone)]
pub struct BranchPoint {
    /// Lingering-session id to resume from (single use).
    pub id: String,
    /// The context at the branch point (prompt, injections and the answer so far).
    pub tokens: Vec<u32>,
    /// The request's own parameters.
    pub params: GenParams,
}

impl Queued {
    /// Number of context positions (KV rows) this injection takes.
    pub(crate) fn len(&self) -> usize {
        // MPX-11: a rewind's rows are charged after it is applied (the kept prefix is not new).
        if self.rewind {
            return 0;
        }
        self.ids.len()
    }

    /// Queues this injection on `session` (text through `inject_tokens`, pictures through
    /// `inject_tokens_with_images`, which re-checks every span: CWE-20).
    ///
    /// MPX-1: a follow-up first re-opens the session (only after a stop-token end; anything else fails closed).
    /// MPX-2/3: the budget change is applied after the tokens are queued, so the context window check sees them.
    pub(crate) fn apply(&self, session: &mut GenSession<'_>) -> Result<()> {
        // MPX-9: a parameter update adds no tokens; it changes sampling from the next token on.
        if let Some(p) = &self.params {
            return session.set_live_params(p);
        }
        // MPX-11: the answer starts over for a new prompt.
        if self.rewind {
            return session.rewind(self.ids.clone()).map(|_| ());
        }
        if self.follow_up {
            session.reopen_for_follow_up()?;
        }
        if self.turn {
            session.inject_turn(&self.ids, self.images.clone(), self.carry_answer)?;
        } else if self.images.is_empty() {
            session.inject_tokens(&self.ids)?;
        } else {
            session.inject_tokens_with_images(&self.ids, self.images.clone())?;
        }
        if self.budget.fresh {
            session.refresh_budget();
        }
        if self.budget.extend_tokens > 0 {
            session.extend_budget(self.budget.extend_tokens)?;
        }
        Ok(())
    }
}

/// Per-request injection mailbox shared by the caller's [`Injector`] and the scheduler thread (RCR-4 part 2).
#[derive(Default)]
struct Mailbox {
    /// Injections waiting for the next step boundary.
    queued: Mutex<Vec<Queued>>,
    /// MPX-1: follow-ups waiting for the answer to end on its stop token, oldest first (bounded by
    /// `MAX_QUEUED_INJECTIONS`).
    deferred: Mutex<std::collections::VecDeque<Queued>>,
    /// MPX-1: emitted-token counts at which follow-ups entered (a subset of `applied_at`), in order.
    follow_ups_at: Mutex<Vec<usize>>,
    /// Emitted-token counts at which injections were applied, in order (read by callers and tests). An undone
    /// injection is removed from this list.
    applied_at: Mutex<Vec<usize>>,
    /// RCR-6: undo requests waiting for the next step boundary (bounded by `MAX_QUEUED_INJECTIONS`).
    undo_requested: Mutex<usize>,
    /// RCR-6: emitted-token counts the generation was rolled back to, one per undone injection, in order.
    undone_at: Mutex<Vec<usize>>,
    /// RCR-6: undo requests that found no checkpoint (nothing applied, or its checkpoint was dropped).
    undo_refused: AtomicUsize,
    /// MPX-7: minimum thinking tokens for this request (0 = off); set before the request starts.
    min_think: AtomicUsize,
    /// BML-11: thinking cap for this request (0 = off); set before the request starts.
    max_think: AtomicUsize,
    /// BML-11: times the cap closed a thinking block, recorded when the request ends.
    think_caps: AtomicUsize,
    /// MPX-7: (thinking tokens in the last block, cues written), recorded when the request ends.
    think_report: Mutex<Option<(usize, usize)>>,
    /// MPX-10: keep the finished session for this many seconds (0 = off); set before the request starts.
    linger_secs: AtomicU64,
    /// MPX-10: (id, tokens kept) of the lingering session, recorded when the request ends.
    linger_report: Mutex<Option<(String, usize)>>,
    /// MPX-10: the lingering session this request resumes from.
    resume: Mutex<Resume>,
    /// MPX-10: prompt tokens taken from the lingering session instead of being prefilled.
    resumed_tokens: AtomicUsize,
    /// MPX-11: rewinds applied (the answer started over), in order.
    rewinds: AtomicUsize,
    /// MPX-11: branch requests waiting for the next step boundary (bounded by `MAX_BRANCH_WAITERS`).
    branch_waiters: Mutex<Vec<std::sync::mpsc::Sender<Option<BranchPoint>>>>,
    /// MPX-13: context compaction asked for: `(keep_head, keep_tail)`; set before the request starts.
    compact: Mutex<Option<(usize, usize)>>,
    /// MPX-13: compactions applied, as (emitted tokens at that point, report), in order.
    compactions: Mutex<Vec<(usize, crate::engine::CompactReport)>>,
    /// LAT-23: true while a caller is inside [`RunningRequest::wait`] for this mailbox's request.
    consumer_waiting: AtomicBool,
    /// LAT-23: token callbacks that caller has finished (its `on_token` returned), for the end-of-request catch-up.
    consumer_acked: AtomicUsize,
    /// LAT-23: the batched request on this mailbox has ended; a branch asked for now gets a closed channel at once.
    branches_closed: AtomicBool,
}

/// LAT-23: longest the scheduler waits, at the end of a request, for a caller inside `wait` to finish the token
/// callbacks already sent, so that a branch asked for from one of those callbacks is answered from the final point
/// instead of never. Short and bounded: a caller that is not reading costs at most this once per request.
const CONSUMER_CATCH_UP: std::time::Duration = std::time::Duration::from_millis(20);

/// MPX-11: how long a branch point waits for its branch request to resume it.
const BRANCH_LINGER_SECS: u64 = 60;

/// MPX-10: where a request stands with the lingering session it names.
#[derive(Default)]
enum Resume {
    /// No resume asked.
    #[default]
    None,
    /// Not taken yet: the id the client sent.
    Pending(String),
    /// Taken at the first admission (kept for a recompute after preemption, so it reuses the same KV), or `None`
    /// when the id matched nothing.
    Taken(Option<(Vec<Option<crate::engine::KvLayerCache>>, usize)>),
}

impl Mailbox {
    /// MPX-7: see [`Injector::prepare_session`].
    fn prepare_session(&self, session: &mut GenSession<'_>) -> Result<()> {
        let n = self.min_think.load(Ordering::Relaxed);
        if n > 0 {
            session.set_min_think_tokens(n)?;
        }
        // BML-11: the thinking cap, after the minimum so the pair is checked together.
        let cap = self.max_think.load(Ordering::Relaxed);
        if cap > 0 {
            session.set_max_think_tokens(cap)?;
        }
        // MPX-13: context compaction, on request only (also on a recompute after a preemption).
        if let Some((head, tail)) = *self.compact.lock().unwrap_or_else(|p| p.into_inner()) {
            session.set_compaction(head, tail)?;
        }
        // MPX-10: start from the named lingering session's KV (taken once; reused as is after a preemption).
        let mut r = self.resume.lock().unwrap_or_else(|p| p.into_inner());
        if let Resume::Pending(id) = &*r {
            let got = session.take_lingering(id);
            *r = Resume::Taken(got);
        }
        if let Resume::Taken(Some((kv, k))) = &*r {
            let used = session.start_from_kv(kv.clone(), *k);
            if used > 0 {
                self.resumed_tokens.store(used, Ordering::Relaxed);
            }
        }
        Ok(())
    }

    /// MPX-11: answers every waiting branch request with this session's current point.
    fn serve_branches(&self, session: &GenSession<'_>) {
        let waiters = std::mem::take(
            &mut *self
                .branch_waiters
                .lock()
                .unwrap_or_else(|p| p.into_inner()),
        );
        if waiters.is_empty() {
            return;
        }
        for tx in waiters {
            // Each branch gets its own single-use lingering session (pages shared copy-on-write).
            let point = session
                .branch_point(std::time::Duration::from_secs(BRANCH_LINGER_SECS))
                .map(|(id, tokens, params)| BranchPoint { id, tokens, params });
            let _ = tx.send(point);
        }
    }

    /// MPX-7 / MPX-10: see [`Injector::record_think`].
    fn record_think(&self, session: &GenSession<'_>) {
        // MPX-11: a branch asked for just before the end starts from the finished answer.
        self.serve_branches(session);
        self.think_caps
            .store(session.think_caps(), Ordering::Relaxed);
        if self.min_think.load(Ordering::Relaxed) > 0 || self.max_think.load(Ordering::Relaxed) > 0
        {
            *self.think_report.lock().unwrap_or_else(|p| p.into_inner()) =
                Some(session.think_progress());
        }
        let secs = self.linger_secs.load(Ordering::Relaxed);
        if secs > 0 && session.is_done() {
            *self.linger_report.lock().unwrap_or_else(|p| p.into_inner()) =
                session.linger(std::time::Duration::from_secs(secs));
        }
    }
}

/// Most undo checkpoints one request keeps (RCR-6, `CWE-400`): each is a session clone whose KV pages are shared
/// copy-on-write, so the cost is the SSM state and the page being written. Older ones are dropped first.
pub const MAX_UNDO_POINTS: usize = 8;

/// What [`Injector::request_undo`] did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UndoRequest {
    /// The last injection had not entered the context yet; it was taken out of the queue.
    Dequeued,
    /// The generation will be rolled back to just before its last applied injection at the next step boundary
    /// (see [`Injector::undone_at`] and [`Injector::undo_refused`] for the outcome).
    Scheduled,
}

/// Lets another thread inject context into a request that is being served by the batching scheduler
/// (the spec's `DeltaContextBus`). Cloneable and `Send`; obtained from [`BatchHandle::submit`].
///
/// # Security
/// Only the holder of the handle (the code that submitted the request) can inject; ids are range-checked here
/// and again by `GenSession::inject_tokens`; queued injections are capped (`CWE-20`, `CWE-400`).
#[derive(Clone)]
pub struct Injector {
    mailbox: Arc<Mailbox>,
    vocab_size: usize,
}

impl Injector {
    /// Queues token ids for the request's next step boundary.
    ///
    /// # Errors
    /// Empty or oversized ids, ids outside the vocabulary, or too many injections waiting.
    pub fn inject(&self, ids: &[u32]) -> Result<()> {
        self.inject_with(ids, Vec::new(), InjectWhen::Now, InjectBudget::default())
    }

    /// [`Self::inject_with`] for a turn (`kind` other than `Text`): the session marks where the next answer starts,
    /// and a `ContextTurn` carries the answer so far into it (MPX-3). `AfterAnswer` needs a turn.
    ///
    /// # Errors
    /// As [`Self::inject_with`]; `AfterAnswer` with `InjectKind::Text`.
    pub fn inject_kind(
        &self,
        ids: &[u32],
        images: Vec<crate::engine::ImageSpan>,
        kind: InjectKind,
        when: InjectWhen,
        budget: InjectBudget,
    ) -> Result<()> {
        if when == InjectWhen::AfterAnswer && kind == InjectKind::Text {
            return Err(RuntimeError::InvalidInput(
                "a follow-up must be a turn, not raw text".into(),
            ));
        }
        self.queue(ids, images, kind, when, budget)
    }

    /// Queues an injection with its timing and budget change (MPX-1..3). `images` as in
    /// [`Injector::inject_with_images`].
    ///
    /// # Errors
    /// As [`Injector::inject_with_images`]; an extension above `MAX_EXTEND_TOKENS`; too many follow-ups waiting.
    ///
    /// # Security
    /// Same checks as every injection (vocabulary range, size, bounded queues: CWE-20, CWE-400); the extension is
    /// bounded here and again by the session (MPX-SR-2).
    pub fn inject_with(
        &self,
        ids: &[u32],
        images: Vec<crate::engine::ImageSpan>,
        when: InjectWhen,
        budget: InjectBudget,
    ) -> Result<()> {
        // A follow-up closes the answer, so it is always a turn.
        let kind = if when == InjectWhen::AfterAnswer {
            InjectKind::Turn
        } else {
            InjectKind::Text
        };
        self.queue(ids, images, kind, when, budget)
    }

    fn queue(
        &self,
        ids: &[u32],
        images: Vec<crate::engine::ImageSpan>,
        kind: InjectKind,
        when: InjectWhen,
        budget: InjectBudget,
    ) -> Result<()> {
        // SECURITY: bounded extension before anything is queued (CWE-400).
        if budget.extend_tokens > crate::engine::MAX_EXTEND_TOKENS {
            return Err(RuntimeError::InvalidInput(format!(
                "extend_tokens must be 0..={}",
                crate::engine::MAX_EXTEND_TOKENS
            )));
        }
        let follow_up = when == InjectWhen::AfterAnswer;
        let entry = Queued {
            ids: ids.to_vec(),
            images: Vec::new(),
            follow_up,
            budget,
            turn: kind != InjectKind::Text,
            carry_answer: kind == InjectKind::ContextTurn,
            boundary: when == InjectWhen::Boundary,
            waited: 0,
            seen_text: String::new(),
            params: None,
            rewind: false,
        };
        if images.is_empty() {
            self.push(entry)
        } else {
            self.inject_with_images_inner(entry, images)
        }
    }

    /// Queues a user turn that carries pictures (MPI-3 over HTTP): `ids` with picture runs `images` (starts relative
    /// to `ids`), as built by [`crate::engine::NexusEngine::image_turn_injection`].
    ///
    /// # Errors
    /// As [`Injector::inject`], or spans that are empty, overlap, run past the ids or are out of order. Widths and
    /// finiteness are checked again by the session when it applies them (CWE-20).
    pub fn inject_with_images(
        &self,
        ids: &[u32],
        images: Vec<crate::engine::ImageSpan>,
    ) -> Result<()> {
        let entry = Queued {
            ids: ids.to_vec(),
            images: Vec::new(),
            follow_up: false,
            budget: InjectBudget::default(),
            turn: false,
            carry_answer: false,
            boundary: false,
            waited: 0,
            seen_text: String::new(),
            params: None,
            rewind: false,
        };
        self.inject_with_images_inner(entry, images)
    }

    fn inject_with_images_inner(
        &self,
        mut entry: Queued,
        images: Vec<crate::engine::ImageSpan>,
    ) -> Result<()> {
        let ids = &entry.ids;
        let mut end = 0usize;
        for sp in &images {
            let stop = sp.start.checked_add(sp.embeds.len());
            if sp.embeds.is_empty() || sp.start < end || stop.is_none_or(|e| e > ids.len()) {
                return Err(RuntimeError::InvalidInput(
                    "injected image spans do not fit the injected tokens".into(),
                ));
            }
            end = stop.unwrap_or(0);
        }
        entry.images = images;
        self.push(entry)
    }

    /// MPX-9: queues a live parameter update (temperature, top-k, top-p, repetition penalty, stop strings, logit
    /// bias) for the next step boundary (`Now`) or the next sentence or line end (`Boundary`). It goes through the
    /// same ordered mailbox as injections, so it is replayed at the same point after a preemption and can be
    /// undone like one.
    ///
    /// # Errors
    /// An empty update, values out of range, a bad logit bias, `AfterAnswer`, or a full mailbox.
    ///
    /// # Security
    /// Checked here against the request rules and the vocabulary before it is queued, and again by the session
    /// against its current parameters (CWE-20, CWE-129); bounded mailbox (CWE-400).
    pub fn set_params(&self, update: crate::sampler::LiveParams, when: InjectWhen) -> Result<()> {
        if update.is_empty() {
            return Err(RuntimeError::InvalidInput(
                "the parameter update changes nothing".into(),
            ));
        }
        if when == InjectWhen::AfterAnswer {
            return Err(RuntimeError::InvalidInput(
                "a parameter update applies \"now\" or at a \"boundary\", not after the answer"
                    .into(),
            ));
        }
        // SECURITY: each new value must be valid on its own (the defaults are valid, so any error is the update's).
        update.applied_to(&crate::sampler::GenParams::default())?;
        update.validate_logit_bias(self.vocab_size)?;
        self.push(Queued {
            ids: Vec::new(),
            images: Vec::new(),
            follow_up: false,
            budget: InjectBudget::default(),
            turn: false,
            carry_answer: false,
            boundary: when == InjectWhen::Boundary,
            waited: 0,
            seen_text: String::new(),
            params: Some(update),
            rewind: false,
        })
    }

    /// Checks and queues one injection under a single lock, so the scheduler sees it whole or not at all.
    fn push(&self, entry: Queued) -> Result<()> {
        let ids = &entry.ids;
        // MPX-9: only a parameter update may carry no tokens.
        let empty_ok = entry.params.is_some() && ids.is_empty();
        // MPX-11: a rewind carries a whole prompt, bounded separately (and by the context window in the session).
        let cap = if entry.rewind {
            MAX_REWIND_TOKENS
        } else {
            crate::engine::MAX_INJECT_TOKENS
        };
        if (ids.is_empty() && !empty_ok) || ids.len() > cap {
            return Err(RuntimeError::InvalidInput(
                "injection size out of range".into(),
            ));
        }
        // SECURITY: vocabulary range check before anything is queued (CWE-20).
        if ids.iter().any(|&t| t as usize >= self.vocab_size) {
            return Err(RuntimeError::InvalidInput(
                "injected token id out of range".into(),
            ));
        }
        if entry.follow_up {
            let mut d = self
                .mailbox
                .deferred
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            // SECURITY: bounded follow-up queue (CWE-400).
            if d.len() >= MAX_QUEUED_INJECTIONS {
                return Err(RuntimeError::InvalidInput(
                    "too many follow-ups waiting".into(),
                ));
            }
            d.push_back(entry);
            return Ok(());
        }
        let mut q = self
            .mailbox
            .queued
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        // SECURITY: bounded mailbox (CWE-400).
        if q.len() >= MAX_QUEUED_INJECTIONS {
            return Err(RuntimeError::InvalidInput(
                "too many injections waiting".into(),
            ));
        }
        q.push(entry);
        Ok(())
    }

    /// Emitted-token counts at which this request's injections entered the context, in order.
    pub fn applied_at(&self) -> Vec<usize> {
        self.mailbox
            .applied_at
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone()
    }

    /// RCR-6: undoes this request's last injection. One still queued is removed at once; one already applied is
    /// undone at the next step boundary by returning the session to its checkpoint from just before it, so the
    /// tokens produced after it are discarded and regenerated as if it had never been sent.
    ///
    /// # Errors
    /// Too many undo requests are waiting (`CWE-400`).
    ///
    /// # Security
    /// Only the holder of this request's injector can undo, and only this request's own injections (`CWE-639`).
    pub fn request_undo(&self) -> Result<UndoRequest> {
        // The queue lock is held while the undo is counted, so an injection cannot slip between the two checks.
        let mut q = self
            .mailbox
            .queued
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        if q.pop().is_some() {
            return Ok(UndoRequest::Dequeued);
        }
        // MPX-D6: then the newest follow-up still waiting for the answer to end.
        if self
            .mailbox
            .deferred
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .pop_back()
            .is_some()
        {
            return Ok(UndoRequest::Dequeued);
        }
        let mut n = self
            .mailbox
            .undo_requested
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        // SECURITY: bounded undo queue (CWE-400).
        if *n >= MAX_QUEUED_INJECTIONS {
            return Err(RuntimeError::InvalidInput(
                "too many undo requests waiting".into(),
            ));
        }
        *n += 1;
        drop(q);
        Ok(UndoRequest::Scheduled)
    }

    /// Emitted-token counts the generation was rolled back to by undone injections, in order. A client drops
    /// what it received after that many tokens.
    pub fn undone_at(&self) -> Vec<usize> {
        self.mailbox
            .undone_at
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone()
    }

    /// Undo requests that could not be carried out (nothing to undo, or the checkpoint was no longer kept).
    pub fn undo_refused(&self) -> usize {
        self.mailbox.undo_refused.load(Ordering::Relaxed)
    }

    /// Takes the waiting undo requests (step boundary).
    pub(crate) fn take_undo_requests(&self) -> usize {
        std::mem::take(
            &mut *self
                .mailbox
                .undo_requested
                .lock()
                .unwrap_or_else(|p| p.into_inner()),
        )
    }

    /// Records an undone injection: the generation now stands at `emitted` tokens again.
    pub(crate) fn record_undone(&self, emitted: usize) {
        self.mailbox
            .applied_at
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .pop();
        self.mailbox
            .undone_at
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .push(emitted);
    }

    /// Records an undo request that found no checkpoint.
    pub(crate) fn record_undo_refused(&self) {
        self.mailbox.undo_refused.fetch_add(1, Ordering::Relaxed);
    }

    /// MPX-1: follow-ups still waiting for the answer to end. After the request finished, these are the follow-ups
    /// that could not be attached (the answer ended by length, cancel, a stop string or an error).
    pub fn follow_ups_pending(&self) -> usize {
        self.mailbox
            .deferred
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .len()
    }

    /// MPX-1: emitted-token counts at which follow-ups entered, in order (also listed in [`Self::applied_at`]).
    pub fn follow_ups_applied_at(&self) -> Vec<usize> {
        self.mailbox
            .follow_ups_at
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone()
    }

    /// MPX-1: takes the oldest waiting follow-up (applied when an answer ended on its stop token).
    pub(crate) fn take_follow_up(&self) -> Option<Queued> {
        self.mailbox
            .deferred
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .pop_front()
    }

    /// Injections queued and not yet applied.
    pub fn pending(&self) -> usize {
        self.mailbox
            .queued
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .len()
    }

    /// MPX-7 think longer: asks for at least `min_tokens` tokens inside the model's thinking block before it may
    /// close it (see [`crate::engine::GenSession::set_min_think_tokens`]). Set it before the request is
    /// submitted; it applies from the first token and again after a recompute preemption, so the output does not
    /// depend on timing.
    ///
    /// # Errors
    /// `InvalidInput` above [`crate::engine::MAX_MIN_THINK_TOKENS`] (`CWE-400`). A model without a thinking block
    /// fails the request when it starts.
    pub fn set_min_think_tokens(&self, min_tokens: usize) -> Result<()> {
        if min_tokens > crate::engine::MAX_MIN_THINK_TOKENS {
            return Err(RuntimeError::InvalidInput(format!(
                "min_think_tokens must be 0..={}",
                crate::engine::MAX_MIN_THINK_TOKENS
            )));
        }
        self.mailbox.min_think.store(min_tokens, Ordering::Relaxed);
        Ok(())
    }

    /// BML-11 thinking cap: at most `max_tokens` tokens inside a thinking block; then the model's end-of-thinking
    /// token is forced (see [`crate::engine::GenSession::set_max_think_tokens`]). Set it before the request is
    /// submitted.
    ///
    /// # Errors
    /// `InvalidInput` above [`crate::engine::MAX_MIN_THINK_TOKENS`] (`CWE-20`). A model without a thinking block,
    /// or a cap below the minimum, fails the request when it starts.
    pub fn set_max_think_tokens(&self, max_tokens: usize) -> Result<()> {
        if max_tokens > crate::engine::MAX_MIN_THINK_TOKENS {
            return Err(RuntimeError::InvalidInput(format!(
                "max_think_tokens must be 0..={}",
                crate::engine::MAX_MIN_THINK_TOKENS
            )));
        }
        self.mailbox.max_think.store(max_tokens, Ordering::Relaxed);
        Ok(())
    }

    /// BML-11: times the thinking cap closed a block (known once the request ended).
    pub fn think_caps(&self) -> usize {
        self.mailbox.think_caps.load(Ordering::Relaxed)
    }

    /// MPX-7: the minimum thinking budget set with [`Self::set_min_think_tokens`] (0 = off).
    pub fn min_think_tokens(&self) -> usize {
        self.mailbox.min_think.load(Ordering::Relaxed)
    }

    /// MPX-7: `(thinking tokens in the last thinking block, "think longer" cues written)` once the request
    /// ended with a budget set; `None` before that or without a budget.
    pub fn think_report(&self) -> Option<(usize, usize)> {
        *self
            .mailbox
            .think_report
            .lock()
            .unwrap_or_else(|p| p.into_inner())
    }

    /// MPX-10: when this request's answer has ended, keep its session (prompt and answer KV) for `secs` seconds
    /// (1..=[`crate::linger::MAX_LINGER_SECS`]; 0 = off) under a random id, reported by [`Self::linger_report`].
    /// The next request resumes it with [`Self::set_resume`].
    ///
    /// # Errors
    /// `secs` above [`crate::linger::MAX_LINGER_SECS`].
    ///
    /// # Security
    /// Bounded idle time (CWE-400); the id goes only to this request's caller.
    pub fn set_linger_secs(&self, secs: u64) -> Result<()> {
        // SECURITY: bounded idle time (CWE-400, NIST SC-5).
        if secs > crate::linger::MAX_LINGER_SECS {
            return Err(RuntimeError::InvalidInput(format!(
                "nexus_linger_secs must be 0..={}",
                crate::linger::MAX_LINGER_SECS
            )));
        }
        self.mailbox.linger_secs.store(secs, Ordering::Relaxed);
        Ok(())
    }

    /// MPX-10: start this request from the lingering session `id` (from an earlier request's
    /// [`Self::linger_report`]) when its prompt starts with that session's tokens. An unknown, expired or used id
    /// is not an error: the prompt is prefilled as usual and [`Self::resumed_tokens`] stays 0.
    ///
    /// # Errors
    /// An id that is not 32 lower-case hex digits.
    ///
    /// # Security
    /// Format allow-list before any lookup (CWE-20); the store compares ids in constant time (CWE-208).
    pub fn set_resume(&self, id: &str) -> Result<()> {
        if id.len() != 32
            || !id
                .bytes()
                .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
        {
            return Err(RuntimeError::InvalidInput(
                "nexus_resume must be a 32-digit lower-case hex id".into(),
            ));
        }
        *self
            .mailbox
            .resume
            .lock()
            .unwrap_or_else(|p| p.into_inner()) = Resume::Pending(id.to_string());
        Ok(())
    }

    /// MPX-10: (id, tokens kept) of this request's lingering session once it ended, when lingering was asked and
    /// possible.
    pub fn linger_report(&self) -> Option<(String, usize)> {
        self.mailbox
            .linger_report
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone()
    }

    /// MPX-10: prompt tokens this request took from a lingering session instead of prefilling them.
    pub fn resumed_tokens(&self) -> usize {
        self.mailbox.resumed_tokens.load(Ordering::Relaxed)
    }

    /// MPX-11 rewind and replace: at the next step boundary the answer starts over for `prompt_ids` (a whole new
    /// prompt, for example the user's edited message rendered with the chat template). The KV of the part the new
    /// prompt shares with the current context is kept; the stream is told to drop everything it received
    /// (`undone_at` gets 0) and [`Self::rewinds`] counts it. Earlier undo points are dropped.
    ///
    /// # Errors
    /// Empty or oversized prompt (`MAX_REWIND_TOKENS`), ids outside the vocabulary, or a full mailbox. The session
    /// refuses models with a recurrent state and prompts with pictures when it applies the rewind (the request then
    /// ends with that error).
    ///
    /// # Security
    /// Range-checked ids and bounded size before anything is queued (CWE-20, CWE-400).
    pub fn rewind(&self, prompt_ids: &[u32]) -> Result<()> {
        self.push(Queued {
            ids: prompt_ids.to_vec(),
            images: Vec::new(),
            follow_up: false,
            budget: InjectBudget::default(),
            turn: false,
            carry_answer: false,
            boundary: false,
            waited: 0,
            seen_text: String::new(),
            params: None,
            rewind: true,
        })
    }

    /// MPX-11: rewinds applied so far.
    pub fn rewinds(&self) -> usize {
        self.mailbox.rewinds.load(Ordering::Relaxed)
    }

    /// MPX-11 branch: asks for this request's current point (at its next step boundary, or its end). The answer is a
    /// [`BranchPoint`] whose lingering session a second request resumes, so that request continues from exactly
    /// here (with an injection, other settings, ...) while this one goes on unchanged. `None` arrives when the
    /// session cannot share its KV; a closed channel means the request ended (with an error, or before the branch
    /// could be taken) — never a receiver that blocks forever (LAT-23).
    ///
    /// # Errors
    /// Too many branch requests waiting (`MAX_BRANCH_WAITERS`, CWE-400).
    pub fn request_branch(&self) -> Result<std::sync::mpsc::Receiver<Option<BranchPoint>>> {
        let mut w = self
            .mailbox
            .branch_waiters
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        if self.mailbox.branches_closed.load(Ordering::Acquire) {
            // LAT-23: the request already ended; the sender is dropped here, so the receiver reports a closed
            // channel instead of blocking forever (CWE-833).
            let (_tx, rx) = std::sync::mpsc::channel();
            return Ok(rx);
        }
        // SECURITY: bounded waiters per stream (CWE-400).
        if w.len() >= MAX_BRANCH_WAITERS {
            return Err(RuntimeError::InvalidInput(
                "too many branch requests waiting".into(),
            ));
        }
        let (tx, rx) = std::sync::mpsc::channel();
        w.push(tx);
        Ok(rx)
    }

    /// MPX-11: answers waiting branch requests with `session`'s current point (serial path and scheduler, at step
    /// boundaries).
    pub(crate) fn serve_branches(&self, session: &GenSession<'_>) {
        self.mailbox.serve_branches(session);
    }

    /// MPX-11: records a rewind (the stream drops everything it received).
    pub(crate) fn record_rewind(&self) {
        self.mailbox.rewinds.fetch_add(1, Ordering::Relaxed);
        self.mailbox
            .undone_at
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .push(0);
    }

    /// MPX-7: applies this request's thinking budget to a new session (serial path, scheduler admission).
    pub(crate) fn prepare_session(&self, session: &mut GenSession<'_>) -> Result<()> {
        self.mailbox.prepare_session(session)
    }

    /// MPX-13 context compaction (lossy, on request only): when the context window is nearly full, the answer goes
    /// on in a context made of the first `keep_head` tokens, a marker saying how many were left out, and the last
    /// `keep_tail` tokens. Set before the request starts; the session checks the sizes against its window.
    ///
    /// # Errors
    /// `keep_tail` below [`crate::engine::MIN_COMPACT_TAIL`] or sizes above 1 << 20 (the session checks the window).
    ///
    /// # Security
    /// Bounded sizes (CWE-20, CWE-400); compactions per answer are capped by the session.
    pub fn set_compaction(&self, keep_head: usize, keep_tail: usize) -> Result<()> {
        if keep_tail < crate::engine::MIN_COMPACT_TAIL || keep_head > 1 << 20 || keep_tail > 1 << 20
        {
            return Err(RuntimeError::InvalidInput(format!(
                "nexus_compact: keep_tail must be at least {} and both sizes at most {}",
                crate::engine::MIN_COMPACT_TAIL,
                1 << 20
            )));
        }
        *self
            .mailbox
            .compact
            .lock()
            .unwrap_or_else(|p| p.into_inner()) = Some((keep_head, keep_tail));
        Ok(())
    }

    /// MPX-13: compactions applied so far, as (emitted tokens at that point, report).
    pub fn compactions(&self) -> Vec<(usize, crate::engine::CompactReport)> {
        self.mailbox
            .compactions
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone()
    }

    /// MPX-13: records a compaction after `emitted` tokens (serial path).
    pub(crate) fn record_compaction(&self, emitted: usize, r: crate::engine::CompactReport) {
        self.mailbox
            .compactions
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .push((emitted, r));
    }

    /// MPX-7: records the session's thinking counts when it ends.
    pub(crate) fn record_think(&self, session: &GenSession<'_>) {
        self.mailbox.record_think(session);
    }

    /// A fresh, empty injector for a model with `vocab_size` tokens (see [`NexusEngine::new_injector`]).
    pub(crate) fn new(vocab_size: usize) -> Self {
        Self {
            mailbox: Arc::new(Mailbox::default()),
            vocab_size,
        }
    }

    /// Takes every ready queued injection, oldest first (serial generation path; `MPX-6` holds `Boundary` items
    /// until a sentence/line end or `MAX_BOUNDARY_WAIT_TOKENS`).
    pub(crate) fn take_ready_queued(&self) -> Vec<Queued> {
        take_ready_queued(
            &mut self
                .mailbox
                .queued
                .lock()
                .unwrap_or_else(|p| p.into_inner()),
        )
    }

    /// MPX-6: updates waiting `Boundary` injections with the newly emitted token piece (serial generation path).
    pub(crate) fn observe_emitted_piece(&self, piece: &str) {
        observe_queued_piece(
            &mut self
                .mailbox
                .queued
                .lock()
                .unwrap_or_else(|p| p.into_inner()),
            piece,
        );
    }

    /// Records that an injection entered the context after `emitted` tokens.
    pub(crate) fn record_applied(&self, emitted: usize) {
        self.mailbox
            .applied_at
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .push(emitted);
    }

    /// MPX-1: an undone injection was a follow-up; drops it from `follow_ups_applied_at` (call with
    /// `record_undone`).
    pub(crate) fn record_follow_up_undone(&self) {
        self.mailbox
            .follow_ups_at
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .pop();
    }

    /// MPX-1: records that a follow-up entered after `emitted` tokens (call with `record_applied`).
    pub(crate) fn record_follow_up(&self, emitted: usize) {
        self.mailbox
            .follow_ups_at
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .push(emitted);
    }
}

/// Cancels one running request from any thread (cloneable, `Send`); see [`RunningRequest::cancel`].
///
/// # Security
/// Holds only that request's flag, so it cannot affect any other request (CWE-639).
#[derive(Clone)]
pub struct Canceller {
    flag: Arc<AtomicBool>,
}

impl Canceller {
    /// Asks the scheduler to end the request at its next step boundary.
    pub fn cancel(&self) {
        self.flag.store(true, Ordering::Relaxed);
    }

    /// True once a cancel was asked for.
    pub fn is_cancelled(&self) -> bool {
        self.flag.load(Ordering::Relaxed)
    }
}

/// A submitted request: inject into it with [`Self::injector`], then collect its tokens with [`Self::wait`].
/// NTI-131: how often a waiting caller checks its `request_cancel` probe while no token arrives.
const CANCEL_POLL: std::time::Duration = std::time::Duration::from_millis(25);

pub struct RunningRequest {
    rx: Receiver<Event>,
    cancel: Arc<AtomicBool>,
    injector: Injector,
}

impl RunningRequest {
    /// Handle for injecting context while the request runs.
    pub fn injector(&self) -> Injector {
        self.injector.clone()
    }

    /// Handle for cancelling the request from another thread while [`Self::wait`] blocks (barge-in, RCR-4).
    pub fn canceller(&self) -> Canceller {
        Canceller {
            flag: Arc::clone(&self.cancel),
        }
    }

    /// Cancels the request: it ends at its next step boundary with finish reason `"cancelled"`, and `wait` returns
    /// the tokens produced so far. Calling it more than once, or after the end, does nothing.
    pub fn cancel(&self) {
        self.cancel.store(true, Ordering::Relaxed);
    }

    /// Blocks, calling `on_token` for each token, until the request finishes. `on_token` returning `false`
    /// cancels the request.
    pub fn wait<F: FnMut(u32, &str) -> bool>(self, mut on_token: F) -> Result<GenerationResult> {
        // LAT-23: tell the scheduler a caller is reading, and count finished callbacks (see `CONSUMER_CATCH_UP`).
        let mailbox = Arc::clone(&self.injector.mailbox);
        mailbox.consumer_waiting.store(true, Ordering::Release);
        let out = loop {
            // NTI-131: wake at least every `CANCEL_POLL` even while no token arrives (the scheduler is still
            // prefilling this prompt, or the request waits in the queue), so a client that has gone is seen
            // through this thread's `request_cancel` probe and the request leaves the batch at its next step.
            match self.rx.recv_timeout(CANCEL_POLL) {
                Ok(Event::Token(t, piece)) => {
                    // NTI-131: the probe is asked here too, so callers whose callback does not ask it still stop.
                    if !on_token(t, &piece) || crate::request_cancel::requested() {
                        self.cancel.store(true, Ordering::Relaxed);
                    }
                    mailbox.consumer_acked.fetch_add(1, Ordering::AcqRel);
                }
                Ok(Event::Done(r)) => break r,
                Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
                    // SECURITY: abandoned work stops instead of holding a batch slot and KV pages (CWE-400).
                    if crate::request_cancel::requested() {
                        self.cancel.store(true, Ordering::Relaxed);
                    }
                }
                Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
                    break Err(RuntimeError::InvalidInput(
                        "batching scheduler stopped".into(),
                    ));
                }
            }
        };
        mailbox.consumer_waiting.store(false, Ordering::Release);
        out
    }
}

/// Cumulative scheduler counters (read by tests and diagnostics).
#[derive(Debug, Default)]
pub struct BatchingStats {
    pub admitted: AtomicU64,
    /// NTI-131: queued requests removed because they were cancelled before admission.
    pub withdrawn: AtomicU64,
    pub preempted: AtomicU64,
    pub finished: AtomicU64,
    pub refused: AtomicU64,
    pub peak_running: AtomicU64,
    /// RCR-13: requests being decoded or prefilled after the last tick, and the configured cap.
    pub running: AtomicU64,
    pub max_running: AtomicU64,
    /// Injections applied from callers' mailboxes (RCR-4).
    pub injected: AtomicU64,
    /// Logged injections re-applied after a recompute preemption (RCR-4).
    pub injections_replayed: AtomicU64,
    /// RCR-14: KV pages in use after the last tick, and the most ever in use.
    pub kv_pages_used: AtomicU64,
    pub kv_pages_peak: AtomicU64,
    /// RCR-14: pages in the KV budget.
    pub kv_pages_total: AtomicU64,
    /// RCR-14: tokens held by all sequences after the last tick (for fragmentation: tokens vs page capacity).
    pub kv_tokens_held: AtomicU64,
    /// RCR-14: sum of per-tick fragmentation (thousandths) and ticks counted, for the average over busy ticks.
    pub kv_frag_sum_permille: AtomicU64,
    pub kv_frag_ticks: AtomicU64,
}

impl BatchingStats {
    /// RCR-14: share of reserved KV page capacity not holding a token after the last tick, in thousandths
    /// (internal fragmentation of the paged cache; 0 when nothing is held).
    pub fn kv_fragmentation_permille(&self) -> u64 {
        let pages = self.kv_pages_used.load(Ordering::Relaxed);
        let cap = pages.saturating_mul(KV_PAGE_TOKENS as u64);
        if cap == 0 {
            return 0;
        }
        let held = self.kv_tokens_held.load(Ordering::Relaxed).min(cap);
        (cap - held) * 1000 / cap
    }

    /// RCR-14: average fragmentation over the ticks that held any KV, in thousandths.
    pub fn kv_fragmentation_avg_permille(&self) -> u64 {
        let ticks = self.kv_frag_ticks.load(Ordering::Relaxed);
        if ticks == 0 {
            return 0;
        }
        self.kv_frag_sum_permille.load(Ordering::Relaxed) / ticks
    }
}

impl BatchingStats {
    /// Plain-number snapshot for JSON.
    pub fn snapshot(&self) -> serde_json::Value {
        let g = |a: &AtomicU64| a.load(Ordering::Relaxed);
        serde_json::json!({
            "admitted": g(&self.admitted), "preempted": g(&self.preempted), "finished": g(&self.finished),
            "refused": g(&self.refused), "withdrawn": g(&self.withdrawn), "peak_running": g(&self.peak_running),
            "running": g(&self.running), "max_running": g(&self.max_running),
            "injected": g(&self.injected), "injections_replayed": g(&self.injections_replayed),
            "kv_pages_used": g(&self.kv_pages_used), "kv_pages_peak": g(&self.kv_pages_peak),
            "kv_pages_total": g(&self.kv_pages_total), "kv_tokens_held": g(&self.kv_tokens_held),
            "kv_fragmentation_permille": self.kv_fragmentation_permille(),
            "kv_fragmentation_avg_permille": self.kv_fragmentation_avg_permille(),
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
        on_token: F,
    ) -> Result<GenerationResult> {
        self.submit(prompt_ids, params, usize::MAX)?.wait(on_token)
    }

    /// Submits a request without blocking and returns its handle (RCR-4 part 2): the caller can inject context
    /// with [`RunningRequest::injector`] from any thread, then collect tokens with [`RunningRequest::wait`].
    /// `vocab_size` bounds injected ids (pass the model's vocabulary size; `usize::MAX` when injection is unused).
    pub fn submit(
        &self,
        prompt_ids: Vec<u32>,
        params: &GenParams,
        vocab_size: usize,
    ) -> Result<RunningRequest> {
        self.submit_with(prompt_ids, params, Injector::new(vocab_size), None)
    }

    /// [`Self::submit`] with a caller-made injector (the server registers it before the request starts).
    pub(crate) fn submit_with(
        &self,
        prompt_ids: Vec<u32>,
        params: &GenParams,
        injector: Injector,
        adapter: Option<Arc<crate::lora_overlay::LoraOverlay>>,
    ) -> Result<RunningRequest> {
        let (etx, erx): (Sender<Event>, Receiver<Event>) = channel();
        let cancel = Arc::new(AtomicBool::new(false));
        let mailbox = Arc::clone(&injector.mailbox);
        // LAT-23: a new request on this mailbox starts its callback count at zero.
        mailbox.consumer_acked.store(0, Ordering::Release);
        mailbox.branches_closed.store(false, Ordering::Release);
        // RCR-5 part 2: an adapter scoped to the calling request (`RequestAdapterGuard`) travels with it to the
        // scheduler thread, where the session is created.
        let adapter = adapter.or_else(crate::adapter_library::request_adapter);
        // SECURITY: ids are generated, never taken from request text (CWE-20); they are unique per process.
        let id = format!("r{}", self.next_id.fetch_add(1, Ordering::Relaxed));
        self.tx
            .send(Submission {
                id,
                prompt_ids,
                params: params.clone(),
                tx: etx,
                cancel: Arc::clone(&cancel),
                mailbox: Arc::clone(&mailbox),
                adapter,
            })
            .map_err(|_| RuntimeError::InvalidInput("batching scheduler is not running".into()))?;
        Ok(RunningRequest {
            rx: erx,
            cancel,
            injector,
        })
    }
}

struct Pending {
    prompt_ids: Vec<u32>,
    params: GenParams,
    tx: Sender<Event>,
    cancel: Arc<AtomicBool>,
    /// Callbacks already delivered to the caller; replayed ones are suppressed after a preemption.
    delivered: usize,
    /// Injection mailbox shared with the caller's `Injector`.
    mailbox: Arc<Mailbox>,
    /// Applied injections as (emitted-token count, ids): replayed at the same point after a recompute
    /// preemption, so the recomputed output equals the original one.
    injections: Vec<(usize, Queued)>,
    /// RCR-5: this request's own LoRA adapter (re-attached on every admission, including after preemption).
    adapter: Option<Arc<crate::lora_overlay::LoraOverlay>>,
    /// MPX-13: callbacks produced before the last compaction; a recompute after a preemption starts the compacted
    /// context and counts on from here, so delivery and the injection log stay in step.
    produced_base: usize,
    /// MPX-13: tokens and text written before the last compaction; a recompute of the compacted context does not
    /// write them again, so they are put in front of its result.
    prior_output: (Vec<u32>, String),
}

struct Active<'e> {
    session: GenSession<'e>,
    /// Callbacks produced by this incarnation of the session so far.
    produced: usize,
    /// Logged injections already re-applied by this incarnation (after a preemption).
    replayed: usize,
    /// MPX-13: output from before the compacted context this incarnation started from (not in its session).
    prior: (Vec<u32>, String),
    /// RCR-6: checkpoints taken just before each fresh injection of this incarnation, oldest first (at most
    /// `MAX_UNDO_POINTS`). A recompute preemption drops them, so an undo after one is refused, not guessed.
    undo: Vec<UndoPoint<'e>>,
}

/// Where an undo returns a scheduled request to (RCR-6).
struct UndoPoint<'e> {
    checkpoint: crate::engine::SessionCheckpoint<'e>,
    /// Callbacks produced before the injection.
    produced: usize,
    /// Injection-log length before the injection (the log is cut back to it).
    log_len: usize,
    /// Paged-KV ledger length before the injection (rows after it go back to the pool).
    kv_len: u32,
    /// MPX-1: the injection was a follow-up (undoing it returns the request to its finished answer).
    follow_up: bool,
}

/// MPX-1: true when a request whose answer ended on its stop token has a follow-up to attach now: the next logged
/// injection (replay after a recompute preemption) is a follow-up at this point, or, with the log fully replayed, a
/// fresh follow-up is waiting in the mailbox. A cancelled request never resumes.
fn wants_follow_up(p: &Pending, act: &Active<'_>) -> bool {
    if !act.session.can_follow_up() || p.cancel.load(Ordering::Relaxed) {
        return false;
    }
    if act.replayed < p.injections.len() {
        let (at, q) = &p.injections[act.replayed];
        return *at == act.produced && q.follow_up;
    }
    !p.mailbox
        .deferred
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .is_empty()
}

impl NexusEngine {
    /// Counters of the batching scheduler, `None` when batching is off.
    pub fn batching_stats(&self) -> Option<&BatchingStats> {
        self.batcher.get().map(BatchHandle::stats)
    }

    /// Submits a request to the batching scheduler without blocking and returns its handle (RCR-4 part 2), so
    /// another thread can inject context into it while it runs ([`RunningRequest::injector`]).
    ///
    /// # Errors
    /// Batching is not enabled, the parameters are invalid, or the scheduler has stopped.
    ///
    /// # Security
    /// Parameters are validated as for `generate` (`CWE-20`); injected ids are bounded by this model's vocabulary.
    pub fn submit_batched(
        &self,
        prompt_ids: Vec<u32>,
        params: &GenParams,
    ) -> Result<RunningRequest> {
        let batch = self.batcher.get().ok_or_else(|| {
            RuntimeError::InvalidInput("batching is not enabled for this engine".into())
        })?;
        params.validate()?;
        batch.submit(prompt_ids, params, self.manifest().architecture.vocab_size)
    }

    /// [`Self::submit_batched`] with a prepared injector (MPX-7 thinking budget, MPX-10 linger or resume set before
    /// the request is admitted, so the scheduler sees them at admission).
    ///
    /// # Errors
    /// As [`Self::submit_batched`].
    pub fn submit_batched_with_injector(
        &self,
        prompt_ids: Vec<u32>,
        params: &GenParams,
        injector: Injector,
    ) -> Result<RunningRequest> {
        let batch = self.batcher.get().ok_or_else(|| {
            RuntimeError::InvalidInput("batching is not enabled for this engine".into())
        })?;
        params.validate()?;
        batch.submit_with(prompt_ids, params, injector, None)
    }

    /// [`Self::submit_batched`] for a request with its own LoRA adapter (RCR-5): it shares each batched pass over
    /// the base weights with requests that use other adapters or none, and gets only its own correction.
    ///
    /// # Errors
    /// As [`Self::submit_batched`].
    pub fn submit_batched_with_adapter(
        &self,
        prompt_ids: Vec<u32>,
        params: &GenParams,
        adapter: Arc<crate::lora_overlay::LoraOverlay>,
    ) -> Result<RunningRequest> {
        let batch = self.batcher.get().ok_or_else(|| {
            RuntimeError::InvalidInput("batching is not enabled for this engine".into())
        })?;
        params.validate()?;
        batch.submit_with(prompt_ids, params, self.new_injector(), Some(adapter))
    }

    /// Generation from prompt token ids that takes injections and session settings from `injector` (MPX-11
    /// branches: the ids of a [`BranchPoint`] plus an injection, resumed from its lingering session). Through the
    /// batching scheduler when it is on, otherwise a serial session.
    ///
    /// # Errors
    /// Invalid parameters, a prompt longer than the context window, ids outside the vocabulary, or a failed step.
    ///
    /// # Security
    /// Ids are range-checked before any work (CWE-20, CWE-129); parameters validated as for `generate`.
    pub fn generate_ids_injectable<F>(
        &self,
        prompt_ids: Vec<u32>,
        params: &GenParams,
        injector: &Injector,
        on_token: F,
    ) -> Result<GenerationResult>
    where
        F: FnMut(u32, &str) -> bool,
    {
        params.validate()?;
        let vocab = self.manifest().architecture.vocab_size;
        // SECURITY: ids come from a branch point plus a tokenized injection; checked anyway (CWE-20).
        if prompt_ids.is_empty() || prompt_ids.iter().any(|&t| t as usize >= vocab) {
            return Err(RuntimeError::InvalidInput(
                "prompt ids are empty or outside the vocabulary".into(),
            ));
        }
        if let Some(batch) = self.batcher.get() {
            return batch
                .submit_with(prompt_ids, params, injector.clone(), None)?
                .wait(on_token);
        }
        let mut session = self.begin_session(prompt_ids, params, SpecOptions::off())?;
        injector.prepare_session(&mut session)?;
        session.prefill(usize::MAX)?;
        crate::mid_prompt::drive(session, injector, on_token)
    }

    /// A new injector bound to this model's vocabulary, for [`Self::generate_chat_injectable`].
    pub fn new_injector(&self) -> Injector {
        Injector::new(self.manifest().architecture.vocab_size)
    }

    /// Text chat generation that takes injections from `injector` at step boundaries (RCR-4 part 3): through the
    /// batching scheduler when it is on, otherwise in a serial session that drains the injector before each step.
    /// Both paths apply an injection at the same rule (after the tokens emitted so far), so they give the same
    /// output for the same injection points.
    ///
    /// # Errors
    /// As [`Self::generate_chat`]; an injection the session refuses (context full) ends the request with an error.
    ///
    /// # Security
    /// Injected ids were range-checked by [`Injector::inject`] and are checked again by the session (`CWE-20`).
    pub fn generate_chat_injectable<F>(
        &self,
        messages: &[crate::tokenizer::ChatMessageInput],
        params: &GenParams,
        injector: &Injector,
        on_token: F,
    ) -> Result<GenerationResult>
    where
        F: FnMut(u32, &str) -> bool,
    {
        params.validate()?;
        let prompt_ids = self.chat_prompt_token_ids(messages)?;
        if let Some(batch) = self.batcher.get() {
            return batch
                .submit_with(prompt_ids, params, injector.clone(), None)?
                .wait(on_token);
        }
        let mut session = self.begin_session(prompt_ids, params, SpecOptions::off())?;
        // MPX-10: a resumed session must start from the lingering KV before the prompt is prefilled.
        injector.prepare_session(&mut session)?;
        session.prefill(usize::MAX)?;
        crate::mid_prompt::drive(session, injector, on_token)
    }

    /// Adds a verified adapter to this model's library so requests can name it (RCR-5 part 2); returns its id
    /// (the update digest).
    ///
    /// # Errors
    /// The overlay did not come from a verified `.nxu`, or the library is full.
    pub fn register_library_adapter(
        &self,
        overlay: crate::lora_overlay::LoraOverlay,
    ) -> Result<String> {
        self.adapter_library
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .insert(overlay)
    }

    /// The library adapter with this id, if registered.
    pub fn library_adapter(&self, id: &str) -> Option<Arc<crate::lora_overlay::LoraOverlay>> {
        self.adapter_library
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .get(id)
    }

    /// Removes a library adapter; running requests keep their handle until they end.
    pub fn remove_library_adapter(&self, id: &str) -> bool {
        let removed = self
            .adapter_library
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .remove(id);
        // RCR-5 part 3: its cached MLA merges leave with it.
        self.forget_session_adapter(id);
        removed
    }

    /// Gives a library adapter the name that lists show ([`crate::adapter_library::shown_name`]).
    pub fn name_library_adapter(&self, id: &str, name: &str) {
        self.adapter_library
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .set_name(id, name);
    }

    /// The shown name of a library adapter, or an empty text.
    pub fn library_adapter_name(&self, id: &str) -> String {
        self.adapter_library
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .name(id)
    }

    /// `(id, projections, bytes)` of every library adapter.
    pub fn library_adapters(&self) -> Vec<(String, usize, usize)> {
        self.adapter_library
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .list()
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
        stats
            .max_running
            .store(cfg.max_running as u64, Ordering::Relaxed);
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

/// NTI-131: ends every queued (not yet admitted) request whose cancel flag is set. Its caller gets an empty result
/// with finish reason "cancelled" (as for any cancel); running requests keep ending at their step boundary.
fn withdraw_cancelled_queued(
    sched: &mut BatchScheduler,
    pending: &mut HashMap<String, Pending>,
    stats: &BatchingStats,
) {
    let gone: Vec<String> = sched
        .queued_ids()
        .into_iter()
        .filter(|id| {
            pending
                .get(id)
                .is_some_and(|p| p.cancel.load(Ordering::Relaxed))
        })
        .collect();
    for id in gone {
        if sched.withdraw(&id) {
            // Counted before the caller is told, so a reader of the stats after `wait` returns sees it.
            stats.withdrawn.fetch_add(1, Ordering::Relaxed);
            if let Some(p) = pending.remove(&id) {
                let _ = p.tx.send(Event::Done(Ok(
                    crate::engine::GenerationResult::cancelled_before_start(),
                )));
            }
        }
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
        // Idle: nothing runs and every sequence was released, so the live gauges read zero while waiting.
        stats.running.store(0, Ordering::Relaxed);
        stats.kv_pages_used.store(0, Ordering::Relaxed);
        stats.kv_tokens_held.store(0, Ordering::Relaxed);
        // Idle: block without holding the engine so it can be dropped.
        let first = match rx.recv() {
            Ok(s) => s,
            Err(_) => return,
        };
        let Some(engine) = weak.upgrade() else { return };
        let mut backlog = vec![first];
        let mut active: Vec<(String, Active<'_>)> = Vec::new();
        loop {
            // 0. LAT-23: pace requests whose caller is reading (inside `wait`) to at most `CONSUMER_MAX_AHEAD` token
            // callbacks ahead of it, so an injection, undo or branch asked for from callback n is seen by the next
            // step boundary instead of after the scheduler has raced to the end. Bounded per tick (CWE-400, CWE-833).
            pace_consumers(&active, &pending);
            // 1. Intake: everything that arrived since the last tick.
            while let Ok(s) = rx.try_recv() {
                backlog.push(s);
            }
            for s in backlog.drain(..) {
                intake(&engine, &mut sched, &mut pending, s, &stats);
            }
            // NTI-131: a request cancelled while it still waits in the queue (its client has gone) leaves the queue
            // now instead of being admitted first; it never takes a running slot or KV pages (CWE-400).
            withdraw_cancelled_queued(&mut sched, &mut pending, &stats);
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
                let started = match &p.adapter {
                    Some(ad) => engine.begin_session_with_adapter(
                        p.prompt_ids.clone(),
                        &p.params,
                        SpecOptions::off(),
                        Arc::clone(ad),
                    ),
                    None => {
                        engine.begin_session(p.prompt_ids.clone(), &p.params, SpecOptions::off())
                    }
                };
                // MPX-7: the request's thinking budget, from its first token (also after a recompute preemption).
                let started = started.and_then(|mut s| {
                    p.mailbox.prepare_session(&mut s)?;
                    Ok(s)
                });
                match started {
                    Ok(session) => {
                        active.push((
                            id.clone(),
                            Active {
                                session,
                                produced: p.produced_base,
                                prior: p.prior_output.clone(),
                                replayed: 0,
                                undo: Vec::new(),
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
            stats.running.store(active.len() as u64, Ordering::Relaxed);
            // RCR-14 telemetry: KV page use and fill after admission (cheap: one entry per running sequence).
            {
                let kv = sched.cache_mut().stats();
                let held: u64 = kv.seqs.iter().map(|q| u64::from(q.seq_len)).sum();
                stats
                    .kv_pages_used
                    .store(u64::from(kv.pages_used), Ordering::Relaxed);
                stats
                    .kv_pages_peak
                    .fetch_max(u64::from(kv.pages_used), Ordering::Relaxed);
                stats
                    .kv_pages_total
                    .store(u64::from(kv.pages_total), Ordering::Relaxed);
                stats.kv_tokens_held.store(held, Ordering::Relaxed);
                if kv.pages_used > 0 {
                    stats
                        .kv_frag_sum_permille
                        .fetch_add(stats.kv_fragmentation_permille(), Ordering::Relaxed);
                    stats.kv_frag_ticks.fetch_add(1, Ordering::Relaxed);
                }
            }
            // 3. One iteration. Prefill chunks run per request (each is already one batched weight pass over its
            //    chunk); every decoding request then joins ONE batched forward over all of them, so the weights
            //    are read once per tick instead of once per request (the CPU form of continuous batching).
            let ids: Vec<String> = active.iter().map(|(i, _)| i.clone()).collect();
            let mut plans: Vec<(String, StepPlan)> = Vec::new();
            let mut finished: Vec<(String, std::result::Result<(), RuntimeError>)> = Vec::new();
            // AR-18: prompt tokens this tick may still prefill across all requests (arrival order = first served),
            // so a burst of long prompts cannot stall the requests that are already answering.
            let mut prefill_left = if cfg.prefill_budget == 0 {
                usize::MAX
            } else {
                cfg.prefill_budget
            };
            for id in ids {
                let Some(pos) = active.iter().position(|(i, _)| *i == id) else {
                    continue;
                };
                // A cancel from the caller (`Canceller::cancel`, or `wait`'s callback returning false) ends the
                // request at this step boundary, before any more prefill or decode work is spent on it.
                if pending
                    .get(&id)
                    .is_some_and(|p| p.cancel.load(Ordering::Relaxed))
                {
                    active[pos].1.session.cancel();
                    finished.push((id, Ok(())));
                    continue;
                }
                let needs_prefill = active[pos].1.session.needs_prefill();
                // MPX-1: a request kept after a stop-token end takes part in this tick only to attach its follow-up.
                let live = !needs_prefill
                    && (!active[pos].1.session.is_done()
                        || pending
                            .get(&id)
                            .is_some_and(|p| wants_follow_up(p, &active[pos].1)));
                if live {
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
                let Active {
                    session,
                    produced,
                    replayed,
                    undo,
                    prior,
                } = act;
                // RCR-4 Safe Mutation Window: before this decode step, re-apply logged injections that a recompute
                // reached again, then take new ones from the caller's mailbox (logged for future recomputes).
                if live {
                    let mut inject_err = None;
                    // RCR-6: undo requests first, and only between replays (a recompute that is still re-applying
                    // logged injections has no checkpoints yet, so its undo is refused below).
                    if *replayed == p.injections.len() {
                        let mut want = 0usize;
                        {
                            let mut n = p
                                .mailbox
                                .undo_requested
                                .lock()
                                .unwrap_or_else(|e| e.into_inner());
                            std::mem::swap(&mut want, &mut *n);
                        }
                        for _ in 0..want {
                            let Some(up) = undo.pop() else {
                                p.mailbox.undo_refused.fetch_add(1, Ordering::Relaxed);
                                continue;
                            };
                            if let Err(e) = session.rollback(up.checkpoint) {
                                inject_err = Some(e);
                                break;
                            }
                            *produced = up.produced;
                            // Tokens after the checkpoint are regenerated and sent again; the caller was told to
                            // drop what it received after `up.produced` (`undone_at`).
                            p.delivered = p.delivered.min(up.produced);
                            p.injections.truncate(up.log_len);
                            *replayed = up.log_len;
                            // SECURITY: the undone rows go back to the shared KV pool, so undo cannot be used to
                            // hold pages the request no longer uses (CWE-400).
                            let _ = sched.cache_mut().truncate(&id, up.kv_len);
                            p.mailbox
                                .applied_at
                                .lock()
                                .unwrap_or_else(|e| e.into_inner())
                                .pop();
                            if up.follow_up {
                                p.mailbox
                                    .follow_ups_at
                                    .lock()
                                    .unwrap_or_else(|e| e.into_inner())
                                    .pop();
                            }
                            p.mailbox
                                .undone_at
                                .lock()
                                .unwrap_or_else(|e| e.into_inner())
                                .push(up.produced);
                        }
                    }
                    while inject_err.is_none()
                        && *replayed < p.injections.len()
                        && p.injections[*replayed].0 == *produced
                        // MPX-1: a logged follow-up waits until the replay reaches the same stop-token end.
                        && (!p.injections[*replayed].1.follow_up || session.is_done())
                    {
                        let ids = &p.injections[*replayed].1;
                        let ids = ids.clone();
                        // SECURITY: injected tokens occupy KV rows, so they are charged to the shared paged-KV
                        // ledger like prompt tokens; a request that no longer fits fails visibly (CWE-400).
                        // MPX-9: a parameter update takes no KV rows (the ledger refuses a zero append).
                        if let Err(e) = kv_charge(sched.cache_mut(), &id, ids.len()) {
                            inject_err = Some(RuntimeError::InvalidInput(format!(
                                "replayed injection does not fit the batching KV budget: {e}"
                            )));
                        } else if let Err(e) = ids.apply(session) {
                            inject_err = Some(e);
                        } else {
                            stats.injections_replayed.fetch_add(1, Ordering::Relaxed);
                        }
                        *replayed += 1;
                    }
                    if inject_err.is_none() && *replayed == p.injections.len() {
                        // MPX-1: an answer that ended on its stop token takes exactly one waiting follow-up (the
                        // next one waits for the follow-up's own answer to end); a running one takes `now` items.
                        // MPX-11: branch requests get this exact point (live, not a replay) before it changes.
                        p.mailbox.serve_branches(session);
                        let from_deferred = session.is_done();
                        let mut fresh: std::collections::VecDeque<Queued> = if from_deferred {
                            p.mailbox
                                .deferred
                                .lock()
                                .unwrap_or_else(|e| e.into_inner())
                                .pop_front()
                                .into_iter()
                                .collect()
                        } else {
                            take_ready_queued(
                                &mut p.mailbox.queued.lock().unwrap_or_else(|e| e.into_inner()),
                            )
                            .into()
                        };
                        while let Some(ids) = fresh.pop_front() {
                            let kv_len = sched.cache_mut().seq_len(&id).unwrap_or(0);
                            let checkpoint = session.checkpoint();
                            // A fresh injection that does not fit the KV pool this tick stays queued (in order)
                            // and is retried at a later step boundary, when other requests have freed pages.
                            if kv_charge(sched.cache_mut(), &id, ids.len()).is_err() {
                                if from_deferred {
                                    // The follow-up goes back to the head of its queue (order kept).
                                    p.mailbox
                                        .deferred
                                        .lock()
                                        .unwrap_or_else(|e| e.into_inner())
                                        .push_front(ids);
                                    break;
                                }
                                fresh.push_front(ids);
                                let mut q =
                                    p.mailbox.queued.lock().unwrap_or_else(|e| e.into_inner());
                                let later = std::mem::take(&mut *q);
                                *q = fresh.drain(..).chain(later).collect();
                                break;
                            }
                            match ids.apply(session) {
                                Ok(()) if ids.rewind => {
                                    // MPX-11: the answer starts over for the new prompt. The ledger now holds that
                                    // prompt (SECURITY: a prompt that no longer fits fails visibly, CWE-400); a
                                    // recompute after preemption starts from it with nothing to replay.
                                    let _ = sched.cache_mut().truncate(&id, 0);
                                    if let Err(e) = kv_charge(sched.cache_mut(), &id, ids.ids.len())
                                    {
                                        inject_err = Some(RuntimeError::InvalidInput(format!(
                                            "rewound prompt does not fit the batching KV budget: {e}"
                                        )));
                                        break;
                                    }
                                    p.prompt_ids = ids.ids.clone();
                                    p.injections.clear();
                                    *replayed = 0;
                                    *produced = 0;
                                    p.delivered = 0;
                                    undo.clear();
                                    p.mailbox.rewinds.fetch_add(1, Ordering::Relaxed);
                                    p.mailbox
                                        .undone_at
                                        .lock()
                                        .unwrap_or_else(|e| e.into_inner())
                                        .push(0);
                                    stats.injected.fetch_add(1, Ordering::Relaxed);
                                }
                                Ok(()) => {
                                    // SECURITY: bounded checkpoints per request (CWE-400); oldest dropped first.
                                    if undo.len() >= MAX_UNDO_POINTS {
                                        undo.remove(0);
                                    }
                                    undo.push(UndoPoint {
                                        checkpoint,
                                        produced: *produced,
                                        log_len: p.injections.len(),
                                        kv_len,
                                        follow_up: ids.follow_up,
                                    });
                                    if ids.follow_up {
                                        p.mailbox
                                            .follow_ups_at
                                            .lock()
                                            .unwrap_or_else(|e| e.into_inner())
                                            .push(*produced);
                                    }
                                    p.injections.push((*produced, ids));
                                    *replayed += 1;
                                    stats.injected.fetch_add(1, Ordering::Relaxed);
                                    p.mailbox
                                        .applied_at
                                        .lock()
                                        .unwrap_or_else(|e| e.into_inner())
                                        .push(*produced);
                                }
                                Err(e) => {
                                    inject_err = Some(e);
                                    break;
                                }
                            }
                        }
                    }
                    if let Some(e) = inject_err {
                        // An injection the session refuses (context full, ended) fails the request visibly
                        // instead of being dropped silently (CWE-754).
                        finished.push((id, Err(e)));
                        continue;
                    }
                }
                // MPX-13: compaction at a live step boundary (not while a preempted request replays its log).
                if *replayed == p.injections.len() && session.wants_compaction() {
                    match session.compact() {
                        Ok(r) => {
                            // SECURITY: the ledger now holds the compacted context; one that no longer fits fails
                            // visibly (CWE-400). A recompute after preemption starts from it, replaying only live
                            // parameter updates (they carry no tokens).
                            let _ = sched.cache_mut().truncate(&id, 0);
                            if let Err(e) =
                                kv_charge(sched.cache_mut(), &id, session.prompt_ids().len())
                            {
                                finished.push((
                                    id,
                                    Err(RuntimeError::InvalidInput(format!(
                                        "compacted context does not fit the batching KV budget: {e}"
                                    ))),
                                ));
                                continue;
                            }
                            p.prompt_ids = session.prompt_ids().to_vec();
                            p.params = session.compacted_params();
                            // The session's output before this compaction (its own carried output, after what an
                            // earlier incarnation left in `prior`).
                            let (toks, text) = session.output_so_far();
                            let mut all = prior.clone();
                            all.0.extend_from_slice(&toks);
                            all.1.push_str(&text);
                            p.prior_output = all;
                            let at = *produced;
                            p.injections
                                .retain(|(_, q)| q.ids.is_empty() && q.params.is_some());
                            for e in p.injections.iter_mut() {
                                e.0 = at;
                            }
                            *replayed = p.injections.len();
                            p.produced_base = at;
                            undo.clear();
                            p.mailbox
                                .compactions
                                .lock()
                                .unwrap_or_else(|e| e.into_inner())
                                .push((at, r));
                        }
                        Err(e) => {
                            finished.push((id, Err(e)));
                            continue;
                        }
                    }
                }
                let live_observe = *replayed == p.injections.len();
                let mut cb = |tok: u32, piece: &str| -> bool {
                    *produced += 1;
                    if live_observe {
                        observe_queued_piece(
                            &mut p.mailbox.queued.lock().unwrap_or_else(|e| e.into_inner()),
                            piece,
                        );
                    }
                    if *produced <= p.delivered {
                        return !p.cancel.load(Ordering::Relaxed); // replay after preemption: already sent
                    }
                    p.delivered += 1;
                    if p.tx.send(Event::Token(tok, piece.to_string())).is_err() {
                        return false;
                    }
                    !p.cancel.load(Ordering::Relaxed)
                };
                // MPX-11: re-read, since a rewind applied above turns a decoding session back into a prefilling one.
                // The two Ok(()) branches are kept apart on purpose: each documents a different reason to wait.
                #[allow(clippy::if_same_then_else)]
                let outcome = if session.needs_prefill() {
                    if session.prefix_wait() {
                        Ok(()) // AR-20: an earlier request is computing this prompt's prefix; attach it when ready.
                    } else if prefill_left == 0 {
                        Ok(()) // AR-18: budget spent; this request continues its prefill next tick.
                    } else {
                        let n = cfg.prefill_chunk.min(prefill_left);
                        prefill_left -= n.min(session.prefill_remaining()).max(1);
                        session.prefill(n).map(|_| ())
                    }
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
                            let Active {
                                session,
                                produced,
                                replayed,
                                ..
                            } = act;
                            let live_observe = *replayed == p.injections.len();
                            let mut cb = |tok: u32, piece: &str| -> bool {
                                *produced += 1;
                                if live_observe {
                                    observe_queued_piece(
                                        &mut p
                                            .mailbox
                                            .queued
                                            .lock()
                                            .unwrap_or_else(|e| e.into_inner()),
                                        piece,
                                    );
                                }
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
                // MPX-1: an answer that ended on its stop token with a follow-up waiting stays admitted; the next tick
                // attaches the follow-up (its KV rows and checkpoint are handled like any fresh injection).
                if res.is_ok()
                    && pending
                        .get(&id)
                        .is_some_and(|p| wants_follow_up(p, &active[pos].1))
                {
                    continue;
                }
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
                        // LAT-23: the scheduler can run ahead of a caller's token callbacks (it only queues them). A
                        // branch asked for from a callback that runs after this point would never be answered, so
                        // let a caller that is reading catch up first (bounded), then answer waiters from the end.
                        if p.mailbox.consumer_waiting.load(Ordering::Acquire) {
                            let deadline = std::time::Instant::now() + CONSUMER_CATCH_UP;
                            while p.mailbox.consumer_acked.load(Ordering::Acquire) < p.delivered
                                && std::time::Instant::now() < deadline
                            {
                                std::thread::yield_now();
                            }
                        }
                        p.mailbox.record_think(&act.session);
                        let mut r = act.session.finish(&mut cb);
                        // MPX-13: an incarnation that started from a compacted context lacks what came before it.
                        if !act.prior.0.is_empty() {
                            let (mut toks, mut text) = act.prior;
                            toks.extend_from_slice(&r.token_ids);
                            text.push_str(&r.text);
                            r.token_ids = toks;
                            r.text = text;
                            r.generated_tokens = r.token_ids.len();
                        }
                        Event::Done(Ok(r))
                    }
                };
                // Count before the caller can see the result, so a reader that has its answer also sees the counter.
                stats.finished.fetch_add(1, Ordering::Relaxed);
                let _ = sched.retire(&id);
                let _ = p.tx.send(msg);
                // LAT-23: branch requests still waiting can no longer be answered: close their channels so a
                // receiver returns an error instead of blocking forever (CWE-833).
                {
                    // Flag and clear under the waiters lock, so a concurrent `request_branch` either was cleared
                    // here or sees the flag.
                    let mut w = p
                        .mailbox
                        .branch_waiters
                        .lock()
                        .unwrap_or_else(|e| e.into_inner());
                    p.mailbox.branches_closed.store(true, Ordering::Release);
                    w.clear();
                }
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

/// LAT-23: most token callbacks the scheduler may run ahead of a caller that is reading (inside `wait`). Zero is
/// lock-step: a step starts only after the caller has handled every token sent so far, so an injection made from the
/// callback of token n enters right after token n, as on the serial path (the client's view and undo points rely on
/// it). The cost is one channel hand-off per token (microseconds against milliseconds of compute).
const CONSUMER_MAX_AHEAD: usize = 0;

/// LAT-23: waits (bounded by [`CONSUMER_CATCH_UP`] per tick) until every reading caller of an active request is at
/// most [`CONSUMER_MAX_AHEAD`] callbacks behind what was sent to it. Callers that are not reading are not waited for.
fn pace_consumers(active: &[(String, Active<'_>)], pending: &HashMap<String, Pending>) {
    // Diagnostic A/B only: `NEXUS_SCHED_PACE=0` turns pacing off (injections may then land late; see LAT-23).
    static ON: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    if !*ON.get_or_init(|| {
        !matches!(
            std::env::var("NEXUS_SCHED_PACE").as_deref(),
            Ok("0") | Ok("off")
        )
    }) {
        return;
    }
    let deadline = std::time::Instant::now() + CONSUMER_CATCH_UP;
    for (id, _) in active {
        let Some(p) = pending.get(id) else { continue };
        while p.mailbox.consumer_waiting.load(Ordering::Acquire)
            && p.mailbox.consumer_acked.load(Ordering::Acquire) + CONSUMER_MAX_AHEAD < p.delivered
            && std::time::Instant::now() < deadline
        {
            std::thread::yield_now();
        }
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
                    mailbox: s.mailbox,
                    injections: Vec::new(),
                    adapter: s.adapter,
                    produced_base: 0,
                    prior_output: (Vec::new(), String::new()),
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
