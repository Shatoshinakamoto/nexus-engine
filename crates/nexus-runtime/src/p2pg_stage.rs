// =============================================================================
// File: crates/nexus-runtime/src/p2pg_stage.rs
// Purpose: NEXUS stage worker and head for P2P-AI split sessions (ADR-038 phase E4, `nexus-runtime stage
//          worker|head`). A drop-in for the C++ `p2p_stage_worker` (tail, stage 1) and `p2p_stage_head` (head, stage
//          0): same command-line flags, same files (seed, trust, ledger), same wire protocol (`nexus-p2pg`), same
//          head serve protocol for p2pshard. The layers run on the NEXUS engine (`forward_token_layers`, the RCR-1 /
//          SWM-11 layer-range path), so a NEXUS head can pair with a C++ tail and the other way round.
// Inputs / trust boundaries:
//   - Network: frames from the other stage over mTLS (`p2pg_tls`), untrusted until the plan (gateway signature,
//     TTL, digest allow-list, this node's layer range, replay ledger) and the peer's Ed25519 seals verify.
//   - Files and flags: operator input, validated by allow-list; the seed must be owner-only.
//   - Model file: pinned by SHA-256 before it is parsed; prompt text: user content, never logged.
// Outputs: residual-stream activations (head) / sampled token ids (tail); answers on stdout (head).
// Security controls:
//   - NIST AC-3 / CWE-345 / CWE-347: the tail authorizes every session from the gateway-signed plan; the head's
//     signature over the Open is checked before the plan is consumed, so a bystander holding the public plan
//     cannot burn it; every later frame is sealed by the plan's peer.
//   - CWE-287 / CWE-290: the TLS peer id (SPIFFE URI SAN) must equal the plan's peer id for the other stage.
//   - CWE-294: sequence guard, n_past continuity, in-memory replay cache plus the persistent ledger; the replay
//     check, authorization and ledger record are one step under one lock (CWE-362).
//   - Signing oracle: before the head's Open verified, refusals are an unsigned 1-byte code; afterwards they are
//     sealed `u16` codes bound to the session, sequence and plan (protocol-v0.2 section 7). No text (CWE-209).
//   - CWE-400 / CWE-770: deadlines on handshake, send and receive; context and per-frame caps; at most
//     `--sessions` concurrent sessions, no accept while every slot is busy.
//   - CWE-494: model SHA-256 verified before load; plans must name the same digest.
//   - CWE-214 / CWE-532 / CWE-150 / CWE-117: prompts only from files or stdin, never logged; model output filtered
//     for terminals; peer strings sanitized before logging.
//   - GPU: CPU only in this phase (`--backend cpu`); other backends are refused, not substituted (fail closed).
// Dependencies: nexus-p2pg (protocol), rustls (via p2pg_tls), the NEXUS engine. No new third-party crates.
// =============================================================================

//! NEXUS stage worker (tail) and head for P2P-AI split sessions (ADR-038 E4).

use std::collections::BTreeSet;
use std::io::{BufRead, Read, Write};
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, TcpListener};
use std::ops::Range;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use nexus_p2pg::files::{
    is_hex64, load_identity_seed, load_trust_file, sanitize_for_log, valid_signer_id,
};
use nexus_p2pg::frame::{Frame, MsgType, SequenceGuard};
use nexus_p2pg::keys::{Identity, Verifier};
use nexus_p2pg::ledger::PlanLedger;
use nexus_p2pg::plan::{
    authorize_plan, decode_plan, decode_plan_b64, encode_plan, plan_hash, validate_structure,
    ExecutionPlan, ReplayCache, StageAssignment, WorkerPolicy, MAX_PLAN_FILE_BYTES,
};
use nexus_p2pg::seal::{
    decode_activation, decode_stage_error, decode_token_event, encode_ack, encode_activation,
    encode_stage_error, encode_token_event, open, seal, stage_max_payload, unsigned_error_body,
    StageDir, StageLimits, SIG_LEN, ZERO_HASH,
};
use nexus_p2pg::serve::{
    err_message, ok_line, parse_serve_request, ready_line, MAX_PROMPT_BYTES, MAX_SERVE_LINE,
};
use nexus_p2pg::spiffe::{valid_peer_id, valid_trust_domain};
use nexus_p2pg::{ErrorCode, P2pgError};

use crate::engine::{InferenceState, NexusEngine};
use crate::media_stream_gate::LocalTextGate;
use crate::p2pg_tls::{client_config, server_config, Channel, TlsFiles};

type PResult<T> = std::result::Result<T, P2pgError>;

fn pe(code: ErrorCode, d: &'static str) -> P2pgError {
    P2pgError::new(code, d)
}

fn now_s() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

// ---------------------------------------------------------------------------------------------------------------
// Stage compute
// ---------------------------------------------------------------------------------------------------------------

/// One stage's input.
#[derive(Debug, Default, Clone)]
pub struct StageInput {
    /// Position of the first row (must equal the stage's own position).
    pub n_past: u32,
    /// Token ids (head only).
    pub tokens: Vec<u32>,
    /// `n_tokens * n_embd` residuals (non-head).
    pub hidden: Vec<f32>,
    /// Rows.
    pub n_tokens: u32,
}

/// One stage's output.
#[derive(Debug, Default, Clone)]
pub struct StageOutput {
    /// Residuals after this stage (non-tail).
    pub hidden: Vec<f32>,
    /// Greedy argmax of the last row (tail only).
    pub token: Option<u32>,
}

/// One pipeline stage's compute; keeps the KV cache of its layers for one sequence.
pub trait StageCompute: Send {
    /// First layer.
    fn layer_begin(&self) -> u32;
    /// Last layer (exclusive).
    fn layer_end(&self) -> u32;
    /// Total layers of the model.
    fn n_layer(&self) -> u32;
    /// Residual width.
    fn n_embd(&self) -> u32;
    /// Context positions this stage holds.
    fn n_ctx(&self) -> u32;
    /// Vocabulary size.
    fn n_vocab(&self) -> u32;
    /// Drops the sequence state (position 0).
    ///
    /// # Errors
    /// Engine errors.
    fn reset(&mut self) -> PResult<()>;
    /// Runs one step; must check `n_past` equals its own position (defence in depth) and advance it.
    ///
    /// # Errors
    /// `InvalidArgument` for bad input, engine errors as `InvalidArgument`.
    fn run(&mut self, input: &StageInput) -> PResult<StageOutput>;
    /// True for stage 0.
    fn is_head(&self) -> bool {
        self.layer_begin() == 0
    }
    /// True for the last stage.
    fn is_tail(&self) -> bool {
        self.layer_end() == self.n_layer()
    }
}

/// A layer range of a NEXUS engine model for one sequence. Several share one engine (session slots).
pub struct NexusStage {
    engine: Arc<NexusEngine>,
    state: InferenceState,
    layers: Range<usize>,
    pos: u32,
    n_ctx: u32,
}

impl NexusStage {
    /// A stage of `layers` on `engine` with at most `n_ctx` positions (capped by the model's own limit).
    ///
    /// # Errors
    /// `InvalidArgument` for an empty or out-of-range layer range.
    pub fn new(engine: Arc<NexusEngine>, layers: Range<u32>, n_ctx: u32) -> PResult<Self> {
        let total = engine.manifest().layers.len();
        // SECURITY: range checked against the loaded model before any state is built (CWE-20, CWE-125).
        if layers.start >= layers.end || layers.end as usize > total {
            return Err(pe(
                ErrorCode::InvalidArgument,
                "layer range outside the model",
            ));
        }
        let model_ctx = engine
            .manifest()
            .architecture
            .max_seq_len
            .min(u32::MAX as usize) as u32;
        let state = engine
            .new_state()
            .map_err(|_| pe(ErrorCode::ResourceExhausted, "cannot allocate stage state"))?;
        Ok(Self {
            engine,
            state,
            layers: layers.start as usize..layers.end as usize,
            pos: 0,
            n_ctx: n_ctx.min(model_ctx),
        })
    }
}

fn argmax(v: &[f32]) -> u32 {
    let mut best = 0usize;
    for (i, x) in v.iter().enumerate() {
        if *x > v[best] {
            best = i;
        }
    }
    best as u32
}

impl StageCompute for NexusStage {
    fn layer_begin(&self) -> u32 {
        self.layers.start as u32
    }
    fn layer_end(&self) -> u32 {
        self.layers.end as u32
    }
    fn n_layer(&self) -> u32 {
        self.engine.manifest().layers.len() as u32
    }
    fn n_embd(&self) -> u32 {
        self.engine.embedding_dim() as u32
    }
    fn n_ctx(&self) -> u32 {
        self.n_ctx
    }
    fn n_vocab(&self) -> u32 {
        self.engine.manifest().architecture.vocab_size as u32
    }
    fn reset(&mut self) -> PResult<()> {
        self.state = self
            .engine
            .new_state()
            .map_err(|_| pe(ErrorCode::ResourceExhausted, "cannot allocate stage state"))?;
        self.pos = 0;
        Ok(())
    }
    fn run(&mut self, input: &StageInput) -> PResult<StageOutput> {
        let dim = self.engine.embedding_dim();
        let n = input.n_tokens as usize;
        // SECURITY: position continuity and context bound, again here (CWE-294, CWE-400).
        if input.n_past != self.pos || n == 0 || self.pos as usize + n > self.n_ctx as usize {
            return Err(pe(ErrorCode::InvalidArgument, "position or context"));
        }
        let mut hidden = if self.is_head() {
            if input.tokens.len() != n {
                return Err(pe(ErrorCode::InvalidArgument, "token count"));
            }
            let vocab = self.n_vocab();
            let mut h = Vec::with_capacity(n * dim);
            for &t in &input.tokens {
                // SECURITY: token ids range-checked before the embedding lookup (CWE-125).
                if t >= vocab {
                    return Err(pe(ErrorCode::InvalidArgument, "token id"));
                }
                h.extend(
                    self.engine
                        .token_embedding(t)
                        .map_err(|_| pe(ErrorCode::InvalidArgument, "embedding"))?,
                );
            }
            h
        } else {
            if input.hidden.len() != n * dim {
                return Err(pe(ErrorCode::InvalidArgument, "activation width"));
            }
            input.hidden.clone()
        };
        for (i, row) in hidden.chunks_exact_mut(dim).enumerate() {
            let p = self.pos as usize + i;
            self.engine
                .forward_token_layers(p, &mut self.state, row, self.layers.clone())
                .map_err(|_| pe(ErrorCode::InvalidArgument, "engine refused the step"))?;
        }
        self.pos += input.n_tokens;
        if self.is_tail() {
            let last = &hidden[(n - 1) * dim..];
            let logits = self
                .engine
                .logits_from_hidden(last, &mut self.state)
                .map_err(|_| pe(ErrorCode::InvalidArgument, "logits"))?;
            self.state.tokens_processed += n;
            return Ok(StageOutput {
                hidden: Vec::new(),
                token: Some(argmax(&logits)),
            });
        }
        Ok(StageOutput {
            hidden,
            token: None,
        })
    }
}

// ---------------------------------------------------------------------------------------------------------------
// Tail: StageServer
// ---------------------------------------------------------------------------------------------------------------

/// Tail configuration.
pub struct ServerConfig {
    /// Authorization policy (peer id, gateways, digests, TTL).
    pub policy: WorkerPolicy,
    /// Pinned gateway and head keys.
    pub verifier: Verifier,
    /// This node's signing key.
    pub identity: Identity,
    /// Session limits.
    pub limits: StageLimits,
    /// Per-frame receive deadline.
    pub recv_timeout_ms: i64,
    /// Per-frame send deadline.
    pub send_timeout_ms: i64,
}

struct Shared {
    cache: ReplayCache,
    ledger: PlanLedger,
    loaded: bool,
}

/// The tail-stage server; one instance for the worker's lifetime so the replay state spans sessions.
pub struct StageServer {
    cfg: ServerConfig,
    shared: Mutex<Shared>,
    steps: AtomicU64,
    now: Box<dyn Fn() -> i64 + Send + Sync>,
}

impl StageServer {
    /// A server; `ledger_path` None keeps the ledger in memory only (tests).
    pub fn new(cfg: ServerConfig, ledger_path: Option<PathBuf>) -> Self {
        Self::with_clock(cfg, ledger_path, Box::new(now_s))
    }

    /// As [`Self::new`] with an injected clock (tests).
    pub fn with_clock(
        cfg: ServerConfig,
        ledger_path: Option<PathBuf>,
        now: Box<dyn Fn() -> i64 + Send + Sync>,
    ) -> Self {
        let shared = Shared {
            cache: ReplayCache::new(4096),
            ledger: PlanLedger::new(ledger_path, 4096),
            loaded: false,
        };
        Self {
            cfg,
            shared: Mutex::new(shared),
            steps: AtomicU64::new(0),
            now,
        }
    }

    /// Total compute steps served.
    pub fn steps_served(&self) -> u64 {
        self.steps.load(Ordering::Relaxed)
    }

    /// Serves one session on `compute` (a tail stage). Returns the steps of this session.
    ///
    /// # Errors
    /// The reason the session ended abnormally (it was also sent to the head as an Error frame where allowed).
    pub fn serve_session(&self, ch: &mut Channel, compute: &mut dyn StageCompute) -> PResult<u64> {
        if !compute.is_tail() || compute.is_head() {
            return Err(pe(ErrorCode::InvalidArgument, "not a tail stage"));
        }
        if ch.session_id() != 0 {
            return Err(pe(ErrorCode::InvalidArgument, "session binding"));
        }
        let now = (self.now)();
        {
            let mut s = self.shared.lock().unwrap_or_else(|p| p.into_inner());
            if !s.loaded {
                s.ledger.load(now)?;
                s.loaded = true;
            }
        }
        let r = self.session(ch, compute, now);
        let _ = compute.reset();
        r
    }

    fn session(&self, ch: &mut Channel, compute: &mut dyn StageCompute, now: i64) -> PResult<u64> {
        let send_t = self.cfg.send_timeout_ms;
        // Refusal state: unsigned until the head's signed Open verified (no signing oracle).
        let mut authed: Option<(u64, [u8; 32])> = None;
        let mut reply_seq: u64;
        let fail = |ch: &mut Channel,
                    authed: &Option<(u64, [u8; 32])>,
                    reply_seq: u64,
                    e: P2pgError|
         -> P2pgError {
            match authed {
                Some((sid, ph)) => {
                    let body = seal(
                        &self.cfg.identity,
                        StageDir::TailToHead,
                        MsgType::Error,
                        *sid,
                        reply_seq,
                        ph,
                        &encode_stage_error(e.code),
                    );
                    let _ = ch.send_frame(MsgType::Error, reply_seq, &body, send_t);
                }
                None => {
                    let _ = ch.send_frame(MsgType::Error, 0, &unsigned_error_body(e.code), send_t);
                }
            }
            e
        };

        let f0 = ch.recv_frame(self.cfg.recv_timeout_ms)?;
        // The candidate session comes from the unverified header; trusted only after the plan and Open verify.
        let sid = f0.header.session_id;
        if sid == 0 {
            return Err(fail(
                ch,
                &authed,
                0,
                pe(ErrorCode::InvalidArgument, "session id 0"),
            ));
        }
        if f0.header.msg_type != MsgType::Hello || f0.header.sequence != 0 {
            return Err(fail(
                ch,
                &authed,
                0,
                pe(ErrorCode::InvalidTransition, "expected Open"),
            ));
        }
        if f0.payload.len() <= SIG_LEN {
            return Err(fail(ch, &authed, 0, pe(ErrorCode::Truncated, "open")));
        }
        let plan = match decode_plan(&f0.payload[..f0.payload.len() - SIG_LEN]) {
            Ok(p) => p,
            Err(e) => return Err(fail(ch, &authed, 0, e)),
        };
        if let Err(e) = validate_structure(&plan) {
            return Err(fail(ch, &authed, 0, e));
        }
        if plan.session_id != sid || plan.stages.len() != 2 {
            return Err(fail(
                ch,
                &authed,
                0,
                pe(ErrorCode::InvalidPlan, "session/stage count"),
            ));
        }
        let head_id = plan.stages[0].peer_id.clone();
        // SECURITY: the TLS identity must be the plan's head (CWE-287, CWE-290).
        if ch.peer_id() != head_id {
            return Err(fail(
                ch,
                &authed,
                0,
                pe(
                    ErrorCode::NotAssigned,
                    "transport peer identity does not match plan",
                ),
            ));
        }
        // SECURITY: the head's signature is checked BEFORE the plan is consumed.
        if let Err(e) = open(
            &self.cfg.verifier,
            &head_id,
            StageDir::HeadToTail,
            MsgType::Hello,
            sid,
            0,
            &ZERO_HASH,
            &f0.payload,
        ) {
            return Err(fail(ch, &authed, 0, e));
        }
        let phash = plan_hash(&plan);
        authed = Some((sid, phash));
        {
            // SECURITY: replay check, authorization and ledger record as one step (CWE-362, CWE-294).
            let mut s = self.shared.lock().unwrap_or_else(|p| p.into_inner());
            if s.ledger.contains(&plan) {
                drop(s);
                return Err(fail(ch, &authed, 0, pe(ErrorCode::PlanReplay, "ledger")));
            }
            let mine = {
                let Shared { cache, .. } = &mut *s;
                authorize_plan(&plan, &self.cfg.policy, &self.cfg.verifier, cache, now)
            };
            let mine = match mine {
                Ok(m) => m,
                Err(e) => {
                    drop(s);
                    return Err(fail(ch, &authed, 0, e));
                }
            };
            if mine.index != 1
                || mine.layer_begin != compute.layer_begin()
                || mine.layer_end != compute.layer_end()
                || plan.layer_count != compute.n_layer()
                || plan.stages[0].layer_end != mine.layer_begin
            {
                drop(s);
                return Err(fail(
                    ch,
                    &authed,
                    0,
                    pe(
                        ErrorCode::NotAssigned,
                        "layer range does not match loaded stage",
                    ),
                ));
            }
            if let Err(e) = s.ledger.add(&plan, now) {
                drop(s);
                return Err(fail(ch, &authed, 0, e));
            }
        }
        if let Err(e) = compute.reset() {
            return Err(fail(ch, &authed, 0, e));
        }
        // SECURITY: bind only now, after every check (CWE-345).
        ch.bind_session(sid)?;
        let ack = seal(
            &self.cfg.identity,
            StageDir::TailToHead,
            MsgType::Ack,
            sid,
            0,
            &phash,
            &encode_ack(sid),
        );
        ch.send_frame(MsgType::Ack, 0, &ack, send_t)?;

        let mut guard = SequenceGuard::new(2);
        guard.accept(sid, 0)?;
        let mut pos = 0u32;
        let ctx_cap = self.cfg.limits.max_ctx.min(compute.n_ctx());
        let mut steps = 0u64;
        loop {
            let f: Frame = ch.recv_frame(self.cfg.recv_timeout_ms)?;
            reply_seq = f.header.sequence;
            if f.header.session_id != sid {
                return Err(fail(
                    ch,
                    &authed,
                    reply_seq,
                    pe(ErrorCode::InvalidArgument, "session id"),
                ));
            }
            if let Err(e) = guard.accept(sid, f.header.sequence) {
                return Err(fail(ch, &authed, reply_seq, e));
            }
            if f.header.msg_type == MsgType::Cancel {
                return match open(
                    &self.cfg.verifier,
                    &head_id,
                    StageDir::HeadToTail,
                    MsgType::Cancel,
                    sid,
                    reply_seq,
                    &phash,
                    &f.payload,
                ) {
                    Ok(_) => Ok(steps),
                    Err(e) => Err(fail(ch, &authed, reply_seq, e)),
                };
            }
            if f.header.msg_type != MsgType::Activation {
                return Err(fail(
                    ch,
                    &authed,
                    reply_seq,
                    pe(ErrorCode::InvalidTransition, "unexpected type"),
                ));
            }
            let body = match open(
                &self.cfg.verifier,
                &head_id,
                StageDir::HeadToTail,
                MsgType::Activation,
                sid,
                reply_seq,
                &phash,
                &f.payload,
            ) {
                Ok(b) => b,
                Err(e) => return Err(fail(ch, &authed, reply_seq, e)),
            };
            let a = match decode_activation(&body, &self.cfg.limits) {
                Ok(a) => a,
                Err(e) => return Err(fail(ch, &authed, reply_seq, e)),
            };
            if a.n_embd != compute.n_embd() {
                return Err(fail(
                    ch,
                    &authed,
                    reply_seq,
                    pe(ErrorCode::InvalidArgument, "n_embd mismatch"),
                ));
            }
            if a.n_past != pos {
                return Err(fail(
                    ch,
                    &authed,
                    reply_seq,
                    pe(ErrorCode::SequenceReplay, "n_past continuity"),
                ));
            }
            if pos > ctx_cap || a.n_tokens > ctx_cap - pos {
                return Err(fail(
                    ch,
                    &authed,
                    reply_seq,
                    pe(ErrorCode::ResourceExhausted, "context"),
                ));
            }
            let input = StageInput {
                n_past: a.n_past,
                tokens: Vec::new(),
                hidden: a.hidden,
                n_tokens: a.n_tokens,
            };
            let out = match compute.run(&input) {
                Ok(o) => o,
                Err(e) => return Err(fail(ch, &authed, reply_seq, e)),
            };
            pos += a.n_tokens;
            steps += 1;
            self.steps.fetch_add(1, Ordering::Relaxed);
            let tok = out.token.unwrap_or(0);
            let rb = seal(
                &self.cfg.identity,
                StageDir::TailToHead,
                MsgType::TokenEvent,
                sid,
                reply_seq,
                &phash,
                &encode_token_event(pos, tok),
            );
            ch.send_frame(MsgType::TokenEvent, reply_seq, &rb, send_t)?;
        }
    }
}

// ---------------------------------------------------------------------------------------------------------------
// Head: StageHead
// ---------------------------------------------------------------------------------------------------------------

/// Result of a head generation.
#[derive(Debug, Clone, Default)]
pub struct StageGeneration {
    /// Generated tokens (end-of-generation token excluded).
    pub tokens: Vec<u32>,
    /// True when generation ended on an end-of-generation token.
    pub hit_eos: bool,
    /// Steps the tail computed.
    pub remote_steps: u64,
}

/// Head driver for one session (stage 0 of a two-stage plan).
pub struct StageHead<'a> {
    plan: &'a ExecutionPlan,
    local_peer_id: &'a str,
    verifier: &'a Verifier,
    identity: &'a Identity,
    limits: StageLimits,
    recv_timeout_ms: i64,
    send_timeout_ms: i64,
    phash: [u8; 32],
    seq: u64,
    n_past: u32,
    remote_steps: u64,
}

impl<'a> StageHead<'a> {
    /// A head for `plan` (already authorized by [`authorize_head_plan`]).
    pub fn new(
        plan: &'a ExecutionPlan,
        local_peer_id: &'a str,
        verifier: &'a Verifier,
        identity: &'a Identity,
        limits: StageLimits,
        recv_timeout_ms: i64,
        send_timeout_ms: i64,
    ) -> Self {
        Self {
            plan,
            local_peer_id,
            verifier,
            identity,
            limits,
            recv_timeout_ms,
            send_timeout_ms,
            phash: plan_hash(plan),
            seq: 0,
            n_past: 0,
            remote_steps: 0,
        }
    }

    fn tail_id(&self) -> &str {
        &self.plan.stages[1].peer_id
    }

    /// The tail's reason is believed only when the plan's tail sealed it for this session, sequence and plan.
    fn tail_refusal(&self, f: &Frame, seq: u64, unsigned: &'static str) -> P2pgError {
        match open(
            self.verifier,
            self.tail_id(),
            StageDir::TailToHead,
            MsgType::Error,
            self.plan.session_id,
            seq,
            &self.phash,
            &f.payload,
        )
        .and_then(|b| decode_stage_error(&b))
        {
            Ok(code) => pe(code, "tail refused"),
            Err(_) => pe(ErrorCode::InvalidTransition, unsigned),
        }
    }

    fn check(&self, ch: &Channel, compute: &dyn StageCompute) -> PResult<()> {
        validate_structure(self.plan)?;
        if self.plan.stages.len() != 2 || self.plan.stages[0].peer_id != self.local_peer_id {
            return Err(pe(
                ErrorCode::NotAssigned,
                "head must be stage 0 of a 2-stage plan",
            ));
        }
        if !compute.is_head()
            || compute.is_tail()
            || compute.layer_end() != self.plan.stages[0].layer_end
            || compute.n_layer() != self.plan.layer_count
        {
            return Err(pe(ErrorCode::NotAssigned, "compute does not match plan"));
        }
        if self.plan.session_id != ch.session_id() {
            return Err(pe(ErrorCode::InvalidArgument, "session binding"));
        }
        if ch.peer_id() != self.tail_id() {
            return Err(pe(
                ErrorCode::NotAssigned,
                "transport peer identity does not match plan",
            ));
        }
        if !self.verifier.verify(
            &nexus_p2pg::plan::canonical_bytes(self.plan),
            &self.plan.signature,
            &self.plan.gateway_id,
        ) {
            return Err(pe(ErrorCode::BadSignature, "plan"));
        }
        Ok(())
    }

    /// Sends the Open and checks the tail's Ack.
    ///
    /// # Errors
    /// Config mismatches, transport errors, or the tail's (authenticated) refusal.
    pub fn open(&mut self, ch: &mut Channel, compute: &mut dyn StageCompute) -> PResult<()> {
        self.check(ch, compute)?;
        compute.reset()?;
        self.seq = 0;
        self.n_past = 0;
        self.remote_steps = 0;
        let sid = self.plan.session_id;
        let hello = seal(
            self.identity,
            StageDir::HeadToTail,
            MsgType::Hello,
            sid,
            0,
            &ZERO_HASH,
            &encode_plan(self.plan),
        );
        ch.send_frame(MsgType::Hello, 0, &hello, self.send_timeout_ms)?;
        let f = ch.recv_frame(self.recv_timeout_ms)?;
        if f.header.msg_type == MsgType::Error {
            return Err(self.tail_refusal(&f, 0, "tail rejected session"));
        }
        if f.header.msg_type != MsgType::Ack || f.header.sequence != 0 || f.header.session_id != sid
        {
            return Err(pe(ErrorCode::InvalidTransition, "expected Ack"));
        }
        let b = open(
            self.verifier,
            self.tail_id(),
            StageDir::TailToHead,
            MsgType::Ack,
            sid,
            0,
            &self.phash,
            &f.payload,
        )?;
        if b != encode_ack(sid) {
            return Err(pe(ErrorCode::InvalidArgument, "ack body"));
        }
        self.seq = 1;
        Ok(())
    }

    /// One step: tokens through the local layers, activations to the tail, one token back.
    ///
    /// # Errors
    /// Compute, transport or protocol errors.
    pub fn step(
        &mut self,
        ch: &mut Channel,
        compute: &mut dyn StageCompute,
        tokens: &[u32],
    ) -> PResult<u32> {
        if tokens.is_empty() || tokens.len() > self.limits.max_tokens_per_frame as usize {
            return Err(pe(ErrorCode::InvalidArgument, "tokens per step"));
        }
        let nt = tokens.len() as u32;
        let out = compute.run(&StageInput {
            n_past: self.n_past,
            tokens: tokens.to_vec(),
            hidden: Vec::new(),
            n_tokens: nt,
        })?;
        let sid = self.plan.session_id;
        let seq = self.seq;
        let body = encode_activation(self.n_past, nt, compute.n_embd(), &out.hidden);
        let sealed = seal(
            self.identity,
            StageDir::HeadToTail,
            MsgType::Activation,
            sid,
            seq,
            &self.phash,
            &body,
        );
        ch.send_frame(MsgType::Activation, seq, &sealed, self.send_timeout_ms)?;
        self.seq += 1;
        let f = ch.recv_frame(self.recv_timeout_ms)?;
        if f.header.msg_type == MsgType::Error {
            return Err(self.tail_refusal(&f, seq, "tail error"));
        }
        if f.header.msg_type != MsgType::TokenEvent
            || f.header.sequence != seq
            || f.header.session_id != sid
        {
            return Err(pe(ErrorCode::InvalidTransition, "unexpected reply"));
        }
        let rb = open(
            self.verifier,
            self.tail_id(),
            StageDir::TailToHead,
            MsgType::TokenEvent,
            sid,
            seq,
            &self.phash,
            &f.payload,
        )?;
        let (pos, tok) = decode_token_event(&rb)?;
        if pos != self.n_past + nt {
            return Err(pe(ErrorCode::SequenceReplay, "position echo"));
        }
        // SECURITY: the token id from the peer is range-checked (CWE-20).
        if tok >= compute.n_vocab() || tok > i32::MAX as u32 {
            return Err(pe(ErrorCode::InvalidArgument, "token range"));
        }
        self.n_past = pos;
        self.remote_steps += 1;
        Ok(tok)
    }

    /// Ends the session (sealed Cancel).
    ///
    /// # Errors
    /// Transport errors.
    pub fn close(&mut self, ch: &mut Channel) -> PResult<()> {
        let sid = self.plan.session_id;
        let c = seal(
            self.identity,
            StageDir::HeadToTail,
            MsgType::Cancel,
            sid,
            self.seq,
            &self.phash,
            &[],
        );
        ch.send_frame(MsgType::Cancel, self.seq, &c, self.send_timeout_ms)
    }

    /// Greedy generation (mirrors the single-node loop: EOS ends, `max_new` bounds).
    ///
    /// # Errors
    /// Bad arguments, context overflow, or any step error.
    pub fn generate(
        &mut self,
        ch: &mut Channel,
        compute: &mut dyn StageCompute,
        prompt: &[u32],
        max_new: u32,
        is_eos: &dyn Fn(u32) -> bool,
    ) -> PResult<StageGeneration> {
        if prompt.is_empty() || max_new == 0 || max_new > 4096 {
            return Err(pe(ErrorCode::InvalidArgument, "prompt/max_new"));
        }
        let cap = self.limits.max_ctx.min(compute.n_ctx()) as usize;
        if prompt.len() > cap || max_new as usize > cap - prompt.len() {
            return Err(pe(ErrorCode::ResourceExhausted, "context"));
        }
        self.open(ch, compute)?;
        let mut g = StageGeneration::default();
        let mut tok = 0u32;
        for chunk in prompt.chunks(self.limits.max_tokens_per_frame as usize) {
            tok = self.step(ch, compute, chunk)?;
        }
        loop {
            if is_eos(tok) {
                g.hit_eos = true;
                break;
            }
            g.tokens.push(tok);
            if g.tokens.len() >= max_new as usize {
                break;
            }
            tok = self.step(ch, compute, &[tok])?;
        }
        let _ = self.close(ch);
        g.remote_steps = self.remote_steps;
        Ok(g)
    }
}

// ---------------------------------------------------------------------------------------------------------------
// Command line (same flags as the C++ binaries; docs/commands/stage.md)
// ---------------------------------------------------------------------------------------------------------------

/// Options shared by worker and head.
#[derive(Debug, Clone, Default)]
pub struct CommonOptions {
    /// TLS material and trust domain.
    pub tls: TlsFiles,
    /// This node's plan / SPIFFE peer id.
    pub peer_id: String,
    /// Identity seed file (secret).
    pub identity_seed: PathBuf,
    /// Trust file.
    pub trust: PathBuf,
    /// Accepted gateways.
    pub trusted_gateways: BTreeSet<String>,
    /// Model file.
    pub model: PathBuf,
    /// Its SHA-256 (lowercase).
    pub model_sha256: String,
    /// Context positions.
    pub n_ctx: u32,
    /// Largest model file.
    pub max_model_bytes: u64,
    /// Compute threads (0 = all).
    pub threads: u32,
    /// Receive deadline.
    pub recv_timeout_ms: i64,
    /// Send deadline.
    pub send_timeout_ms: i64,
}

/// Worker (tail) options.
#[derive(Debug, Clone)]
pub struct WorkerOptions {
    /// Shared options.
    pub c: CommonOptions,
    /// Listen address.
    pub listen: SocketAddrV4,
    /// Persistent plan ledger (required).
    pub ledger: PathBuf,
    /// Layer range (end must be the model's last layer).
    pub layers: (u32, u32),
    /// Concurrent sessions (1-16).
    pub sessions: u32,
    /// Stop after this many authenticated connections (0 = never).
    pub max_sessions: u64,
    /// Accept poll and handshake deadline.
    pub accept_timeout_ms: i64,
}

/// Head options.
#[derive(Debug, Clone)]
pub struct HeadOptions {
    /// Shared options.
    pub c: CommonOptions,
    /// Tail address.
    pub connect: SocketAddrV4,
    /// Resident mode.
    pub serve: bool,
    /// Preloaded layers (serve only).
    pub layers: Option<(u32, u32)>,
    /// Plan file (once).
    pub plan: Option<PathBuf>,
    /// Prompt file or "-" (once).
    pub prompt_file: Option<String>,
    /// ChatML prompt format.
    pub chatml: bool,
    /// Tokens to generate (once).
    pub max_new_tokens: u32,
    /// Connect + handshake deadline.
    pub connect_timeout_ms: i64,
}

fn bad(flag: &str, why: &str) -> String {
    format!("{}: {why}", sanitize_for_log(flag, 40))
}

fn num(flag: &str, v: &str, lo: u64, hi: u64) -> Result<u64, String> {
    // SECURITY: plain decimal only, range-checked (CWE-20).
    if v.is_empty() || v.len() > 20 || !v.bytes().all(|c| c.is_ascii_digit()) {
        return Err(bad(flag, "must be a decimal number"));
    }
    match v.parse::<u64>() {
        Ok(n) if (lo..=hi).contains(&n) => Ok(n),
        _ => Err(bad(flag, &format!("must be {lo}-{hi}"))),
    }
}

fn addr(flag: &str, v: &str) -> Result<SocketAddrV4, String> {
    let (h, p) = v
        .rsplit_once(':')
        .ok_or_else(|| bad(flag, "must be IPV4:PORT"))?;
    let ip: Ipv4Addr = h
        .parse()
        .map_err(|_| bad(flag, "host must be an IPv4 literal"))?;
    let port = num(flag, p, 1, 65535)? as u16;
    Ok(SocketAddrV4::new(ip, port))
}

fn layers(flag: &str, v: &str, lo: u64) -> Result<(u32, u32), String> {
    let (a, b) = v
        .split_once(':')
        .ok_or_else(|| bad(flag, "must be BEGIN:END"))?;
    let a = num(flag, a, lo, 4095)? as u32;
    let b = num(flag, b, 1, 4096)? as u32;
    if a >= b {
        return Err(bad(flag, "BEGIN must be below END"));
    }
    Ok((a, b))
}

/// Applies a shared flag; `Ok(false)` when the flag is not a shared one.
fn common_flag(c: &mut CommonOptions, flag: &str, v: &str) -> Result<bool, String> {
    match flag {
        "--ca" => c.tls.ca = PathBuf::from(v),
        "--cert" => c.tls.cert = PathBuf::from(v),
        "--key" => c.tls.key = PathBuf::from(v),
        "--crl" => c.tls.crl = Some(PathBuf::from(v)),
        "--trust-domain" => {
            if !valid_trust_domain(v) {
                return Err(bad(flag, "must match [a-z0-9._-]{1,255}"));
            }
            c.tls.trust_domain = v.to_owned();
        }
        "--peer-id" => {
            if !valid_peer_id(v) {
                return Err(bad(flag, "must match [A-Za-z0-9._-]{1,128}"));
            }
            c.peer_id = v.to_owned();
        }
        "--identity-seed" => c.identity_seed = PathBuf::from(v),
        "--trust" => c.trust = PathBuf::from(v),
        "--trusted-gateway" => {
            if !valid_signer_id(v) {
                return Err(bad(flag, "must match [A-Za-z0-9._:-]{1,128}"));
            }
            c.trusted_gateways.insert(v.to_owned());
        }
        "--model" => c.model = PathBuf::from(v),
        "--model-sha256" => {
            if !is_hex64(v) {
                return Err(bad(flag, "must be 64 hex characters"));
            }
            c.model_sha256 = v.to_ascii_lowercase();
        }
        "--n-ctx" => c.n_ctx = num(flag, v, 16, 32768)? as u32,
        "--max-model-bytes" => c.max_model_bytes = num(flag, v, 1 << 20, 4 << 40)?,
        "--threads" => c.threads = num(flag, v, 0, 1024)? as u32,
        "--recv-timeout-ms" => c.recv_timeout_ms = num(flag, v, 100, 600_000)? as i64,
        "--send-timeout-ms" => c.send_timeout_ms = num(flag, v, 100, 600_000)? as i64,
        "--backend" => {
            // SECURITY: CPU only in this phase; a GPU request is refused, never silently run on the CPU.
            if v != "cpu" {
                return Err(bad(
                    flag,
                    "only cpu is supported by the NEXUS stage in this release",
                ));
            }
        }
        "--gpu-device" => {
            num(flag, v, 0, 63)?;
        }
        _ => return Ok(false),
    }
    Ok(true)
}

fn common_defaults() -> CommonOptions {
    CommonOptions {
        n_ctx: 512,
        max_model_bytes: 8 << 30,
        send_timeout_ms: 10_000,
        ..Default::default()
    }
}

fn check_common(c: &CommonOptions) -> Result<(), String> {
    for (v, f) in [
        (c.tls.ca.as_os_str().is_empty(), "--ca"),
        (c.tls.cert.as_os_str().is_empty(), "--cert"),
        (c.tls.key.as_os_str().is_empty(), "--key"),
        (c.peer_id.is_empty(), "--peer-id"),
        (c.identity_seed.as_os_str().is_empty(), "--identity-seed"),
        (c.trust.as_os_str().is_empty(), "--trust"),
        (c.trusted_gateways.is_empty(), "--trusted-gateway"),
        (c.model.as_os_str().is_empty(), "--model"),
        (c.model_sha256.is_empty(), "--model-sha256"),
    ] {
        if v {
            return Err(format!("{f} is required"));
        }
    }
    Ok(())
}

fn pairs(args: &[String]) -> Result<Vec<(String, String)>, String> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < args.len() {
        let f = &args[i];
        if !f.starts_with("--") {
            return Err(format!("unexpected argument {}", sanitize_for_log(f, 40)));
        }
        let v = args.get(i + 1).ok_or_else(|| bad(f, "needs a value"))?;
        out.push((f.clone(), v.clone()));
        i += 2;
    }
    Ok(out)
}

/// Parses worker arguments (`--flag value`).
///
/// # Errors
/// A message naming the offending flag; file contents are never echoed.
pub fn parse_worker_args(args: &[String]) -> Result<WorkerOptions, String> {
    let mut o = WorkerOptions {
        c: common_defaults(),
        listen: SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0),
        ledger: PathBuf::new(),
        layers: (0, 0),
        sessions: 1,
        max_sessions: 0,
        accept_timeout_ms: 1000,
    };
    o.c.recv_timeout_ms = 10_000;
    let mut listen = false;
    let mut allow: BTreeSet<String> = BTreeSet::new();
    for (f, v) in pairs(args)? {
        if common_flag(&mut o.c, &f, &v)? {
            continue;
        }
        match f.as_str() {
            "--listen" => {
                o.listen = addr(&f, &v)?;
                listen = true;
            }
            "--ledger" => o.ledger = PathBuf::from(&v),
            "--layers" => o.layers = layers(&f, &v, 1)?,
            "--sessions" => o.sessions = num(&f, &v, 1, 16)? as u32,
            "--max-sessions" => o.max_sessions = num(&f, &v, 0, 1_000_000_000)?,
            "--accept-timeout-ms" => o.accept_timeout_ms = num(&f, &v, 100, 60_000)? as i64,
            "--allow-digest" => {
                if !is_hex64(&v) {
                    return Err(bad(&f, "must be 64 hex characters"));
                }
                allow.insert(v.to_ascii_lowercase());
            }
            _ => return Err(format!("unknown flag {}", sanitize_for_log(&f, 40))),
        }
    }
    check_common(&o.c)?;
    if !listen {
        return Err("--listen is required".into());
    }
    if o.ledger.as_os_str().is_empty() {
        return Err("--ledger is required (replay protection across restarts)".into());
    }
    if o.layers.1 == 0 {
        return Err("--layers is required".into());
    }
    // A worker serves only the model it loaded.
    if allow.iter().any(|d| *d != o.c.model_sha256) {
        return Err("--allow-digest: must equal --model-sha256".into());
    }
    Ok(o)
}

/// Parses head arguments.
///
/// # Errors
/// As [`parse_worker_args`].
pub fn parse_head_args(args: &[String]) -> Result<HeadOptions, String> {
    if args.iter().any(|a| a == "--prompt") {
        // SECURITY: a prompt on the command line is visible in the process list (CWE-214).
        return Err("--prompt is refused: use --prompt-file (a file or - for stdin)".into());
    }
    let mut o = HeadOptions {
        c: common_defaults(),
        connect: SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0),
        serve: false,
        layers: None,
        plan: None,
        prompt_file: None,
        chatml: false,
        max_new_tokens: 64,
        connect_timeout_ms: 5000,
    };
    o.c.recv_timeout_ms = 30_000;
    let mut connect = false;
    for (f, v) in pairs(args)? {
        if common_flag(&mut o.c, &f, &v)? {
            continue;
        }
        match f.as_str() {
            "--connect" => {
                o.connect = addr(&f, &v)?;
                connect = true;
            }
            "--mode" => {
                o.serve = match v.as_str() {
                    "once" => false,
                    "serve" => true,
                    _ => return Err(bad(&f, "must be once or serve")),
                }
            }
            "--layers" => o.layers = Some(layers(&f, &v, 0)?),
            "--plan" => o.plan = Some(PathBuf::from(&v)),
            "--prompt-file" => o.prompt_file = Some(v.clone()),
            "--prompt-format" => {
                o.chatml = match v.as_str() {
                    "raw" => false,
                    "chatml" => true,
                    _ => return Err(bad(&f, "must be raw or chatml")),
                }
            }
            "--max-new-tokens" => o.max_new_tokens = num(&f, &v, 1, 4096)? as u32,
            "--connect-timeout-ms" => o.connect_timeout_ms = num(&f, &v, 100, 60_000)? as i64,
            _ => return Err(format!("unknown flag {}", sanitize_for_log(&f, 40))),
        }
    }
    check_common(&o.c)?;
    if !connect {
        return Err("--connect is required".into());
    }
    if o.serve {
        if o.plan.is_some() || o.prompt_file.is_some() {
            return Err(
                "--plan and --prompt-file are refused with --mode serve (requests arrive on stdin)"
                    .into(),
            );
        }
    } else {
        if o.layers.is_some() {
            return Err("--layers is only valid with --mode serve".into());
        }
        if o.plan.is_none() || o.prompt_file.is_none() {
            return Err("--plan and --prompt-file are required with --mode once".into());
        }
    }
    Ok(o)
}

// ---------------------------------------------------------------------------------------------------------------
// Model loading and prompts
// ---------------------------------------------------------------------------------------------------------------

/// Loads the model after checking its size and SHA-256 pin.
///
/// # Errors
/// A fixed message when the file is too large, does not match the pin, or the engine refuses it.
pub fn load_pinned_model(
    path: &Path,
    sha256: &str,
    max_bytes: u64,
) -> Result<Arc<NexusEngine>, String> {
    let md =
        std::fs::metadata(path).map_err(|_| "model file not found or unreadable".to_string())?;
    if !md.is_file() {
        return Err("model is not a regular file".into());
    }
    if md.len() > max_bytes {
        return Err("model file is larger than --max-model-bytes".into());
    }
    // SECURITY: digest pinned before anything parses the file (CWE-494). TOCTOU note: the engine maps the same
    // path afterwards; keep model folders owner-writable only (documented).
    let got =
        crate::lora_overlay::file_sha256(path).map_err(|_| "model file unreadable".to_string())?;
    if got != sha256 {
        return Err("model file does not match --model-sha256".into());
    }
    NexusEngine::load(path, None)
        .map(Arc::new)
        .map_err(|_| "the NEXUS engine could not load the model".to_string())
}

/// Parses a chat prompt file: `ROLE<TAB>BASE64` lines (system|user|assistant), at most 512 turns.
///
/// # Errors
/// A message naming the line.
pub fn parse_chat_prompt(text: &str) -> Result<Vec<(String, String)>, String> {
    use base64::Engine as _;
    let mut turns = Vec::new();
    for (i, line) in text.split('\n').enumerate() {
        let line = line.strip_suffix('\r').unwrap_or(line);
        if line.is_empty() {
            continue;
        }
        let (role, b64) = line
            .split_once('\t')
            .ok_or_else(|| format!("chat prompt line {}: expected ROLE<TAB>BASE64", i + 1))?;
        if !matches!(role, "system" | "user" | "assistant") {
            return Err(format!(
                "chat prompt line {}: role must be system, user or assistant",
                i + 1
            ));
        }
        let content = if b64.is_empty() {
            String::new()
        } else {
            let b = base64::engine::general_purpose::STANDARD
                .decode(b64)
                .map_err(|_| format!("chat prompt line {}: content is not valid base64", i + 1))?;
            String::from_utf8(b)
                .map_err(|_| format!("chat prompt line {}: content is not UTF-8", i + 1))?
        };
        turns.push((role.to_owned(), content));
        if turns.len() > 512 {
            return Err("chat prompt has more than 512 turns".into());
        }
    }
    if turns.is_empty() {
        return Err("chat prompt has no turns".into());
    }
    Ok(turns)
}

/// The words of a prompt, for the content check.
///
/// SECURITY: the turns of a chat prompt arrive as Base64; the check must read them as the model will (CWE-693).
fn readable_prompt(text: &str, chatml: bool) -> Result<String, String> {
    if !chatml {
        return Ok(text.to_owned());
    }
    let turns = parse_chat_prompt(text)?;
    Ok(turns
        .iter()
        .map(|(_, content)| content.as_str())
        .collect::<Vec<_>>()
        .join("\n"))
}

/// Tokenizes a prompt like the C++ head: raw text with the model's BOS rule, or ChatML with the markers inserted
/// by id (message text is never parsed for special tokens, CWE-74).
///
/// # Errors
/// A fixed message.
pub fn tokenize_prompt(engine: &NexusEngine, text: &str, chatml: bool) -> Result<Vec<u32>, String> {
    let tok = engine.tokenizer();
    let out = if chatml {
        let turns = parse_chat_prompt(text)?;
        let (Some(start), Some(end)) = (
            tok.exact_token_id("<|im_start|>"),
            tok.exact_token_id("<|im_end|>"),
        ) else {
            return Err(
                "the model's vocabulary has no ChatML markers (<|im_start|>, <|im_end|>)".into(),
            );
        };
        let mut out = Vec::new();
        for (role, content) in &turns {
            out.push(start);
            out.extend(tok.encode(&format!("{role}\n"), false));
            out.extend(tok.encode(content, false));
            out.push(end);
            out.extend(tok.encode("\n", false));
        }
        out.push(start);
        out.extend(tok.encode("assistant\n", false));
        out
    } else {
        tok.encode(text, true)
    };
    if out.is_empty() {
        return Err("the prompt could not be tokenized".into());
    }
    Ok(out)
}

/// Drops C0 controls except newline and tab, and DEL, so model output cannot drive a terminal (CWE-150).
pub fn sanitize_model_output(s: &str) -> String {
    s.chars()
        .filter(|&c| c == '\n' || c == '\t' || (c >= ' ' && c != '\u{7f}'))
        .collect()
}

fn read_prompt(path: &str) -> Result<String, String> {
    let mut buf = Vec::new();
    if path == "-" {
        std::io::stdin()
            .lock()
            .take(MAX_PROMPT_BYTES as u64 + 1)
            .read_to_end(&mut buf)
            .map_err(|_| "cannot read stdin".to_string())?;
    } else {
        let f = std::fs::File::open(path)
            .map_err(|_| "prompt file not found or unreadable".to_string())?;
        if !f.metadata().map(|m| m.is_file()).unwrap_or(false) {
            return Err("prompt is not a regular file".into());
        }
        f.take(MAX_PROMPT_BYTES as u64 + 1)
            .read_to_end(&mut buf)
            .map_err(|_| "prompt file unreadable".to_string())?;
    }
    if buf.len() > MAX_PROMPT_BYTES {
        return Err("prompt larger than 1 MiB".into());
    }
    if buf.is_empty() {
        return Err("prompt is empty".into());
    }
    String::from_utf8(buf).map_err(|_| "prompt is not UTF-8".to_string())
}

fn load_keys(c: &CommonOptions) -> Result<(Identity, Verifier), String> {
    let id = load_identity_seed(&c.identity_seed)
        .map_err(|e| format!("--identity-seed: {}", e.detail))?;
    let mut v = Verifier::new();
    load_trust_file(&c.trust, &mut v).map_err(|e| format!("--trust: {}", e.detail))?;
    for g in &c.trusted_gateways {
        if !v.has_key(g) {
            return Err(format!(
                "--trusted-gateway {}: no key in the trust file",
                sanitize_for_log(g, 128)
            ));
        }
    }
    Ok((id, v))
}

fn set_threads(n: u32) {
    if n > 0 {
        let _ = rayon::ThreadPoolBuilder::new()
            .num_threads(n as usize)
            .build_global();
    }
}

fn log(line: &str) {
    // SECURITY: AU-3 UTC timestamp; callers pass only sanitized peer text (CWE-117).
    let t = now_s();
    eprintln!("[{t}] nexus stage: {line}");
}

// ---------------------------------------------------------------------------------------------------------------
// Worker
// ---------------------------------------------------------------------------------------------------------------

/// Runs the tail worker until `stop` is set or `--max-sessions` connections were handled.
///
/// # Errors
/// Startup errors (flags, files, model, bind).
pub fn run_worker(o: &WorkerOptions, stop: Arc<AtomicBool>) -> Result<(), String> {
    set_threads(o.c.threads);
    let (identity, verifier) = load_keys(&o.c)?;
    let tls = server_config(&o.c.tls).map_err(|e| format!("TLS: {}", e.detail))?;
    let engine = load_pinned_model(&o.c.model, &o.c.model_sha256, o.c.max_model_bytes)?;
    let n_layer = engine.manifest().layers.len() as u32;
    if o.layers.1 != n_layer {
        return Err(format!(
            "--layers: END must equal the model's layer count ({n_layer}) for the tail stage"
        ));
    }
    let mut slots = Vec::new();
    for _ in 0..o.sessions {
        slots.push(
            NexusStage::new(Arc::clone(&engine), o.layers.0..o.layers.1, o.c.n_ctx)
                .map_err(|e| e.detail.to_string())?,
        );
    }
    let limits = StageLimits {
        max_ctx: o.c.n_ctx,
        ..StageLimits::default()
    };
    let policy = WorkerPolicy {
        local_peer_id: o.c.peer_id.clone(),
        local_device_count: 1,
        allowed_digests: [o.c.model_sha256.clone()].into(),
        trusted_gateways: o.c.trusted_gateways.clone(),
        ..WorkerPolicy::default()
    };
    let server = Arc::new(StageServer::new(
        ServerConfig {
            policy,
            verifier,
            identity,
            limits,
            recv_timeout_ms: o.c.recv_timeout_ms,
            send_timeout_ms: o.c.send_timeout_ms,
        },
        Some(o.ledger.clone()),
    ));
    let listener = TcpListener::bind(SocketAddr::V4(o.listen))
        .map_err(|_| "--listen: cannot bind".to_string())?;
    listener
        .set_nonblocking(true)
        .map_err(|_| "--listen: socket setup".to_string())?;
    log(&format!(
        "worker ready layers={}:{} sessions={} listen={}",
        o.layers.0, o.layers.1, o.sessions, o.listen
    ));
    serve_loop(
        &listener,
        tls,
        &o.c.tls.trust_domain,
        server,
        slots,
        o.max_sessions,
        o.accept_timeout_ms,
        &stop,
        limits,
    );
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn serve_loop(
    listener: &TcpListener,
    tls: Arc<rustls::ServerConfig>,
    trust_domain: &str,
    server: Arc<StageServer>,
    slots: Vec<NexusStage>,
    max_sessions: u64,
    accept_timeout_ms: i64,
    stop: &AtomicBool,
    limits: StageLimits,
) {
    let free: Arc<Mutex<Vec<NexusStage>>> = Arc::new(Mutex::new(slots));
    let handled = Arc::new(AtomicU64::new(0));
    let mut threads = Vec::new();
    while !stop.load(Ordering::Relaxed)
        && (max_sessions == 0 || handled.load(Ordering::Relaxed) < max_sessions)
    {
        // SECURITY: no accept while every slot is busy (CWE-400).
        let slot = free.lock().unwrap_or_else(|p| p.into_inner()).pop();
        let Some(mut slot) = slot else {
            std::thread::sleep(Duration::from_millis(20));
            continue;
        };
        let tcp = match listener.accept() {
            Ok((tcp, _)) => tcp,
            Err(_) => {
                free.lock().unwrap_or_else(|p| p.into_inner()).push(slot);
                std::thread::sleep(Duration::from_millis(20));
                continue;
            }
        };
        let _ = tcp.set_nonblocking(false);
        let mut ch = match Channel::accept(
            Arc::clone(&tls),
            tcp,
            trust_domain,
            stage_max_payload(&limits),
            accept_timeout_ms,
        ) {
            Ok(c) => c,
            Err(e) => {
                log(&format!("handshake failed: {e}"));
                free.lock().unwrap_or_else(|p| p.into_inner()).push(slot);
                continue;
            }
        };
        handled.fetch_add(1, Ordering::Relaxed);
        let (server, free) = (Arc::clone(&server), Arc::clone(&free));
        threads.push(std::thread::spawn(move || {
            let who = sanitize_for_log(ch.peer_id(), 128);
            match server.serve_session(&mut ch, &mut slot) {
                Ok(steps) => log(&format!("session ok peer={who} steps={steps}")),
                Err(e) => log(&format!("session refused or failed peer={who}: {e}")),
            }
            ch.close();
            free.lock().unwrap_or_else(|p| p.into_inner()).push(slot);
        }));
        threads.retain(|t| !t.is_finished());
    }
    for t in threads {
        let _ = t.join();
    }
}

// ---------------------------------------------------------------------------------------------------------------
// Head
// ---------------------------------------------------------------------------------------------------------------

/// The head's own checks before it loads anything or dials: authorize_plan with this node's policy, exactly two
/// stages, this node is stage 0, the tail is another peer with a pinned key.
///
/// # Errors
/// The failed rule.
pub fn authorize_head_plan(
    plan: &ExecutionPlan,
    o: &HeadOptions,
    v: &Verifier,
    now: i64,
) -> PResult<StageAssignment> {
    let pol = WorkerPolicy {
        local_peer_id: o.c.peer_id.clone(),
        local_device_count: 1,
        allowed_digests: [o.c.model_sha256.clone()].into(),
        trusted_gateways: o.c.trusted_gateways.clone(),
        ..WorkerPolicy::default()
    };
    let mine = authorize_plan(plan, &pol, v, &mut ReplayCache::new(1), now)?;
    if plan.stages.len() != 2 {
        return Err(pe(
            ErrorCode::NotAssigned,
            "only two-stage plans are supported",
        ));
    }
    if mine.index != 0 {
        return Err(pe(
            ErrorCode::NotAssigned,
            "this node is not stage 0 (the head) of the plan",
        ));
    }
    if plan.stages[1].peer_id == o.c.peer_id {
        return Err(pe(
            ErrorCode::NotAssigned,
            "head and tail are the same peer",
        ));
    }
    if !v.has_key(&plan.stages[1].peer_id) {
        return Err(pe(
            ErrorCode::UntrustedSigner,
            "the tail peer has no key in the trust file",
        ));
    }
    Ok(mine)
}

struct HeadCtx {
    identity: Identity,
    verifier: Verifier,
    tls: Arc<rustls::ClientConfig>,
    engine: Option<Arc<NexusEngine>>,
    stage: Option<NexusStage>,
    /// SECURITY: the content check of the chat routes. The head is where the text goes in and comes out; the other stage
    /// sees numbers only (CWE-693).
    text_gate: LocalTextGate,
}

fn head_run(
    o: &HeadOptions,
    ctx: &mut HeadCtx,
    plan_text: &[u8],
    prompt: &str,
    max_new: u32,
) -> Result<(String, StageGeneration, usize), (u8, String)> {
    let plan = decode_plan_b64(plan_text).map_err(|e| (2, format!("plan: {e}")))?;
    let mine = authorize_head_plan(&plan, o, &ctx.verifier, now_s())
        .map_err(|e| (2, format!("plan refused: {e}")))?;
    ctx.text_gate
        .check_prompt(&readable_prompt(prompt, o.chatml).map_err(|e| (2, e))?)
        .map_err(|e| (2, e.to_string()))?;
    if ctx.engine.is_none() {
        ctx.engine = Some(
            load_pinned_model(&o.c.model, &o.c.model_sha256, o.c.max_model_bytes)
                .map_err(|e| (1, e))?,
        );
    }
    let engine = Arc::clone(ctx.engine.as_ref().expect("loaded above"));
    let want = (mine.layer_begin, mine.layer_end);
    let reuse = ctx
        .stage
        .as_ref()
        .is_some_and(|s| (s.layer_begin(), s.layer_end()) == want);
    if !reuse {
        if o.serve && ctx.stage.is_some() {
            return Err((
                2,
                "plan does not give this node the loaded layer range".into(),
            ));
        }
        ctx.stage = Some(
            NexusStage::new(Arc::clone(&engine), want.0..want.1, o.c.n_ctx)
                .map_err(|e| (1, e.detail.to_string()))?,
        );
    }
    let tokens = tokenize_prompt(&engine, prompt, o.chatml).map_err(|e| (2, e))?;
    let limits = StageLimits {
        max_ctx: o.c.n_ctx,
        ..StageLimits::default()
    };
    let mut ch = Channel::connect(
        Arc::clone(&ctx.tls),
        SocketAddr::V4(o.connect),
        &o.c.tls.trust_domain,
        plan.session_id,
        stage_max_payload(&limits),
        o.connect_timeout_ms,
    )
    .map_err(|e| (1, format!("connect: {e}")))?;
    let stage = ctx.stage.as_mut().expect("set above");
    let tok = engine.tokenizer();
    let is_eos = |t: u32| tok.is_stop_token(t);
    let mut head = StageHead::new(
        &plan,
        &o.c.peer_id,
        &ctx.verifier,
        &ctx.identity,
        limits,
        o.c.recv_timeout_ms,
        o.c.send_timeout_ms,
    );
    let r = head.generate(&mut ch, stage, &tokens, max_new, &is_eos);
    ch.close();
    let g = r.map_err(|e| (1, format!("session: {e}")))?;
    let text = sanitize_model_output(&tok.decode(&g.tokens, true));
    ctx.text_gate
        .check_output(&text)
        .map_err(|e| (2, e.to_string()))?;
    Ok((text, g, tokens.len()))
}

/// Runs the head (`--mode once` or `--mode serve`). Returns the process exit code.
///
/// # Errors
/// Startup errors (flags, files, TLS).
pub fn run_head(o: &HeadOptions) -> Result<i32, String> {
    set_threads(o.c.threads);
    let (identity, verifier) = load_keys(&o.c)?;
    let tls = client_config(&o.c.tls).map_err(|e| format!("TLS: {}", e.detail))?;
    let mut ctx = HeadCtx {
        identity,
        verifier,
        tls,
        engine: None,
        stage: None,
        text_gate: LocalTextGate::for_command(&o.c.model, "stage-head"),
    };
    let mut out = std::io::stdout().lock();
    if !o.serve {
        let plan_path = o.plan.as_ref().expect("checked by the parser");
        let f = std::fs::File::open(plan_path)
            .map_err(|_| "--plan: not found or unreadable".to_string())?;
        if !f.metadata().map(|m| m.is_file()).unwrap_or(false) {
            return Err("--plan: not a regular file".into());
        }
        let mut plan = Vec::new();
        f.take(MAX_PLAN_FILE_BYTES as u64 + 1)
            .read_to_end(&mut plan)
            .map_err(|_| "--plan: unreadable".to_string())?;
        let prompt = read_prompt(o.prompt_file.as_deref().expect("checked by the parser"))?;
        return match head_run(o, &mut ctx, &plan, &prompt, o.max_new_tokens) {
            Ok((text, g, _)) => {
                let _ = out.write_all(text.as_bytes());
                let _ = out.write_all(b"\n");
                log(&format!(
                    "head done tokens={} hit_eos={} remote_steps={}",
                    g.tokens.len(),
                    g.hit_eos,
                    g.remote_steps
                ));
                Ok(0)
            }
            Err((code, msg)) => {
                log(&format!("head failed: {}", sanitize_for_log(&msg, 300)));
                Ok(if code == 2 { 2 } else { 1 })
            }
        };
    }
    // Serve mode.
    if let Some((b, e)) = o.layers {
        let engine = load_pinned_model(&o.c.model, &o.c.model_sha256, o.c.max_model_bytes)?;
        ctx.stage = Some(
            NexusStage::new(Arc::clone(&engine), b..e, o.c.n_ctx)
                .map_err(|e| e.detail.to_string())?,
        );
        ctx.engine = Some(engine);
    }
    let (b, e) = ctx
        .stage
        .as_ref()
        .map(|s| (s.layer_begin(), s.layer_end()))
        .unwrap_or((0, 0));
    let _ = out.write_all(ready_line(b, e).as_bytes());
    let _ = out.flush();
    let stdin = std::io::stdin();
    let mut input = stdin.lock();
    loop {
        let mut line = Vec::new();
        // SECURITY: bounded line read (CWE-400).
        let n = (&mut input)
            .take(MAX_SERVE_LINE as u64 + 1)
            .read_until(b'\n', &mut line)
            .map_err(|_| "stdin".to_string())?;
        if n == 0 {
            return Ok(0);
        }
        if line.last() != Some(&b'\n') {
            let _ = out.write_all(err_message(2, "malformed request line").as_bytes());
            return Ok(2);
        }
        line.pop();
        let req = std::str::from_utf8(&line)
            .ok()
            .and_then(|l| parse_serve_request(l).ok());
        let Some(req) = req else {
            let _ = out.write_all(err_message(2, "malformed request line").as_bytes());
            return Ok(2);
        };
        let mut plan = vec![0u8; req.plan_bytes];
        let mut prompt = vec![0u8; req.prompt_bytes];
        if input.read_exact(&mut plan).is_err() || input.read_exact(&mut prompt).is_err() {
            return Ok(2);
        }
        let reply = match String::from_utf8(prompt) {
            Err(_) => err_message(2, "prompt is not UTF-8"),
            Ok(p) => match head_run(o, &mut ctx, &plan, &p, req.max_new_tokens) {
                Ok((text, g, pt)) => format!(
                    "{}{text}",
                    ok_line(text.len(), g.tokens.len(), g.hit_eos, pt)
                ),
                Err((code, msg)) => err_message(code, &msg),
            },
        };
        let _ = out.write_all(reply.as_bytes());
        let _ = out.flush();
    }
}

/// Prints the public key for a seed file (`--print-public-key`).
///
/// # Errors
/// Seed file errors.
pub fn print_public_key(path: &Path) -> Result<String, String> {
    let id = load_identity_seed(path).map_err(|e| e.detail.to_string())?;
    Ok(id.public_key().iter().map(|b| format!("{b:02x}")).collect())
}

/// Entry point for `nexus-runtime stage <worker|head|print-public-key> ...`. Returns the exit code.
pub fn main_stage(args: &[String]) -> i32 {
    let usage = "usage: nexus-runtime stage worker --listen IPV4:PORT --ca CA --cert CERT --key KEY --peer-id ID \
--identity-seed SEED --trust TRUST --trusted-gateway GW --ledger FILE --model M.gguf --model-sha256 HEX --layers B:E [...]\n\
       nexus-runtime stage head --connect IPV4:PORT --ca CA --cert CERT --key KEY --peer-id ID --identity-seed SEED \
--trust TRUST --trusted-gateway GW --model M.gguf --model-sha256 HEX (--plan FILE --prompt-file FILE|- | --mode serve) [...]\n\
       nexus-runtime stage print-public-key SEED\n\
See docs/commands/stage.md for every flag.";
    let Some((cmd, rest)) = args.split_first() else {
        eprintln!("{usage}");
        return 2;
    };
    if rest.len() == 1 && (rest[0] == "--help" || rest[0] == "-h") || cmd == "--help" || cmd == "-h"
    {
        println!("{usage}");
        return 0;
    }
    let r = match cmd.as_str() {
        "worker" => parse_worker_args(rest).and_then(|o| {
            let stop = Arc::new(AtomicBool::new(false));
            run_worker(&o, stop).map(|_| 0)
        }),
        "head" => parse_head_args(rest).and_then(|o| run_head(&o)),
        "print-public-key" if rest.len() == 1 => print_public_key(Path::new(&rest[0])).map(|k| {
            println!("{k}");
            0
        }),
        _ => Err(usage.to_string()),
    };
    match r {
        Ok(c) => c,
        Err(m) => {
            eprintln!("nexus stage: {}", sanitize_for_log(&m, 2000));
            2
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_chat_prompt_is_checked_as_the_text_that_the_model_reads() {
        // "Fork a child process." and "Later, set explicit permissions." as two turns: the benign text that the broad
        // screen is known to refuse (docs/features/child-safety-broad-screen.md, section 1).
        let turns = "system\tRm9yayBhIGNoaWxkIHByb2Nlc3Mu\nuser\tTGF0ZXIsIHNldCBleHBsaWNpdCBwZXJtaXNzaW9ucy4=\n";
        let text = readable_prompt(turns, true).unwrap();
        assert_eq!(
            text,
            "Fork a child process.\nLater, set explicit permissions."
        );
        assert_eq!(readable_prompt(turns, false).unwrap(), turns);
        let gate = LocalTextGate::for_command(Path::new("m.gguf"), "test");
        assert!(gate.check_prompt(&text).is_err());
        assert!(readable_prompt("user\tnot base64!", true).is_err());
    }
}
