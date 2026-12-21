//! File: crates/nexus-swarm/src/stage.rs
//!
//! Security references in this file: NIST AC-3, CWE-639, CWE-269, CWE-330, CWE-20, CWE-125, CWE-190, CWE-664 (cited in the comments below).
//!
//! Purpose: distributed sliced inference across peers, network half (`SWM-11`, plan section 6, `RCR-10`). A
//! requesting node keeps the model's embedding, sampler and output head and sends the residual stream of its tokens
//! to a peer that runs a contiguous range of layers ("stage") on the same model and sends the residuals back. The
//! peer keeps that stage's KV cache for the sequence between calls, so each call carries only the new positions.
//! Mid-answer injection (`MPI`) needs nothing special here: an injected delta is just more positions, sent through
//! the same stages at the next step boundary; the requesting node keeps the session and the injection id.
//!
//! Wire format (inside one request on an authenticated, encrypted, compressed session; `SWM-D11`):
//! - open:  `[VERSION, TYPE_STAGE_OPEN, swarm(32), layer_start u32, layer_end u32, dim u32]`, optionally followed
//!   by `gate_len u8 (1..=32), gate` (`SWM-17`: the activation-gate setting the stage must run, ASCII from
//!   `[a-z0-9=.]`, for example `sffn=0.75`; the runtime decides which settings it accepts); answer `ok + stage id u64`
//! - run:   `[VERSION, TYPE_STAGE_RUN, id u64, n u16, n x pos u32, n x dim x f32]` (little endian)
//!   answer `ok + n x dim x f32`
//! - close: `[VERSION, TYPE_STAGE_CLOSE, id u64]` answer `ok`
//! - training (`SWM-19`): a stage opened with the setting `train` is a LoRA training stage, authorized against
//!   `train.lora.slice` (the user's training switch and scope) instead of `run.cube.stage`. Its requests are
//!   `[VERSION, TYPE_STAGE_TRAIN, id u64, op u8, body]`: op 0 config (`rank u32, alpha f32, lr f64, weight_decay
//!   f64, seed u64, roles u16 bitmask`), op 1 forward (`example u16, t u32, t x dim x f32`; answer the range's
//!   output rows), op 2 backward (`example u16, t u32, t x dim x f32` gradient at the range's output; answer the
//!   gradient at its input), op 3 apply (no body; the optimiser steps on the summed gradients), op 4 save (no
//!   body; the serving node keeps its range's trained adapters for its owner, who may sign and share them). Activations and
//!   gradients travel compressed and encrypted like residuals (`SWM-D11`).
//! - experts (`SWM-17`, PRC-35 expert-sharded MoE stages): on an inference stage whose range holds a sparse MoE
//!   layer, `[VERSION, TYPE_STAGE_EXPERTS, id u64, layer u32, k u8 (1..=16), k x expert u16, dim x f32]` asks for the
//!   unweighted outputs of routed experts of that layer for one normed row; answer `ok + k x dim x f32`. The
//!   requester keeps attention, the router and the weighting, and asks only the peers that hold a selected expert.
//!   Expert calls carry no position and touch no KV cache (experts are stateless).
//!
//! Inputs/outputs: requests from authenticated peers (untrusted content), the user's switches and trusted set, a
//! [`StageBackend`] supplied by the runtime (which owns the engine). Output: residuals.
//!
//! Security controls:
//! - NIST AC-3 / `SWM-SR-7` / `SWM-D7`: every request is authorized against `run.cube.stage` with the current
//!   switches and the peer scope (`trusted` by default, `all` only when the user chose it); the kill switch denies.
//!   A stage id is bound to the peer key that opened it, so another peer cannot run or close it (CWE-639).
//! - Swarm grants (ADR-038 E10, [`crate::grant`]): while a live grant covers a swarm id, only the grant's head may
//!   open or run stages for that swarm here (even with scope `all`); with the user's inference switch on, the head
//!   is allowed there even when it is not on the trusted list. The grant never widens trust for any other swarm
//!   (CWE-269). A single-use grant ends when its head closes the stage.
//! - Stage ids come from the OS CSPRNG (CWE-330).
//! - CWE-20 / CWE-125 / CWE-190: lengths checked with checked arithmetic against the declared count and dimension
//!   before any value is read; non-finite residuals refused; positions must grow strictly within a stage, so a peer
//!   cannot rewrite or skip cache entries (CWE-664).
//! - CWE-400 / CWE-770: caps on open stages per peer and in total, items per call, dimension and message size; idle
//!   stages are dropped after [`STAGE_IDLE`].
//! - CWE-209: errors are the fixed [`Status`] codes.
//! - Privacy (`SWM-D7`): a peer that computes a stage sees the residuals of the prompt; with scope `all` any
//!   authenticated peer may do so. The runtime records a security event the first time an untrusted peer is served.
//!
//! Dependencies: std, ring (CSPRNG), tokio (blocking pool for the engine), crate::{capability, exchange, transport}.

use std::collections::{HashMap, HashSet};
use std::ops::Range;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use ring::rand::{SecureRandom, SystemRandom};

use crate::capability::{Capability, CapabilitySwitches};
use crate::exchange::{answer_ok, decode_answer, Status, VERSION};
use crate::transport::Session;

/// Open a stage.
pub const TYPE_STAGE_OPEN: u8 = 40;
/// Run positions through an open stage.
pub const TYPE_STAGE_RUN: u8 = 41;
/// Close a stage.
pub const TYPE_STAGE_CLOSE: u8 = 42;
/// A training operation on a training stage (`SWM-19`).
pub const TYPE_STAGE_TRAIN: u8 = 43;
/// Expert call on an inference stage (`SWM-17` / PRC-35 expert-sharded MoE stages).
pub const TYPE_STAGE_EXPERTS: u8 = 44;
/// Most routed experts one expert call may name (CWE-400).
pub const MAX_STAGE_EXPERTS: usize = 16;
/// The open setting that asks for a LoRA training stage.
pub const TRAIN_SETTING: &str = "train";
/// Most examples kept between forward and backward in one training step.
pub const MAX_TRAIN_EXAMPLES: usize = 64;
/// Largest LoRA rank a training stage accepts.
pub const MAX_TRAIN_RANK: u32 = 64;

/// LoRA settings for a training stage (op 0).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct TrainConfig {
    pub rank: u32,
    pub alpha: f32,
    pub lr: f64,
    pub weight_decay: f64,
    pub seed: u64,
    /// Bit `i` set = adapt role `i` of the runtime's role list.
    pub roles: u16,
}

/// One training operation, parsed and bounds-checked by the swarm layer before the runtime sees it.
#[derive(Debug, Clone, PartialEq)]
pub enum TrainOp {
    Config(TrainConfig),
    /// Run the range's layers on `rows` (`t` rows) of example `example`; keep the input for its backward.
    Forward {
        example: u16,
        t: usize,
        rows: Vec<f32>,
    },
    /// Gradient `grad` at the range's output for `example`; answer the gradient at its input.
    Backward {
        example: u16,
        t: usize,
        grad: Vec<f32>,
    },
    /// Step the optimiser on the summed gradients and forget the kept inputs.
    Apply,
    /// Keep the trained adapters of this range on the serving node (its owner may sign and share them as `.nxu`).
    Save,
}

impl TrainOp {
    /// Encode for the wire (requesting side).
    fn encode(&self) -> Vec<u8> {
        match self {
            TrainOp::Config(c) => {
                let mut b = vec![0u8];
                b.extend_from_slice(&c.rank.to_le_bytes());
                b.extend_from_slice(&c.alpha.to_le_bytes());
                b.extend_from_slice(&c.lr.to_le_bytes());
                b.extend_from_slice(&c.weight_decay.to_le_bytes());
                b.extend_from_slice(&c.seed.to_le_bytes());
                b.extend_from_slice(&c.roles.to_le_bytes());
                b
            }
            TrainOp::Forward {
                example,
                t,
                rows: v,
            }
            | TrainOp::Backward {
                example,
                t,
                grad: v,
            } => {
                let mut b = vec![if matches!(self, TrainOp::Forward { .. }) {
                    1u8
                } else {
                    2
                }];
                b.extend_from_slice(&example.to_le_bytes());
                b.extend_from_slice(&(*t as u32).to_le_bytes());
                b.extend_from_slice(&encode_f32s(v));
                b
            }
            TrainOp::Apply => vec![3u8],
            TrainOp::Save => vec![4u8],
        }
    }

    /// Parse a body for a stage of width `dim`.
    ///
    /// # Security
    /// Exact lengths with checked arithmetic, finite values, bounded rank / rows / example index and sane
    /// hyper-parameters before anything is used (CWE-20, CWE-190, CWE-400).
    pub fn parse(b: &[u8], dim: usize) -> Result<Self, Status> {
        let op = *b.first().ok_or(Status::BadRequest)?;
        match op {
            0 => {
                if b.len() != 1 + 4 + 4 + 8 + 8 + 8 + 2 {
                    return Err(Status::BadRequest);
                }
                let rank = read_u32(b, 1).ok_or(Status::BadRequest)?;
                let alpha = f32::from_le_bytes(b[5..9].try_into().map_err(|_| Status::BadRequest)?);
                let lr = f64::from_le_bytes(b[9..17].try_into().map_err(|_| Status::BadRequest)?);
                let weight_decay =
                    f64::from_le_bytes(b[17..25].try_into().map_err(|_| Status::BadRequest)?);
                let seed = read_u64(b, 25).ok_or(Status::BadRequest)?;
                let roles = read_u16(b, 33).ok_or(Status::BadRequest)?;
                let ok = (1..=MAX_TRAIN_RANK).contains(&rank)
                    && alpha.is_finite()
                    && alpha > 0.0
                    && alpha <= 1024.0
                    && lr.is_finite()
                    && lr > 0.0
                    && lr <= 1.0
                    && weight_decay.is_finite()
                    && (0.0..=1.0).contains(&weight_decay)
                    && roles != 0;
                if !ok {
                    return Err(Status::BadRequest);
                }
                Ok(TrainOp::Config(TrainConfig {
                    rank,
                    alpha,
                    lr,
                    weight_decay,
                    seed,
                    roles,
                }))
            }
            1 | 2 => {
                let example = read_u16(b, 1).ok_or(Status::BadRequest)?;
                let t = read_u32(b, 3).ok_or(Status::BadRequest)? as usize;
                if example as usize >= MAX_TRAIN_EXAMPLES || t == 0 || t > MAX_STAGE_ITEMS {
                    return Err(Status::TooLarge);
                }
                let want = t
                    .checked_mul(dim)
                    .and_then(|v| v.checked_mul(4))
                    .and_then(|v| v.checked_add(7))
                    .ok_or(Status::TooLarge)?;
                if b.len() != want {
                    return Err(Status::BadRequest);
                }
                let v = decode_f32s(&b[7..]).ok_or(Status::BadRequest)?;
                Ok(if op == 1 {
                    TrainOp::Forward {
                        example,
                        t,
                        rows: v,
                    }
                } else {
                    TrainOp::Backward {
                        example,
                        t,
                        grad: v,
                    }
                })
            }
            3 if b.len() == 1 => Ok(TrainOp::Apply),
            4 if b.len() == 1 => Ok(TrainOp::Save),
            _ => Err(Status::BadRequest),
        }
    }
}
/// Most positions in one run call.
pub const MAX_STAGE_ITEMS: usize = 512;
/// Largest residual width accepted.
pub const MAX_STAGE_DIM: usize = 16_384;
/// Most open stages one peer may hold here.
pub const MAX_STAGES_PER_PEER: usize = 4;
/// Most open stages in total.
pub const MAX_STAGES: usize = 32;
/// A stage unused this long is dropped.
pub const STAGE_IDLE: Duration = Duration::from_secs(600);

/// One open stage on the serving node: runs its layers for one sequence and keeps that sequence's cache.
pub trait StageRun: Send {
    /// Run `hidden` (`positions.len()` rows of the opened width, row-major) through this stage's layers in place.
    /// Positions are already checked to grow strictly.
    fn run(&mut self, positions: &[u32], hidden: &mut [f32]) -> Result<(), Status>;

    /// A training operation (`SWM-19`) on a stage opened with [`TRAIN_SETTING`]. Answers the rows for forward and
    /// backward, nothing for config and apply. The default refuses (an inference-only stage).
    fn train(&mut self, op: TrainOp) -> Result<Vec<f32>, Status> {
        let _ = op;
        Err(Status::BadRequest)
    }

    /// The unweighted outputs of routed experts `experts` of MoE layer `layer` for one normed row `x`
    /// (`experts.len() x x.len()` values; `SWM-17` expert-sharded stages). `layer` is already checked to lie in the
    /// stage's range and `x` to have the stage's width. The default refuses (a backend without experts).
    fn experts(&mut self, layer: u32, x: &[f32], experts: &[u16]) -> Result<Vec<f32>, Status> {
        let _ = (layer, x, experts);
        Err(Status::BadRequest)
    }
}

/// What the runtime provides: opens stages of models it can run.
pub trait StageBackend: Send + Sync {
    /// Open layers `layers` of the model of `swarm`, whose residual width must be `dim`.
    ///
    /// # Errors
    /// [`Status::UnknownSwarm`] when the model is not here, [`Status::BadRequest`] for a bad range or width,
    /// [`Status::Busy`] when the node cannot load it now.
    fn open(
        &self,
        swarm: &[u8; 32],
        layers: Range<u32>,
        dim: u32,
    ) -> Result<Box<dyn StageRun>, Status>;

    /// As [`StageBackend::open`], with the activation-gate setting the requesting node runs (`SWM-17`), so the
    /// stage computes what one node with that gate would. The default refuses any gate (a backend without gates).
    ///
    /// # Errors
    /// As [`StageBackend::open`]; [`Status::BadRequest`] for a gate this backend does not run.
    fn open_gated(
        &self,
        swarm: &[u8; 32],
        layers: Range<u32>,
        dim: u32,
        gate: Option<&str>,
    ) -> Result<Box<dyn StageRun>, Status> {
        match gate {
            None => self.open(swarm, layers, dim),
            Some(_) => Err(Status::BadRequest),
        }
    }
}

/// Longest gate setting in an open request.
pub const MAX_GATE_SETTING: usize = 32;

/// Whether `g` is a well-formed gate setting for the wire: 1 to [`MAX_GATE_SETTING`] bytes of `[a-z0-9=.]`.
///
/// # Security
/// Allow-list before the text reaches the runtime's own parser (CWE-20); no other characters can pass.
pub fn gate_setting_ok(g: &str) -> bool {
    !g.is_empty()
        && g.len() <= MAX_GATE_SETTING
        && g.bytes()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'=' || c == b'.')
}

/// Called once per untrusted peer served under scope `all` (for the runtime's security log).
pub type StageAudit = Arc<dyn Fn(&[u8; 32]) + Send + Sync>;

/// What the runtime hands the swarm manager to serve stages: the backend and the audit hook.
#[derive(Clone)]
pub struct StageHooks {
    pub backend: Arc<dyn StageBackend>,
    pub audit: Option<StageAudit>,
}

impl std::fmt::Debug for StageHooks {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("StageHooks")
    }
}

struct OpenStage {
    /// Layers the stage was opened for (expert calls must name one of them).
    layers: Range<u32>,
    peer: [u8; 32],
    /// The swarm the stage belongs to (grant checks on every later request).
    swarm: [u8; 32],
    dim: usize,
    last_pos: Option<u32>,
    used: Instant,
    run: Arc<Mutex<Box<dyn StageRun>>>,
    /// A LoRA training stage (`SWM-19`): authorized against `train.lora.slice`, takes only training requests.
    train: bool,
}

/// Serves `run.cube.stage` requests.
pub struct StageServer {
    backend: Arc<dyn StageBackend>,
    switches: Mutex<CapabilitySwitches>,
    trusted: Mutex<HashSet<[u8; 32]>>,
    stages: Mutex<HashMap<u64, OpenStage>>,
    audited: Mutex<HashSet<[u8; 32]>>,
    audit: Option<StageAudit>,
    rng: SystemRandom,
    /// Swarm grants (ADR-038 E10); `None` = no grants on this node.
    grants: Option<Arc<crate::grant::GrantStore>>,
}

impl StageServer {
    /// A server over `backend` with the user's switches and trusted keys.
    pub fn new(
        backend: Arc<dyn StageBackend>,
        switches: CapabilitySwitches,
        trusted: HashSet<[u8; 32]>,
        audit: Option<StageAudit>,
    ) -> Self {
        Self {
            backend,
            switches: Mutex::new(switches),
            trusted: Mutex::new(trusted),
            stages: Mutex::new(HashMap::new()),
            audited: Mutex::new(HashSet::new()),
            audit,
            rng: SystemRandom::new(),
            grants: None,
        }
    }

    /// Check swarm grants on every request (ADR-038 E10).
    pub fn with_grants(mut self, grants: Arc<crate::grant::GrantStore>) -> Self {
        self.grants = Some(grants);
        self
    }

    /// Replace the switches and trusted keys (settings changed). Open stages of peers no longer allowed stop at
    /// their next request, because every request is authorized again.
    pub fn update(&self, switches: CapabilitySwitches, trusted: HashSet<[u8; 32]>) {
        *self.switches.lock().unwrap_or_else(|p| p.into_inner()) = switches;
        *self.trusted.lock().unwrap_or_else(|p| p.into_inner()) = trusted;
    }

    /// Open stages (for status and tests).
    pub fn open_count(&self) -> usize {
        self.stages.lock().unwrap_or_else(|p| p.into_inner()).len()
    }

    /// Answer one request from `peer`.
    ///
    /// # Security
    /// Authorization first (AC-3), then strict parsing; see the module header.
    pub async fn handle(&self, peer: &[u8; 32], req: &[u8]) -> Vec<u8> {
        match self.handle_inner(peer, req).await {
            Ok(v) => answer_ok(&v),
            Err(s) => vec![s as u8],
        }
    }

    fn authorize(
        &self,
        peer: &[u8; 32],
        swarm: Option<&[u8; 32]>,
        cap: &Capability,
    ) -> Result<(), Status> {
        if crate::settings::kill::is_engaged() {
            return Err(Status::Denied);
        }
        let sw = self
            .switches
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone();
        let trusted = self
            .trusted
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone();
        // SECURITY: a live grant on this swarm decides alone: its head is allowed (with the user's inference switch
        // on and consent given), everyone else is refused, whatever the scope (ADR-038 E10, CWE-269, NIST AC-3).
        let rule = match (swarm, &self.grants) {
            (Some(s), Some(g)) => g.stage_rule(s, peer, crate::discovery::unix_now() as i64),
            _ => crate::grant::Rule::NoGrant,
        };
        match rule {
            crate::grant::Rule::Deny => return Err(Status::Denied),
            crate::grant::Rule::Allow => {
                if !sw.advertisable(cap) {
                    return Err(Status::Denied);
                }
            }
            crate::grant::Rule::NoGrant => {
                // SECURITY: training stages need the user's training switch and scope, inference stages the
                // inference ones (SWM-19, NIST AC-3).
                sw.authorize(cap, peer, &trusted)
                    .map_err(|_| Status::Denied)?;
            }
        }
        // SECURITY: audit trail when a peer outside the trusted list sees prompt residuals (scope `all` or a grant;
        // SWM-D7, NIST AU-2). Once per peer, so a busy peer cannot flood the log (CWE-779).
        if !trusted.contains(peer) {
            let first = self
                .audited
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .insert(*peer);
            if first {
                if let Some(a) = &self.audit {
                    a(peer);
                }
            }
        }
        Ok(())
    }

    async fn handle_inner(&self, peer: &[u8; 32], req: &[u8]) -> Result<Vec<u8>, Status> {
        if req.len() < 2 || req[0] != VERSION {
            return Err(Status::BadRequest);
        }
        self.expire();
        // The swarm this request is about: named in an open, or the swarm of the stage it runs or closes.
        let (swarm, train): (Option<[u8; 32]>, bool) = match req[1] {
            TYPE_STAGE_OPEN => (
                req.get(2..34).and_then(|b| b.try_into().ok()),
                req.get(47..) == Some(TRAIN_SETTING.as_bytes())
                    && req.get(46) == Some(&(TRAIN_SETTING.len() as u8)),
            ),
            TYPE_STAGE_RUN | TYPE_STAGE_CLOSE | TYPE_STAGE_TRAIN | TYPE_STAGE_EXPERTS => {
                read_u64(&req[2..], 0)
                    .and_then(|id| {
                        let st = self.stages.lock().unwrap_or_else(|p| p.into_inner());
                        st.get(&id)
                            .filter(|s| s.peer == *peer)
                            .map(|s| (Some(s.swarm), s.train))
                    })
                    .unwrap_or((None, false))
            }
            _ => (None, false),
        };
        let cap = if train {
            Capability::TrainLoraSlice
        } else {
            Capability::RunCubeStage
        };
        self.authorize(peer, swarm.as_ref(), &cap)?;
        match req[1] {
            TYPE_STAGE_OPEN => self.open(peer, &req[2..], train).await,
            // SECURITY: a training stage takes only training requests, an inference stage only runs (CWE-664).
            TYPE_STAGE_RUN if !train => self.run(peer, &req[2..]).await,
            TYPE_STAGE_TRAIN if train => self.train(peer, &req[2..]).await,
            TYPE_STAGE_EXPERTS if !train => self.experts(peer, &req[2..]).await,
            TYPE_STAGE_CLOSE => {
                let id = read_u64(&req[2..], 0).ok_or(Status::BadRequest)?;
                if req.len() != 10 {
                    return Err(Status::BadRequest);
                }
                let mut st = self.stages.lock().unwrap_or_else(|p| p.into_inner());
                // SECURITY: only the opener may close its stage (CWE-639).
                match st.get(&id) {
                    Some(s) if s.peer == *peer => {
                        let swarm = s.swarm;
                        st.remove(&id);
                        // A single-use grant covers one session: it ends when the head closes its stage.
                        if let Some(g) = &self.grants {
                            g.end_single_use(&swarm, peer);
                        }
                        Ok(Vec::new())
                    }
                    _ => Err(Status::NotHave),
                }
            }
            _ => Err(Status::BadRequest),
        }
    }

    fn expire(&self) {
        let now = Instant::now();
        self.stages
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .retain(|_, s| now.duration_since(s.used) < STAGE_IDLE);
    }

    async fn open(&self, peer: &[u8; 32], b: &[u8], train: bool) -> Result<Vec<u8>, Status> {
        // SECURITY: exact lengths: the fixed part, or the fixed part plus one length-prefixed gate setting (CWE-20).
        let gate: Option<String> = match b.len() {
            44 => None,
            n if n > 45 && n == 45 + b[44] as usize => {
                let g = std::str::from_utf8(&b[45..]).map_err(|_| Status::BadRequest)?;
                if !gate_setting_ok(g) {
                    return Err(Status::BadRequest);
                }
                Some(g.to_string())
            }
            _ => return Err(Status::BadRequest),
        };
        let swarm: [u8; 32] = b[..32].try_into().map_err(|_| Status::BadRequest)?;
        let (start, end, dim) = (
            read_u32(b, 32).ok_or(Status::BadRequest)?,
            read_u32(b, 36).ok_or(Status::BadRequest)?,
            read_u32(b, 40).ok_or(Status::BadRequest)?,
        );
        if end <= start || dim == 0 || dim as usize > MAX_STAGE_DIM {
            return Err(Status::BadRequest);
        }
        {
            let st = self.stages.lock().unwrap_or_else(|p| p.into_inner());
            // SECURITY: bounded stages per peer and in total (CWE-400, CWE-770).
            if st.len() >= MAX_STAGES
                || st.values().filter(|s| s.peer == *peer).count() >= MAX_STAGES_PER_PEER
            {
                return Err(Status::Busy);
            }
        }
        // Opening may load a model from disk: keep it off the async workers.
        let backend = Arc::clone(&self.backend);
        let run = tokio::task::spawn_blocking(move || {
            backend.open_gated(&swarm, start..end, dim, gate.as_deref())
        })
        .await
        .map_err(|_| Status::Busy)??;
        let mut idb = [0u8; 8];
        self.rng.fill(&mut idb).map_err(|_| Status::Busy)?;
        let id = u64::from_le_bytes(idb);
        let mut st = self.stages.lock().unwrap_or_else(|p| p.into_inner());
        if st.len() >= MAX_STAGES || st.contains_key(&id) {
            return Err(Status::Busy);
        }
        st.insert(
            id,
            OpenStage {
                layers: start..end,
                peer: *peer,
                swarm,
                dim: dim as usize,
                last_pos: None,
                used: Instant::now(),
                run: Arc::new(Mutex::new(run)),
                train,
            },
        );
        Ok(id.to_le_bytes().to_vec())
    }

    async fn run(&self, peer: &[u8; 32], b: &[u8]) -> Result<Vec<u8>, Status> {
        let id = read_u64(b, 0).ok_or(Status::BadRequest)?;
        let n = read_u16(b, 8).ok_or(Status::BadRequest)? as usize;
        if n == 0 || n > MAX_STAGE_ITEMS {
            return Err(Status::TooLarge);
        }
        let (dim, last, run) = {
            let st = self.stages.lock().unwrap_or_else(|p| p.into_inner());
            match st.get(&id) {
                // SECURITY: a stage runs only for the peer that opened it (CWE-639).
                Some(s) if s.peer == *peer => (s.dim, s.last_pos, Arc::clone(&s.run)),
                _ => return Err(Status::NotHave),
            }
        };
        // SECURITY: exact length with checked arithmetic before reading values (CWE-190, CWE-125).
        let pos_bytes = n.checked_mul(4).ok_or(Status::TooLarge)?;
        let val_bytes = n
            .checked_mul(dim)
            .and_then(|v| v.checked_mul(4))
            .ok_or(Status::TooLarge)?;
        let want = 10usize
            .checked_add(pos_bytes)
            .and_then(|v| v.checked_add(val_bytes))
            .ok_or(Status::TooLarge)?;
        if b.len() != want {
            return Err(Status::BadRequest);
        }
        let mut positions = Vec::with_capacity(n);
        let mut prev = last;
        for i in 0..n {
            let p = read_u32(b, 10 + 4 * i).ok_or(Status::BadRequest)?;
            // SECURITY: positions grow strictly within a stage; a peer cannot rewrite or skip cache rows (CWE-664).
            if prev.is_some_and(|q| p <= q) {
                return Err(Status::BadRequest);
            }
            prev = Some(p);
            positions.push(p);
        }
        let mut hidden = decode_f32s(&b[10 + pos_bytes..]).ok_or(Status::BadRequest)?;
        // The engine is CPU-bound: run it on the blocking pool so the session's other requests keep flowing.
        let pos2 = positions.clone();
        let hidden = tokio::task::spawn_blocking(move || {
            let mut r = run.lock().unwrap_or_else(|p| p.into_inner());
            r.run(&pos2, &mut hidden).map(|_| hidden)
        })
        .await
        .map_err(|_| Status::Busy)??;
        let mut st = self.stages.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(s) = st.get_mut(&id) {
            s.last_pos = positions.last().copied();
            s.used = Instant::now();
        }
        Ok(encode_f32s(&hidden))
    }
}

impl StageServer {
    /// Expert call (`SWM-17` expert-sharded stages): see the module header for the format.
    ///
    /// # Security
    /// Only the opener may call (CWE-639); the layer must lie in the opened range; exact length with checked
    /// arithmetic, at most [`MAX_STAGE_EXPERTS`] distinct experts, finite values (CWE-20, CWE-190, CWE-400).
    async fn experts(&self, peer: &[u8; 32], b: &[u8]) -> Result<Vec<u8>, Status> {
        let id = read_u64(b, 0).ok_or(Status::BadRequest)?;
        let (dim, layers, run) = {
            let st = self.stages.lock().unwrap_or_else(|p| p.into_inner());
            match st.get(&id) {
                Some(s) if s.peer == *peer && !s.train => {
                    (s.dim, s.layers.clone(), Arc::clone(&s.run))
                }
                _ => return Err(Status::NotHave),
            }
        };
        let layer = read_u32(b, 8).ok_or(Status::BadRequest)?;
        let k = *b.get(12).ok_or(Status::BadRequest)? as usize;
        if !layers.contains(&layer) || k == 0 || k > MAX_STAGE_EXPERTS {
            return Err(Status::BadRequest);
        }
        let want = 13usize
            .checked_add(k * 2)
            .and_then(|v| v.checked_add(dim.checked_mul(4)?))
            .ok_or(Status::TooLarge)?;
        if b.len() != want {
            return Err(Status::BadRequest);
        }
        let mut ids = Vec::with_capacity(k);
        for i in 0..k {
            let e = read_u16(b, 13 + 2 * i).ok_or(Status::BadRequest)?;
            if ids.contains(&e) {
                return Err(Status::BadRequest);
            }
            ids.push(e);
        }
        let x = decode_f32s(&b[13 + 2 * k..]).ok_or(Status::BadRequest)?;
        let out = tokio::task::spawn_blocking(move || {
            run.lock()
                .unwrap_or_else(|p| p.into_inner())
                .experts(layer, &x, &ids)
        })
        .await
        .map_err(|_| Status::Busy)??;
        if out.len() != k * dim {
            return Err(Status::Busy);
        }
        if let Some(s) = self
            .stages
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .get_mut(&id)
        {
            s.used = Instant::now();
        }
        Ok(encode_f32s(&out))
    }

    async fn train(&self, peer: &[u8; 32], b: &[u8]) -> Result<Vec<u8>, Status> {
        let id = read_u64(b, 0).ok_or(Status::BadRequest)?;
        let (dim, run) = {
            let st = self.stages.lock().unwrap_or_else(|p| p.into_inner());
            match st.get(&id) {
                // SECURITY: only the opener drives its training stage (CWE-639).
                Some(s) if s.peer == *peer && s.train => (s.dim, Arc::clone(&s.run)),
                _ => return Err(Status::NotHave),
            }
        };
        let op = TrainOp::parse(&b[8..], dim)?;
        // Training is CPU-bound: blocking pool.
        let out = tokio::task::spawn_blocking(move || {
            run.lock().unwrap_or_else(|p| p.into_inner()).train(op)
        })
        .await
        .map_err(|_| Status::Busy)??;
        if let Some(s) = self
            .stages
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .get_mut(&id)
        {
            s.used = Instant::now();
        }
        Ok(encode_f32s(&out))
    }
}

fn read_u16(b: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_le_bytes(b.get(at..at + 2)?.try_into().ok()?))
}

fn read_u32(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(at..at + 4)?.try_into().ok()?))
}

fn read_u64(b: &[u8], at: usize) -> Option<u64> {
    Some(u64::from_le_bytes(b.get(at..at + 8)?.try_into().ok()?))
}

/// Little-endian f32 values; `None` for a ragged length or a non-finite value (CWE-20).
fn decode_f32s(b: &[u8]) -> Option<Vec<f32>> {
    if !b.len().is_multiple_of(4) {
        return None;
    }
    let v: Vec<f32> = b
        .as_chunks::<4>()
        .0
        .iter()
        .map(|c| f32::from_le_bytes([c[0], c[1], c[2], c[3]]))
        .collect();
    v.iter().all(|x| x.is_finite()).then_some(v)
}

fn encode_f32s(v: &[f32]) -> Vec<u8> {
    let mut out = Vec::with_capacity(v.len() * 4);
    for x in v {
        out.extend_from_slice(&x.to_le_bytes());
    }
    out
}

/// Requesting side: one stage open on a peer.
pub struct RemoteStage {
    session: Session,
    id: u64,
    dim: usize,
    /// Layers this stage runs.
    pub layers: Range<u32>,
}

impl RemoteStage {
    /// Open layers `layers` of the model of `swarm` (residual width `dim`) on the peer behind `session`.
    ///
    /// # Errors
    /// The peer's [`Status`], or [`Status::Busy`] when the session failed.
    pub async fn open(
        session: Session,
        swarm: &[u8; 32],
        layers: Range<u32>,
        dim: u32,
    ) -> Result<Self, Status> {
        Self::open_gated(session, swarm, layers, dim, None).await
    }

    /// As [`RemoteStage::open`], asking the peer to run activation gate `gate` (`SWM-17`, for example `sffn=0.75`).
    ///
    /// # Errors
    /// [`Status::BadRequest`] for a malformed setting (checked here first) or one the peer does not run; otherwise
    /// as [`RemoteStage::open`].
    pub async fn open_gated(
        session: Session,
        swarm: &[u8; 32],
        layers: Range<u32>,
        dim: u32,
        gate: Option<&str>,
    ) -> Result<Self, Status> {
        let mut req = vec![VERSION, TYPE_STAGE_OPEN];
        req.extend_from_slice(swarm);
        req.extend_from_slice(&layers.start.to_le_bytes());
        req.extend_from_slice(&layers.end.to_le_bytes());
        req.extend_from_slice(&dim.to_le_bytes());
        if let Some(g) = gate {
            if !gate_setting_ok(g) {
                return Err(Status::BadRequest);
            }
            req.push(g.len() as u8);
            req.extend_from_slice(g.as_bytes());
        }
        let ans = session.request(&req).await.map_err(|_| Status::Busy)?;
        let body = decode_answer(&ans)?;
        let id = read_u64(body, 0)
            .filter(|_| body.len() == 8)
            .ok_or(Status::BadRequest)?;
        Ok(Self {
            session,
            id,
            dim: dim as usize,
            layers,
        })
    }

    /// Send `positions` with their residuals (`positions.len() * dim` values) through the stage; the answer
    /// replaces `hidden`.
    ///
    /// # Errors
    /// The peer's [`Status`]; [`Status::BadRequest`] when the answer has the wrong length or non-finite values.
    pub async fn run(&self, positions: &[u32], hidden: &mut [f32]) -> Result<(), Status> {
        if positions.is_empty()
            || positions.len() > MAX_STAGE_ITEMS
            || hidden.len() != positions.len() * self.dim
        {
            return Err(Status::BadRequest);
        }
        let mut req = Vec::with_capacity(10 + positions.len() * 4 + hidden.len() * 4 + 2);
        req.extend_from_slice(&[VERSION, TYPE_STAGE_RUN]);
        req.extend_from_slice(&self.id.to_le_bytes());
        req.extend_from_slice(&(positions.len() as u16).to_le_bytes());
        for p in positions {
            req.extend_from_slice(&p.to_le_bytes());
        }
        req.extend_from_slice(&encode_f32s(hidden));
        let ans = self.session.request(&req).await.map_err(|_| Status::Busy)?;
        let out = decode_f32s(decode_answer(&ans)?).ok_or(Status::BadRequest)?;
        // SECURITY: the peer's answer is untrusted too: exact length, finite values (CWE-20).
        if out.len() != hidden.len() {
            return Err(Status::BadRequest);
        }
        hidden.copy_from_slice(&out);
        Ok(())
    }

    /// The public key of the peer running this stage (`SWM-16`: a failed peer is left out when the stage is
    /// opened again elsewhere).
    pub fn peer_key(&self) -> [u8; 32] {
        self.session.peer_key()
    }

    /// Open a LoRA training stage for layers `layers` (`SWM-19`; the peer checks its training switch and scope).
    ///
    /// # Errors
    /// The peer's [`Status`].
    pub async fn open_train(
        session: Session,
        swarm: &[u8; 32],
        layers: Range<u32>,
        dim: u32,
    ) -> Result<Self, Status> {
        Self::open_gated(session, swarm, layers, dim, Some(TRAIN_SETTING)).await
    }

    /// Send one training operation; answers the rows for forward / backward, nothing otherwise.
    ///
    /// # Errors
    /// The peer's [`Status`], or [`Status::BadRequest`] for an answer of the wrong length.
    pub async fn train(&self, op: &TrainOp) -> Result<Vec<f32>, Status> {
        let want = match op {
            TrainOp::Forward { t, rows, .. } | TrainOp::Backward { t, grad: rows, .. } => {
                if *t == 0 || *t > MAX_STAGE_ITEMS || rows.len() != t * self.dim {
                    return Err(Status::BadRequest);
                }
                rows.len()
            }
            _ => 0,
        };
        let mut req = vec![VERSION, TYPE_STAGE_TRAIN];
        req.extend_from_slice(&self.id.to_le_bytes());
        req.extend_from_slice(&op.encode());
        let ans = self.session.request(&req).await.map_err(|_| Status::Busy)?;
        let out = decode_f32s(decode_answer(&ans)?).ok_or(Status::BadRequest)?;
        // SECURITY: the peer's answer is untrusted: exact length, finite values (CWE-20).
        if out.len() != want {
            return Err(Status::BadRequest);
        }
        Ok(out)
    }

    /// Ask the peer for the unweighted outputs of routed experts `experts` of MoE layer `layer` (inside this
    /// stage's range) for the normed row `x` (`SWM-17` expert-sharded stages). Answers `experts.len() x dim` values.
    ///
    /// # Errors
    /// [`Status::BadRequest`] for a bad request (checked here first) or an answer of the wrong length; the peer's
    /// [`Status`] otherwise.
    pub async fn experts(
        &self,
        layer: u32,
        x: &[f32],
        experts: &[u16],
    ) -> Result<Vec<f32>, Status> {
        if !self.layers.contains(&layer)
            || experts.is_empty()
            || experts.len() > MAX_STAGE_EXPERTS
            || x.len() != self.dim
        {
            return Err(Status::BadRequest);
        }
        let mut req = Vec::with_capacity(15 + experts.len() * 2 + x.len() * 4);
        req.extend_from_slice(&[VERSION, TYPE_STAGE_EXPERTS]);
        req.extend_from_slice(&self.id.to_le_bytes());
        req.extend_from_slice(&layer.to_le_bytes());
        req.push(experts.len() as u8);
        for e in experts {
            req.extend_from_slice(&e.to_le_bytes());
        }
        req.extend_from_slice(&encode_f32s(x));
        let ans = self.session.request(&req).await.map_err(|_| Status::Busy)?;
        let out = decode_f32s(decode_answer(&ans)?).ok_or(Status::BadRequest)?;
        // SECURITY: the peer's answer is untrusted: exact length, finite values (CWE-20).
        if out.len() != experts.len() * self.dim {
            return Err(Status::BadRequest);
        }
        Ok(out)
    }

    /// Close the stage on the peer (best effort; idle stages expire anyway).
    pub async fn close(self) {
        let mut req = vec![VERSION, TYPE_STAGE_CLOSE];
        req.extend_from_slice(&self.id.to_le_bytes());
        let _ = self.session.request(&req).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Add1;
    impl StageRun for Add1 {
        fn run(&mut self, _p: &[u32], h: &mut [f32]) -> Result<(), Status> {
            h.iter_mut().for_each(|x| *x += 1.0);
            Ok(())
        }
    }
    struct Backend;
    impl StageBackend for Backend {
        fn open(
            &self,
            swarm: &[u8; 32],
            layers: Range<u32>,
            dim: u32,
        ) -> Result<Box<dyn StageRun>, Status> {
            if swarm != &[9; 32] {
                return Err(Status::UnknownSwarm);
            }
            if layers.end > 8 || dim != 4 {
                return Err(Status::BadRequest);
            }
            Ok(Box::new(Add1))
        }
    }

    fn server(scope_all: bool, trusted: &[[u8; 32]]) -> StageServer {
        let mut sw = CapabilitySwitches {
            enabled: true,
            ..Default::default()
        };
        sw.inference = Some(if scope_all {
            crate::capability::PeerScope::All
        } else {
            crate::capability::PeerScope::Trusted
        });
        StageServer::new(
            Arc::new(Backend),
            sw,
            trusted.iter().copied().collect(),
            None,
        )
    }

    #[tokio::test]
    async fn gate_settings_are_checked_and_refused_by_backends_without_gates() {
        assert!(gate_setting_ok("sffn=0.75") && gate_setting_ok("off"));
        for bad in [
            "",
            "SFFN=1",
            "sffn 1",
            "sffn=0.7;rm",
            &"a".repeat(MAX_GATE_SETTING + 1),
        ] {
            assert!(!gate_setting_ok(bad), "{bad}");
        }
        let s = server(false, &[[1; 32]]);
        let peer = [1u8; 32];
        let with_gate = |g: &[u8], len: u8| {
            let mut r = open_req(0, 4, 4);
            r.push(len);
            r.extend_from_slice(g);
            r
        };
        // The test backend runs no gates: a well-formed setting is refused by the default `open_gated`.
        assert_eq!(
            decode_answer(&s.handle(&peer, &with_gate(b"sffn=0.75", 9)).await).unwrap_err(),
            Status::BadRequest
        );
        // Malformed tails: wrong length byte, bad characters, empty.
        for r in [
            with_gate(b"sffn=0.75", 8),
            with_gate(b"SFFN", 4),
            with_gate(b"", 0),
        ] {
            assert_eq!(
                decode_answer(&s.handle(&peer, &r).await).unwrap_err(),
                Status::BadRequest
            );
        }
        // Without a gate the open still works.
        assert!(decode_answer(&s.handle(&peer, &open_req(0, 4, 4)).await).is_ok());
    }

    fn open_req(start: u32, end: u32, dim: u32) -> Vec<u8> {
        let mut r = vec![VERSION, TYPE_STAGE_OPEN];
        r.extend_from_slice(&[9; 32]);
        for v in [start, end, dim] {
            r.extend_from_slice(&v.to_le_bytes());
        }
        r
    }

    fn run_req(id: u64, pos: &[u32], vals: &[f32]) -> Vec<u8> {
        let mut r = vec![VERSION, TYPE_STAGE_RUN];
        r.extend_from_slice(&id.to_le_bytes());
        r.extend_from_slice(&(pos.len() as u16).to_le_bytes());
        for p in pos {
            r.extend_from_slice(&p.to_le_bytes());
        }
        r.extend_from_slice(&encode_f32s(vals));
        r
    }

    #[tokio::test]
    async fn stage_lifecycle_scope_and_refusals() {
        let (me, other) = ([1u8; 32], [2u8; 32]);
        let s = server(false, &[me]);
        // Untrusted peer under scope `trusted`: denied before anything is parsed.
        assert_eq!(
            decode_answer(&s.handle(&other, &open_req(0, 4, 4)).await).unwrap_err(),
            Status::Denied
        );
        let id = u64::from_le_bytes(
            decode_answer(&s.handle(&me, &open_req(0, 4, 4)).await)
                .unwrap()
                .try_into()
                .unwrap(),
        );
        let out = s.handle(&me, &run_req(id, &[0, 1], &[0.0; 8])).await;
        assert_eq!(
            decode_f32s(decode_answer(&out).unwrap()).unwrap(),
            vec![1.0; 8]
        );
        // Positions must grow: replaying position 1 is refused.
        assert_eq!(
            decode_answer(&s.handle(&me, &run_req(id, &[1], &[0.0; 4])).await).unwrap_err(),
            Status::BadRequest
        );
        // Wrong length, non-finite values, unknown swarm, bad width.
        let mut bad = run_req(id, &[2], &[0.0; 4]);
        bad.pop();
        assert_eq!(
            decode_answer(&s.handle(&me, &bad).await).unwrap_err(),
            Status::BadRequest
        );
        assert_eq!(
            decode_answer(
                &s.handle(&me, &run_req(id, &[2], &[f32::NAN, 0.0, 0.0, 0.0]))
                    .await
            )
            .unwrap_err(),
            Status::BadRequest
        );
        assert_eq!(
            decode_answer(&s.handle(&me, &open_req(0, 4, 5)).await).unwrap_err(),
            Status::BadRequest
        );
        // Close: only the opener.
        let mut close = vec![VERSION, TYPE_STAGE_CLOSE];
        close.extend_from_slice(&id.to_le_bytes());
        let s_all = server(true, &[me]);
        assert!(
            decode_answer(&s_all.handle(&other, &open_req(0, 4, 4)).await).is_ok(),
            "scope all serves any authenticated peer"
        );
        assert!(decode_answer(&s.handle(&me, &close).await).is_ok());
        assert_eq!(
            decode_answer(&s.handle(&me, &close).await).unwrap_err(),
            Status::NotHave
        );
        assert_eq!(s.open_count(), 0);
    }

    #[tokio::test]
    async fn stages_per_peer_are_capped_and_audit_fires_once() {
        let me = [1u8; 32];
        let stranger = [3u8; 32];
        let seen = Arc::new(Mutex::new(Vec::new()));
        let seen2 = Arc::clone(&seen);
        let mut sw = CapabilitySwitches {
            enabled: true,
            ..Default::default()
        };
        sw.inference = Some(crate::capability::PeerScope::All);
        let s = StageServer::new(
            Arc::new(Backend),
            sw,
            [me].into_iter().collect(),
            Some(Arc::new(move |p: &[u8; 32]| seen2.lock().unwrap().push(*p))),
        );
        for _ in 0..MAX_STAGES_PER_PEER {
            assert!(decode_answer(&s.handle(&stranger, &open_req(0, 4, 4)).await).is_ok());
        }
        assert_eq!(
            decode_answer(&s.handle(&stranger, &open_req(0, 4, 4)).await).unwrap_err(),
            Status::Busy
        );
        assert_eq!(
            *seen.lock().unwrap(),
            vec![stranger],
            "one audit entry for the untrusted peer, none for trusted"
        );
        assert!(decode_answer(&s.handle(&me, &open_req(0, 4, 4)).await).is_ok());
        assert_eq!(seen.lock().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn grant_decides_alone_for_its_swarm_and_single_use_ends_on_close() {
        use crate::grant::{Grant, GrantKind, GrantStore, Member, Role};
        let (me, head, stranger) = ([1u8; 32], [5u8; 32], [3u8; 32]);
        let now = crate::discovery::unix_now() as i64;
        let store = Arc::new(GrantStore::new());
        let g = Grant {
            kind: GrantKind::Inference,
            grant_id: [1; 16],
            gateway_id: "gw".into(),
            issuer: [7; 32],
            model_sha256: [8; 32],
            swarm_id: Some([9; 32]),
            members: vec![
                Member {
                    key: head,
                    role: Role::Head,
                    layers: Some((0, 4)),
                },
                Member {
                    key: [6; 32],
                    role: Role::Stage,
                    layers: Some((4, 8)),
                },
            ],
            trust: "public".into(),
            not_before: now - 10,
            expires: now + 600,
            nonce: [2; 16],
            single_use: true,
        };
        store.accept(g, now).unwrap();
        // Scope `all` and a trusted peer: both refused on the granted swarm, because neither is the grant's head.
        let s_all = server(true, &[me]).with_grants(Arc::clone(&store));
        assert_eq!(
            decode_answer(&s_all.handle(&stranger, &open_req(0, 4, 4)).await).unwrap_err(),
            Status::Denied
        );
        assert_eq!(
            decode_answer(&s_all.handle(&me, &open_req(0, 4, 4)).await).unwrap_err(),
            Status::Denied
        );
        // The head is served under scope `trusted` although it is not on the trusted list.
        let s = server(false, &[me]).with_grants(Arc::clone(&store));
        let id = u64::from_le_bytes(
            decode_answer(&s.handle(&head, &open_req(4, 8, 4)).await)
                .unwrap()
                .try_into()
                .unwrap(),
        );
        assert!(decode_answer(&s.handle(&head, &run_req(id, &[0], &[0.0; 4])).await).is_ok());
        let mut close = vec![VERSION, TYPE_STAGE_CLOSE];
        close.extend_from_slice(&id.to_le_bytes());
        assert!(decode_answer(&s.handle(&head, &close).await).is_ok());
        // The single-use grant ended with the session: the head is an untrusted peer again.
        assert_eq!(
            decode_answer(&s.handle(&head, &open_req(4, 8, 4)).await).unwrap_err(),
            Status::Denied
        );
        // Inference switched off: a grant does not turn it on.
        let off = StageServer::new(
            Arc::new(Backend),
            CapabilitySwitches {
                enabled: true,
                ..Default::default()
            },
            HashSet::new(),
            None,
        )
        .with_grants(Arc::new(GrantStore::new()));
        assert_eq!(
            decode_answer(&off.handle(&head, &open_req(0, 4, 4)).await).unwrap_err(),
            Status::Denied
        );
    }
}
