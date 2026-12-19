// =============================================================================
// File: crates/nexus-runtime/src/swarm_stage.rs
// Purpose: Distributed sliced inference across peers, runtime half (`SWM-11`, docs/roadmap/PEER-SWARM-PLAN.md;
//          network half in `nexus_swarm::stage`). Two pieces:
//            - `EngineStageBackend`: what a serving node runs for a peer. It opens a stage (a contiguous layer range
//              of a model this node has loaded) and runs residuals through those layers with the engine's own
//              `forward_token_layers`, keeping the stage's KV cache for that sequence between calls.
//            - `StagedGeneration`: the requesting node's driver. It keeps the embedding, the output head, the
//              sampler and the session; the layers are a plan of local ranges and remote stages. A mid-answer
//              injection (`MPI`) is a delta prefill: the injected tokens go through the same stages as prompt
//              positions at the next step boundary. The injection never leaves this node as an id; peers only see
//              more positions.
// Inputs / trust boundaries: residuals and positions from authenticated peers (untrusted values, checked by the
//          swarm layer and again here: width, range, finite values), token ids from the local caller.
// Outputs: residuals (serving side), token ids (requesting side).
// Security controls:
//   - CWE-20 / CWE-125: layer ranges and widths checked against the loaded model before a stage opens; every
//     residual row checked for width before it reaches a weight (the engine checks again).
//   - CWE-400: one stage keeps one sequence's state; the swarm layer caps open stages per peer and in total, items
//     per call and idle time. Positions are bounded by the model's `max_seq_len` (engine check).
//   - CWE-664: positions must grow strictly (swarm layer), so a peer cannot rewrite cache rows.
//   - Privacy (`SWM-D7`): a stage peer sees residuals of the prompt; who may compute is the user's scope switch.
// Dependencies: crate::engine, nexus-swarm (workspace). No new crates.
// =============================================================================

//! Distributed sliced inference across peers: stage backend and requesting driver (`SWM-11`).

use std::collections::HashMap;
use std::ops::Range;
use std::sync::{Arc, Mutex};

use nexus_swarm::exchange::Status;
use nexus_swarm::stage::{RemoteStage, StageBackend, StageRun, TrainOp};

use crate::engine::{batched_forward_enabled, BatchToken, InferenceState, NexusEngine};
use crate::error::{Result, RuntimeError};

/// Run `positions.len()` residual rows (`hidden`, row-major, `embedding_dim` each) through `layers` of one sequence.
///
/// Several rows take the batched layer pass (`forward_batch_layers`, one weight read per layer for the whole chunk)
/// when the model supports it and its weights fit in RAM (NRT-4: larger models read from disk faster token by
/// token); otherwise rows run one by one. Both orders give bit-identical results (`forward_batch` contract).
///
/// # Errors
/// `InvalidInput` for a shape mismatch, a position at or past the model's context length or RoPE limit, or any
/// engine error.
///
/// # Security
/// Positions are checked against `max_seq_len` and the RoPE limit before any weight is read. Together with the
/// swarm layer's "positions grow strictly" rule this bounds a stage's KV cache to one context length, whatever a
/// peer sends (CWE-400, CWE-20).
pub fn run_rows(
    engine: &NexusEngine,
    state: &mut InferenceState,
    positions: &[usize],
    hidden: &mut [f32],
    layers: Range<usize>,
) -> Result<()> {
    let dim = engine.embedding_dim();
    if positions.is_empty() || hidden.len() != positions.len() * dim {
        return Err(RuntimeError::InvalidInput(
            "stage rows do not match positions".into(),
        ));
    }
    let max = engine.manifest().architecture.max_seq_len;
    for &p in positions {
        // SECURITY: bounded context per stage (CWE-400) and valid RoPE positions (CWE-20).
        if p >= max {
            return Err(RuntimeError::InvalidInput(
                "stage position past the context length".into(),
            ));
        }
        engine.check_rope_limit(p)?;
    }
    // PRC-35: a state that sends experts to peers runs token by token (the batched MoE pass has no offload).
    if positions.len() > 1
        && !state.has_expert_offload()
        && batched_forward_enabled()
        && engine.batched_forward_supported()
        && engine.batched_prefill_fits_ram()
    {
        // SECURITY: at most `MAX_BATCH_ITEMS` rows per batched call (the engine's own cap, CWE-400); chunks run in
        // position order on the same state, as consecutive prompt chunks do in `forward_batch`.
        for (pos_chunk, hid_chunk) in positions
            .chunks(crate::MAX_BATCH_ITEMS)
            .zip(hidden.chunks_mut(crate::MAX_BATCH_ITEMS * dim))
        {
            let items: Vec<BatchToken> = pos_chunk
                .iter()
                .map(|&pos| BatchToken {
                    state: 0,
                    token: 0,
                    pos,
                    want_logits: false,
                })
                .collect();
            let mut rows: Vec<Vec<f32>> =
                hid_chunk.chunks_exact(dim).map(<[f32]>::to_vec).collect();
            engine.forward_batch_layers(&mut [&mut *state], &items, &mut rows, layers.clone())?;
            for (dst, src) in hid_chunk.chunks_exact_mut(dim).zip(rows) {
                dst.copy_from_slice(&src);
            }
        }
        return Ok(());
    }
    for (p, row) in positions.iter().zip(hidden.chunks_exact_mut(dim)) {
        engine.forward_token_layers(*p, state, row, layers.clone())?;
    }
    Ok(())
}

/// Serving side: stages of models this node can run, by swarm id.
///
/// Models are either inserted loaded ([`Self::insert`]) or registered by path ([`Self::register_path`]) and loaded
/// on the first stage request. At most one path-registered model stays loaded at a time (`CWE-400`), so a peer
/// cannot make this node hold several large models in memory.
#[derive(Default)]
pub struct EngineStageBackend {
    models: Mutex<HashMap<[u8; 32], Arc<NexusEngine>>>,
    paths: Mutex<HashMap<[u8; 32], std::path::PathBuf>>,
    lazy: Mutex<Option<([u8; 32], Arc<NexusEngine>)>>,
    /// SWM-17: verified gate profiles a requester may name, per swarm: (profile id = SHA-256 of the `.nxn`, profile).
    profiles: Mutex<HashMap<[u8; 32], Vec<([u8; 32], Arc<crate::neuro_gate::GateProfile>)>>>,
    /// SWM-19: adapters trained here by training stages (op save), per swarm: (layer range, tensors).
    trained: Arc<Mutex<HashMap<[u8; 32], (Range<usize>, Vec<crate::nxu::AdapterTensor>)>>>,
}

/// Most gate profiles kept per swarm (CWE-400); the oldest goes first.
pub const MAX_STAGE_PROFILES: usize = 16;

/// Hex digits of the profile id carried in a `profile=` gate setting (8 bytes: `profile=` + 16 = 24 of the 32 bytes
/// the wire allows).
pub const PROFILE_REF_HEX: usize = 16;

/// The wire setting that asks stages to run gate profile `id` (`profile=<first 16 hex of the id>`).
pub fn profile_gate_setting(id: &[u8; 32]) -> String {
    format!("profile={}", &hex::encode(id)[..PROFILE_REF_HEX])
}

/// The profile reference in a `profile=<16 hex>` setting, or `None` for any other setting.
fn profile_ref(setting: &str) -> Option<&str> {
    let r = setting.strip_prefix("profile=")?;
    // SECURITY: exact length, lowercase hex only (CWE-20).
    (r.len() == PROFILE_REF_HEX
        && r.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)))
    .then_some(r)
}

impl EngineStageBackend {
    /// An empty backend.
    pub fn new() -> Self {
        Self::default()
    }

    /// Offer stages of `engine` under `swarm` (the swarm id of its files, `swarm_manifest::gguf_manifest`).
    pub fn insert(&self, swarm: [u8; 32], engine: Arc<NexusEngine>) {
        self.models
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .insert(swarm, engine);
    }

    /// Offer stages of the model file at `path` under `swarm`; it is loaded when a peer first opens a stage.
    ///
    /// # Security
    /// Only files the swarm node already shares are registered (GGUF files directly in the models folder); the
    /// path never comes from the network (CWE-22).
    pub fn register_path(&self, swarm: [u8; 32], path: std::path::PathBuf) {
        self.paths
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .insert(swarm, path);
    }

    /// Make gate profile `profile` (id `id`, the SHA-256 of its `.nxn`) available to stages of `swarm` (`SWM-17`).
    ///
    /// # Security
    /// The caller must have verified the profile (`swarm_profile::verify_received` / `nxn::parse_and_verify`: trusted
    /// signer, base digest of this model; CWE-345). At most [`MAX_STAGE_PROFILES`] per swarm (CWE-400).
    pub fn add_profile(
        &self,
        swarm: [u8; 32],
        id: [u8; 32],
        profile: crate::neuro_gate::GateProfile,
    ) {
        let mut g = self.profiles.lock().unwrap_or_else(|p| p.into_inner());
        let list = g.entry(swarm).or_default();
        list.retain(|(i, _)| i != &id);
        if list.len() >= MAX_STAGE_PROFILES {
            list.remove(0);
        }
        list.push((id, Arc::new(profile)));
    }

    /// The profile of `swarm` that a `profile=<16 hex>` setting names, if held. Two held profiles sharing the
    /// reference are refused as ambiguous.
    pub fn profile_for(
        &self,
        swarm: &[u8; 32],
        setting: &str,
    ) -> Option<Arc<crate::neuro_gate::GateProfile>> {
        let r = profile_ref(setting)?;
        let g = self.profiles.lock().unwrap_or_else(|p| p.into_inner());
        let mut hits = g
            .get(swarm)?
            .iter()
            .filter(|(i, _)| hex::encode(i).starts_with(r));
        let first = hits.next()?;
        hits.next().is_none().then(|| Arc::clone(&first.1))
    }

    /// The adapters a training stage of `swarm` last saved here (`SWM-19`): its layer range and tensors, for the node
    /// owner to sign as a `.nxu` (`crate::nxu::build_update`) and share.
    pub fn trained_adapters(
        &self,
        swarm: &[u8; 32],
    ) -> Option<(Range<usize>, Vec<crate::nxu::AdapterTensor>)> {
        self.trained
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .get(swarm)
            .cloned()
    }

    /// Stop offering `swarm`. Stages already open keep their engine until they close.
    pub fn remove(&self, swarm: &[u8; 32]) {
        self.models
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .remove(swarm);
        self.paths
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .remove(swarm);
        self.profiles
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .remove(swarm);
        let mut l = self.lazy.lock().unwrap_or_else(|p| p.into_inner());
        if l.as_ref().is_some_and(|(s, _)| s == swarm) {
            *l = None;
        }
    }

    /// The engine for `swarm`: an inserted one, the loaded lazy one, or the registered file loaded now (replacing
    /// the previous lazy model).
    fn engine(&self, swarm: &[u8; 32]) -> std::result::Result<Arc<NexusEngine>, Status> {
        if let Some(e) = self
            .models
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .get(swarm)
        {
            return Ok(Arc::clone(e));
        }
        let mut lazy = self.lazy.lock().unwrap_or_else(|p| p.into_inner());
        if let Some((s, e)) = lazy.as_ref() {
            if s == swarm {
                return Ok(Arc::clone(e));
            }
        }
        let path = self
            .paths
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .get(swarm)
            .cloned()
            .ok_or(Status::UnknownSwarm)?;
        // Drop the previous model before loading the next one, so two never sit in memory together.
        *lazy = None;
        let e = Arc::new(NexusEngine::load(&path, None).map_err(|_| Status::Busy)?);
        // SWM-17: the model's own verified `.nxn` (operator opt-in `NEXUS_NNS_NXN`) can be named by peers.
        install_autoloaded_profile(self, *swarm, &e, &path);
        *lazy = Some((*swarm, Arc::clone(&e)));
        Ok(e)
    }
}

/// Offer the `.nxn` profile next to `model` to stages of `swarm` (`SWM-17`), when the operator turned profile
/// loading on (`NEXUS_NNS_NXN`, as for the engine's own profile). Its id is the SHA-256 of the exact bytes verified
/// here. Returns the id when one was added. Never fails: a missing or refused profile is simply not offered.
///
/// # Security
/// The bytes are read once with a size cap and verified (trusted signer, this model's base digest) before they are
/// hashed and offered, so the id always names verified content (CWE-345, CWE-367). Never turns a gate on (NNS-D3).
pub fn install_autoloaded_profile(
    backend: &EngineStageBackend,
    swarm: [u8; 32],
    engine: &NexusEngine,
    model: &std::path::Path,
) -> Option<[u8; 32]> {
    use sha2::Digest;
    let path =
        crate::nxn::autoload_path(std::env::var(crate::nxn::ENV_NXN).ok().as_deref(), model)?;
    let trusted = crate::nxn::autoload_trusted_keys().ok()?;
    let bytes = crate::nxn::read_capped(&path).ok()?;
    let base = engine.base_payload_sha256()?;
    let p = crate::nxn::parse_and_verify(&bytes, &base, &trusted).ok()?;
    let id: [u8; 32] = sha2::Sha256::digest(&bytes).into();
    backend.add_profile(swarm, id, p.gate);
    Some(id)
}

/// The process-wide backend the swarm node hands its manager when `swarm.inference.enabled` is on.
pub fn shared_backend() -> Arc<EngineStageBackend> {
    static B: std::sync::OnceLock<Arc<EngineStageBackend>> = std::sync::OnceLock::new();
    Arc::clone(B.get_or_init(|| Arc::new(EngineStageBackend::new())))
}

/// The activation gate a peer may ask a stage to run (`SWM-17`), parsed from its wire setting.
///
/// Accepted: `off`, the block gates `keep=` / `tau=`, and the read-saving gates `sdown=` / `sffn=` / `pred=`, so a
/// split run computes what one node with that gate computes; and `profile=<16 hex>`, a calibrated gate profile the
/// stage peer holds (verified `.nxn` received on a `share.nxn` topic, [`EngineStageBackend::add_profile`]). Refused:
/// bare `profile` (it would use whatever profile the peer happens to have), `ekeep=` (a measurement mode with no
/// speed-up) and `lpred=` (a research mode that builds a predictor copy of the weights).
///
/// # Errors
/// [`Status::BadRequest`] for anything else.
///
/// # Security
/// Allow-list after the runtime's own range-checked parser (CWE-20); the read-saving gates build input-major weight
/// copies on first use, which the engine caps (CWE-400; documented as an accepted cost of serving stages).
pub fn stage_gate(setting: &str) -> std::result::Result<crate::neuro_gate::ActivationGate, Status> {
    use crate::neuro_gate::GateMode;
    if profile_ref(setting).is_some() {
        return Ok(crate::neuro_gate::ActivationGate {
            mode: GateMode::Profile,
            profile: false,
        });
    }
    let mode =
        crate::neuro_gate::ActivationGate::parse_mode(setting).map_err(|_| Status::BadRequest)?;
    match mode {
        GateMode::Off
        | GateMode::Keep(_)
        | GateMode::Threshold(_)
        | GateMode::SparseDown(_)
        | GateMode::SparseFfn(_)
        | GateMode::Predict(_) => Ok(crate::neuro_gate::ActivationGate {
            mode,
            profile: false,
        }),
        _ => Err(Status::BadRequest),
    }
}

impl StageBackend for EngineStageBackend {
    fn open(
        &self,
        swarm: &[u8; 32],
        layers: Range<u32>,
        dim: u32,
    ) -> std::result::Result<Box<dyn StageRun>, Status> {
        self.open_gated(swarm, layers, dim, None)
    }

    fn open_gated(
        &self,
        swarm: &[u8; 32],
        layers: Range<u32>,
        dim: u32,
        gate: Option<&str>,
    ) -> std::result::Result<Box<dyn StageRun>, Status> {
        if gate == Some(nexus_swarm::stage::TRAIN_SETTING) {
            return self.open_train(swarm, layers, dim);
        }
        // SECURITY: the gate is checked before a model is loaded (CWE-20, CWE-400).
        let gate_setting = gate;
        let gate = gate.map(stage_gate).transpose()?;
        // SWM-17: a profile gate needs the named profile here, held for this swarm; otherwise refused before loading.
        let own_profile = match gate_setting.filter(|g| profile_ref(g).is_some()) {
            Some(g) => Some(self.profile_for(swarm, g).ok_or(Status::NotHave)?),
            None => None,
        };
        let engine = self.engine(swarm)?;
        let total = engine.manifest().layers.len();
        // SECURITY: range and width against the loaded model before any state is built (CWE-20, CWE-125).
        if layers.start >= layers.end
            || layers.end as usize > total
            || dim as usize != engine.embedding_dim()
        {
            return Err(Status::BadRequest);
        }
        let mut state = engine.new_state().map_err(|_| Status::Busy)?;
        // SWM-17: this stage's own gate; the engine-wide gate (and every other user of the engine) is unchanged.
        // `None` keeps following the engine gate, exactly as before.
        state.set_gate(gate);
        state.set_gate_profile(own_profile);
        Ok(Box::new(EngineStage {
            engine,
            state,
            layers: layers.start as usize..layers.end as usize,
        }))
    }
}

/// One open stage: a layer range of one model for one sequence.
struct EngineStage {
    engine: Arc<NexusEngine>,
    state: InferenceState,
    layers: Range<usize>,
}

impl StageRun for EngineStage {
    fn run(&mut self, positions: &[u32], hidden: &mut [f32]) -> std::result::Result<(), Status> {
        let pos: Vec<usize> = positions.iter().map(|&p| p as usize).collect();
        // Batched when exact and faster, else token by token: the computation a whole local pass does for these layers.
        run_rows(
            &self.engine,
            &mut self.state,
            &pos,
            hidden,
            self.layers.clone(),
        )
        .map_err(|_| Status::BadRequest)
    }

    /// PRC-35 expert-sharded stages: routed experts of one MoE layer of this stage's range for one normed row,
    /// computed with this stage's state (its gate), exactly as one node computes them inside the layer.
    fn experts(
        &mut self,
        layer: u32,
        x: &[f32],
        experts: &[u16],
    ) -> std::result::Result<Vec<f32>, Status> {
        let ids: Vec<usize> = experts.iter().map(|&e| e as usize).collect();
        // SECURITY: the engine checks layer kind, expert indexes and width against the loaded model (CWE-129).
        self.engine
            .moe_expert_outputs(layer as usize, x, &ids, &mut self.state)
            .map_err(|_| Status::BadRequest)
    }
}

/// One part of the requesting node's layer plan.
pub enum Segment {
    /// Layers run here.
    Local(Range<usize>),
    /// Layers run by a peer.
    Remote(RemoteStage),
}

/// Future returned by a [`Reopen`] factory.
pub type ReopenFuture = std::pin::Pin<
    Box<dyn std::future::Future<Output = std::result::Result<RemoteStage, Status>> + Send>,
>;

/// Opens a stage for a layer range on another peer, leaving out the peers given (`SWM-16` failover). The route
/// builds it from the swarm handle (`FetchHandle::open_stage_excluding`) with the same model, width and gate.
pub type Reopen = Box<dyn Fn(Range<u32>, Vec<[u8; 32]>) -> ReopenFuture + Send + Sync>;

/// Bytes of stage inputs kept for replay onto a replacement peer (`SWM-16`). Past this the cache is dropped and a
/// failing peer ends the run as before (CWE-400: a long generation cannot grow memory without bound).
pub const MAX_REPLAY_BYTES: usize = 256 << 20;

/// Replacement peers tried for one failed stage call.
pub const MAX_REOPEN_ATTEMPTS: usize = 2;

/// Failovers allowed in one generation (all stages together).
pub const MAX_FAILOVERS: usize = 4;

/// Requesting side: generation with the layers split into local ranges and peer stages.
pub struct StagedGeneration<'e> {
    engine: &'e NexusEngine,
    plan: Vec<Segment>,
    state: InferenceState,
    next_pos: usize,
    last_logits: Vec<f32>,
    /// `SWM-16`: opens a replacement stage when a peer fails; `None` keeps the old fail-fast behaviour.
    reopen: Option<Reopen>,
    /// Per segment: the (positions, residual input) of every call that segment's peer has run, in order.
    replay: Vec<Vec<(Vec<u32>, Vec<f32>)>>,
    replay_bytes: usize,
    /// The cache passed `MAX_REPLAY_BYTES` and was dropped: no more failover in this generation.
    replay_dropped: bool,
    /// Peers that failed a stage in this generation; never asked again.
    excluded: Vec<[u8; 32]>,
    failovers: usize,
    /// `SWM-16` load re-placement: a decode step slower than this on one peer counts a strike.
    slow_limit: Option<std::time::Duration>,
    /// Consecutive slow decode steps per segment.
    slow_strikes: Vec<u32>,
    /// Stages moved off a slow (but working) peer.
    migrations: usize,
    /// PRC-33 ring scheduler: tiles of this session wait their turn on each peer with the other sessions' tiles.
    ring: Option<nexus_swarm::ring::RingSession>,
}

/// Consecutive slow decode steps before a stage is moved to another peer (`SWM-16`).
pub const SLOW_STRIKES: u32 = 3;

impl<'e> StagedGeneration<'e> {
    /// Check that `plan` covers every layer of `engine` exactly once, in order.
    ///
    /// # Errors
    /// `InvalidInput` for a gap, an overlap or a range outside the model.
    pub fn new(engine: &'e NexusEngine, plan: Vec<Segment>) -> Result<Self> {
        let total = engine.manifest().layers.len();
        let mut next = 0usize;
        for seg in &plan {
            let r = match seg {
                Segment::Local(r) => r.clone(),
                Segment::Remote(s) => s.layers.start as usize..s.layers.end as usize,
            };
            // SECURITY: each layer exactly once, in order (CWE-664).
            if r.start != next || r.end <= r.start {
                return Err(RuntimeError::InvalidInput(
                    "stage plan must cover the layers in order without gaps".into(),
                ));
            }
            next = r.end;
        }
        if next != total {
            return Err(RuntimeError::InvalidInput(
                "stage plan does not cover every layer".into(),
            ));
        }
        let n = plan.len();
        Ok(Self {
            engine,
            plan,
            state: engine.new_state()?,
            next_pos: 0,
            last_logits: Vec::new(),
            reopen: None,
            replay: (0..n).map(|_| Vec::new()).collect(),
            replay_bytes: 0,
            replay_dropped: false,
            excluded: Vec::new(),
            failovers: 0,
            slow_limit: None,
            slow_strikes: vec![0; n],
            migrations: 0,
            ring: None,
        })
    }

    /// Turn on peer failover (`SWM-16`): when a peer stage fails, `reopen` opens the same layers on another peer
    /// (never one that failed before in this generation), the inputs that peer's stage has seen are replayed so it
    /// rebuilds the same KV cache, and the failed call runs again there. Tokens stay those of an uninterrupted run.
    /// Set it before the first token.
    ///
    /// # Security
    /// Inputs are cached only up to [`MAX_REPLAY_BYTES`] (CWE-400); attempts per failure and per generation are
    /// bounded ([`MAX_REOPEN_ATTEMPTS`], [`MAX_FAILOVERS`]); a replacement must cover exactly the failed layer
    /// range (CWE-664). The replacement is any peer the swarm would pick for a new stage (same scope and gate
    /// checks); prompts reach it as they reached the first peer (owner decision SWM-D7).
    pub fn set_reopen(&mut self, reopen: Reopen) {
        self.reopen = Some(reopen);
    }

    /// Turn on load-based re-placement (`SWM-16`): when one peer's decode step (one new token) takes longer than
    /// `limit` [`SLOW_STRIKES`] times in a row, its layers are moved to another peer (inputs replayed, as for a
    /// failover) and the slow peer is not asked again in this generation. If no other peer takes the stage, the
    /// slow one keeps it. Needs [`Self::set_reopen`]; tokens do not change.
    ///
    /// # Security
    /// Moves count toward [`MAX_FAILOVERS`] (bounded work, CWE-400).
    pub fn set_slow_limit(&mut self, limit: std::time::Duration) {
        self.slow_limit = Some(limit);
    }

    /// Join a ring (`SWM-16` ring scheduler, PRC-33): from now on this session's work is cut into tiles of at most
    /// the ring's tile size, and each tile waits its turn on its peer with the tiles of every other session on the
    /// same ring, so the peers of a shared ring stay busy with many sessions at once. Tokens do not change (stage
    /// rows give the same bits batched or one by one). Set it before the first token.
    ///
    /// # Security
    /// The ring bounds tiles per peer and tile size (CWE-400) and serves waiting sessions in turn (NIST SC-5).
    pub fn set_ring(&mut self, session: nexus_swarm::ring::RingSession) {
        self.ring = Some(session);
    }

    /// PRC-35 expert-sharded MoE stages: the routed experts `offload` owns run on peers; only the peers holding a
    /// selected expert are asked for each token. Local layers then run token by token (the batched pass has no
    /// offload). Tokens equal one node. Set it before the first token.
    ///
    /// # Errors
    /// `InvalidInput` when this generation runs its own activation gate (expert peers would compute without it).
    ///
    /// # Security
    /// Fail closed: a refused gate combination is an error, never a silently different answer (CWE-754).
    pub fn set_expert_offload(
        &mut self,
        offload: Arc<dyn crate::engine::ExpertOffload>,
    ) -> Result<()> {
        if self.state.gate.is_some() || self.state.gate_profile.is_some() {
            return Err(RuntimeError::InvalidInput(
                "expert shards do not run with a per-generation gate".into(),
            ));
        }
        self.state
            .set_expert_offload(Some(crate::engine::ExpertOffloadRef(offload)));
        Ok(())
    }

    /// Stages moved off a slow peer so far in this generation.
    pub fn migrations(&self) -> usize {
        self.migrations
    }

    /// Move segment `i` (whose peer works but is slow) to another peer: open, replay everything it has run, swap.
    /// Keeps the old peer when no replacement works.
    async fn migrate(&mut self, i: usize) {
        if self.replay_dropped || self.failovers + self.migrations >= MAX_FAILOVERS {
            return;
        }
        let Some(reopen) = &self.reopen else { return };
        let Segment::Remote(old) = &self.plan[i] else {
            return;
        };
        let layers = old.layers.clone();
        let mut exclude = self.excluded.clone();
        exclude.push(old.peer_key());
        let Ok(st) = reopen(layers.clone(), exclude).await else {
            return;
        };
        // SECURITY: the replacement runs exactly the same range (CWE-664).
        let mut ok = st.layers == layers;
        for (p, h) in &self.replay[i] {
            if !ok {
                break;
            }
            let mut scratch = h.clone();
            ok = st.run(p, &mut scratch).await.is_ok();
        }
        if !ok {
            self.excluded.push(st.peer_key());
            st.close().await;
            return;
        }
        let Segment::Remote(old) = std::mem::replace(&mut self.plan[i], Segment::Remote(st)) else {
            return;
        };
        self.excluded.push(old.peer_key());
        old.close().await;
        self.migrations += 1;
    }

    /// Stages moved to another peer so far in this generation.
    pub fn failovers(&self) -> usize {
        self.failovers
    }

    /// Keep the input of a call segment `i`'s peer has run, for replay (only while failover is on and the cache
    /// is under its cap).
    fn remember(&mut self, i: usize, positions: &[u32], input: Vec<f32>) {
        if self.replay_dropped {
            return;
        }
        let bytes = input.len() * 4 + positions.len() * 4;
        if self.replay_bytes + bytes > MAX_REPLAY_BYTES {
            // SECURITY: bounded memory (CWE-400); past the cap the run continues without failover.
            self.replay_dropped = true;
            self.replay.iter_mut().for_each(Vec::clear);
            self.replay_bytes = 0;
            return;
        }
        self.replay_bytes += bytes;
        self.replay[i].push((positions.to_vec(), input));
    }

    /// Segment `i`'s peer failed with `first` on `input`: open the layers on another peer, replay what the old
    /// peer had seen, and run `input` there into `hidden`.
    async fn fail_over(
        &mut self,
        i: usize,
        positions: &[u32],
        input: &[f32],
        hidden: &mut [f32],
        first: Status,
    ) -> Result<()> {
        let fail = |e: Status| RuntimeError::InvalidInput(format!("stage peer: {e}"));
        if self.replay_dropped || self.failovers + self.migrations >= MAX_FAILOVERS {
            return Err(fail(first));
        }
        let Some(reopen) = &self.reopen else {
            return Err(fail(first));
        };
        let Segment::Remote(old) = &self.plan[i] else {
            return Err(fail(first));
        };
        let layers = old.layers.clone();
        self.excluded.push(old.peer_key());
        let mut last = first;
        for _ in 0..MAX_REOPEN_ATTEMPTS {
            let st = match reopen(layers.clone(), self.excluded.clone()).await {
                Ok(st) => st,
                // No other peer offers the stage: stop here.
                Err(e) => return Err(fail(e)),
            };
            // SECURITY: the replacement runs exactly the failed range (CWE-664).
            if st.layers != layers {
                st.close().await;
                return Err(fail(Status::BadRequest));
            }
            // Rebuild the peer's KV cache: the same inputs at the same positions, outputs thrown away.
            let mut ok = true;
            for (p, h) in &self.replay[i] {
                let mut scratch = h.clone();
                if let Err(e) = st.run(p, &mut scratch).await {
                    last = e;
                    ok = false;
                    break;
                }
            }
            if ok {
                let mut out = input.to_vec();
                match st.run(positions, &mut out).await {
                    Ok(()) => {
                        hidden.copy_from_slice(&out);
                        self.plan[i] = Segment::Remote(st);
                        self.failovers += 1;
                        return Ok(());
                    }
                    Err(e) => last = e,
                }
            }
            self.excluded.push(st.peer_key());
            st.close().await;
        }
        Err(fail(last))
    }

    /// Run this node's local layers with activation gate `gate` (`SWM-17`; `None` follows the engine-wide gate).
    /// Set it before the first token, and open the remote stages with the same setting
    /// ([`RemoteStage::open_gated`]) so the split run computes what one node with that gate computes.
    pub fn set_gate(&mut self, gate: Option<crate::neuro_gate::ActivationGate>) {
        self.state.set_gate(gate);
    }

    /// The calibrated profile this node's local layers use with a `profile=` gate (`SWM-17`); the stage peers must
    /// hold the same profile ([`EngineStageBackend::add_profile`]).
    pub fn set_gate_profile(&mut self, profile: Option<Arc<crate::neuro_gate::GateProfile>>) {
        self.state.set_gate_profile(profile);
    }

    /// Run `tokens` at the next positions through every segment; keeps the logits of the last one.
    ///
    /// # Errors
    /// Engine errors, or `InvalidInput("stage peer: ...")` when a peer refused or answered badly.
    pub async fn feed(&mut self, tokens: &[u32]) -> Result<()> {
        if tokens.is_empty() {
            return Ok(());
        }
        let dim = self.engine.embedding_dim();
        // PRC-33: on a ring, tiles of the ring's size (a long prompt does not hold a peer for its whole prefill).
        let tile = self
            .ring
            .as_ref()
            .map_or(nexus_swarm::stage::MAX_STAGE_ITEMS, |r| {
                r.ring().tile_rows()
            });
        for chunk in tokens.chunks(tile) {
            let positions: Vec<u32> = (0..chunk.len())
                .map(|i| (self.next_pos + i) as u32)
                .collect();
            let mut hidden = Vec::with_capacity(chunk.len() * dim);
            for &t in chunk {
                hidden.extend(self.engine.token_embedding(t)?);
            }
            for i in 0..self.plan.len() {
                let s = match &self.plan[i] {
                    Segment::Local(r) => {
                        let pos: Vec<usize> = positions.iter().map(|&p| p as usize).collect();
                        run_rows(self.engine, &mut self.state, &pos, &mut hidden, r.clone())?;
                        continue;
                    }
                    Segment::Remote(s) => s,
                };
                // SWM-16: keep the input while failover is possible (a failed run leaves `hidden` untouched).
                let input = (self.reopen.is_some() && !self.replay_dropped).then(|| hidden.clone());
                let t0 = std::time::Instant::now();
                let mut slow = false;
                let ran = match &self.ring {
                    Some(r) => r
                        .tile(
                            s.peer_key(),
                            positions.len(),
                            s.run(&positions, &mut hidden),
                        )
                        .await
                        .unwrap_or_else(Err),
                    None => s.run(&positions, &mut hidden).await,
                };
                match ran {
                    Err(e) => match &input {
                        Some(inp) => self.fail_over(i, &positions, inp, &mut hidden, e).await?,
                        None => return Err(RuntimeError::InvalidInput(format!("stage peer: {e}"))),
                    },
                    // SWM-16: only one-token decode steps are timed (a prompt chunk is slow by nature).
                    Ok(()) => {
                        slow = positions.len() == 1
                            && self.slow_limit.is_some_and(|l| t0.elapsed() > l)
                    }
                }
                self.slow_strikes[i] = if slow { self.slow_strikes[i] + 1 } else { 0 };
                if let Some(inp) = input {
                    self.remember(i, &positions, inp);
                }
                if self.slow_strikes[i] >= SLOW_STRIKES {
                    self.slow_strikes[i] = 0;
                    self.migrate(i).await;
                }
            }
            let last = &hidden[(chunk.len() - 1) * dim..];
            self.last_logits = self.engine.logits_from_hidden(last, &mut self.state)?;
            self.state.tokens_processed += chunk.len();
            self.next_pos += chunk.len();
        }
        Ok(())
    }

    /// Greedy generation: feed `prompt`, then emit up to `max_tokens` tokens (stopping at the model's end token).
    /// When `inject` is `Some((k, delta))`, `delta` is prefilled through the same stages after the `k`-th emitted
    /// token, as a mid-answer injection (`MPI`), exactly where `GenSession::inject_tokens` puts it.
    ///
    /// # Errors
    /// As [`Self::feed`].
    pub async fn generate_greedy(
        &mut self,
        prompt: &[u32],
        max_tokens: usize,
        inject: Option<(usize, Vec<u32>)>,
    ) -> Result<Vec<u32>> {
        let params = crate::GenParams {
            max_tokens,
            temperature: 0.0,
            repetition_penalty: 1.0,
            ..Default::default()
        };
        self.generate(prompt, &params, inject).await
    }

    /// Generation with the runtime's sampler: feed `prompt`, then emit up to `params.max_tokens` tokens with
    /// `params` (temperature, top-k, top-p, repetition penalty, seed), stopping at the model's end token. With the
    /// same `params` the tokens equal a local run that samples the same logits with `Sampler::new(params.seed)` and
    /// the prompt + output as history. `inject` works as in [`Self::generate_greedy`]. Stop sequences are not
    /// applied here (the caller trims text).
    ///
    /// # Errors
    /// `InvalidInput` / `Security` for parameters `GenParams::validate` refuses; otherwise as [`Self::feed`].
    ///
    /// # Security
    /// Parameters are validated before any compute (CWE-20); output length is bounded by `max_tokens`, which
    /// `validate` caps (CWE-400).
    pub async fn generate(
        &mut self,
        prompt: &[u32],
        params: &crate::GenParams,
        inject: Option<(usize, Vec<u32>)>,
    ) -> Result<Vec<u32>> {
        self.generate_with(prompt, params, inject, &mut |_| true)
            .await
    }

    /// As [`Self::generate`], calling `on_token` with the tokens emitted so far after each new token; generation
    /// ends early when it returns `false` (the chat route's stop sequences and streaming, `SWM-11`).
    ///
    /// # Errors
    /// As [`Self::generate`].
    pub async fn generate_with(
        &mut self,
        prompt: &[u32],
        params: &crate::GenParams,
        inject: Option<(usize, Vec<u32>)>,
        on_token: &mut (dyn FnMut(&[u32]) -> bool + Send),
    ) -> Result<Vec<u32>> {
        params.validate()?;
        let eos = self.engine.tokenizer().eos_token_id();
        let mut sampler = crate::sampler::Sampler::new(params.seed);
        let mut history: Vec<u32> = prompt.to_vec();
        self.feed(prompt).await?;
        let mut out = Vec::new();
        while out.len() < params.max_tokens {
            if let Some((k, delta)) = &inject {
                if out.len() == *k && *k > 0 {
                    self.feed(delta).await?;
                    history.extend_from_slice(delta);
                }
            }
            let tok = sampler.sample(&self.last_logits, &history, params)?;
            if Some(tok) == eos {
                break;
            }
            out.push(tok);
            history.push(tok);
            if !on_token(&out) {
                break;
            }
            self.feed(&[tok]).await?;
        }
        Ok(out)
    }

    /// Close every remote stage (best effort).
    pub async fn close(self) {
        for seg in self.plan {
            if let Segment::Remote(s) = seg {
                s.close().await;
            }
        }
    }
}

// -----------------------------------------------------------------------------
// SWM-19: LoRA training stages. A peer trains the adapters of its own layer range on the activations the requesting
// node sends, and sends back the gradient at the range's input (`LoraTrainer::split_*`). The trainer borrows its
// engine, so each training stage runs on its own thread that owns the engine handle and the trainer; requests reach
// it over a channel (no shared mutable state, no unsafe lifetime tricks).
// -----------------------------------------------------------------------------

type TrainReply = std::sync::mpsc::Sender<std::result::Result<Vec<f32>, Status>>;

/// An open training stage: the channel to its worker thread.
struct TrainStage {
    tx: std::sync::mpsc::Sender<(TrainOp, TrainReply)>,
}

impl StageRun for TrainStage {
    fn run(&mut self, _positions: &[u32], _hidden: &mut [f32]) -> std::result::Result<(), Status> {
        Err(Status::BadRequest)
    }

    fn train(&mut self, op: TrainOp) -> std::result::Result<Vec<f32>, Status> {
        let (rtx, rrx) = std::sync::mpsc::channel();
        self.tx.send((op, rtx)).map_err(|_| Status::Busy)?;
        rrx.recv().map_err(|_| Status::Busy)?
    }
}

impl EngineStageBackend {
    fn open_train(
        &self,
        swarm: &[u8; 32],
        layers: Range<u32>,
        dim: u32,
    ) -> std::result::Result<Box<dyn StageRun>, Status> {
        let engine = self.engine(swarm)?;
        let total = engine.manifest().layers.len();
        // SECURITY: range and width against the loaded model, and a model the trainer supports, before any thread
        // starts (CWE-20).
        if layers.start >= layers.end
            || layers.end as usize > total
            || dim as usize != engine.embedding_dim()
        {
            return Err(Status::BadRequest);
        }
        crate::lora_train::check_trainable(&engine).map_err(|_| Status::BadRequest)?;
        let (tx, rx) = std::sync::mpsc::channel::<(TrainOp, TrainReply)>();
        let range = layers.start as usize..layers.end as usize;
        let trained = Arc::clone(&self.trained);
        let swarm = *swarm;
        std::thread::Builder::new()
            .name("nexus-swarm-train".into())
            .spawn(move || train_worker(engine, range, swarm, trained, rx))
            .map_err(|_| Status::Busy)?;
        Ok(Box::new(TrainStage { tx }))
    }
}

/// The worker of one training stage; ends when the stage is closed or dropped (its channel closes).
fn train_worker(
    engine: Arc<NexusEngine>,
    range: Range<usize>,
    swarm: [u8; 32],
    trained: Arc<Mutex<HashMap<[u8; 32], (Range<usize>, Vec<crate::nxu::AdapterTensor>)>>>,
    rx: std::sync::mpsc::Receiver<(TrainOp, TrainReply)>,
) {
    use crate::lora_train::{LoraConfig, LoraTrainer, SplitGrads, TrainMode, LORA_ROLES};
    let mut tr: Option<LoraTrainer<'_>> = None;
    let mut kept: HashMap<u16, (usize, Vec<f32>)> = HashMap::new();
    let mut acc = SplitGrads::default();
    while let Ok((op, reply)) = rx.recv() {
        let out: std::result::Result<Vec<f32>, Status> = match (op, tr.as_mut()) {
            (TrainOp::Config(c), None) => {
                let roles: Vec<String> = LORA_ROLES
                    .iter()
                    .enumerate()
                    // The wire bitmask is a u16, so only the first 16 roles are addressable over the swarm;
                    // LORA_ROLES grew to 22 on 2026-12-18 (SSM roles), and a plain `1 << i` overflowed and
                    // panicked the training thread for i >= 16. `checked_shl` keeps it total (CWE-190).
                    // TODO(swarm): widen the wire mask (protocol version bump) to address the SSM roles.
                    .filter(|(i, _)| {
                        u16::try_from(*i)
                            .ok()
                            .and_then(|i| 1u16.checked_shl(u32::from(i)))
                            .is_some_and(|bit| c.roles & bit != 0)
                    })
                    .map(|(_, r)| r.to_string())
                    .collect();
                // SECURITY: no bits beyond the known roles (CWE-20). With 16 or more known roles every u16
                // bit is a known role, so the shift (which would overflow) is skipped.
                let unknown_bits = u32::try_from(LORA_ROLES.len())
                    .ok()
                    .and_then(|n| c.roles.checked_shr(n))
                    .unwrap_or(0);
                if roles.is_empty() || unknown_bits != 0 {
                    Err(Status::BadRequest)
                } else {
                    let cfg = LoraConfig {
                        rank: c.rank as usize,
                        alpha: c.alpha,
                        roles,
                        lr: c.lr,
                        weight_decay: c.weight_decay,
                        seed: c.seed,
                        dtype: candle_core::DType::F32,
                    };
                    // Resident when the whole model fits the RAM budget, else swept (one layer in memory at a time).
                    let fits = crate::lora_train::auto_resident_budget_bytes()
                        .is_some_and(|b| crate::lora_train::resident_bytes_estimate(&engine) <= b);
                    let mode = if fits {
                        TrainMode::Resident
                    } else {
                        TrainMode::Swept
                    };
                    match LoraTrainer::with_mode(&engine, cfg, mode) {
                        Ok(t) => {
                            tr = Some(t);
                            Ok(Vec::new())
                        }
                        Err(_) => Err(Status::BadRequest),
                    }
                }
            }
            // Configured once, before anything else.
            (TrainOp::Config(_), Some(_)) | (_, None) => Err(Status::BadRequest),
            (TrainOp::Forward { example, t, rows }, Some(tr)) => {
                let out = tr
                    .split_forward(range.clone(), t, &rows)
                    .map_err(|_| Status::BadRequest);
                if out.is_ok() {
                    // SECURITY: bounded by MAX_TRAIN_EXAMPLES (the parser caps the index) (CWE-400).
                    kept.insert(example, (t, rows));
                }
                out
            }
            (TrainOp::Backward { example, t, grad }, Some(tr)) => match kept.get(&example) {
                Some((kt, x)) if *kt == t => tr
                    .split_backward(range.clone(), t, x, &grad, &mut acc)
                    .map_err(|_| Status::BadRequest),
                _ => Err(Status::BadRequest),
            },
            (TrainOp::Apply, Some(tr)) => {
                let r = tr
                    .split_apply(&acc)
                    .map(|_| Vec::new())
                    .map_err(|_| Status::BadRequest);
                acc = SplitGrads::default();
                kept.clear();
                r
            }
            (TrainOp::Save, Some(tr)) => match tr.adapter_tensors_for(range.clone()) {
                Ok(t) => {
                    trained
                        .lock()
                        .unwrap_or_else(|p| p.into_inner())
                        .insert(swarm, (range.clone(), t));
                    Ok(Vec::new())
                }
                Err(_) => Err(Status::Busy),
            },
        };
        let _ = reply.send(out);
    }
}
