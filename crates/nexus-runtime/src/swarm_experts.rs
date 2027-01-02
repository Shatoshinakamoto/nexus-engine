//! **Not connected (PRC-78):** no program, route or page uses this module yet; only its tests or examples do.
// =============================================================================
// File: crates/nexus-runtime/src/swarm_experts.rs
// Purpose: Expert-sharded MoE stages across peers, requesting side (`SWM-17`, closure item PRC-35,
//          docs/roadmap/PEER-SWARM-PLAN.md). The requesting node keeps attention, the router and the weighting of a
//          sparse MoE model; the routed experts of each MoE layer are spread over peers. For every token the router
//          picks its top-k experts, and ONLY the peers that hold one of those experts are asked (one call per peer,
//          the calls of one layer in parallel). The engine adds every expert's output in routing order, so the
//          tokens equal one node computing all experts.
// Inputs / trust boundaries: answers from authenticated peers (untrusted values: the swarm layer checks length
//          and finite values, the engine checks the length again); the expert placement from the local caller.
// Outputs: expert outputs into the engine; counts of peers asked (no prompt data kept).
// Security controls:
//   - CWE-20 / CWE-129: a placement names each (layer, expert) at most once, only experts the model has, and only
//     layers inside the peer stage's opened range; checked before any token runs.
//   - Fail closed (NIST SI-11 spirit): any failed or malformed expert answer ends the token with an error; a
//     partial sum is never used.
//   - CWE-400: one call per peer per layer per token, each naming at most `MAX_STAGE_EXPERTS` experts; the bridge
//     from the engine's synchronous layer code to the network refuses to run on a current-thread runtime (it would
//     deadlock) instead of hanging.
//   - Privacy (`SWM-D7`): an expert peer sees the normed residual row of each token routed to it; who may serve is
//     the peer scope (trusted by default), checked by the serving side on every call.
// Dependencies: crate::engine (ExpertOffload hook), nexus-swarm (RemoteStage::experts), futures-util (join_all,
//          already a dependency), tokio (block_in_place). No new crates.
// =============================================================================

//! Expert-sharded MoE stages: requesting-side offload over peer stages (`SWM-17`, PRC-35).

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use nexus_swarm::stage::{RemoteStage, MAX_STAGE_EXPERTS};

use crate::engine::{ExpertOffload, NexusEngine};
use crate::error::{Result, RuntimeError};

/// Counts of one expert-sharded run (no prompt data).
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize)]
pub struct ExpertShardStats {
    /// Peers holding experts.
    pub peers: usize,
    /// Layer-token steps that needed at least one remote expert.
    pub remote_steps: u64,
    /// Peers asked, summed over those steps.
    pub peer_calls: u64,
    /// Most peers asked in one step.
    pub max_peers_per_step: usize,
    /// Remote experts computed, per peer (in placement order).
    pub experts_per_peer: Vec<u64>,
}

impl ExpertShardStats {
    /// Mean peers asked per remote step (0 when there was none).
    pub fn mean_peers_per_step(&self) -> f64 {
        if self.remote_steps == 0 {
            0.0
        } else {
            self.peer_calls as f64 / self.remote_steps as f64
        }
    }
}

/// The requesting node's offload: which peer stage computes which (layer, expert).
pub struct RemoteExperts {
    peers: Vec<Arc<RemoteStage>>,
    owner: HashMap<(usize, usize), usize>,
    handle: tokio::runtime::Handle,
    stats: Mutex<ExpertShardStats>,
}

/// Spread the routed experts of every sharded MoE layer of `engine` over `peers` peers, keeping the first share
/// here when `keep_local` is set. Expert `e` of a layer with `E` experts goes to share `e * shares / E` (contiguous
/// blocks, the same split on every layer). Returns, per peer, its `(layer, expert)` list.
///
/// # Errors
/// `InvalidInput` when the model has no sharded MoE layer or `peers` is 0 or more than the experts of a layer.
pub fn shard_experts(
    engine: &NexusEngine,
    peers: usize,
    keep_local: bool,
) -> Result<Vec<Vec<(usize, usize)>>> {
    let layers = engine.moe_layer_experts()?;
    if layers.is_empty() {
        return Err(RuntimeError::InvalidInput(
            "the model has no sharded MoE layers".into(),
        ));
    }
    let shares = peers + usize::from(keep_local);
    if peers == 0 || layers.iter().any(|&(_, e)| e < shares) {
        return Err(RuntimeError::InvalidInput(
            "peer count must be between 1 and the experts per layer".into(),
        ));
    }
    let mut out = vec![Vec::new(); peers];
    for (layer, experts) in layers {
        for e in 0..experts {
            let share = e * shares / experts;
            if keep_local && share == 0 {
                continue;
            }
            out[share - usize::from(keep_local)].push((layer, e));
        }
    }
    Ok(out)
}

impl RemoteExperts {
    /// An offload over `shards`: each peer stage with the `(layer, expert)` pairs it computes. Must be built on a
    /// multi-thread tokio runtime (the engine calls it from synchronous layer code).
    ///
    /// # Errors
    /// `InvalidInput` for a pair named twice, a layer outside its stage's range, an expert the model does not have,
    /// or no runtime handle.
    ///
    /// # Security
    /// The placement is checked against the model before any token runs (CWE-20, CWE-129).
    pub fn new(
        engine: &NexusEngine,
        shards: Vec<(RemoteStage, Vec<(usize, usize)>)>,
    ) -> Result<Arc<Self>> {
        let bad = |m: &str| RuntimeError::InvalidInput(m.to_string());
        let counts: HashMap<usize, usize> = engine.moe_layer_experts()?.into_iter().collect();
        let handle = tokio::runtime::Handle::try_current()
            .map_err(|_| bad("expert shards need a tokio runtime"))?;
        let mut owner = HashMap::new();
        let mut peers = Vec::new();
        for (i, (stage, pairs)) in shards.into_iter().enumerate() {
            for (layer, expert) in pairs {
                // SECURITY: only experts the model has, in the stage's own range, each owned once (CWE-20).
                if counts.get(&layer).is_none_or(|&n| expert >= n)
                    || !stage.layers.contains(&(layer as u32))
                {
                    return Err(bad(
                        "expert placement does not match the model or the stage",
                    ));
                }
                if owner.insert((layer, expert), i).is_some() {
                    return Err(bad("an expert is placed twice"));
                }
            }
            peers.push(Arc::new(stage));
        }
        let n = peers.len();
        Ok(Arc::new(Self {
            peers,
            owner,
            handle,
            stats: Mutex::new(ExpertShardStats {
                peers: n,
                experts_per_peer: vec![0; n],
                ..Default::default()
            }),
        }))
    }

    /// Counts so far.
    pub fn stats(&self) -> ExpertShardStats {
        self.stats.lock().unwrap_or_else(|p| p.into_inner()).clone()
    }

    /// Close every peer stage (best effort). Call after the generation that used this offload is dropped.
    pub async fn close(self: Arc<Self>) {
        if let Ok(me) = Arc::try_unwrap(self) {
            for p in me.peers {
                if let Ok(s) = Arc::try_unwrap(p) {
                    s.close().await;
                }
            }
        }
    }
}

impl ExpertOffload for RemoteExperts {
    fn owns(&self, layer: usize, expert: usize) -> bool {
        self.owner.contains_key(&(layer, expert))
    }

    fn run(&self, layer: usize, x: &[f32], experts: &[usize]) -> Result<Vec<f32>> {
        let fail = |m: &str| RuntimeError::InvalidInput(format!("expert peer: {m}"));
        // Group by peer, keeping each expert's slot in the answer.
        let mut groups: Vec<(usize, Vec<u16>, Vec<usize>)> = Vec::new();
        for (slot, &e) in experts.iter().enumerate() {
            let p = *self
                .owner
                .get(&(layer, e))
                .ok_or_else(|| fail("expert not placed"))?;
            let id = u16::try_from(e).map_err(|_| fail("expert index too large"))?;
            match groups.iter_mut().find(|g| g.0 == p) {
                Some(g) => {
                    g.1.push(id);
                    g.2.push(slot);
                }
                None => groups.push((p, vec![id], vec![slot])),
            }
        }
        if groups.iter().any(|g| g.1.len() > MAX_STAGE_EXPERTS) {
            return Err(fail("too many experts in one call"));
        }
        let dim = x.len();
        let layer32 = u32::try_from(layer).map_err(|_| fail("layer index too large"))?;
        let calls = groups.iter().map(|(p, ids, _)| {
            let st = Arc::clone(&self.peers[*p]);
            let ids = ids.clone();
            let x = x.to_vec();
            async move { st.experts(layer32, &x, &ids).await }
        });
        let all = futures_util::future::join_all(calls);
        // SECURITY: the engine's layer code is synchronous; wait for the network on this worker with
        // `block_in_place` (multi-thread runtime only). A current-thread runtime would deadlock: refuse (fail closed).
        let answers = match tokio::runtime::Handle::try_current().map(|h| h.runtime_flavor()) {
            Ok(tokio::runtime::RuntimeFlavor::MultiThread) => {
                tokio::task::block_in_place(|| self.handle.block_on(all))
            }
            Ok(_) => return Err(fail("expert shards need a multi-thread runtime")),
            Err(_) => self.handle.block_on(all),
        };
        let mut out = vec![0.0f32; experts.len() * dim];
        {
            let mut st = self.stats.lock().unwrap_or_else(|p| p.into_inner());
            st.remote_steps += 1;
            st.peer_calls += groups.len() as u64;
            st.max_peers_per_step = st.max_peers_per_step.max(groups.len());
            for (p, ids, _) in &groups {
                st.experts_per_peer[*p] += ids.len() as u64;
            }
        }
        for ((_, ids, slots), ans) in groups.iter().zip(answers) {
            let ans = ans.map_err(|e| fail(&e.to_string()))?;
            // SECURITY: exact length before any copy (CWE-125); RemoteStage already refused non-finite values.
            if ans.len() != ids.len() * dim {
                return Err(fail("answer has the wrong length"));
            }
            for (k, &slot) in slots.iter().enumerate() {
                out[slot * dim..(slot + 1) * dim].copy_from_slice(&ans[k * dim..(k + 1) * dim]);
            }
        }
        Ok(out)
    }
}
