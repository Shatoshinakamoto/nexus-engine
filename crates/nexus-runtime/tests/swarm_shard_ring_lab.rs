//! File: crates/nexus-runtime/tests/swarm_shard_ring_lab.rs
//!
//! Purpose: lab tests (one machine, several swarm nodes on loopback QUIC) for the last swarm scheduling items of
//! docs/roadmap/PARTIAL-ROW-CLOSURE-2026-12-12.md:
//! - PRC-35 (`SWM-17`): expert-sharded MoE stages; the router decides which experts a token needs and only the peers
//!   holding those experts are asked; tokens equal one node.
//! - PRC-33 (`SWM-16`): the ring scheduler; many sessions' tiles interleave on a ring of stage peers; tokens equal
//!   one node per session; throughput of 1 vs 4 sessions reported.
//! - PRC-37 (`SWM-19`): robust per-target aggregation of several trainers of one slice; a poisoned trainer is
//!   clipped and trimmed and the combined adapter lowers the loss.
//!
//! Trust boundaries exercised: requests between authenticated nodes (QUIC + TLS 1.3, raw Ed25519 keys), with the
//! serving side's switches and trusted set; malformed expert calls are refused (CWE-20, CWE-129).
//!
//! Dependencies: nexus-ollama synthetic models (deterministic, no network, no model downloads).

use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use nexus_ollama::{
    build_synthetic_deepseek2_gguf, build_synthetic_packed_moe_gguf,
    build_synthetic_transformer_gguf, compile_gguf, CompileOptions, QuantPolicy,
};
use nexus_runtime::swarm_experts::{shard_experts, RemoteExperts};
use nexus_runtime::swarm_stage::{EngineStageBackend, Segment, StagedGeneration};
use nexus_runtime::swarm_train_agg::{aggregate_slice, TrainerAdapters};
use nexus_runtime::{GenParams, NexusEngine, SpecOptions};
use nexus_swarm::capability::{CapabilitySwitches, PeerScope};
use nexus_swarm::discovery;
use nexus_swarm::exchange::Status;
use nexus_swarm::identity::NodeIdentity;
use nexus_swarm::ring::RingScheduler;
use nexus_swarm::stage::{RemoteStage, StageBackend, StageRun, StageServer};
use nexus_swarm::transport::{EndpointOptions, SwarmEndpoint};

const SWARM: [u8; 32] = [0x5b; 32];

fn tmp(tag: &str) -> PathBuf {
    let d = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("swarm_shard_ring_{tag}_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn compile(src: &Path, out: &Path, policy: QuantPolicy) -> PathBuf {
    compile_gguf(
        src,
        out,
        &CompileOptions {
            policy,
            group_size: 32,
            verify_digest: false,
        },
    )
    .unwrap();
    out.to_path_buf()
}

fn endpoint(id: Arc<NodeIdentity>) -> Arc<SwarmEndpoint> {
    let sw = CapabilitySwitches {
        enabled: true,
        ..Default::default()
    };
    let sock = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    Arc::new(
        SwarmEndpoint::bind(
            sock,
            id,
            &sw,
            EndpointOptions {
                lab: true,
                ..Default::default()
            },
        )
        .unwrap(),
    )
}

/// A node serving stages through `backend` for the trusted keys (inference on; training too when `train`).
fn serve(
    backend: Arc<dyn StageBackend>,
    trusted: HashSet<[u8; 32]>,
    train: bool,
) -> Arc<SwarmEndpoint> {
    let ep = endpoint(Arc::new(NodeIdentity::ephemeral().unwrap()));
    let mut sw = CapabilitySwitches {
        enabled: true,
        ..Default::default()
    };
    sw.inference = Some(PeerScope::Trusted);
    if train {
        sw.training = Some(PeerScope::Trusted);
    }
    let server = Arc::new(StageServer::new(backend, sw, trusted, None));
    let ep2 = Arc::clone(&ep);
    tokio::spawn(async move {
        while let Some(s) = ep2.accept().await {
            tokio::spawn(discovery::serve_node_session_full(
                s,
                None,
                None,
                None,
                Some(Arc::clone(&server)),
            ));
        }
    });
    ep
}

fn key(p: &SwarmEndpoint) -> [u8; 32] {
    hex::decode(p.node_id()).unwrap().try_into().unwrap()
}

/// One-node greedy tokens (GenSession).
fn reference(engine: &NexusEngine, prompt: &[u32], max: usize) -> Vec<u32> {
    let params = GenParams {
        max_tokens: max,
        temperature: 0.0,
        repetition_penalty: 1.0,
        ..GenParams::default()
    };
    let mut s = engine
        .begin_session(prompt.to_vec(), &params, SpecOptions::off())
        .unwrap();
    while s.needs_prefill() {
        s.prefill(64).unwrap();
    }
    let mut got = Vec::new();
    while !s.is_done() && got.len() < max {
        let mut cb = |t: u32, _: &str| {
            got.push(t);
            true
        };
        s.step(&mut cb).unwrap();
    }
    got
}

// -----------------------------------------------------------------------------------------------------------------
// PRC-35: expert-sharded MoE stages
// -----------------------------------------------------------------------------------------------------------------

/// Split the routed experts of `path` over `n` peers (plus a local share when `keep_local`), generate greedily with
/// attention, router and weighting here, and check the tokens equal one node and that each token asked only the
/// peers holding its selected experts.
async fn sharded_matches_one_node(
    label: &str,
    path: &Path,
    n: usize,
    keep_local: bool,
    top_k: usize,
) {
    let engine = Arc::new(NexusEngine::load(path, None).unwrap());
    let total = engine.manifest().layers.len();
    let dim = engine.embedding_dim() as u32;
    let me_id = Arc::new(NodeIdentity::ephemeral().unwrap());
    let me = endpoint(Arc::clone(&me_id));
    let trusted: HashSet<[u8; 32]> = [me_id.public_key()].into_iter().collect();
    let backend = Arc::new(EngineStageBackend::new());
    backend.insert(SWARM, Arc::clone(&engine));
    let prompt = vec![4, 9, 3, 7, 5, 2, 6, 11, 8];
    let max = 12;
    let want = reference(&engine, &prompt, max);

    let plan = shard_experts(&engine, n, keep_local).unwrap();
    let mut shards = Vec::new();
    for pairs in plan {
        let p = serve(backend.clone(), trusted.clone(), false);
        let s = me.connect(p.local_addr().unwrap(), key(&p)).await.unwrap();
        let st = RemoteStage::open(s, &SWARM, 0..total as u32, dim)
            .await
            .unwrap();
        shards.push((st, pairs));
    }
    let off = RemoteExperts::new(&engine, shards).unwrap();
    let t = Instant::now();
    let got = {
        let mut g = StagedGeneration::new(&engine, vec![Segment::Local(0..total)]).unwrap();
        g.set_expert_offload(off.clone()).unwrap();
        g.generate_greedy(&prompt, max, None).await.unwrap()
    };
    let secs = t.elapsed().as_secs_f64();
    let st = off.stats();
    off.close().await;
    assert_eq!(got, want, "{label}: expert-sharded tokens equal one node");
    assert!(st.remote_steps > 0, "{label}: some experts ran on peers");
    assert!(
        st.max_peers_per_step <= top_k,
        "{label}: never more peers than the router's top-k: {st:?}"
    );
    assert!(
        st.max_peers_per_step < n || n <= top_k,
        "{label}: not every peer is asked: {st:?}"
    );
    assert!(
        st.mean_peers_per_step() < n as f64,
        "{label}: on average fewer peers than hold experts: {st:?}"
    );
    assert!(
        st.experts_per_peer.iter().all(|&c| c > 0),
        "{label}: every peer computed some expert: {st:?}"
    );
    eprintln!(
        "RESULT expert-shards {label}: peers={n} keep_local={keep_local} tokens={} same_as_one_node=true remote_steps={} mean_peers_per_step={:.2} max_peers_per_step={} experts_per_peer={:?} seconds={secs:.2}",
        got.len(),
        st.remote_steps,
        st.mean_peers_per_step(),
        st.max_peers_per_step,
        st.experts_per_peer
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
async fn expert_sharded_stages_match_one_node_and_ask_only_needed_peers() {
    let dir = tmp("experts");
    // Llama-style packed MoE: 2 MoE layers, 3 experts, top 2 -> 3 peers with one expert each; each token asks 2.
    let src = dir.join("packed.gguf");
    build_synthetic_packed_moe_gguf(&src).unwrap();
    let packed = compile(&src, &dir.join("packed.nexus"), QuantPolicy::Q8_0);
    sharded_matches_one_node("packed-moe", &packed, 3, false, 2).await;
    // DeepSeek-V2 shaped: 8 routed experts (top 2) + a shared expert kept here, MLA attention.
    let src = dir.join("ds2.gguf");
    build_synthetic_deepseek2_gguf(&src, false).unwrap();
    let ds2 = compile(&src, &dir.join("ds2.nexus"), QuantPolicy::F16);
    sharded_matches_one_node("deepseek2", &ds2, 4, false, 2).await;
    // Some experts here, the rest on three peers.
    sharded_matches_one_node("deepseek2-local-share", &ds2, 3, true, 2).await;
    let _ = std::fs::remove_dir_all(dir);
}

/// Malformed expert calls are refused by the serving peer: a layer outside the opened range, a dense layer, an
/// expert past the router's rows, a repeated expert, too many experts, a row of the wrong width.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn malformed_expert_calls_are_refused() {
    let dir = tmp("experts_bad");
    let src = dir.join("ds2.gguf");
    build_synthetic_deepseek2_gguf(&src, false).unwrap();
    let path = compile(&src, &dir.join("ds2.nexus"), QuantPolicy::F16);
    let engine = Arc::new(NexusEngine::load(&path, None).unwrap());
    let dim = engine.embedding_dim();
    let me_id = Arc::new(NodeIdentity::ephemeral().unwrap());
    let me = endpoint(Arc::clone(&me_id));
    let trusted: HashSet<[u8; 32]> = [me_id.public_key()].into_iter().collect();
    let backend = Arc::new(EngineStageBackend::new());
    backend.insert(SWARM, Arc::clone(&engine));
    let p = serve(backend, trusted, false);
    let moe = engine.moe_layer_experts().unwrap();
    let (layer, experts) = moe[0];
    assert_eq!(experts, 8);
    let s = me.connect(p.local_addr().unwrap(), key(&p)).await.unwrap();
    let st = RemoteStage::open(
        s,
        &SWARM,
        0..engine.manifest().layers.len() as u32,
        dim as u32,
    )
    .await
    .unwrap();
    let x = vec![0.1f32; dim];
    assert_eq!(
        st.experts(layer as u32, &x, &[0, 3]).await.unwrap().len(),
        2 * dim,
        "a good call works"
    );
    assert_eq!(
        st.experts(0, &x, &[0]).await.err(),
        Some(Status::BadRequest),
        "layer 0 is dense"
    );
    assert_eq!(
        st.experts(layer as u32, &x, &[8]).await.err(),
        Some(Status::BadRequest),
        "expert past the router"
    );
    assert_eq!(
        st.experts(layer as u32, &x, &[1, 1]).await.err(),
        Some(Status::BadRequest),
        "repeated expert"
    );
    assert_eq!(
        st.experts(layer as u32, &x[1..], &[1]).await.err(),
        Some(Status::BadRequest),
        "wrong width"
    );
    let many: Vec<u16> = (0..17).collect();
    assert_eq!(
        st.experts(layer as u32, &x, &many).await.err(),
        Some(Status::BadRequest),
        "too many experts"
    );
    // A stage opened for the dense layer only cannot be asked for the MoE layer's experts.
    let s = me.connect(p.local_addr().unwrap(), key(&p)).await.unwrap();
    let low = RemoteStage::open(s, &SWARM, 0..layer as u32, dim as u32)
        .await
        .unwrap();
    assert_eq!(
        low.experts(layer as u32, &x, &[0]).await.err(),
        Some(Status::BadRequest),
        "outside the opened range"
    );
    // A placement naming an expert twice or outside the stage is refused before any token.
    assert!(RemoteExperts::new(&engine, vec![(low, vec![(layer, 0)])]).is_err());
    let _ = std::fs::remove_dir_all(dir);
}

// -----------------------------------------------------------------------------------------------------------------
// PRC-33: ring scheduler
// -----------------------------------------------------------------------------------------------------------------

/// A stage backend whose runs take `delay` each (a peer doing real work; makes the ring's overlap measurable).
struct Slow {
    inner: Arc<EngineStageBackend>,
    delay: Duration,
}
struct SlowRun {
    inner: Box<dyn StageRun>,
    delay: Duration,
}
impl StageRun for SlowRun {
    fn run(&mut self, p: &[u32], h: &mut [f32]) -> Result<(), Status> {
        std::thread::sleep(self.delay);
        self.inner.run(p, h)
    }
}
impl StageBackend for Slow {
    fn open(
        &self,
        swarm: &[u8; 32],
        layers: std::ops::Range<u32>,
        dim: u32,
    ) -> Result<Box<dyn StageRun>, Status> {
        let inner = StageBackend::open(&*self.inner, swarm, layers, dim)?;
        Ok(Box::new(SlowRun {
            inner,
            delay: self.delay,
        }))
    }
}

async fn ring_session(
    engine: Arc<NexusEngine>,
    me: Arc<SwarmEndpoint>,
    peers: Vec<Arc<SwarmEndpoint>>,
    ring: Option<Arc<RingScheduler>>,
    prompt: Vec<u32>,
    max: usize,
) -> Vec<u32> {
    let total = engine.manifest().layers.len();
    let dim = engine.embedding_dim() as u32;
    // Ring of stage peers: peer i runs an equal band of layers.
    let n = peers.len();
    let mut plan = Vec::new();
    for (i, p) in peers.iter().enumerate() {
        let (a, b) = (total * i / n, total * (i + 1) / n);
        let s = me.connect(p.local_addr().unwrap(), key(p)).await.unwrap();
        plan.push(Segment::Remote(
            RemoteStage::open(s, &SWARM, a as u32..b as u32, dim)
                .await
                .unwrap(),
        ));
    }
    let mut g = StagedGeneration::new(&engine, plan).unwrap();
    if let Some(r) = ring {
        g.set_ring(r.session().unwrap());
    }
    let out = g.generate_greedy(&prompt, max, None).await.unwrap();
    g.close().await;
    out
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn ring_scheduler_interleaves_sessions_and_keeps_their_tokens() {
    let dir = tmp("ring");
    let src = dir.join("dense.gguf");
    build_synthetic_transformer_gguf(&src).unwrap();
    let path = compile(&src, &dir.join("dense.nexus"), QuantPolicy::Q8_0);
    let engine = Arc::new(NexusEngine::load(&path, Some(512)).unwrap());
    assert!(
        engine.manifest().layers.len() >= 2,
        "the ring needs at least two bands"
    );
    let me_id = Arc::new(NodeIdentity::ephemeral().unwrap());
    let me = endpoint(Arc::clone(&me_id));
    let trusted: HashSet<[u8; 32]> = [me_id.public_key()].into_iter().collect();
    let inner = Arc::new(EngineStageBackend::new());
    inner.insert(SWARM, Arc::clone(&engine));
    let delay = Duration::from_millis(15);
    let peers: Vec<Arc<SwarmEndpoint>> = (0..2)
        .map(|_| {
            serve(
                Arc::new(Slow {
                    inner: inner.clone(),
                    delay,
                }),
                trusted.clone(),
                false,
            )
        })
        .collect();
    let prompts: Vec<Vec<u32>> = vec![
        vec![4, 9, 3, 7, 5, 2, 6, 1, 8, 3, 2],
        vec![2, 6, 8, 1],
        vec![7, 7, 3, 9, 4, 2],
        vec![5, 1, 2],
    ];
    let max = 10;
    let wants: Vec<Vec<u32>> = prompts.iter().map(|p| reference(&engine, p, max)).collect();

    // One session alone (no ring): the baseline.
    let t = Instant::now();
    let one = ring_session(
        Arc::clone(&engine),
        Arc::clone(&me),
        peers.clone(),
        None,
        prompts[0].clone(),
        max,
    )
    .await;
    let one_secs = t.elapsed().as_secs_f64();
    assert_eq!(one, wants[0]);

    // Four sessions on one ring (one tile per peer at a time, tiles of 4 rows).
    let ring = RingScheduler::new(1, 4).unwrap();
    let t = Instant::now();
    let mut set = tokio::task::JoinSet::new();
    for (i, p) in prompts.iter().enumerate() {
        let (e, me, peers, ring, p) = (
            Arc::clone(&engine),
            Arc::clone(&me),
            peers.clone(),
            Arc::clone(&ring),
            p.clone(),
        );
        set.spawn(async move { (i, ring_session(e, me, peers, Some(ring), p, max).await) });
    }
    while let Some(r) = set.join_next().await {
        let (i, got) = r.unwrap();
        assert_eq!(got, wants[i], "session {i}: ring tokens equal one node");
    }
    let ring_secs = t.elapsed().as_secs_f64();
    let st = ring.stats();
    assert_eq!(st.lanes.len(), 2, "two peers on the ring");
    // Prompts are cut into tiles of 4 rows (the 11-token prompt is 3 tiles); every emitted token is one more tile.
    let want_tiles: u64 = prompts
        .iter()
        .map(|p| p.len().div_ceil(4) as u64)
        .sum::<u64>()
        + wants.iter().map(|w| w.len() as u64).sum::<u64>();
    for l in &st.lanes {
        assert_eq!(
            l.sessions, 4,
            "every peer served tiles of all four sessions: {st:?}"
        );
        assert_eq!(
            l.tiles, want_tiles,
            "prefill is cut into tiles of the ring's size: {st:?}"
        );
    }
    assert!(
        st.max_busy_peers >= 2,
        "tiles of different sessions ran on both peers at once: {st:?}"
    );
    let one_tps = max as f64 / one_secs;
    let ring_tps = (prompts.len() * max) as f64 / ring_secs;
    eprintln!("RESULT ring: peers=2 window=1 tile_rows=4 one_session={one_tps:.1} tok/s four_sessions_ring={ring_tps:.1} tok/s total speedup={:.2}x max_busy_peers={} stats={}", ring_tps / one_tps, st.max_busy_peers, serde_json::to_string(&st).unwrap());
    assert!(
        ring_tps > one_tps * 1.3,
        "the ring keeps both peers busy: {ring_tps:.1} vs {one_tps:.1} tok/s"
    );
    let _ = std::fs::remove_dir_all(dir);
}

// -----------------------------------------------------------------------------------------------------------------
// PRC-37: robust aggregation of several trainers
// -----------------------------------------------------------------------------------------------------------------

/// Train every layer's adapters on a peer (split training, `cut = 0`: the requester keeps embedding and head) for
/// `steps` steps with `seed`; returns the peer's saved adapters.
async fn train_on_peer(
    engine: &Arc<NexusEngine>,
    me: &Arc<SwarmEndpoint>,
    trusted: &HashSet<[u8; 32]>,
    seed: u64,
    steps: usize,
) -> Vec<nexus_runtime::nxu::AdapterTensor> {
    use nexus_runtime::lora_train::{LoraConfig, LoraTrainer, TrainExample, LORA_ROLES};
    use nexus_swarm::stage::{TrainConfig, TrainOp};
    let total = engine.manifest().layers.len();
    let dim = engine.embedding_dim() as u32;
    let tok = engine.tokenizer();
    let batch: Vec<TrainExample> = [
        ("The capital of France is", " Paris."),
        ("Two plus two is", " four."),
    ]
    .iter()
    .map(|(p, a)| TrainExample::prompt_answer(&tok.encode(p, true), &tok.encode(a, false)))
    .collect();
    let backend = Arc::new(EngineStageBackend::new());
    backend.insert(SWARM, Arc::clone(engine));
    let p = serve(backend.clone(), trusted.clone(), true);
    let s = me.connect(p.local_addr().unwrap(), key(&p)).await.unwrap();
    let remote = RemoteStage::open_train(s, &SWARM, 0..total as u32, dim)
        .await
        .unwrap();
    remote
        .train(&TrainOp::Config(TrainConfig {
            rank: 4,
            alpha: 8.0,
            lr: 1e-2,
            weight_decay: 0.0,
            seed,
            roles: 0b101,
        }))
        .await
        .unwrap();
    let cfg = LoraConfig {
        rank: 4,
        alpha: 8.0,
        roles: vec![LORA_ROLES[0].to_string(), LORA_ROLES[2].to_string()],
        lr: 1e-2,
        weight_decay: 0.0,
        seed,
        ..LoraConfig::default()
    };
    let local = LoraTrainer::new(engine, cfg).unwrap();
    let w = 1.0 / batch.len() as f64;
    for _ in 0..steps {
        for (i, ex) in batch.iter().enumerate() {
            let t = ex.ids.len();
            let x0 = local.split_embed(&ex.ids).unwrap();
            let top = remote
                .train(&TrainOp::Forward {
                    example: i as u16,
                    t,
                    rows: x0,
                })
                .await
                .unwrap();
            let (_, g) = local.split_head(ex, &top, w).unwrap();
            remote
                .train(&TrainOp::Backward {
                    example: i as u16,
                    t,
                    grad: g,
                })
                .await
                .unwrap();
        }
        remote.train(&TrainOp::Apply).await.unwrap();
    }
    remote.train(&TrainOp::Save).await.unwrap();
    remote.close().await;
    let (range, tensors) = backend
        .trained_adapters(&SWARM)
        .expect("peer saved its adapters");
    assert_eq!(range, 0..total);
    tensors
}

fn mean_loss(engine: &NexusEngine, tensors: Option<&[nexus_runtime::nxu::AdapterTensor]>) -> f64 {
    use nexus_runtime::lora_train::{LoraConfig, LoraTrainer, TrainExample, LORA_ROLES};
    let tok = engine.tokenizer();
    let batch: Vec<TrainExample> = [
        ("The capital of France is", " Paris."),
        ("Two plus two is", " four."),
    ]
    .iter()
    .map(|(p, a)| TrainExample::prompt_answer(&tok.encode(p, true), &tok.encode(a, false)))
    .collect();
    let cfg = LoraConfig {
        rank: 4,
        alpha: 8.0,
        roles: vec![LORA_ROLES[0].to_string(), LORA_ROLES[2].to_string()],
        lr: 1e-2,
        weight_decay: 0.0,
        seed: 1,
        ..LoraConfig::default()
    };
    let mut tr = LoraTrainer::new(engine, cfg).unwrap();
    if let Some(t) = tensors {
        tr.set_adapter_tensors(t).unwrap();
    }
    tr.eval_losses(&batch).unwrap().iter().sum::<f64>() / batch.len() as f64
}

/// Scale every lora_B by `k` (a poisoned trainer pushing hard in the opposite direction).
fn poison(
    t: &[nexus_runtime::nxu::AdapterTensor],
    k: f32,
) -> Vec<nexus_runtime::nxu::AdapterTensor> {
    t.iter()
        .map(|x| {
            let mut y = x.clone();
            if x.name.ends_with("lora_B.weight") {
                let v: Vec<u8> = x
                    .data
                    .as_chunks::<4>()
                    .0
                    .iter()
                    .flat_map(|c| (f32::from_le_bytes(*c) * k).to_le_bytes())
                    .collect();
                y.data = v;
            }
            y
        })
        .collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn several_trainers_of_one_slice_combine_robustly_per_target() {
    use nexus_runtime::aggregate::Method;
    let dir = tmp("agg");
    let src = dir.join("dense.gguf");
    build_synthetic_transformer_gguf(&src).unwrap();
    let path = compile(&src, &dir.join("dense.nexus"), QuantPolicy::Q8_0);
    let engine = Arc::new(NexusEngine::load(&path, None).unwrap());
    let total = engine.manifest().layers.len();
    let me_id = Arc::new(NodeIdentity::ephemeral().unwrap());
    let me = endpoint(Arc::clone(&me_id));
    let trusted: HashSet<[u8; 32]> = [me_id.public_key()].into_iter().collect();
    // Four honest trainers (different seeds) on four peers (Multi-Krum with f = 1 needs at least five inputs).
    let mut honest = Vec::new();
    for seed in [7u64, 11, 13, 17] {
        honest.push(train_on_peer(&engine, &me, &trusted, seed, 4).await);
    }
    let base = mean_loss(&engine, None);
    let honest_losses: Vec<f64> = honest.iter().map(|t| mean_loss(&engine, Some(t))).collect();
    let bad = poison(&honest[0], -60.0);
    let bad_loss = mean_loss(&engine, Some(&bad));
    let mut trainers: Vec<TrainerAdapters> = honest
        .iter()
        .enumerate()
        .map(|(i, t)| TrainerAdapters {
            peer: [i as u8 + 1; 32],
            layers: 0..total,
            tensors: t.clone(),
        })
        .collect();
    trainers.push(TrainerAdapters {
        peer: [0xee; 32],
        layers: 0..total,
        tensors: bad,
    });
    for m in [
        Method::TrimmedMean { trim_milli: 250 },
        Method::Median,
        Method::MultiKrum { f: 1 },
    ] {
        let agg = aggregate_slice(&trainers, 8.0, m).unwrap();
        let loss = mean_loss(&engine, Some(&agg.tensors));
        let poisoned = agg
            .contributions
            .iter()
            .find(|c| c.peer == hex::encode([0xee; 32]))
            .unwrap();
        eprintln!(
            "RESULT robust-agg {}: base_loss={base:.4} honest_losses={honest_losses:?} poisoned_alone={bad_loss:.4} combined={loss:.4} poisoned_clipped={} poisoned_counted={} refactor_err={:.2e}",
            agg.method, poisoned.clipped, poisoned.counted, agg.max_refactor_error
        );
        assert!(
            poisoned.clipped || !poisoned.counted,
            "{}: the poisoned trainer is clipped or dropped",
            agg.method
        );
        assert!(
            loss < base,
            "{}: the combined adapter lowers the loss ({loss} vs base {base})",
            agg.method
        );
        assert!(
            loss < bad_loss,
            "{}: far from the poisoned trainer",
            agg.method
        );
        let worst = honest_losses.iter().copied().fold(f64::MIN, f64::max);
        assert!(
            loss <= worst + 0.25 * (base - worst).abs().max(1e-3),
            "{}: close to the honest trainers ({loss} vs worst honest {worst})",
            agg.method
        );
    }
    // Fewer than three trainers is refused (the aggregator's poisoning bound needs a majority).
    assert!(aggregate_slice(&trainers[..2], 8.0, Method::Median).is_err());
    let _ = std::fs::remove_dir_all(dir);
}
