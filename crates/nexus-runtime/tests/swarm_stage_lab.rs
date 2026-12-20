// =============================================================================
// File: crates/nexus-runtime/tests/swarm_stage_lab.rs
// Purpose: SWM-11 acceptance in the lab: a model's layers split between a requesting node and a peer stage over a
//          real swarm session (QUIC + TLS 1.3, pinned keys, compressed frames) give exactly the tokens of a local
//          greedy run, also with a mid-answer injection (MPI) prefilled through the peer stage; both peer scopes
//          (trusted, all) behave as the owner decided (SWM-D7): trusted refuses an unknown peer, all serves it and
//          writes one audit entry. Synthetic models always; a real GGUF when NEXUS_SWARM_REAL_GGUF names one
//          (timings printed honestly).
// Inputs:  synthetic dense model compiled into CARGO_TARGET_TMPDIR; optional NEXUS_SWARM_REAL_GGUF (read only).
//          Loopback UDP in lab mode only.
// Security controls exercised: NIST AC-3 / SWM-SR-7 (scope per request), CWE-639 (stage bound to its opener),
//          CWE-664 (each layer once, in order), AU-2 (audit under scope all).
// Dependencies: nexus-swarm, nexus-ollama (synthetic models), tokio (workspace).
// =============================================================================

use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Instant;

use sha2::Digest;

use nexus_ollama::{build_synthetic_transformer_gguf, compile_gguf, CompileOptions, QuantPolicy};
use nexus_runtime::swarm_stage::{run_rows, EngineStageBackend, Segment, StagedGeneration};
use nexus_runtime::{GenParams, NexusEngine, SpecOptions};
use nexus_swarm::capability::{CapabilitySwitches, PeerScope};
use nexus_swarm::discovery;
use nexus_swarm::exchange::Status;
use nexus_swarm::identity::NodeIdentity;
use nexus_swarm::stage::{RemoteStage, StageServer};
use nexus_swarm::transport::{EndpointOptions, SwarmEndpoint};

const SWARM: [u8; 32] = [0x5a; 32];

fn tmp(tag: &str) -> PathBuf {
    let d = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("swarm_stage_{tag}_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn synthetic(dir: &Path) -> PathBuf {
    let src = dir.join("dense.gguf");
    build_synthetic_transformer_gguf(&src).unwrap();
    let out = dir.join("dense.nexus");
    compile_gguf(
        &src,
        &out,
        &CompileOptions {
            policy: QuantPolicy::Q8_0,
            group_size: 32,
            verify_digest: false,
        },
    )
    .unwrap();
    out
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

/// A peer node serving stages of `engine` with the given scope; returns its endpoint and the audit log.
fn peer(
    engine: Arc<NexusEngine>,
    scope: PeerScope,
    trusted: HashSet<[u8; 32]>,
) -> (Arc<SwarmEndpoint>, Arc<Mutex<Vec<[u8; 32]>>>) {
    let ep = endpoint(Arc::new(NodeIdentity::ephemeral().unwrap()));
    let backend = Arc::new(EngineStageBackend::new());
    backend.insert(SWARM, engine);
    let mut sw = CapabilitySwitches {
        enabled: true,
        ..Default::default()
    };
    sw.inference = Some(scope);
    let log = Arc::new(Mutex::new(Vec::new()));
    let log2 = Arc::clone(&log);
    let server = Arc::new(StageServer::new(
        backend,
        sw,
        trusted,
        Some(Arc::new(move |p: &[u8; 32]| log2.lock().unwrap().push(*p))),
    ));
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
    (ep, log)
}

/// Local reference: GenSession greedy, optionally injecting `delta` after `k` tokens.
fn reference(
    engine: &NexusEngine,
    prompt: &[u32],
    max: usize,
    inject: Option<(usize, Vec<u32>)>,
) -> Vec<u32> {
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
        if let Some((k, d)) = &inject {
            if got.len() == *k && s.injected_tokens() == 0 {
                s.inject_tokens(d).unwrap();
            }
        }
        let mut cb = |t: u32, _: &str| {
            got.push(t);
            true
        };
        s.step(&mut cb).unwrap();
    }
    got
}

/// Split at `cut`: layers 0..cut here, cut..L on the peer.
async fn staged(
    engine: &NexusEngine,
    me: &Arc<SwarmEndpoint>,
    peer: &SwarmEndpoint,
    cut: usize,
    prompt: &[u32],
    max: usize,
    inject: Option<(usize, Vec<u32>)>,
) -> Result<Vec<u32>, Status> {
    let total = engine.manifest().layers.len();
    let key: [u8; 32] = hex::decode(peer.node_id()).unwrap().try_into().unwrap();
    let s = me.connect(peer.local_addr().unwrap(), key).await.unwrap();
    let remote = RemoteStage::open(
        s,
        &SWARM,
        cut as u32..total as u32,
        engine.embedding_dim() as u32,
    )
    .await?;
    let plan = if cut == 0 {
        vec![Segment::Remote(remote)]
    } else {
        vec![Segment::Local(0..cut), Segment::Remote(remote)]
    };
    let mut g = StagedGeneration::new(engine, plan).unwrap();
    let out = g.generate_greedy(prompt, max, inject).await.unwrap();
    g.close().await;
    Ok(out)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn split_layers_across_two_nodes_give_the_local_tokens_in_both_scopes() {
    let dir = tmp("synthetic");
    let path = synthetic(&dir);
    let engine = Arc::new(NexusEngine::load(&path, Some(512)).unwrap());
    let total = engine.manifest().layers.len();
    assert!(total >= 2, "the synthetic model needs two layers to split");
    let cut = total / 2;
    let prompt: Vec<u32> = vec![4, 9, 3, 7, 5];
    let delta: Vec<u32> = vec![6, 2, 8];

    let me_id = Arc::new(NodeIdentity::ephemeral().unwrap());
    let me_key = me_id.public_key();
    let me = endpoint(Arc::clone(&me_id));

    // Scope trusted, requester trusted: same tokens as the local run, with and without an injection.
    let (p_trusted, log_trusted) = peer(
        Arc::clone(&engine),
        PeerScope::Trusted,
        [me_key].into_iter().collect(),
    );
    let want = reference(&engine, &prompt, 10, None);
    assert!(
        want.len() > 3,
        "the synthetic model must emit more than the injection point: {want:?}"
    );
    assert_eq!(
        staged(&engine, &me, &p_trusted, cut, &prompt, 10, None)
            .await
            .unwrap(),
        want,
        "split run differs from the local run"
    );
    let want_inj = reference(&engine, &prompt, 10, Some((3, delta.clone())));
    let got_inj = staged(
        &engine,
        &me,
        &p_trusted,
        cut,
        &prompt,
        10,
        Some((3, delta.clone())),
    )
    .await
    .unwrap();
    assert_eq!(
        got_inj, want_inj,
        "mid-answer injection through the peer stage differs from the local injection"
    );
    // Every layer on the peer (this node keeps only the embedding, head and sampler).
    assert_eq!(
        staged(&engine, &me, &p_trusted, 0, &prompt, 10, None)
            .await
            .unwrap(),
        want
    );
    assert!(
        log_trusted.lock().unwrap().is_empty(),
        "no audit entry for a trusted peer"
    );

    // Scope trusted, requester unknown: refused at open.
    let (p_closed, _) = peer(Arc::clone(&engine), PeerScope::Trusted, HashSet::new());
    assert_eq!(
        staged(&engine, &me, &p_closed, cut, &prompt, 4, None)
            .await
            .unwrap_err(),
        Status::Denied
    );

    // Scope all, requester unknown: served, same tokens, one audit entry naming the requester.
    let (p_all, log_all) = peer(Arc::clone(&engine), PeerScope::All, HashSet::new());
    assert_eq!(
        staged(
            &engine,
            &me,
            &p_all,
            cut,
            &prompt,
            10,
            Some((3, delta.clone()))
        )
        .await
        .unwrap(),
        want_inj
    );
    assert_eq!(
        staged(&engine, &me, &p_all, cut, &prompt, 10, None)
            .await
            .unwrap(),
        want
    );
    assert_eq!(
        *log_all.lock().unwrap(),
        vec![me_key],
        "exactly one audit entry for the untrusted requester"
    );

    // Unknown model on the peer.
    let total_u = total as u32;
    let key: [u8; 32] = hex::decode(p_trusted.node_id())
        .unwrap()
        .try_into()
        .unwrap();
    let s = me
        .connect(p_trusted.local_addr().unwrap(), key)
        .await
        .unwrap();
    assert_eq!(
        RemoteStage::open(s, &[1; 32], 0..total_u, engine.embedding_dim() as u32)
            .await
            .err(),
        Some(Status::UnknownSwarm)
    );
    let _ = std::fs::remove_dir_all(dir);
}

/// Real model (opt-in): same tokens split in half, with an injection; prints the time of both runs.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn real_gguf_split_across_two_nodes_matches_local() {
    let Some(src) = std::env::var_os("NEXUS_SWARM_REAL_GGUF")
        .map(PathBuf::from)
        .filter(|p| p.is_file() && p.extension().is_some_and(|e| e == "gguf"))
    else {
        eprintln!("skipped: set NEXUS_SWARM_REAL_GGUF to a .gguf file");
        return;
    };
    let engine = Arc::new(NexusEngine::load(&src, None).unwrap());
    let total = engine.manifest().layers.len();
    let ids = engine.tokenizer().encode("The capital of France is", true);
    let delta = engine.tokenizer().encode(" Answer in one word.", false);
    let me_id = Arc::new(NodeIdentity::ephemeral().unwrap());
    let me = endpoint(Arc::clone(&me_id));
    let (p, _) = peer(
        Arc::clone(&engine),
        PeerScope::Trusted,
        [me_id.public_key()].into_iter().collect(),
    );
    // Warm-up run first, so the timed runs both find the weights in the page cache.
    let _ = reference(&engine, &ids, 2, None);
    let t = Instant::now();
    let want = reference(&engine, &ids, 12, Some((4, delta.clone())));
    let local_s = t.elapsed().as_secs_f64();
    let t = Instant::now();
    let got = staged(&engine, &me, &p, total / 2, &ids, 12, Some((4, delta)))
        .await
        .unwrap();
    let split_s = t.elapsed().as_secs_f64();
    assert_eq!(
        got, want,
        "the real model gives different tokens when split across two nodes"
    );
    eprintln!(
        "RESULT layers={total} cut={} tokens={} local_s={local_s:.2} split_s={split_s:.2}",
        total / 2,
        got.len()
    );
    // Three-way: a third here, a third on each of two peers.
    let (p2, _) = peer(
        Arc::clone(&engine),
        PeerScope::Trusted,
        [me_id.public_key()].into_iter().collect(),
    );
    let (a, b) = (total / 3, 2 * total / 3);
    let dim = engine.embedding_dim() as u32;
    let mut segs = vec![Segment::Local(0..a)];
    for (pp, r) in [(&p, a..b), (&p2, b..total)] {
        let key: [u8; 32] = hex::decode(pp.node_id()).unwrap().try_into().unwrap();
        let s = me.connect(pp.local_addr().unwrap(), key).await.unwrap();
        segs.push(Segment::Remote(
            RemoteStage::open(s, &SWARM, r.start as u32..r.end as u32, dim)
                .await
                .unwrap(),
        ));
    }
    let t = Instant::now();
    let mut g = StagedGeneration::new(&engine, segs).unwrap();
    let three = g
        .generate_greedy(
            &ids,
            12,
            Some((4, engine.tokenizer().encode(" Answer in one word.", false))),
        )
        .await
        .unwrap();
    g.close().await;
    assert_eq!(
        three, want,
        "the real model gives different tokens split three ways"
    );
    eprintln!(
        "RESULT three_way={a}/{}/{} split3_s={:.2}",
        b - a,
        total - b,
        t.elapsed().as_secs_f64()
    );
    // Prefill of a long prompt split across two nodes: rows of one call run batched inside each stage (compare a
    // run with NEXUS_BATCHED_FORWARD=0, which forces one row at a time on both sides).
    let long = engine.tokenizer().encode(
        &"The quick brown fox jumps over the lazy dog near the river bank. ".repeat(16),
        true,
    );
    let key: [u8; 32] = hex::decode(p.node_id()).unwrap().try_into().unwrap();
    let s = me.connect(p.local_addr().unwrap(), key).await.unwrap();
    let remote = RemoteStage::open(s, &SWARM, (total / 2) as u32..total as u32, dim)
        .await
        .unwrap();
    let mut g = StagedGeneration::new(
        &engine,
        vec![Segment::Local(0..total / 2), Segment::Remote(remote)],
    )
    .unwrap();
    let t = Instant::now();
    let got = g.generate_greedy(&long, 4, None).await.unwrap();
    eprintln!(
        "RESULT prefill_tokens={} split_prefill_plus_4_s={:.2}",
        long.len(),
        t.elapsed().as_secs_f64()
    );
    g.close().await;
    assert_eq!(
        got,
        reference(&engine, &long, 4, None),
        "long prompt split across two nodes gives different tokens"
    );
    // Chat messages through the model's own template, sampled with a seed: same tokens as a local session.
    let msgs = vec![
        nexus_runtime::tokenizer::ChatMessageInput {
            role: "system".into(),
            content: "Answer briefly.".into(),
        },
        nexus_runtime::tokenizer::ChatMessageInput {
            role: "user".into(),
            content: "Name a planet.".into(),
        },
    ];
    let chat_ids = engine.chat_prompt_token_ids(&msgs).unwrap();
    let params = GenParams {
        max_tokens: 12,
        temperature: 0.8,
        top_k: 40,
        top_p: 0.9,
        repetition_penalty: 1.0,
        seed: 1234,
        ..GenParams::default()
    };
    let mut s = engine
        .begin_session(chat_ids.clone(), &params, SpecOptions::off())
        .unwrap();
    while s.needs_prefill() {
        s.prefill(64).unwrap();
    }
    let mut want_chat = Vec::new();
    while !s.is_done() && want_chat.len() < params.max_tokens {
        let mut cb = |t: u32, _: &str| {
            want_chat.push(t);
            true
        };
        s.step(&mut cb).unwrap();
    }
    let sess = me.connect(p.local_addr().unwrap(), key).await.unwrap();
    let remote = RemoteStage::open(sess, &SWARM, (total / 2) as u32..total as u32, dim)
        .await
        .unwrap();
    let mut g = StagedGeneration::new(
        &engine,
        vec![Segment::Local(0..total / 2), Segment::Remote(remote)],
    )
    .unwrap();
    let got_chat = g.generate(&chat_ids, &params, None).await.unwrap();
    g.close().await;
    assert_eq!(
        got_chat, want_chat,
        "sampled chat split across two nodes differs from local"
    );
    eprintln!(
        "RESULT chat_sampled_tokens={} text={:?}",
        got_chat.len(),
        engine.tokenizer().decode(&got_chat, true)
    );
}

/// Through the swarm managers: B shares the model with inference on (scope all) and advertises `run.cube.stage`;
/// A finds B at a lab rendezvous by swarm id and opens the stage with `SwarmManager::open_stage`; the split run gives
/// the local tokens. With inference off on B, A finds no stage peer.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn manager_finds_a_stage_peer_by_swarm_id() {
    use nexus_runtime::swarm_manifest::{gguf_manifest, SWARM_SLICE_BYTES};
    use nexus_swarm::discovery::{Directory, PeerTable};
    use nexus_swarm::manager::{ManagerConfig, ManagerError, SwarmManager};
    use nexus_swarm::settings::{ComputeSharing, Scope, SwarmSettings, CONSENT_VERSION};
    use std::time::Duration;

    let dir = tmp("mgr");
    let src = dir.join("dense.gguf");
    build_synthetic_transformer_gguf(&src).unwrap();
    let engine = Arc::new(NexusEngine::load(&src, Some(512)).unwrap());
    let m = gguf_manifest(&src, SWARM_SLICE_BYTES, None).unwrap();
    let swarm = m.swarm_id();
    let total = engine.manifest().layers.len();

    let rv = endpoint(Arc::new(NodeIdentity::ephemeral().unwrap()));
    let table = Arc::new(PeerTable::new(
        hex::decode(rv.node_id()).unwrap().try_into().unwrap(),
        1000,
    ));
    let directory = Arc::new(Directory::new(table, true, || true));
    let rv2 = Arc::clone(&rv);
    tokio::spawn(async move {
        while let Some(s) = rv2.accept().await {
            tokio::spawn(discovery::serve_node_session(
                s,
                None,
                Some(Arc::clone(&directory)),
            ));
        }
    });
    let rv_pin = format!("{}@{}", rv.node_id(), rv.local_addr().unwrap());

    async fn start(
        tag: &str,
        rv_pin: &str,
        inference: bool,
        stages: Option<nexus_swarm::stage::StageHooks>,
    ) -> SwarmManager {
        let s = SwarmSettings {
            enabled: true,
            consent_version: CONSENT_VERSION,
            lan_listen: false,
            rendezvous: vec![rv_pin.to_string()],
            inference: ComputeSharing {
                enabled: inference,
                peers: Scope::All,
            },
            ..Default::default()
        };
        s.validate().unwrap();
        let mut cfg = ManagerConfig::new(
            s,
            Arc::new(NodeIdentity::ephemeral().unwrap()),
            tmp(&format!("{tag}_state")),
        );
        cfg.bind = "127.0.0.1:0".parse().unwrap();
        cfg.lan = None;
        cfg.announce_every = Duration::from_millis(300);
        cfg.lab = true;
        cfg.stages = stages;
        SwarmManager::start(cfg).await.unwrap()
    }

    let backend = Arc::new(EngineStageBackend::new());
    backend.insert(swarm, Arc::clone(&engine));
    let hooks = nexus_swarm::stage::StageHooks {
        backend,
        audit: None,
    };
    let b = start("b", &rv_pin, true, Some(hooks.clone())).await;
    assert_eq!(b.share(m.clone(), vec![src.clone()]).unwrap(), swarm);
    b.refresh().await;
    let a = start("a", &rv_pin, false, None).await;
    let stage = a
        .open_stage(
            swarm,
            (total / 2) as u32..total as u32,
            engine.embedding_dim() as u32,
            Duration::from_secs(10),
        )
        .await
        .unwrap();
    let mut g = StagedGeneration::new(
        &engine,
        vec![Segment::Local(0..total / 2), Segment::Remote(stage)],
    )
    .unwrap();
    let prompt = vec![4, 9, 3, 7, 5];
    let got = g.generate_greedy(&prompt, 8, None).await.unwrap();
    g.close().await;
    assert_eq!(got, reference(&engine, &prompt, 8, None));
    b.stop();

    // Inference off on the sharing node: nothing advertises a stage, so no peer is found.
    let c = start("c", &rv_pin, false, Some(hooks)).await;
    c.share(m, vec![src]).unwrap();
    c.refresh().await;
    let a2 = start("a2", &rv_pin, false, None).await;
    let r = a2
        .open_stage(
            swarm,
            0..total as u32,
            engine.embedding_dim() as u32,
            Duration::from_secs(3),
        )
        .await;
    assert!(
        matches!(r, Err(ManagerError::NoPeers)),
        "a node with inference off must not serve stages"
    );
    let _ = std::fs::remove_dir_all(dir);
}

/// Split across two peers (each its own node): every layer runs remotely, this node keeps only the embedding, head
/// and sampler; same tokens with an injection. (The synthetic model has two layers.)
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn split_across_two_peers_gives_the_local_tokens() {
    let dir = tmp("three");
    let path = synthetic(&dir);
    let engine = Arc::new(NexusEngine::load(&path, Some(512)).unwrap());
    let total = engine.manifest().layers.len();
    assert!(total >= 2, "the synthetic model needs two layers");
    let b = total / 2;
    let me_id = Arc::new(NodeIdentity::ephemeral().unwrap());
    let me = endpoint(Arc::clone(&me_id));
    let trusted: HashSet<[u8; 32]> = [me_id.public_key()].into_iter().collect();
    let (p1, _) = peer(Arc::clone(&engine), PeerScope::Trusted, trusted.clone());
    let (p2, _) = peer(Arc::clone(&engine), PeerScope::Trusted, trusted);
    let dim = engine.embedding_dim() as u32;
    let open = |p: Arc<SwarmEndpoint>, r: std::ops::Range<u32>| {
        let me = Arc::clone(&me);
        async move {
            let key: [u8; 32] = hex::decode(p.node_id()).unwrap().try_into().unwrap();
            let s = me.connect(p.local_addr().unwrap(), key).await.unwrap();
            RemoteStage::open(s, &SWARM, r, dim).await.unwrap()
        }
    };
    let prompt = vec![4, 9, 3, 7, 5];
    let delta = vec![6, 2, 8];
    let s1 = open(Arc::clone(&p1), 0..b as u32).await;
    let s2 = open(Arc::clone(&p2), b as u32..total as u32).await;
    let mut g =
        StagedGeneration::new(&engine, vec![Segment::Remote(s1), Segment::Remote(s2)]).unwrap();
    let got = g
        .generate_greedy(&prompt, 10, Some((3, delta.clone())))
        .await
        .unwrap();
    g.close().await;
    assert_eq!(got, reference(&engine, &prompt, 10, Some((3, delta))));
    // A plan with a gap is refused before any peer is used.
    let s3 = open(p1, b as u32..total as u32).await;
    assert!(StagedGeneration::new(&engine, vec![Segment::Remote(s3)]).is_err());
    let _ = std::fs::remove_dir_all(dir);
}

/// Batched stage rows (one call, `forward_batch_layers`) equal the same rows run one at a time, bit for bit, over a
/// layer slice; positions past the context length are refused before any compute (CWE-400).
#[test]
fn batched_stage_rows_equal_rows_one_at_a_time() {
    let dir = tmp("rows");
    let engine = NexusEngine::load(synthetic(&dir), None).unwrap();
    assert!(
        engine.batched_forward_supported(),
        "synthetic dense model takes the batched path"
    );
    let layers = 1..engine.manifest().layers.len();
    let tokens = [3u32, 17, 42, 5, 99, 64, 8];
    let positions: Vec<usize> = (0..tokens.len()).collect();
    let mut rows: Vec<f32> = tokens
        .iter()
        .flat_map(|&t| engine.token_embedding(t).unwrap())
        .collect();
    let mut one_by_one = rows.clone();
    let mut st = engine.new_state().unwrap();
    run_rows(&engine, &mut st, &positions, &mut rows, layers.clone()).unwrap();
    let dim = engine.embedding_dim();
    let mut st2 = engine.new_state().unwrap();
    for (i, row) in one_by_one.chunks_exact_mut(dim).enumerate() {
        run_rows(&engine, &mut st2, &[i], row, layers.clone()).unwrap();
    }
    assert!(
        rows.iter()
            .zip(&one_by_one)
            .all(|(a, b)| a.to_bits() == b.to_bits()),
        "batched rows differ from single rows"
    );
    let max = engine.manifest().architecture.max_seq_len;
    let mut row = engine.token_embedding(1).unwrap();
    assert!(run_rows(&engine, &mut st2, &[max], &mut row, layers.clone()).is_err());
    assert!(
        run_rows(&engine, &mut st2, &[7, 8], &mut row, layers).is_err(),
        "row count must match positions"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// Sampled generation split across two nodes gives the tokens of a local session with the same parameters and seed
/// (temperature, top-k, top-p, repetition penalty), and a different seed gives a different run.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sampled_generation_split_across_two_nodes_matches_local() {
    let dir = tmp("sampled");
    let engine = Arc::new(NexusEngine::load(synthetic(&dir), None).unwrap());
    let me_id = Arc::new(NodeIdentity::ephemeral().unwrap());
    let me = endpoint(Arc::clone(&me_id));
    let (p, _) = peer(
        Arc::clone(&engine),
        PeerScope::Trusted,
        [me_id.public_key()].into_iter().collect(),
    );
    let prompt = [1u32, 17, 42, 5, 99];
    let total = engine.manifest().layers.len();
    let mut runs = Vec::new();
    for seed in [7u64, 8] {
        let params = GenParams {
            max_tokens: 24,
            temperature: 1.3,
            top_k: 50,
            top_p: 0.95,
            repetition_penalty: 1.1,
            seed,
            ..GenParams::default()
        };
        let mut s = engine
            .begin_session(prompt.to_vec(), &params, SpecOptions::off())
            .unwrap();
        while s.needs_prefill() {
            s.prefill(64).unwrap();
        }
        let mut want = Vec::new();
        while !s.is_done() && want.len() < params.max_tokens {
            let mut cb = |t: u32, _: &str| {
                want.push(t);
                true
            };
            s.step(&mut cb).unwrap();
        }
        let key: [u8; 32] = hex::decode(p.node_id()).unwrap().try_into().unwrap();
        let sess = me.connect(p.local_addr().unwrap(), key).await.unwrap();
        let remote =
            RemoteStage::open(sess, &SWARM, 1..total as u32, engine.embedding_dim() as u32)
                .await
                .unwrap();
        let mut g =
            StagedGeneration::new(&engine, vec![Segment::Local(0..1), Segment::Remote(remote)])
                .unwrap();
        let got = g.generate(&prompt, &params, None).await.unwrap();
        g.close().await;
        assert_eq!(
            got, want,
            "sampled split differs from the local session (seed {seed})"
        );
        runs.push(got);
    }
    assert_ne!(
        runs[0], runs[1],
        "different seeds should sample different tokens"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// SWM-17: a split run with an activation gate (local layers through `StagedGeneration::set_gate`, peer layers
/// through `RemoteStage::open_gated`) gives the tokens of one node running that gate engine-wide, while the shared
/// engine's own gate stays off; gates a stage must not run are refused before any model is touched.
async fn gated_split_matches_one_gated_node(
    path: &Path,
    cut: usize,
    gate: &str,
    max: usize,
) -> Vec<u32> {
    let engine = Arc::new(NexusEngine::load(path, None).unwrap());
    // One node with the gate on for the whole engine (the NNSR reference).
    let one = NexusEngine::load(path, None).unwrap();
    let g = nexus_runtime::swarm_stage::stage_gate(gate).unwrap();
    one.set_activation_gate(g);
    let ids = engine.tokenizer().encode("The capital of France is", true);
    let want = reference(&one, &ids, max, None);
    let dense = reference(&engine, &ids, max, None);
    let me_id = Arc::new(NodeIdentity::ephemeral().unwrap());
    let me = endpoint(Arc::clone(&me_id));
    let (p, _) = peer(
        Arc::clone(&engine),
        PeerScope::Trusted,
        [me_id.public_key()].into_iter().collect(),
    );
    let total = engine.manifest().layers.len();
    let key: [u8; 32] = hex::decode(p.node_id()).unwrap().try_into().unwrap();
    let dim = engine.embedding_dim() as u32;
    let s = me.connect(p.local_addr().unwrap(), key).await.unwrap();
    let remote = RemoteStage::open_gated(s, &SWARM, cut as u32..total as u32, dim, Some(gate))
        .await
        .unwrap();
    let mut g2 = StagedGeneration::new(
        &engine,
        vec![Segment::Local(0..cut), Segment::Remote(remote)],
    )
    .unwrap();
    g2.set_gate(Some(g));
    let got = g2.generate_greedy(&ids, max, None).await.unwrap();
    g2.close().await;
    assert_eq!(
        got, want,
        "gated split differs from one node with the gate on"
    );
    assert_eq!(
        engine.activation_gate(),
        nexus_runtime::neuro_gate::ActivationGate::default(),
        "the shared engine's gate changed"
    );
    // Refused gates: profile (needs the requester's .nxn), research and measurement modes, out of range.
    for bad in ["profile", "profile=XYZ", "lpred=0.5", "ekeep=0.5", "sffn=2"] {
        let s = me.connect(p.local_addr().unwrap(), key).await.unwrap();
        assert_eq!(
            RemoteStage::open_gated(s, &SWARM, cut as u32..total as u32, dim, Some(bad))
                .await
                .err(),
            Some(Status::BadRequest),
            "{bad}"
        );
    }
    eprintln!("RESULT gate={gate} cut={cut}/{total} tokens={} same_as_one_gated_node=true differs_from_dense={}", got.len(), got != dense);
    got
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn gated_split_across_two_nodes_matches_one_gated_node() {
    let dir = tmp("gated");
    let path = synthetic(&dir);
    for gate in ["sffn=0.6", "sdown=0.5", "keep=0.5"] {
        gated_split_matches_one_gated_node(&path, 1, gate, 12).await;
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn real_gguf_gated_split_matches_one_gated_node() {
    let Some(src) = std::env::var_os("NEXUS_SWARM_REAL_GGUF")
        .map(PathBuf::from)
        .filter(|p| p.is_file() && p.extension().is_some_and(|e| e == "gguf"))
    else {
        eprintln!("skipped: set NEXUS_SWARM_REAL_GGUF to a .gguf file");
        return;
    };
    for gate in ["sffn=0.75", "pred=0.5"] {
        gated_split_matches_one_gated_node(&src, 14, gate, 12).await;
    }
}

/// SWM-16: a stage backend whose stages stop answering after `ok_runs` calls (a peer leaving mid-answer).
struct Flaky {
    inner: Arc<EngineStageBackend>,
    ok_runs: usize,
}
struct FlakyRun {
    inner: Box<dyn nexus_swarm::stage::StageRun>,
    left: usize,
}
impl nexus_swarm::stage::StageRun for FlakyRun {
    fn run(&mut self, p: &[u32], h: &mut [f32]) -> Result<(), Status> {
        if self.left == 0 {
            return Err(Status::Busy);
        }
        self.left -= 1;
        self.inner.run(p, h)
    }
}
impl nexus_swarm::stage::StageBackend for Flaky {
    fn open(
        &self,
        swarm: &[u8; 32],
        layers: std::ops::Range<u32>,
        dim: u32,
    ) -> Result<Box<dyn nexus_swarm::stage::StageRun>, Status> {
        let inner = nexus_swarm::stage::StageBackend::open(&*self.inner, swarm, layers, dim)?;
        Ok(Box::new(FlakyRun {
            inner,
            left: self.ok_runs,
        }))
    }
}

/// A peer serving stages through `backend` (trusted scope).
fn peer_with(
    backend: Arc<dyn nexus_swarm::stage::StageBackend>,
    trusted: HashSet<[u8; 32]>,
) -> Arc<SwarmEndpoint> {
    let ep = endpoint(Arc::new(NodeIdentity::ephemeral().unwrap()));
    let mut sw = CapabilitySwitches {
        enabled: true,
        ..Default::default()
    };
    sw.inference = Some(PeerScope::Trusted);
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

/// SWM-16 failover: the peer running the upper layers fails after a few calls (mid-prompt and mid-answer cases);
/// the stage moves to a second peer, which replays the inputs and rebuilds its KV cache, and the tokens equal an
/// uninterrupted local run (greedy with an injection, and sampled). The failed peer is never asked again; without
/// any other peer the run fails cleanly; without `set_reopen` the old fail-fast behaviour stays.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_failed_stage_peer_is_replaced_and_the_tokens_do_not_change() {
    let dir = tmp("failover");
    let path = synthetic(&dir);
    let engine = Arc::new(NexusEngine::load(&path, Some(512)).unwrap());
    let total = engine.manifest().layers.len();
    let cut = total / 2;
    let dim = engine.embedding_dim() as u32;
    let me_id = Arc::new(NodeIdentity::ephemeral().unwrap());
    let me = endpoint(Arc::clone(&me_id));
    let trusted: HashSet<[u8; 32]> = [me_id.public_key()].into_iter().collect();
    let good_backend = Arc::new(EngineStageBackend::new());
    good_backend.insert(SWARM, Arc::clone(&engine));
    let good = peer_with(good_backend.clone(), trusted.clone());
    let key =
        |p: &SwarmEndpoint| -> [u8; 32] { hex::decode(p.node_id()).unwrap().try_into().unwrap() };
    let prompt = vec![4, 9, 3, 7, 5, 2, 6];
    let delta = vec![6, 2, 8];
    let want = reference(&engine, &prompt, 12, Some((4, delta.clone())));
    let sampled = GenParams {
        max_tokens: 12,
        temperature: 0.9,
        top_k: 20,
        top_p: 0.95,
        seed: 7,
        ..GenParams::default()
    };
    let mut want_sampled: Option<Vec<u32>> = None;
    eprintln!("reference: {} tokens", want.len());
    // ok_runs = 0: fails on the first prompt chunk; 1: after the prompt; 2: mid-answer (the sampled answer is short).
    for ok_runs in [0usize, 1, 2] {
        let flaky = peer_with(
            Arc::new(Flaky {
                inner: good_backend.clone(),
                ok_runs,
            }),
            trusted.clone(),
        );
        for sample in [false, true] {
            let s = me
                .connect(flaky.local_addr().unwrap(), key(&flaky))
                .await
                .unwrap();
            let remote = RemoteStage::open(s, &SWARM, cut as u32..total as u32, dim)
                .await
                .unwrap();
            let mut g = StagedGeneration::new(
                &engine,
                vec![Segment::Local(0..cut), Segment::Remote(remote)],
            )
            .unwrap();
            let asked: Arc<Mutex<Vec<Vec<[u8; 32]>>>> = Arc::new(Mutex::new(Vec::new()));
            let (me2, good2, asked2) = (Arc::clone(&me), Arc::clone(&good), Arc::clone(&asked));
            g.set_reopen(Box::new(move |layers, exclude| {
                let (me2, good2, asked2) =
                    (Arc::clone(&me2), Arc::clone(&good2), Arc::clone(&asked2));
                Box::pin(async move {
                    asked2.lock().unwrap().push(exclude);
                    let k: [u8; 32] = hex::decode(good2.node_id()).unwrap().try_into().unwrap();
                    let s = me2
                        .connect(good2.local_addr().unwrap(), k)
                        .await
                        .map_err(|_| Status::Busy)?;
                    RemoteStage::open(s, &SWARM, layers, dim).await
                })
            }));
            let got = if sample {
                g.generate(&prompt, &sampled, None).await.unwrap()
            } else {
                g.generate_greedy(&prompt, 12, Some((4, delta.clone())))
                    .await
                    .unwrap()
            };
            assert_eq!(
                g.failovers(),
                1,
                "ok_runs {ok_runs} sample {sample}: one failover expected ({} tokens)",
                got.len()
            );
            g.close().await;
            let asked = asked.lock().unwrap().clone();
            assert_eq!(asked.len(), 1);
            assert!(
                asked[0].contains(&key(&flaky)),
                "the failed peer must be left out"
            );
            if sample {
                // Sampled: equal to a run that never failed (same seed, same logits).
                match &want_sampled {
                    None => {
                        let s = me
                            .connect(good.local_addr().unwrap(), key(&good))
                            .await
                            .unwrap();
                        let remote = RemoteStage::open(s, &SWARM, cut as u32..total as u32, dim)
                            .await
                            .unwrap();
                        let mut g2 = StagedGeneration::new(
                            &engine,
                            vec![Segment::Local(0..cut), Segment::Remote(remote)],
                        )
                        .unwrap();
                        let w = g2.generate(&prompt, &sampled, None).await.unwrap();
                        g2.close().await;
                        assert_eq!(
                            got, w,
                            "ok_runs {ok_runs}: sampled tokens changed after failover"
                        );
                        want_sampled = Some(w);
                    }
                    Some(w) => assert_eq!(
                        &got, w,
                        "ok_runs {ok_runs}: sampled tokens changed after failover"
                    ),
                }
            } else {
                assert_eq!(
                    got, want,
                    "ok_runs {ok_runs}: tokens changed after failover"
                );
            }
        }
    }
    // No other peer: the factory has nothing to open, the run fails cleanly.
    let flaky = peer_with(
        Arc::new(Flaky {
            inner: good_backend.clone(),
            ok_runs: 2,
        }),
        trusted.clone(),
    );
    let s = me
        .connect(flaky.local_addr().unwrap(), key(&flaky))
        .await
        .unwrap();
    let remote = RemoteStage::open(s, &SWARM, cut as u32..total as u32, dim)
        .await
        .unwrap();
    let mut g = StagedGeneration::new(
        &engine,
        vec![Segment::Local(0..cut), Segment::Remote(remote)],
    )
    .unwrap();
    g.set_reopen(Box::new(|_, _| Box::pin(async { Err(Status::Busy) })));
    assert!(g.generate_greedy(&prompt, 12, None).await.is_err());
    // Without failover turned on, a failing peer still ends the run (old behaviour).
    let s = me
        .connect(flaky.local_addr().unwrap(), key(&flaky))
        .await
        .unwrap();
    let remote = RemoteStage::open(s, &SWARM, cut as u32..total as u32, dim)
        .await
        .unwrap();
    let mut g = StagedGeneration::new(
        &engine,
        vec![Segment::Local(0..cut), Segment::Remote(remote)],
    )
    .unwrap();
    assert!(g.generate_greedy(&prompt, 12, None).await.is_err());
    assert_eq!(g.failovers(), 0);
    let _ = std::fs::remove_dir_all(dir);
}

/// ADR-038 E10 swarm grants through the managers: B and C both serve stages with scope `all`. A holds a grant naming
/// A as head and C as the stage, so A dials only C, every time, and the split run gives the local tokens. On C the
/// same grant refuses D (scope `all` notwithstanding), because only the grant's head may open stages on that swarm.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn grant_fixes_the_stage_peer_and_refuses_outsiders() {
    use nexus_runtime::swarm_manifest::{gguf_manifest, SWARM_SLICE_BYTES};
    use nexus_swarm::discovery::{Directory, PeerTable};
    use nexus_swarm::grant::{Grant, GrantKind, GrantStore, Member, Role};
    use nexus_swarm::manager::{ManagerConfig, ManagerError, SwarmManager};
    use nexus_swarm::settings::{ComputeSharing, Scope, SwarmSettings, CONSENT_VERSION};
    use std::time::Duration;

    let dir = tmp("grant");
    let src = dir.join("dense.gguf");
    build_synthetic_transformer_gguf(&src).unwrap();
    let engine = Arc::new(NexusEngine::load(&src, Some(512)).unwrap());
    let m = gguf_manifest(&src, SWARM_SLICE_BYTES, None).unwrap();
    let swarm = m.swarm_id();
    let total = engine.manifest().layers.len();
    let dim = engine.embedding_dim() as u32;
    // The layer count a grant issuer plans with comes from the manifest's `blk.N.*` groups.
    assert_eq!(nexus_swarm::manager::manifest_layers(&m), total as u32);

    let rv = endpoint(Arc::new(NodeIdentity::ephemeral().unwrap()));
    let table = Arc::new(PeerTable::new(
        hex::decode(rv.node_id()).unwrap().try_into().unwrap(),
        1000,
    ));
    let directory = Arc::new(Directory::new(table, true, || true));
    let rv2 = Arc::clone(&rv);
    tokio::spawn(async move {
        while let Some(s) = rv2.accept().await {
            tokio::spawn(discovery::serve_node_session(
                s,
                None,
                Some(Arc::clone(&directory)),
            ));
        }
    });
    let rv_pin = format!("{}@{}", rv.node_id(), rv.local_addr().unwrap());

    async fn start(
        tag: &str,
        rv_pin: &str,
        id: Arc<NodeIdentity>,
        stages: Option<nexus_swarm::stage::StageHooks>,
        grants: Arc<GrantStore>,
    ) -> SwarmManager {
        let s = SwarmSettings {
            enabled: true,
            consent_version: CONSENT_VERSION,
            lan_listen: false,
            rendezvous: vec![rv_pin.to_string()],
            inference: ComputeSharing {
                enabled: true,
                peers: Scope::All,
            },
            ..Default::default()
        };
        let mut cfg = ManagerConfig::new(s, id, tmp(&format!("{tag}_state")));
        cfg.bind = "127.0.0.1:0".parse().unwrap();
        cfg.lan = None;
        cfg.announce_every = Duration::from_millis(300);
        cfg.lab = true;
        cfg.stages = stages;
        cfg.grants = grants;
        SwarmManager::start(cfg).await.unwrap()
    }

    let (ida, idc) = (
        Arc::new(NodeIdentity::ephemeral().unwrap()),
        Arc::new(NodeIdentity::ephemeral().unwrap()),
    );
    let (ka, kc) = (ida.public_key(), idc.public_key());
    let now = discovery::unix_now() as i64;
    let grant = Grant {
        kind: GrantKind::Inference,
        grant_id: [1; 16],
        gateway_id: "lab-gateway".into(),
        issuer: [7; 32],
        model_sha256: m.base_sha256,
        swarm_id: Some(swarm),
        members: vec![
            Member {
                key: ka,
                role: Role::Head,
                layers: Some((0, (total / 2) as u32)),
            },
            Member {
                key: kc,
                role: Role::Stage,
                layers: Some(((total / 2) as u32, total as u32)),
            },
        ],
        trust: "public".into(),
        not_before: now - 10,
        expires: now + 600,
        nonce: [2; 16],
        // Not single use here, so A can open several sessions in the test.
        single_use: false,
    };
    let (ga, gc) = (Arc::new(GrantStore::new()), Arc::new(GrantStore::new()));
    ga.accept(grant.clone(), now).unwrap();
    gc.accept(grant, now).unwrap();

    let backend = Arc::new(EngineStageBackend::new());
    backend.insert(swarm, Arc::clone(&engine));
    let hooks = nexus_swarm::stage::StageHooks {
        backend,
        audit: None,
    };
    let b = start(
        "gb",
        &rv_pin,
        Arc::new(NodeIdentity::ephemeral().unwrap()),
        Some(hooks.clone()),
        Arc::new(GrantStore::new()),
    )
    .await;
    let c = start("gc", &rv_pin, idc, Some(hooks), gc).await;
    for n in [&b, &c] {
        assert_eq!(n.share(m.clone(), vec![src.clone()]).unwrap(), swarm);
        n.refresh().await;
    }
    let a = start("ga", &rv_pin, ida, None, ga).await;
    for _ in 0..4 {
        let st = a
            .open_stage(
                swarm,
                (total / 2) as u32..total as u32,
                dim,
                Duration::from_secs(10),
            )
            .await
            .unwrap();
        assert_eq!(st.peer_key(), kc, "the grant's stage member, never B");
        let mut g = StagedGeneration::new(
            &engine,
            vec![Segment::Local(0..total / 2), Segment::Remote(st)],
        )
        .unwrap();
        let prompt = vec![4, 9, 3, 7, 5];
        let got = g.generate_greedy(&prompt, 6, None).await.unwrap();
        g.close().await;
        assert_eq!(got, reference(&engine, &prompt, 6, None));
    }
    // D is not in the grant: C refuses it on this swarm although C's scope is `all`; B (no grant) still serves D.
    let d = start(
        "gd",
        &rv_pin,
        Arc::new(NodeIdentity::ephemeral().unwrap()),
        None,
        Arc::new(GrantStore::new()),
    )
    .await;
    for _ in 0..4 {
        match d
            .open_stage(swarm, 0..total as u32, dim, Duration::from_secs(10))
            .await
        {
            Ok(st) => assert_ne!(st.peer_key(), kc, "C must refuse a peer outside the grant"),
            Err(e) => assert!(matches!(e, ManagerError::NoPeers)),
        }
    }
    for n in [a, b, c, d] {
        n.stop();
    }
    let _ = std::fs::remove_dir_all(dir);
}

/// SWM-16: a stage backend whose stages answer slowly (a loaded or distant peer).
struct Slow {
    inner: Arc<EngineStageBackend>,
    delay: std::time::Duration,
}
struct SlowRun {
    inner: Box<dyn nexus_swarm::stage::StageRun>,
    delay: std::time::Duration,
}
impl nexus_swarm::stage::StageRun for SlowRun {
    fn run(&mut self, p: &[u32], h: &mut [f32]) -> Result<(), Status> {
        std::thread::sleep(self.delay);
        self.inner.run(p, h)
    }
}
impl nexus_swarm::stage::StageBackend for Slow {
    fn open(
        &self,
        swarm: &[u8; 32],
        layers: std::ops::Range<u32>,
        dim: u32,
    ) -> Result<Box<dyn nexus_swarm::stage::StageRun>, Status> {
        let inner = nexus_swarm::stage::StageBackend::open(&*self.inner, swarm, layers, dim)?;
        Ok(Box::new(SlowRun {
            inner,
            delay: self.delay,
        }))
    }
}

/// SWM-16 load re-placement: a stage on a slow peer moves to a faster one after three slow decode steps (inputs
/// replayed), the tokens do not change, and the slow peer is not asked again. Without another peer the slow one
/// keeps the stage.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_slow_stage_peer_is_replaced_and_the_tokens_do_not_change() {
    let dir = tmp("slow");
    let path = synthetic(&dir);
    let engine = Arc::new(NexusEngine::load(&path, Some(512)).unwrap());
    let total = engine.manifest().layers.len();
    let cut = total / 2;
    let dim = engine.embedding_dim() as u32;
    let me_id = Arc::new(NodeIdentity::ephemeral().unwrap());
    let me = endpoint(Arc::clone(&me_id));
    let trusted: HashSet<[u8; 32]> = [me_id.public_key()].into_iter().collect();
    let fast_backend = Arc::new(EngineStageBackend::new());
    fast_backend.insert(SWARM, Arc::clone(&engine));
    let fast = peer_with(fast_backend.clone(), trusted.clone());
    let slow = peer_with(
        Arc::new(Slow {
            inner: fast_backend.clone(),
            delay: std::time::Duration::from_millis(150),
        }),
        trusted.clone(),
    );
    let key =
        |p: &SwarmEndpoint| -> [u8; 32] { hex::decode(p.node_id()).unwrap().try_into().unwrap() };
    let prompt = vec![4, 9, 3, 7, 5, 2, 6];
    let want = reference(&engine, &prompt, 12, None);
    for other in [true, false] {
        let s = me
            .connect(slow.local_addr().unwrap(), key(&slow))
            .await
            .unwrap();
        let remote = RemoteStage::open(s, &SWARM, cut as u32..total as u32, dim)
            .await
            .unwrap();
        let mut g = StagedGeneration::new(
            &engine,
            vec![Segment::Local(0..cut), Segment::Remote(remote)],
        )
        .unwrap();
        let asked: Arc<Mutex<Vec<Vec<[u8; 32]>>>> = Arc::new(Mutex::new(Vec::new()));
        let (me2, fast2, asked2) = (Arc::clone(&me), Arc::clone(&fast), Arc::clone(&asked));
        g.set_reopen(Box::new(move |layers, exclude| {
            let (me2, fast2, asked2) = (Arc::clone(&me2), Arc::clone(&fast2), Arc::clone(&asked2));
            Box::pin(async move {
                asked2.lock().unwrap().push(exclude);
                if !other {
                    return Err(Status::Busy);
                }
                let k: [u8; 32] = hex::decode(fast2.node_id()).unwrap().try_into().unwrap();
                let s = me2
                    .connect(fast2.local_addr().unwrap(), k)
                    .await
                    .map_err(|_| Status::Busy)?;
                RemoteStage::open(s, &SWARM, layers, dim).await
            })
        }));
        g.set_slow_limit(std::time::Duration::from_millis(60));
        let t = Instant::now();
        let got = g.generate_greedy(&prompt, 12, None).await.unwrap();
        let secs = t.elapsed().as_secs_f64();
        let migrations = g.migrations();
        g.close().await;
        assert_eq!(got, want, "other peer {other}: tokens changed");
        let asked = asked.lock().unwrap().clone();
        assert!(
            asked[0].contains(&key(&slow)),
            "the slow peer is left out when looking for another"
        );
        if other {
            assert_eq!(migrations, 1);
            assert_eq!(asked.len(), 1, "moved once, then fast");
        } else {
            assert_eq!(migrations, 0, "no other peer: the slow one keeps the stage");
        }
        eprintln!("RESULT slow-peer other={other} migrations={migrations} seconds={secs:.2}");
    }
    let _ = std::fs::remove_dir_all(dir);
}

/// SWM-16 many sessions: several generations share one stage peer at the same time (each has its own stage and KV
/// state there); every session gets its own local tokens. Throughput of 1 vs 3 concurrent sessions is printed.
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn several_sessions_share_a_stage_peer() {
    let dir = tmp("sessions");
    let path = synthetic(&dir);
    let engine = Arc::new(NexusEngine::load(&path, Some(512)).unwrap());
    let total = engine.manifest().layers.len();
    let cut = total / 2;
    let me_id = Arc::new(NodeIdentity::ephemeral().unwrap());
    let me = endpoint(Arc::clone(&me_id));
    let trusted: HashSet<[u8; 32]> = [me_id.public_key()].into_iter().collect();
    let (p, _) = peer(Arc::clone(&engine), PeerScope::Trusted, trusted);
    let prompts: Vec<Vec<u32>> = vec![
        vec![4, 9, 3, 7, 5],
        vec![2, 6, 8, 1],
        vec![7, 7, 3, 9, 4, 2],
    ];
    let wants: Vec<Vec<u32>> = prompts
        .iter()
        .map(|pr| reference(&engine, pr, 16, None))
        .collect();
    // One session alone.
    let t = Instant::now();
    let one = staged(&engine, &me, &p, cut, &prompts[0], 16, None)
        .await
        .unwrap();
    let one_secs = t.elapsed().as_secs_f64();
    assert_eq!(one, wants[0]);
    // Three at once on the same peer.
    let t = Instant::now();
    let mut set = tokio::task::JoinSet::new();
    for (i, pr) in prompts.iter().enumerate() {
        let (engine, me, p, pr) = (
            Arc::clone(&engine),
            Arc::clone(&me),
            Arc::clone(&p),
            pr.clone(),
        );
        set.spawn(async move {
            (
                i,
                staged(&engine, &me, &p, cut, &pr, 16, None).await.unwrap(),
            )
        });
    }
    while let Some(r) = set.join_next().await {
        let (i, got) = r.unwrap();
        assert_eq!(got, wants[i], "session {i}");
    }
    let three_secs = t.elapsed().as_secs_f64();
    let toks = 16.0;
    eprintln!(
        "RESULT sessions: 1 session {:.1} tok/s; 3 sessions {:.1} tok/s total",
        toks / one_secs,
        3.0 * toks / three_secs
    );
    let _ = std::fs::remove_dir_all(dir);
}

/// SWM-17 profile gates on peers: a calibrated gate profile held by both nodes (id = SHA-256 of its `.nxn`) is named
/// with `profile=<16 hex>`; the split gives the tokens of one node running that profile. A peer that does not hold
/// the profile refuses the stage (`NotHave`); a bare `profile` stays refused.
async fn profile_split_matches_one_profiled_node(path: &Path, cut: usize, max: usize) {
    let engine = Arc::new(NexusEngine::load(path, None).unwrap());
    let calib = engine.tokenizer().encode("The quick brown fox jumps over the lazy dog. Paris is the capital of France, and Berlin of Germany.", true);
    let profile = engine.calibrate_gate(&calib, 0.05, 0.5).unwrap();
    let id: [u8; 32] = sha2::Sha256::digest(format!("{profile:?}").as_bytes()).into();
    let setting = nexus_runtime::swarm_stage::profile_gate_setting(&id);
    // One node with the profile on for the whole engine (the NNSR reference).
    let one = NexusEngine::load(path, None).unwrap();
    one.set_gate_profile(Some(profile.clone()));
    one.set_activation_gate(nexus_runtime::neuro_gate::ActivationGate {
        mode: nexus_runtime::neuro_gate::GateMode::Profile,
        profile: false,
    });
    let ids = engine.tokenizer().encode("The capital of France is", true);
    let want = reference(&one, &ids, max, None);
    let dense = reference(&engine, &ids, max, None);
    let me_id = Arc::new(NodeIdentity::ephemeral().unwrap());
    let me = endpoint(Arc::clone(&me_id));
    let trusted: HashSet<[u8; 32]> = [me_id.public_key()].into_iter().collect();
    let with = Arc::new(EngineStageBackend::new());
    with.insert(SWARM, Arc::clone(&engine));
    with.add_profile(SWARM, id, profile.clone());
    let without = Arc::new(EngineStageBackend::new());
    without.insert(SWARM, Arc::clone(&engine));
    let p = peer_with(with.clone(), trusted.clone());
    let q = peer_with(without, trusted);
    let total = engine.manifest().layers.len();
    let dim = engine.embedding_dim() as u32;
    let key =
        |p: &SwarmEndpoint| -> [u8; 32] { hex::decode(p.node_id()).unwrap().try_into().unwrap() };
    let s = me.connect(q.local_addr().unwrap(), key(&q)).await.unwrap();
    assert_eq!(
        RemoteStage::open_gated(s, &SWARM, cut as u32..total as u32, dim, Some(&setting))
            .await
            .err(),
        Some(Status::NotHave),
        "a peer without the profile refuses"
    );
    let s = me.connect(p.local_addr().unwrap(), key(&p)).await.unwrap();
    assert_eq!(
        RemoteStage::open_gated(s, &SWARM, cut as u32..total as u32, dim, Some("profile"))
            .await
            .err(),
        Some(Status::BadRequest)
    );
    let s = me.connect(p.local_addr().unwrap(), key(&p)).await.unwrap();
    let remote = RemoteStage::open_gated(s, &SWARM, cut as u32..total as u32, dim, Some(&setting))
        .await
        .unwrap();
    let mut g = StagedGeneration::new(
        &engine,
        vec![Segment::Local(0..cut), Segment::Remote(remote)],
    )
    .unwrap();
    g.set_gate(Some(
        nexus_runtime::swarm_stage::stage_gate(&setting).unwrap(),
    ));
    g.set_gate_profile(with.profile_for(&SWARM, &setting));
    let got = g.generate_greedy(&ids, max, None).await.unwrap();
    g.close().await;
    assert_eq!(
        got, want,
        "profile split differs from one node running the profile"
    );
    assert!(
        engine.gate_profile().is_none(),
        "the shared engine's profile changed"
    );
    eprintln!("RESULT gate=profile cut={cut}/{total} tokens={} same_as_one_profiled_node=true differs_from_dense={}", got.len(), got != dense);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn profile_gated_split_matches_one_profiled_node() {
    let dir = tmp("profgate");
    let path = synthetic(&dir);
    profile_split_matches_one_profiled_node(&path, 1, 12).await;
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn real_gguf_profile_gated_split_matches_one_profiled_node() {
    let Some(src) = std::env::var_os("NEXUS_SWARM_REAL_GGUF")
        .map(PathBuf::from)
        .filter(|p| p.is_file() && p.extension().is_some_and(|e| e == "gguf"))
    else {
        eprintln!("skipped: set NEXUS_SWARM_REAL_GGUF to a .gguf file");
        return;
    };
    profile_split_matches_one_profiled_node(&src, 14, 12).await;
}

/// SWM-19 split LoRA training: the requester holds the embedding, the head and layers `0..cut`; a peer trains the
/// adapters of `cut..L` on the residuals it is sent and returns the gradient at its input. Per step the loss equals a
/// one-node `LoraTrainer::step` on the same batch (same seed, same AdamW), the loss falls over the steps, and the
/// peer's saved adapters equal the one-node adapters of its layers. A peer whose training switch is off refuses;
/// an inference stage refuses training requests.
async fn split_training_matches_one_node(path: &Path, cut: usize, steps: usize, lr: f64) {
    use nexus_runtime::lora_train::{
        LoraConfig, LoraTrainer, SplitGrads, TrainExample, LORA_ROLES,
    };
    use nexus_swarm::stage::{TrainConfig, TrainOp};
    let engine = Arc::new(NexusEngine::load(path, None).unwrap());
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
    let roles: u16 = 0b101; // q_proj and v_proj
    let cfg = LoraConfig {
        rank: 4,
        alpha: 8.0,
        roles: vec![LORA_ROLES[0].to_string(), LORA_ROLES[2].to_string()],
        lr,
        weight_decay: 0.0,
        seed: 7,
        ..LoraConfig::default()
    };
    let wire = TrainConfig {
        rank: 4,
        alpha: 8.0,
        lr,
        weight_decay: 0.0,
        seed: 7,
        roles,
    };

    // One-node reference.
    let mut one = LoraTrainer::new(&engine, cfg.clone()).unwrap();
    let want: Vec<f64> = (0..steps)
        .map(|i| {
            one.step(&batch)
                .unwrap_or_else(|e| panic!("one-node step {i}: {e}"))
        })
        .collect();
    let ref_tensors = one.adapter_tensors_for(cut..total).unwrap();
    drop(one); // keep at most two trainers in memory at a time (real models)

    let me_id = Arc::new(NodeIdentity::ephemeral().unwrap());
    let me = endpoint(Arc::clone(&me_id));
    let trusted: HashSet<[u8; 32]> = [me_id.public_key()].into_iter().collect();
    let key =
        |p: &SwarmEndpoint| -> [u8; 32] { hex::decode(p.node_id()).unwrap().try_into().unwrap() };
    let backend = Arc::new(EngineStageBackend::new());
    backend.insert(SWARM, Arc::clone(&engine));

    // A peer with inference on but training off refuses a training stage.
    let off = peer_with(backend.clone(), trusted.clone());
    let s = me
        .connect(off.local_addr().unwrap(), key(&off))
        .await
        .unwrap();
    assert_eq!(
        RemoteStage::open_train(s, &SWARM, cut as u32..total as u32, dim)
            .await
            .err(),
        Some(Status::Denied),
        "training switch off must refuse"
    );

    // The training peer.
    let ep = endpoint(Arc::new(NodeIdentity::ephemeral().unwrap()));
    let mut sw = CapabilitySwitches {
        enabled: true,
        ..Default::default()
    };
    sw.inference = Some(PeerScope::Trusted);
    sw.training = Some(PeerScope::Trusted);
    let server = Arc::new(StageServer::new(backend.clone(), sw, trusted, None));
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
    // An inference stage takes no training request.
    let s = me
        .connect(ep.local_addr().unwrap(), key(&ep))
        .await
        .unwrap();
    let inf = RemoteStage::open(s, &SWARM, cut as u32..total as u32, dim)
        .await
        .unwrap();
    assert!(
        inf.train(&TrainOp::Apply).await.is_err(),
        "an inference stage must refuse training"
    );
    let s = me
        .connect(ep.local_addr().unwrap(), key(&ep))
        .await
        .unwrap();
    let remote = RemoteStage::open_train(s, &SWARM, cut as u32..total as u32, dim)
        .await
        .unwrap();
    assert_eq!(
        remote.train(&TrainOp::Apply).await.err(),
        Some(Status::BadRequest),
        "config must come first"
    );
    remote.train(&TrainOp::Config(wire)).await.unwrap();

    let mut local = LoraTrainer::new(&engine, cfg).unwrap();
    let w = 1.0 / batch.len() as f64;
    let t0 = Instant::now();
    let mut got = Vec::new();
    for _ in 0..steps {
        let mut acc = SplitGrads::default();
        let mut loss = 0.0;
        for (i, ex) in batch.iter().enumerate() {
            let t = ex.ids.len();
            let x0 = local.split_embed(&ex.ids).unwrap();
            let x1 = if cut > 0 {
                local.split_forward(0..cut, t, &x0).unwrap()
            } else {
                x0.clone()
            };
            let top = remote
                .train(&TrainOp::Forward {
                    example: i as u16,
                    t,
                    rows: x1,
                })
                .await
                .unwrap();
            let (l, g) = local.split_head(ex, &top, w).unwrap();
            loss += l * w;
            let g1 = remote
                .train(&TrainOp::Backward {
                    example: i as u16,
                    t,
                    grad: g,
                })
                .await
                .unwrap();
            if cut > 0 {
                local.split_backward(0..cut, t, &x0, &g1, &mut acc).unwrap();
            }
        }
        remote.train(&TrainOp::Apply).await.unwrap();
        local.split_apply(&acc).unwrap();
        got.push(loss);
    }
    let took = t0.elapsed();
    remote.train(&TrainOp::Save).await.unwrap();
    remote.close().await;
    for (a, b) in got.iter().zip(&want) {
        assert!(
            (a - b).abs() <= 1e-3 * b.abs().max(1.0),
            "split loss {a} vs one-node {b}"
        );
    }
    assert!(
        got.last().unwrap() < got.first().unwrap(),
        "loss did not fall: {got:?}"
    );
    // The peer's slice equals the one-node adapters of its layers.
    let (range, peer_tensors) = backend
        .trained_adapters(&SWARM)
        .expect("peer saved its adapters");
    assert_eq!(range, cut..total);
    assert_eq!(peer_tensors.len(), ref_tensors.len());
    assert!(!peer_tensors.is_empty());
    let mut max_diff = 0f32;
    for (p, r) in peer_tensors.iter().zip(&ref_tensors) {
        assert_eq!(p.name, r.name);
        assert_eq!(p.dtype, r.dtype);
        let f = |b: &[u8]| -> Vec<f32> {
            b.as_chunks::<4>()
                .0
                .iter()
                .map(|c| f32::from_le_bytes(*c))
                .collect()
        };
        let (pv, rv) = (f(&p.data), f(&r.data));
        for (x, y) in pv.iter().zip(&rv) {
            max_diff = max_diff.max((x - y).abs());
        }
    }
    assert!(
        max_diff <= 1e-3,
        "peer adapters differ from one node by {max_diff}"
    );
    eprintln!("RESULT split_train cut={cut}/{total} steps={steps} loss_first={:.4} loss_last={:.4} one_node_last={:.4} max_adapter_diff={max_diff:.2e} time={:.2}s", got[0], got[steps - 1], want[steps - 1], took.as_secs_f64());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn split_lora_training_matches_one_node() {
    let dir = tmp("splittrain");
    let path = synthetic(&dir);
    split_training_matches_one_node(&path, 1, 4, 1e-2).await;
    split_training_matches_one_node(&path, 0, 3, 1e-2).await;
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn real_model_split_lora_training_matches_one_node() {
    // A real dense model the LoRA trainer supports (checked with Qwen2.5-0.5B and Qwen3-0.6B).
    let Some(src) = std::env::var_os("NEXUS_SWARM_REAL_TRAIN_MODEL")
        .map(PathBuf::from)
        .filter(|p| p.is_file())
    else {
        eprintln!("skipped: set NEXUS_SWARM_REAL_TRAIN_MODEL to a .nexus or .gguf model the LoRA trainer supports");
        return;
    };
    // A GGUF is compiled to `.nexus` first (Q8_0), as `nexus-ollama compile` does for the trainer's docs.
    let dir = tmp("splittrain_real");
    let path = if src.extension().is_some_and(|e| e == "gguf") {
        let out = dir.join("real.nexus");
        compile_gguf(
            &src,
            &out,
            &CompileOptions {
                policy: QuantPolicy::Q8_0,
                group_size: 32,
                verify_digest: false,
            },
        )
        .unwrap();
        out
    } else {
        src
    };
    let total = NexusEngine::load(&path, None)
        .unwrap()
        .manifest()
        .layers
        .len();
    split_training_matches_one_node(&path, total / 2, 3, 5e-4).await;
    let _ = std::fs::remove_dir_all(&dir);
}
