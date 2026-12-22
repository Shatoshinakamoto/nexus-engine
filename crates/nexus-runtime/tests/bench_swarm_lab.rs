// =============================================================================
// File: crates/nexus-runtime/tests/bench_swarm_lab.rs
// Purpose: NBS-34 acceptance in the lab: signed benchmark records travel between real swarm managers (QUIC + TLS 1.3,
//          pinned keys, rendezvous discovery) with no gateway and no peer address typed. A record handed to one node
//          reaches a third node after the first one has left; every node then computes the same queue order and the
//          same winning claim; a node with the switch off shares nothing and is not blamed; a node that sends altered
//          records gets strikes until it is refused, and nothing it sent is kept.
// Inputs:  records signed with throw-away keys; loopback UDP only (lab mode); temporary folders.
// Security controls exercised: NIST AC-3 (switch off = nothing served), CWE-345 (altered records refused), SWM-SR-6
//          (strikes, then refusal).
// Dependencies: nexus-swarm, nexus-share, nexus-bench, ring (test keys), tokio (workspace).
// =============================================================================

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use nexus_bench::decentral::{
    claim_winner, queue_order, utc_text, verify_claim, verify_job, verify_witness, ClaimQuery,
    ClaimRecord, JobRecord, Needs, WitnessRecord, CLAIM_FORMAT, JOB_FORMAT, WITNESS_FORMAT,
};
use nexus_bench::swarm::{Cursor, Kind, RecordStore, TYPE_GET};
use nexus_pq_sign::hybrid::Policy;
use nexus_runtime::bench_swarm::{self, ListParams, Round};
use nexus_runtime::share_node::{self, DiskAnswer};
use nexus_share::cid::Cid;
use nexus_swarm::community::{BlockAccess, BlockAnswer, CommunityHook};
use nexus_swarm::discovery::{self, Directory, PeerTable};
use nexus_swarm::identity::NodeIdentity;
use nexus_swarm::manager::{ManagerConfig, SwarmManager};
use nexus_swarm::settings::{SwarmSettings, CONSENT_VERSION};
use nexus_swarm::transport::{EndpointOptions, SwarmEndpoint};
use ring::rand::SystemRandom;
use ring::signature::{Ed25519KeyPair, KeyPair};

const CID: &str = "bafkreihdwdcefgh4dqkjv67uzcmw7ojee6xedzdetojuzjevtenxquvyku";

static N: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

/// A fresh folder per call.
fn tmp(tag: &str) -> PathBuf {
    let n = N.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    let d = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("bench_lab_{tag}_{}_{n}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn now() -> i64 {
    discovery::unix_now() as i64
}

fn key() -> Ed25519KeyPair {
    let pk = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();
    Ed25519KeyPair::from_pkcs8(pk.as_ref()).unwrap()
}

/// A rendezvous node: a plain endpoint serving a rendezvous directory.
fn rendezvous() -> (Arc<SwarmEndpoint>, String) {
    let id = Arc::new(NodeIdentity::ephemeral().unwrap());
    let sw = nexus_swarm::capability::CapabilitySwitches {
        enabled: true,
        ..Default::default()
    };
    let sock = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let opt = EndpointOptions {
        lab: true,
        ..Default::default()
    };
    let ep = Arc::new(SwarmEndpoint::bind(sock, Arc::clone(&id), &sw, opt).unwrap());
    let table = Arc::new(PeerTable::new(id.public_key(), 1000));
    let dir = Arc::new(Directory::new(table, true, || true));
    let e2 = Arc::clone(&ep);
    tokio::spawn(async move {
        while let Some(s) = e2.accept().await {
            tokio::spawn(discovery::serve_node_session(
                s,
                None,
                Some(Arc::clone(&dir)),
            ));
        }
    });
    let entry = format!("{}@{}", ep.node_id(), ep.local_addr().unwrap());
    (ep, entry)
}

/// A node: its manager and its record store. `share` = the person's benchmark switch.
struct Node {
    m: SwarmManager,
    store: Arc<RecordStore>,
    cursors: HashMap<[u8; 32], Cursor>,
}

impl Node {
    async fn start(tag: &str, rendezvous: &str, share: bool, altered: bool) -> Node {
        let dir = tmp(tag);
        let store = bench_swarm::open_store(&dir, &[]).unwrap();
        let blocks = share_node::open_store(&dir, 1 << 20).unwrap();
        let answer = DiskAnswer::new(blocks).with_records(share.then(|| Arc::clone(&store)));
        let hook: Arc<dyn BlockAnswer> = if altered {
            Arc::new(Altering(answer))
        } else {
            Arc::new(answer)
        };
        let s = SwarmSettings {
            enabled: true,
            consent_version: CONSENT_VERSION,
            lan_listen: false,
            rendezvous: vec![rendezvous.to_string()],
            max_disk_mb: 64,
            share_community: true,
            share_bench: share,
            ..Default::default()
        };
        s.validate().unwrap();
        let id = Arc::new(NodeIdentity::ephemeral().unwrap());
        let mut cfg = ManagerConfig::new(s, id, dir.join("state"));
        cfg.bind = "127.0.0.1:0".parse().unwrap();
        cfg.lan = None;
        cfg.announce_every = Duration::from_millis(200);
        cfg.lab = true;
        cfg.community = Some(CommunityHook(hook));
        let m = SwarmManager::start(cfg).await.unwrap();
        m.refresh().await;
        Node {
            m,
            store,
            cursors: HashMap::new(),
        }
    }

    async fn round(&mut self) -> Round {
        bench_swarm::sync_once(
            &self.m.fetch_handle(),
            Arc::clone(&self.store),
            &mut self.cursors,
        )
        .await
    }

    /// Rounds until `n` records are held (peers need a moment to find each other).
    async fn wait_for(&mut self, n: usize) {
        for _ in 0..50 {
            self.round().await;
            if self.store.size().0 >= n {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        assert_eq!(self.store.size().0, n);
    }

    /// All held records of one kind, as bytes.
    fn all(&self, kind: Kind) -> Vec<Vec<u8>> {
        self.store
            .page(0, 1000, Some(kind))
            .iter()
            .map(|r| self.store.get(&Cid::parse(&r.1).unwrap()).unwrap())
            .collect()
    }
}

/// Answers like an honest node but changes the last byte of every record it sends.
struct Altering(DiskAnswer);

impl BlockAnswer for Altering {
    fn answer(&self, req: &[u8], access: BlockAccess) -> Vec<u8> {
        let mut a = self.0.answer(req, access);
        if req.get(1) == Some(&TYPE_GET) && a.len() > 5 {
            *a.last_mut().unwrap() ^= 1;
        }
        a
    }
}

fn job(k: &Ed25519KeyPair, at: i64, shards: u32) -> Vec<u8> {
    JobRecord {
        format: JOB_FORMAT.into(),
        model_cid: CID.into(),
        pack_cid: CID.into(),
        benchmark: "gsm8k".into(),
        tier: "quick".into(),
        shards,
        needs: Needs {
            disk_mb: 2000,
            ram_mb: 4000,
            vram_mb: 0,
            modality: "text".into(),
        },
        verify_permille: 200,
        posted_at: utc_text(at).unwrap(),
        listing_cid: None,
        sig: None,
    }
    .sign(k, None)
    .unwrap()
}

fn witness(k: &Ed25519KeyPair, job: &str, at: i64) -> Vec<u8> {
    WitnessRecord {
        format: WITNESS_FORMAT.into(),
        job_cid: job.into(),
        seen_at: utc_text(at).unwrap(),
        sig: None,
    }
    .sign(k, None)
    .unwrap()
}

fn claim(k: &Ed25519KeyPair, job: &str, at: i64) -> Vec<u8> {
    ClaimRecord {
        format: CLAIM_FORMAT.into(),
        job_cid: job.into(),
        shard: 0,
        role: "primary".into(),
        node_key: hex::encode(k.public_key().as_ref()),
        claimed_at: utc_text(at).unwrap(),
        expires_at: utc_text(at + 600).unwrap(),
        result_cid: None,
        ticket: None,
        sig: None,
    }
    .sign(k, None)
    .unwrap()
}

/// What a node computes from its own records: the queue and the winner of the first job's first shard.
fn view(n: &Node, first_job: &str) -> (Vec<(String, i64)>, String) {
    let p = Policy::default();
    let jobs: Vec<_> = n
        .all(Kind::Job)
        .iter()
        .map(|b| verify_job(b, p).unwrap())
        .collect();
    let wit: Vec<_> = n
        .all(Kind::Witness)
        .iter()
        .map(|b| verify_witness(b, p).unwrap())
        .collect();
    let claims: Vec<_> = n
        .all(Kind::Claim)
        .iter()
        .map(|b| verify_claim(b, p).unwrap())
        .collect();
    let q = ClaimQuery {
        job_cid: first_job,
        shard: 0,
        role: "primary",
        now: now(),
        exclude: &[],
        admitted: None,
        verify_permille: 200,
        result_cid: None,
    };
    (
        queue_order(&jobs, &wit, 2),
        claim_winner(&claims, &q).unwrap().key.clone(),
    )
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn records_reach_every_node_without_a_gateway() {
    let (_r, entry) = rendezvous();
    let mut a = Node::start("a", &entry, true, false).await;
    let mut b = Node::start("b", &entry, true, false).await;
    // Node A gets two jobs from its user, B's user signs a claim: nobody hands anything to C.
    let (user, w1, w2, p1, p2) = (key(), key(), key(), key(), key());
    let t = now() - 60;
    let mut ids = Vec::new();
    for (i, at) in [(1u32, t), (2, t + 5)] {
        let r = a.store.add(&job(&user, at, i), now()).unwrap();
        a.store.add(&witness(&w1, &r.cid, at + 1), now()).unwrap();
        a.store.add(&witness(&w2, &r.cid, at + 2), now()).unwrap();
        ids.push(r.cid);
    }
    a.store.add(&claim(&p1, &ids[0], t + 10), now()).unwrap();
    b.store.add(&claim(&p2, &ids[0], t + 11), now()).unwrap();
    b.wait_for(8).await;
    a.wait_for(8).await;
    // The node the jobs came from leaves. C joins later and learns everything from B.
    let a_view = view(&a, &ids[0]);
    drop(a);
    let mut c = Node::start("c", &entry, true, false).await;
    c.wait_for(8).await;
    assert_eq!(view(&b, &ids[0]), a_view);
    assert_eq!(view(&c, &ids[0]), a_view);
    assert_eq!(
        a_view.0.iter().map(|j| &j.0).collect::<Vec<_>>(),
        ids.iter().collect::<Vec<_>>()
    );
    // The local list route pages through the same records and starts again after an unknown epoch.
    let v = bench_swarm::list(
        &c.store,
        &ListParams {
            limit: Some(5),
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(v["records"].as_array().unwrap().len(), 5);
    let more = |epoch: &str| ListParams {
        epoch: Some(epoch.into()),
        after: v["next"].as_u64(),
        ..Default::default()
    };
    let rest = bench_swarm::list(&c.store, &more(v["epoch"].as_str().unwrap())).unwrap();
    assert_eq!(rest["records"].as_array().unwrap().len(), 3);
    let again = bench_swarm::list(&c.store, &more("0000000000000001")).unwrap();
    assert_eq!(again["records"].as_array().unwrap().len(), 8);
    for bad in [
        ListParams {
            kind: Some("x".into()),
            ..Default::default()
        },
        ListParams {
            limit: Some(0),
            ..Default::default()
        },
        ListParams {
            limit: Some(1001),
            ..Default::default()
        },
    ] {
        assert!(bench_swarm::list(&c.store, &bad).is_err());
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_node_with_the_switch_off_shares_nothing_and_is_not_blamed() {
    let (_r, entry) = rendezvous();
    let off = Node::start("off", &entry, false, false).await;
    off.store.add(&job(&key(), now() - 5, 1), now()).unwrap();
    let mut b = Node::start("on", &entry, true, false).await;
    let mut met = 0;
    for _ in 0..30 {
        let r = b.round().await;
        assert_eq!((r.added, r.bad, r.quiet), (0, 0, r.peers));
        met += r.peers;
        if met >= 4 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(met >= 4, "the nodes never met");
    assert_eq!((b.store.size().0, b.m.status().banned_peers), (0, 0));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_node_that_alters_records_is_refused() {
    let (_r, entry) = rendezvous();
    let evil = Node::start("evil", &entry, true, true).await;
    evil.store.add(&job(&key(), now() - 5, 1), now()).unwrap();
    let mut b = Node::start("victim", &entry, true, false).await;
    let mut bad = 0;
    for _ in 0..50 {
        bad += b.round().await.bad;
        if b.m.status().banned_peers == 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert_eq!((bad, b.m.status().banned_peers), (3, 1));
    assert_eq!(b.store.size().0, 0);
    assert_eq!(b.round().await.peers, 0);
}
