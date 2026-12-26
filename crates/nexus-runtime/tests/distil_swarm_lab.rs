// =============================================================================
// File: crates/nexus-runtime/tests/distil_swarm_lab.rs
// Purpose: DST-9 acceptance in the lab: the training ledgers of three machines become the same over real swarm managers
//          (QUIC + TLS 1.3, pinned keys, rendezvous discovery) with no gateway and no peer address typed. A record signed
//          on one machine reaches a machine that never met it, because the one between them passed it on. A machine
//          believes only the signers it was told to believe; a machine with the switch off shares nothing and is not
//          blamed; a machine that sends altered records is refused and nothing it sent reaches the ledger.
// Inputs:  records signed with throw-away keys; loopback UDP only (lab mode); temporary folders.
// Security controls exercised: NIST AC-3 (switch off = nothing served, strangers not kept), CWE-345 (altered records
//          refused), SWM-SR-6 (strikes, then refusal).
// Dependencies: nexus-swarm, nexus-share, nexus-bench (time), nexus-distil, tokio (workspace).
// =============================================================================

use std::collections::BTreeSet;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use nexus_bench::decentral::utc_text;
use nexus_bench::swarm::RecordStore;
use nexus_distil::claim::LoraClaim;
use nexus_distil::ledger::Store;
use nexus_distil::record::Body;
use nexus_distil::swarm::TYPE_GET;
use nexus_pq_sign::hybrid::Policy;
use nexus_runtime::distil_swarm::{open_store, Last, Progress, Sharing};
use nexus_runtime::share_node::{self, DiskAnswer};
use nexus_swarm::community::{BlockAccess, BlockAnswer, CommunityHook};
use nexus_swarm::discovery::{self, Directory, PeerTable};
use nexus_swarm::identity::NodeIdentity;
use nexus_swarm::manager::{ManagerConfig, SwarmManager};
use nexus_swarm::settings::{SwarmSettings, CONSENT_VERSION};
use nexus_swarm::transport::{EndpointOptions, SwarmEndpoint};
use ring::signature::KeyPair;

const CID: &str = "bafkreihdwdcefgh4dqkjv67uzcmw7ojee6xedzdetojuzjevtenxquvyku";

static N: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

/// A fresh folder per call.
fn tmp(tag: &str) -> PathBuf {
    let n = N.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    let d = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("distil_lab_{tag}_{}_{n}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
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

/// One machine: its folders and the name of its ledger key.
struct Machine {
    dir: PathBuf,
    key: String,
}

impl Machine {
    fn new(tag: &str) -> Machine {
        let dir = tmp(tag);
        let (ed, _) = nexus_distil::keys::load(&dir.join("keys"), false).unwrap();
        let key = hex::encode(ed.public_key().as_ref());
        Machine { dir, key }
    }

    /// Signs `n` records into the ledger.
    fn sign(&self, n: usize) {
        let (ed, _) = nexus_distil::keys::load(&self.dir.join("keys"), false).unwrap();
        let mut s = Store::open(&self.dir.join("ledger"), Policy::default()).unwrap();
        for _ in 0..n {
            let t = utc_text(discovery::unix_now() as i64).unwrap();
            let body = Body::Claim(LoraClaim {
                job_cid: CID.into(),
                data_key: CID.into(),
                valid_until: t.clone(),
                host_card: None,
            });
            s.append(&body, &t, &ed, None).unwrap();
        }
    }

    /// Counted records per signer in the ledger folder.
    fn counted(&self, key: &str) -> usize {
        if !self.dir.join("ledger").exists() {
            return 0;
        }
        let s = Store::open(&self.dir.join("ledger"), Policy::default()).unwrap();
        let n = s.ledger.counted().filter(|e| e.key == key).count();
        n
    }
}

/// How a node behaves in these tests.
#[derive(Clone, Copy, PartialEq)]
enum Kind {
    Honest,
    SwitchOff,
    Altering,
}

/// A running node of a machine.
struct Node {
    m: SwarmManager,
    store: Arc<RecordStore>,
    sharing: Sharing,
    progress: Progress,
}

impl Node {
    async fn start(on: &Machine, rendezvous: &str, believes: &[&Machine], kind: Kind) -> Node {
        let known: BTreeSet<String> = believes
            .iter()
            .chain(&[on])
            .map(|m| m.key.clone())
            .collect();
        let store = open_store(&on.dir, &known).unwrap();
        let blocks = share_node::open_store(&on.dir, 1 << 20).unwrap();
        let share = kind != Kind::SwitchOff;
        let answer = DiskAnswer::new(blocks).with_training(share.then(|| Arc::clone(&store)));
        let hook: Arc<dyn BlockAnswer> = if kind == Kind::Altering {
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
            share_distil: share,
            ..Default::default()
        };
        s.validate().unwrap();
        let id = Arc::new(NodeIdentity::ephemeral().unwrap());
        let mut cfg = ManagerConfig::new(s, id, on.dir.join("state"));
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
            sharing: Sharing {
                ledger: on.dir.join("ledger"),
                known,
            },
            progress: Progress::default(),
        }
    }

    async fn round(&mut self) -> Last {
        let net = self.m.fetch_handle();
        self.progress.round(&net, &self.store, &self.sharing).await
    }

    /// Rounds until the ledger took `n` records of others (peers need a moment to find each other).
    async fn take(&mut self, n: usize) {
        let mut taken = 0;
        for _ in 0..50 {
            taken += self.round().await.moved.taken;
            if taken >= n {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        assert_eq!(taken, n);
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

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ledgers_become_the_same_without_a_gateway() {
    let (_r, entry) = rendezvous();
    let (a, b, c, other) = (
        Machine::new("a"),
        Machine::new("b"),
        Machine::new("c"),
        Machine::new("other"),
    );
    a.sign(3);
    b.sign(1);
    other.sign(2);
    let mut na = Node::start(&a, &entry, &[&b], Kind::Honest).await;
    let mut nb = Node::start(&b, &entry, &[&a], Kind::Honest).await;
    let mut no = Node::start(&other, &entry, &[], Kind::Honest).await;
    assert_eq!(na.round().await.moved.offered, 3);
    assert_eq!(no.round().await.moved.offered, 2);
    nb.take(3).await;
    na.take(1).await;
    // While a lesson holds the ledger, the round says so and nothing is lost.
    {
        let _lesson = Store::open(&b.dir.join("ledger"), Policy::default()).unwrap();
        a.sign(1);
        assert_eq!(na.round().await.moved.offered, 1);
        let mut said = None;
        for _ in 0..50 {
            said = nb.round().await.waiting;
            if said.is_some() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        assert_eq!(said.as_deref(), Some("ledger_in_use"));
    }
    nb.take(1).await;
    // The first machine leaves. The third one joins later and learns the whole chain from the second one.
    drop(na);
    let mut nc = Node::start(&c, &entry, &[&a, &b], Kind::Honest).await;
    nc.take(5).await;
    assert_eq!((c.counted(&a.key), c.counted(&b.key)), (4, 1));
    assert_eq!((b.counted(&a.key), b.counted(&b.key)), (4, 1));
    // The records of a signer nobody believes went nowhere, and it kept none of theirs.
    assert_eq!((b.counted(&other.key), c.counted(&other.key)), (0, 0));
    no.round().await;
    assert_eq!((other.counted(&other.key), other.counted(&a.key)), (2, 0));
    assert_eq!(nb.m.status().banned_peers, 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn switched_off_shares_nothing_and_altered_records_are_refused() {
    let (_r, entry) = rendezvous();
    let (off, evil, b) = (
        Machine::new("off"),
        Machine::new("evil"),
        Machine::new("victim"),
    );
    off.sign(1);
    evil.sign(1);
    // SECURITY: the switch belongs to the answering side; this node holds a record and still tells nothing.
    let mut noff = Node::start(&off, &entry, &[], Kind::SwitchOff).await;
    let mut nb = Node::start(&b, &entry, &[&off, &evil], Kind::Honest).await;
    noff.round().await;
    let mut met = 0;
    for _ in 0..30 {
        let r = nb.round().await.round;
        assert_eq!((r.added, r.bad, r.quiet), (0, 0, r.peers));
        met += r.peers;
        if met >= 2 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(met >= 2, "the nodes never met");
    assert_eq!(nb.m.status().banned_peers, 0);

    let mut nevil = Node::start(&evil, &entry, &[], Kind::Altering).await;
    nevil.round().await;
    let mut bad = 0;
    for _ in 0..50 {
        bad += nb.round().await.round.bad;
        if nb.m.status().banned_peers == 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert_eq!((bad, nb.m.status().banned_peers), (3, 1));
    assert_eq!(nb.store.size().0, 0);
    assert!(!b.dir.join("ledger").exists());
}
