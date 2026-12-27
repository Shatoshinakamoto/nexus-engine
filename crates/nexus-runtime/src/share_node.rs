//! File: crates/nexus-runtime/src/share_node.rs
//!
//! Purpose: community package seeding and fetching inside `nexus-runtime serve` (community sharing hub plan row
//! CSH-12b, docs/roadmap/COMMUNITY-SHARING-HUB-PLAN.md). It joins the two halves built earlier: the block store,
//! block protocol and resumable fetch engine of crate `nexus-share`, and the swarm sessions and community server of
//! crate `nexus-swarm`. The swarm manager gets a [`DiskAnswer`] as its community hook (blocks served to peers);
//! [`fetch_package`] downloads a package's blocks from community seeders over authenticated swarm sessions and
//! installs it after the full manifest and content checks.
//!
//! Inputs/outputs and trust boundaries:
//! - Local: the block store folder `swarm/share-blocks/` next to the swarm settings (owner-only), signed package
//!   manifests chosen by the user, and the install folder (must not exist yet).
//! - Network: block requests from peers (untrusted bytes, answered by `nexus_share::exchange::serve`) and block
//!   answers from peers (untrusted until each block is hashed against its CID).
//!
//! Security controls:
//! - Deny by default (NIST AC-3, SWM-SR-7): the hook is installed only while the user's `share_community` switch
//!   is on; the swarm layer checks the switch, consent, kill switch and peer scope again on every request.
//! - Integrity (CWE-345, NIST SI-7): the manifest signature is verified before anything is fetched; every block is
//!   hashed against its CID by the fetch engine and again by the store; the install re-checks the whole DAG and the
//!   file list against the signed manifest (`install_from_blocks`). A peer that sends one bad block is banned for
//!   the fetch and gets a strike in the swarm manager (three strikes and it is refused).
//! - Resource limits (CWE-400, CWE-770): seeding store capped (20 GB by default, plan decision CSH-D3); fetch and
//!   install capped by `InstallLimits`; at most 8 requests in flight per peer; one shared upload cap in the swarm
//!   layer.
//! - No path from a peer is ever used as a file name: store files are named by CID text (CWE-22).
//!
//! Dependencies: nexus-share (block store, protocol, fetch engine, install), nexus-swarm (community hook and
//! sessions), nexus-pq-sign (signature policy), tokio (blocking fetch threads drive async session requests).

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use nexus_bench::swarm::{self as bench, RecordStore};
use nexus_distil::swarm as distil;
use nexus_pq_sign::hybrid::Policy;
use nexus_share::blocks::{Blocks, DiskBlocks};
use nexus_share::exchange::{self, Access, BlockPeer, FetchLimits, FetchReport};
use nexus_share::publish::InstallLimits;
use nexus_swarm::community::{self, BlockAccess, BlockAnswer, CommunityHook};
use nexus_swarm::manager::FetchHandle;
use nexus_swarm::transport::Session;

/// Default seeding cap for the block store (plan decision CSH-D3: 20 GB).
pub const DEFAULT_STORE_BYTES: u64 = 20_000_000_000;

/// The block store folder for a swarm state folder.
pub fn store_dir(swarm_dir: &Path) -> PathBuf {
    swarm_dir.join("share-blocks")
}

/// Serves block requests from a [`DiskBlocks`] store (the swarm community hook).
pub struct DiskAnswer {
    store: Arc<DiskBlocks>,
    /// Benchmark records, only while the person shares them (NBS-34).
    records: Option<Arc<RecordStore>>,
    /// Training records, only while the person shares them (DST-9).
    training: Option<Arc<RecordStore>>,
}

impl DiskAnswer {
    /// Wraps `store`.
    pub fn new(store: Arc<DiskBlocks>) -> Self {
        Self {
            store,
            records: None,
            training: None,
        }
    }

    /// Also answers benchmark record requests from `records` (NBS-34).
    pub fn with_records(mut self, records: Option<Arc<RecordStore>>) -> Self {
        self.records = records;
        self
    }

    /// Also answers training record requests from `training` (DST-9).
    pub fn with_training(mut self, training: Option<Arc<RecordStore>>) -> Self {
        self.training = training;
        self
    }
}

impl BlockAnswer for DiskAnswer {
    /// Maps the swarm layer's decision to the protocol's and answers from the store.
    ///
    /// # Security
    /// A denied request is answered `denied` without touching the store (CWE-200); a busy one `busy`.
    fn answer(&self, req: &[u8], access: BlockAccess) -> Vec<u8> {
        // NBS-34, DST-9: without a record store (switch off) these types get the answer an older node gives.
        let records = match req.get(1) {
            Some(&bench::TYPE_LIST | &bench::TYPE_GET) => Some(&self.records),
            Some(&distil::TYPE_LIST | &distil::TYPE_GET) => Some(&self.training),
            _ => None,
        };
        if let Some(records) = records {
            return match records {
                Some(r) => r.serve(
                    req,
                    access != BlockAccess::Deny,
                    access == BlockAccess::Busy,
                ),
                None => vec![exchange::Status::BadRequest as u8],
            };
        }
        let a = match access {
            BlockAccess::Allow => Access::Allow,
            BlockAccess::Deny => Access::Deny,
            BlockAccess::Busy => Access::Busy,
        };
        let answer = exchange::serve(self.store.as_ref(), req, a);
        // CSH-52: remember when an item was asked for. A download begins with the top block, which is a folder node.
        if access == BlockAccess::Allow && answer.first() == Some(&(exchange::Status::Ok as u8)) {
            if let Some(c) = exchange::asked_block(req) {
                if c.codec == nexus_share::cid::CODEC_DAG_PB {
                    self.store.touch(&c);
                }
            }
        }
        answer
    }
}

/// Opens (or creates, owner-only) the block store under `swarm_dir` with a byte cap.
///
/// # Errors
/// The `DiskBlocks::open` codes (for example a symlinked folder is refused).
pub fn open_store(swarm_dir: &Path, max_bytes: u64) -> Result<Arc<DiskBlocks>, String> {
    DiskBlocks::open(&store_dir(swarm_dir), max_bytes).map(Arc::new)
}

/// The community hook for the swarm manager, serving `store`.
pub fn hook(store: Arc<DiskBlocks>) -> CommunityHook {
    hook_with(store, None, None)
}

/// As [`hook`], also serving benchmark records (NBS-34) and training records (DST-9) when their stores are given.
pub fn hook_with(
    store: Arc<DiskBlocks>,
    records: Option<Arc<RecordStore>>,
    training: Option<Arc<RecordStore>>,
) -> CommunityHook {
    let answer = DiskAnswer::new(store)
        .with_records(records)
        .with_training(training);
    CommunityHook(Arc::new(answer))
}

/// Adds every block of a package's `content.car` to the store so peers can fetch it (seeding).
///
/// # Errors
/// CAR reader codes, `read_failed`, and the store's `write` codes (`store_full` at the cap).
pub fn seed_package(store: &dyn Blocks, package_dir: &Path) -> Result<(String, usize), String> {
    // SECURITY / licence (CSH-22): only a verified package whose licence allows full copies is served to peers;
    // pointer-only items (gated or no-redistribute models) are never seeded.
    let mbytes = std::fs::read(package_dir.join("manifest.json")).map_err(|_| "read_failed")?;
    let v =
        nexus_share::manifest::verify_bytes(&mbytes, nexus_pq_sign::hybrid::Policy::from_env())?;
    nexus_share::licence::may_seed(&v.manifest)?;
    let f = std::fs::File::open(package_dir.join("content.car")).map_err(|_| "read_failed")?;
    let (root, n) = nexus_share::blocks::seed_car(
        store,
        std::io::BufReader::new(f),
        nexus_share::car::ReadLimits {
            max_total_bytes: DEFAULT_STORE_BYTES,
            max_blocks: 1 << 24,
        },
    )?;
    Ok((root.to_string(), n))
}

/// One swarm session seen as a block peer by the (blocking) fetch engine.
struct SessionPeer {
    name: String,
    session: Session,
    rt: tokio::runtime::Handle,
}

impl BlockPeer for SessionPeer {
    fn name(&self) -> String {
        self.name.clone()
    }

    /// Sends one request and waits for the answer. Runs on a fetch engine thread (never a tokio worker), so
    /// `block_on` is allowed here.
    fn request(&self, req: &[u8]) -> Result<Vec<u8>, String> {
        self.rt
            .block_on(community::request(&self.session, req))
            .map_err(String::from)
    }
}

/// What [`fetch_package`] did.
#[derive(Debug, Clone, serde::Serialize)]
pub struct FetchOutcome {
    pub manifest_cid: String,
    pub root_cid: String,
    pub peers_tried: usize,
    pub report: FetchReport,
    pub installed_to: String,
}

/// Fetches the package described by the signed `manifest_bytes` from community seeders and installs it into the
/// new folder `to`; the fetched blocks stay in `store`, so this node seeds the package afterwards.
///
/// # Errors
/// Manifest codes (checked before any network use), `no_peers` when no seeder answered, the fetch engine codes
/// (`no_peers_left`, caps), and the install codes. On an install failure `to` is removed.
///
/// # Security
/// Banned peers (bad blocks) are reported to the swarm manager as strikes.
pub async fn fetch_package(
    net: &FetchHandle,
    store: Arc<DiskBlocks>,
    manifest_bytes: Vec<u8>,
    to: PathBuf,
    policy: Policy,
    lim: InstallLimits,
    deadline: Duration,
) -> Result<FetchOutcome, String> {
    // SECURITY: verify the signed manifest before touching the network (CWE-345).
    let v = nexus_share::manifest::verify_bytes(&manifest_bytes, policy)?;
    let root = nexus_share::cid::Cid::parse(&v.manifest.root_cid).map_err(|_| "bad_cid")?;
    if to.exists() {
        return Err("out_exists".into());
    }
    let sessions = net.community_sessions(deadline).await;
    if sessions.is_empty() {
        return Err("no_peers".into());
    }
    let rt = tokio::runtime::Handle::current();
    let peers: Vec<SessionPeer> = sessions
        .into_iter()
        .map(|s| SessionPeer {
            name: hex::encode(s.peer_key()),
            session: s,
            rt: rt.clone(),
        })
        .collect();
    let tried = peers.len();
    let fl = FetchLimits {
        max_total_bytes: lim.max_total_bytes,
        max_blocks: lim.max_blocks,
        per_peer: 8,
    };
    let st = Arc::clone(&store);
    let (report, peers) = tokio::task::spawn_blocking(move || {
        let refs: Vec<&dyn BlockPeer> = peers.iter().map(|p| p as &dyn BlockPeer).collect();
        let (r, banned) = exchange::fetch_from_with_bans(st.as_ref(), root, &refs, fl);
        (r, banned, peers)
    })
    .await
    .map_err(|_| "join_failed")
    .map(|(r, b, p)| ((r, b), p))?;
    let (report, banned) = report;
    for p in &peers {
        p.session.close();
    }
    // SECURITY: a peer that sent a bad block gets a strike in the swarm manager, also when the fetch failed
    // (SWM-SR-6; three strikes and it is refused).
    for b in &banned {
        if let Ok(k) = hex::decode(b) {
            if let Ok(k) = <[u8; 32]>::try_from(k.as_slice()) {
                net.report_bad_peer(k);
            }
        }
    }
    let report = report?;
    let st = Arc::clone(&store);
    let to2 = to.clone();
    let v = tokio::task::spawn_blocking(move || {
        nexus_share::publish::install_from_blocks(&manifest_bytes, st.as_ref(), &to2, policy, lim)
    })
    .await
    .map_err(|_| "join_failed")??;
    Ok(FetchOutcome {
        manifest_cid: v.manifest_cid.to_string(),
        root_cid: root.to_string(),
        peers_tried: tried,
        report,
        installed_to: to.display().to_string(),
    })
}
