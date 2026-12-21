// =============================================================================
// File: crates/nexus-swarm/src/manager.rs
// Purpose: The swarm manager (peer swarm plan SWM-9): after the user's consent it starts everything the earlier
//          tasks built — one UDP socket, STUN, the QUIC endpoint, LAN discovery, rendezvous registration and lookup,
//          the slice server and directory — joins the swarm of every model it is given, fetches models from peers
//          on request, seeds what it holds within the user's caps, leaves a swarm when its model goes away, and
//          stops everything under the kill switch.
// Inputs:  the user's settings (consent, switches, caps, STUN and rendezvous lists, trusted peers), this node's
//          identity, the models the runtime chooses to share (manifest + files), fetch requests.
// Outputs: running network tasks, adverts, downloaded models, a status view.
// Security controls:
//   - Starts only with consent and a released kill switch; every task stops when the kill switch is engaged
//     (SWM-D3, SWM-SR-7, NIST SC-24).
//   - Private LAN addresses are dialed only for peers heard on the LAN; peers learned from a rendezvous or another
//     peer are dialed on public addresses only (CWE-918, SWM-SR-8).
//   - The rendezvous key is pinned from settings (`<node id>@host:port`), like any peer (CWE-295).
//   - Peers that sent a bad slice collect strikes; at three they are refused for the life of the manager
//     (SWM-SR-6, SWM-SR-9).
//   - Downloads are capped by `max_disk_mb` and uploads by `max_upload_kbps` (SWM-D10, CWE-400, CWE-770).
//   - Status shows the public address only redacted (port only) unless asked for the full value (CWE-200).
// Dependencies: crate modules only.
// =============================================================================

use std::collections::HashMap;
use std::net::{Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use crate::advert::{self, ModelEntry};
use crate::capability::{Capability, CapabilitySwitches};
use crate::discovery::{self, Directory, PeerEntry, PeerTable, SeqCounter};
use crate::exchange::{self, Download, DownloadOptions, Report, SliceServer};
use crate::identity::NodeIdentity;
use crate::manifest::Manifest;
use crate::relay;
use crate::settings::{kill, parse_rendezvous, SwarmSettings};
use crate::topic;
use crate::transport::{EndpointOptions, Session, SwarmEndpoint};

/// Strikes after which a peer is refused.
pub const MAX_STRIKES: u32 = 3;
/// Peers dialed at once for one fetch.
const FETCH_PEERS: usize = 8;

/// Why the manager could not do something (fixed codes).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ManagerError {
    #[error("swarm-disabled")]
    Disabled,
    #[error("swarm-killed")]
    Killed,
    #[error("swarm-socket")]
    Socket,
    #[error("swarm-transport")]
    Transport,
    #[error("swarm-no-peers")]
    NoPeers,
    #[error("{0}")]
    Exchange(#[from] exchange::ExchangeError),
    #[error("{0}")]
    Topic(#[from] topic::TopicError),
}

/// How the manager runs.
#[derive(Debug, Clone)]
pub struct ManagerConfig {
    pub settings: SwarmSettings,
    pub identity: Arc<NodeIdentity>,
    /// Folder for the advert counter (normally `swarm/` next to the settings file).
    pub state_dir: PathBuf,
    /// Local address to bind (default `0.0.0.0:<settings.port>`).
    pub bind: SocketAddr,
    /// LAN multicast group and port, or `None` for no LAN discovery.
    pub lan: Option<(Ipv4Addr, u16)>,
    /// How often to announce and refresh rendezvous registrations.
    pub announce_every: Duration,
    /// Whether the OGEC output gate is ready (from the runtime).
    pub ogec_gate_ready: bool,
    /// Lab mode: loopback and private addresses everywhere, no public STUN. Tests only.
    pub lab: bool,
    /// Lab only (ignored outside `lab`): skip direct dials so tests exercise the relay path (`SWM-12`).
    pub relay_only: bool,
    /// SECURITY-WARNING: INSECURE — DEV ONLY (`SWM-13`, 2026-12-07). Lets the key-pinned `rendezvous` and `relays`
    /// entries sit at private LAN addresses (RFC 1918, link-local, unique-local; never loopback), so two nodes on
    /// different NATs of one machine or site can meet at a server on the LAN. Public STUN, peer dials (public only)
    /// and everything else stay as in real use. Set by the operator only (the runtime reads
    /// `NEXUS_SWARM_PRIVATE_SERVERS=1`); never from `swarm.json` or an HTTP route, so a settings writer cannot turn
    /// it on (CWE-918, NIST SC-7).
    pub private_servers: bool,
    /// The runtime's stage runner for distributed inference (`SWM-11`). `None` = this node runs no stages for
    /// peers; with `Some`, stages are still served only while `swarm.inference.enabled` and the peer scope allow it.
    pub stages: Option<crate::stage::StageHooks>,
    /// Swarm grants this node holds (ADR-038 E10 / E9d). The runtime keeps its own handle to add and revoke grants;
    /// the stage and topic servers check them on every request.
    pub grants: Arc<crate::grant::GrantStore>,
    /// The runtime's community block store (`CSH-12b`). `None` = this node seeds no community packages; with
    /// `Some`, blocks are still served only while `share.community` is on (checked on every request) and the node
    /// lists itself under [`crate::community::community_swarm`] only while that switch is advertisable.
    pub community: Option<crate::community::CommunityHook>,
}

impl ManagerConfig {
    /// Defaults for real use from the user's settings.
    pub fn new(settings: SwarmSettings, identity: Arc<NodeIdentity>, state_dir: PathBuf) -> Self {
        let bind = SocketAddr::from((Ipv4Addr::UNSPECIFIED, settings.port));
        Self {
            settings,
            identity,
            state_dir,
            bind,
            lan: Some((discovery::LAN_GROUP_V4, discovery::LAN_PORT)),
            announce_every: discovery::ANNOUNCE_EVERY,
            ogec_gate_ready: false,
            lab: false,
            relay_only: false,
            private_servers: false,
            stages: None,
            grants: Arc::new(crate::grant::GrantStore::new()),
            community: None,
        }
    }
}

/// The first address of `addrs` in the swarm socket's family (`v4` = IPv4), or `None`.
///
/// Resolvers may list IPv6 first (seen on Windows for the default STUN servers, `SWM-13`); an IPv4 socket cannot
/// send to it, so taking the first entry blindly left the public address unknown.
fn first_of_family(addrs: &[SocketAddr], v4: bool) -> Option<SocketAddr> {
    addrs.iter().copied().find(|a| a.is_ipv4() == v4)
}

/// A model this node is in the swarm of.
#[derive(Debug, Clone)]
struct Joined {
    files: Vec<PathBuf>,
    /// The model's base digest (manifest `base_sha256`), for grant checks.
    base: [u8; 32],
    /// Transformer layers named in the manifest (`blk.N.*` groups), 0 when none; lets a grant issuer plan stages.
    layers: u32,
}

/// A model this node is in the swarm of, as [`SwarmManager::joined_models`] lists it.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct JoinedModel {
    pub swarm: [u8; 32],
    pub base: [u8; 32],
    /// The first file's name.
    pub name: String,
    /// Layers named in the manifest (`blk.N.*`), 0 when none.
    pub layers: u32,
}

/// Layers named in a manifest: one more than the largest `N` of a `blk.N.*` slice group (bounded, CWE-20).
pub fn manifest_layers(m: &Manifest) -> u32 {
    m.slices
        .iter()
        .filter_map(|s| {
            s.group
                .strip_prefix("blk.")?
                .split('.')
                .next()?
                .parse::<u32>()
                .ok()
        })
        .filter(|n| *n < 65_536)
        .map(|n| n + 1)
        .max()
        .unwrap_or(0)
}

/// What the manager is doing, for the status route and the desktop.
#[derive(Debug, Clone, serde::Serialize)]
pub struct ManagerStatus {
    pub node_id: String,
    pub running: bool,
    pub peers: usize,
    pub swarms: Vec<String>,
    /// Public address from STUN, redacted to the port.
    pub public_address: Option<String>,
    pub banned_peers: usize,
    /// Bytes downloaded by the swarm and kept, counted against `max_disk_mb`.
    pub downloaded_bytes: u64,
    /// Whether this node is registered at a NEXUS relay right now (`SWM-12`).
    pub relay_connected: bool,
}

struct Inner {
    cfg: ManagerConfig,
    switches: CapabilitySwitches,
    endpoint: Arc<SwarmEndpoint>,
    table: Arc<PeerTable>,
    slices: Arc<SliceServer>,
    /// Blob topics this node holds (`SWM-14`).
    topics: Arc<topic::TopicServer>,
    /// Topics this node pulls, with their subscriber.
    subs: Mutex<HashMap<[u8; 32], Subscription>>,
    joined: Mutex<HashMap<[u8; 32], Joined>>,
    public: Mutex<Option<SocketAddr>>,
    lan_addr: Option<SocketAddr>,
    strikes: Mutex<HashMap<[u8; 32], u32>>,
    /// Bytes this manager has downloaded and kept, counted against `max_disk_mb` (SWM-D10).
    downloaded: std::sync::atomic::AtomicU64,
    seq: SeqCounter,
    /// Proof-of-work nonce for this node's key, minted once at start (NT-10).
    work: Option<u64>,
    /// This node's fit facts for its adverts (RTM-19), read once at start when `advert_fit` is on.
    fit: Option<crate::fit_route::FitSummary>,
    tasks: Mutex<Vec<tokio::task::JoinHandle<()>>>,
    /// The session to the relay this node is registered at, used to call peers it cannot reach directly (`SWM-12`).
    relay: Mutex<Option<Session>>,
    /// Inference stages served to peers (`SWM-11`), when the runtime gave a backend.
    stages: Option<Arc<crate::stage::StageServer>>,
    /// Community package blocks served to peers (`CSH-12b`), when the runtime gave a store.
    community: Option<Arc<crate::community::CommunityServer>>,
}

/// One pulled topic: where verified blobs go and which ones were already delivered (bounded).
struct Subscription {
    /// What the topic carries: decides the capability peers must offer and the blob size cap (SWM-17).
    kind: topic::TopicKind,
    tx: tokio::sync::mpsc::Sender<topic::ReceivedBlob>,
    seen: std::collections::HashSet<[u8; 32]>,
    order: std::collections::VecDeque<[u8; 32]>,
}

impl Subscription {
    /// Remember a delivered blob; the oldest are forgotten past 4096 (CWE-400).
    fn remember(&mut self, sha: [u8; 32]) {
        if self.seen.insert(sha) {
            self.order.push_back(sha);
            if self.order.len() > 4096 {
                if let Some(old) = self.order.pop_front() {
                    self.seen.remove(&old);
                }
            }
        }
    }
}

/// A cloneable handle for downloads (see [`SwarmManager::fetch_handle`]).
#[derive(Clone)]
pub struct FetchHandle {
    inner: Arc<Inner>,
}

impl std::fmt::Debug for FetchHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FetchHandle").finish_non_exhaustive()
    }
}

impl FetchHandle {
    /// Same as [`SwarmManager::fetch`].
    ///
    /// # Errors
    /// As [`SwarmManager::fetch`].
    pub async fn fetch(
        &self,
        swarm: [u8; 32],
        dest: &Path,
        names: Vec<String>,
        deadline: Duration,
    ) -> Result<Report, ManagerError> {
        self.inner.fetch(swarm, dest, names, deadline).await
    }

    /// Same as [`SwarmManager::community_sessions`].
    pub async fn community_sessions(&self, deadline: Duration) -> Vec<Session> {
        self.inner.community_sessions(deadline).await
    }

    /// Same as [`SwarmManager::report_bad_blob`]: a strike for a peer that sent data failing the caller's checks
    /// (for example a community block that did not match its CID).
    pub fn report_bad_peer(&self, node: [u8; 32]) {
        self.inner.strike(node);
    }

    /// Same as [`SwarmManager::open_stage`].
    ///
    /// # Errors
    /// As [`SwarmManager::open_stage`].
    pub async fn open_stage(
        &self,
        swarm: [u8; 32],
        layers: std::ops::Range<u32>,
        dim: u32,
        deadline: Duration,
    ) -> Result<crate::stage::RemoteStage, ManagerError> {
        self.inner
            .open_stage(swarm, layers, dim, deadline, None, &[])
            .await
    }

    /// As `open_stage`, asking the stage peer to run activation gate `gate` (`SWM-17`, for example `sffn=0.75`).
    /// Peers that refuse the gate are skipped like peers that refuse the stage.
    pub async fn open_stage_gated(
        &self,
        swarm: [u8; 32],
        layers: std::ops::Range<u32>,
        dim: u32,
        deadline: Duration,
        gate: Option<&str>,
    ) -> Result<crate::stage::RemoteStage, ManagerError> {
        self.inner
            .open_stage(swarm, layers, dim, deadline, gate, &[])
            .await
    }

    /// As `open_stage_gated`, leaving out the peers in `exclude` (`SWM-16` failover: the peer that just failed a
    /// stage is not asked again for the same generation).
    pub async fn open_stage_excluding(
        &self,
        swarm: [u8; 32],
        layers: std::ops::Range<u32>,
        dim: u32,
        deadline: Duration,
        gate: Option<&str>,
        exclude: &[[u8; 32]],
    ) -> Result<crate::stage::RemoteStage, ManagerError> {
        self.inner
            .open_stage(swarm, layers, dim, deadline, gate, exclude)
            .await
    }
}

/// The running swarm manager. Dropping it stops its tasks.
pub struct SwarmManager {
    inner: Arc<Inner>,
}

impl std::fmt::Debug for SwarmManager {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SwarmManager")
            .field("node", &self.inner.cfg.identity.node_id())
            .finish_non_exhaustive()
    }
}

/// The address the OS would use for the LAN (no packet is sent: `connect` on UDP only picks a route).
fn lan_ip() -> Option<std::net::IpAddr> {
    let s = std::net::UdpSocket::bind("0.0.0.0:0").ok()?;
    s.connect("192.0.2.1:9").ok()?;
    let ip = s.local_addr().ok()?.ip();
    crate::addr::is_lan_ip(ip).then_some(ip)
}

impl SwarmManager {
    /// Start the swarm. Must run inside a tokio runtime.
    ///
    /// # Errors
    /// [`ManagerError::Disabled`] without consent, [`ManagerError::Killed`] under the kill switch, socket or
    /// transport errors.
    pub async fn start(cfg: ManagerConfig) -> Result<Self, ManagerError> {
        let switches = cfg.settings.switches(cfg.ogec_gate_ready);
        if kill::is_engaged() {
            return Err(ManagerError::Killed);
        }
        if !switches.enabled {
            return Err(ManagerError::Disabled);
        }
        let std_sock = std::net::UdpSocket::bind(cfg.bind).map_err(|_| ManagerError::Socket)?;
        std_sock
            .set_nonblocking(true)
            .map_err(|_| ManagerError::Socket)?;
        // STUN first, on the same socket QUIC will use, so peers see the same mapping (SWM-6).
        let mut public = None;
        if !cfg.lab {
            let tsock = tokio::net::UdpSocket::from_std(
                std_sock.try_clone().map_err(|_| ManagerError::Socket)?,
            )
            .map_err(|_| ManagerError::Socket)?;
            let opts = crate::client::QueryOptions {
                total_timeout: Duration::from_secs(4),
                ..Default::default()
            };
            // SWM-13 (PC run 2026-12-07): Windows resolvers list IPv6 first, and an IPv4 socket cannot send to an
            // IPv6 server, so pick the first address of the socket's own family.
            let family_v4 = cfg.bind.is_ipv4();
            for s in cfg.settings.stun_servers.iter().take(3) {
                let Ok(addrs) = crate::client::resolve_server(s, false).await else {
                    continue;
                };
                let Some(a) = first_of_family(&addrs, family_v4) else {
                    continue;
                };
                if let Ok(p) = crate::client::binding(&tsock, a, &opts).await {
                    public = Some(p);
                    break;
                }
            }
            drop(tsock);
        }
        let local = std_sock.local_addr().map_err(|_| ManagerError::Socket)?;
        let options = EndpointOptions {
            lab: cfg.lab,
            allow_lan: cfg.settings.lan_listen,
            ..Default::default()
        };
        let endpoint = Arc::new(
            SwarmEndpoint::bind(std_sock, Arc::clone(&cfg.identity), &switches, options)
                .map_err(|_| ManagerError::Transport)?,
        );
        let lan_addr = if cfg.lab {
            Some(local)
        } else {
            lan_ip().map(|ip| SocketAddr::new(ip, local.port()))
        };
        let table = Arc::new(PeerTable::new(cfg.identity.public_key(), 10_000));
        table.set_min_work_bits(cfg.settings.min_peer_work_bits);
        // NT-10: mint the key's stamp once, off the async threads (bounded tries, see work::mint).
        let work = match cfg.settings.advert_work_bits {
            0 => None,
            bits => {
                let key = cfg.identity.public_key();
                let n = tokio::task::spawn_blocking(move || {
                    crate::work::mint(&key, bits, crate::work::default_tries(bits))
                })
                .await
                .map_err(|_| ManagerError::Transport)?;
                Some(n.ok_or(ManagerError::Transport)?)
            }
        };
        let slices = Arc::new(SliceServer::new(
            switches.clone(),
            cfg.settings.trusted_set(),
            cfg.settings.max_upload_kbps,
        ));
        let topics = Arc::new(
            topic::TopicServer::new(Arc::clone(&slices)).with_grants(Arc::clone(&cfg.grants)),
        );
        let stages = cfg.stages.clone().map(|h| {
            Arc::new(
                crate::stage::StageServer::new(
                    h.backend,
                    switches.clone(),
                    cfg.settings.trusted_set(),
                    h.audit,
                )
                .with_grants(Arc::clone(&cfg.grants)),
            )
        });
        // CSH-12b: the server shares the slice server's switches, trusted list and upload cap.
        let community = cfg.community.clone().map(|h| {
            Arc::new(crate::community::CommunityServer::new(
                Arc::clone(&slices),
                h.0,
            ))
        });
        std::fs::create_dir_all(&cfg.state_dir).map_err(|_| ManagerError::Socket)?;
        // RTM-19: opt-in fit facts; a missing or bad file leaves them out (the node still runs).
        let fit = if cfg.settings.advert_fit {
            crate::fit_route::load_summary(&cfg.state_dir.join("fit-summary.json"))
        } else {
            None
        };
        let seq = SeqCounter::open(&cfg.state_dir.join("advert-seq"));
        let inner = Arc::new(Inner {
            cfg,
            switches,
            endpoint,
            table,
            slices,
            topics,
            subs: Mutex::new(HashMap::new()),
            joined: Mutex::new(HashMap::new()),
            public: Mutex::new(public),
            lan_addr,
            strikes: Mutex::new(HashMap::new()),
            downloaded: std::sync::atomic::AtomicU64::new(0),
            seq,
            work,
            fit,
            tasks: Mutex::new(Vec::new()),
            relay: Mutex::new(None),
            stages,
            community,
        });
        let m = Self { inner };
        m.spawn_tasks()?;
        Ok(m)
    }

    fn spawn_tasks(&self) -> Result<(), ManagerError> {
        let mut tasks = Vec::new();
        // Accept loop: serve slices and the directory (peer exchange) to every authenticated caller.
        let inner = Arc::clone(&self.inner);
        let directory = Arc::new(Directory::new(Arc::clone(&inner.table), false, || {
            !kill::is_engaged()
        }));
        let dir = Arc::clone(&directory);
        tasks.push(tokio::spawn(async move {
            while let Some(s) = inner.endpoint.accept().await {
                inner.serve(s, &dir);
            }
        }));
        // Relay: stay registered at the first reachable pinned relay and serve relayed callers like direct ones.
        if !self.inner.cfg.settings.relays.is_empty() {
            let inner = Arc::clone(&self.inner);
            tasks.push(tokio::spawn(async move {
                loop {
                    if !kill::is_engaged() {
                        inner.relay_round(&directory).await;
                    }
                    tokio::time::sleep(Duration::from_secs(5)).await;
                }
            }));
        }
        // LAN discovery: listen (and announce, since the manager runs only with consent).
        if let (true, Some((group, port))) =
            (self.inner.cfg.settings.lan_listen, self.inner.cfg.lan)
        {
            let sock =
                Arc::new(discovery::lan_socket(group, port).map_err(|_| ManagerError::Socket)?);
            tasks.push(tokio::spawn(discovery::lan_listen(
                Arc::clone(&sock),
                Arc::clone(&self.inner.table),
            )));
            let inner = Arc::clone(&self.inner);
            let every = self.inner.cfg.announce_every;
            tasks.push(tokio::spawn(discovery::lan_announce(
                sock,
                SocketAddr::from((group, port)),
                every,
                || !kill::is_engaged(),
                move || inner.advert(),
            )));
        }
        // Rendezvous: register this node's advert and look up every joined swarm.
        if !self.inner.cfg.settings.rendezvous.is_empty() {
            let inner = Arc::clone(&self.inner);
            tasks.push(tokio::spawn(async move {
                loop {
                    if !kill::is_engaged() {
                        inner.rendezvous_round().await;
                    }
                    tokio::time::sleep(inner.cfg.announce_every).await;
                }
            }));
        }
        // Kill switch: stop every task (the endpoint closes itself).
        let inner = Arc::clone(&self.inner);
        let mut rx = kill::subscribe();
        tasks.push(tokio::spawn(async move {
            loop {
                if *rx.borrow_and_update() {
                    inner.abort_tasks();
                    return;
                }
                if rx.changed().await.is_err() {
                    return;
                }
            }
        }));
        self.inner
            .tasks
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .extend(tasks);
        Ok(())
    }

    /// Join a model's swarm and seed it (if seeding is on): `manifest` must have been built from `files` by this
    /// node. Returns the swarm id.
    pub fn share(&self, manifest: Manifest, files: Vec<PathBuf>) -> Result<[u8; 32], ManagerError> {
        self.inner.share(manifest, files)
    }

    /// Leave a swarm (the model was deleted or the user stopped sharing it).
    pub fn leave(&self, swarm: &[u8; 32]) {
        self.inner.slices.remove(swarm);
        self.inner
            .joined
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .remove(swarm);
    }

    /// Leave every swarm whose files are gone.
    pub fn leave_missing(&self) -> usize {
        let gone: Vec<[u8; 32]> = self
            .inner
            .joined
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .iter()
            .filter(|(_, j)| j.files.iter().any(|f| !f.is_file()))
            .map(|(k, _)| *k)
            .collect();
        gone.iter().for_each(|s| self.leave(s));
        gone.len()
    }

    /// The swarms this node is in.
    pub fn swarms(&self) -> Vec<[u8; 32]> {
        self.inner
            .joined
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .keys()
            .copied()
            .collect()
    }

    /// The table of peers heard so far.
    pub fn peers(&self) -> &Arc<PeerTable> {
        &self.inner.table
    }

    /// This node's endpoint (for tests and the runtime).
    pub fn endpoint(&self) -> &Arc<SwarmEndpoint> {
        &self.inner.endpoint
    }

    /// A fresh signed advert for this node, or `None` if it cannot be built.
    pub fn advert(&self) -> Option<Vec<u8>> {
        self.inner.advert()
    }

    /// Run one rendezvous round now (also done every `announce_every`).
    pub async fn refresh(&self) {
        self.inner.rendezvous_round().await;
    }

    /// Download the model of `swarm` from peers into `dest` as `names`, then seed it.
    ///
    /// # Errors
    /// [`ManagerError::NoPeers`] when no peer could be reached; exchange errors otherwise.
    ///
    /// # Security
    /// Disk cap from `max_disk_mb`; peers that lie get strikes (SWM-SR-6).
    pub async fn fetch(
        &self,
        swarm: [u8; 32],
        dest: &Path,
        names: Vec<String>,
        deadline: Duration,
    ) -> Result<Report, ManagerError> {
        self.inner.fetch(swarm, dest, names, deadline).await
    }

    /// Open layers `layers` of the model of `swarm` on a peer that offers `run.cube.stage` for it (`SWM-11`).
    /// Peers are found like a fetch (LAN, then the rendezvous); direct dials first, then the relay.
    ///
    /// # Errors
    /// [`ManagerError::NoPeers`] when no peer offering stages could be reached or every one refused.
    ///
    /// # Security
    /// The peer is authenticated by its advert key; it sees this sequence's residuals (`SWM-D7`). The kill switch
    /// stops it.
    pub async fn open_stage(
        &self,
        swarm: [u8; 32],
        layers: std::ops::Range<u32>,
        dim: u32,
        deadline: Duration,
    ) -> Result<crate::stage::RemoteStage, ManagerError> {
        self.inner
            .open_stage(swarm, layers, dim, deadline, None, &[])
            .await
    }

    /// As `open_stage`, asking the stage peer to run activation gate `gate` (`SWM-17`, for example `sffn=0.75`).
    /// Peers that refuse the gate are skipped like peers that refuse the stage.
    pub async fn open_stage_gated(
        &self,
        swarm: [u8; 32],
        layers: std::ops::Range<u32>,
        dim: u32,
        deadline: Duration,
        gate: Option<&str>,
    ) -> Result<crate::stage::RemoteStage, ManagerError> {
        self.inner
            .open_stage(swarm, layers, dim, deadline, gate, &[])
            .await
    }

    /// As `open_stage_gated`, leaving out the peers in `exclude` (`SWM-16` failover: the peer that just failed a
    /// stage is not asked again for the same generation).
    pub async fn open_stage_excluding(
        &self,
        swarm: [u8; 32],
        layers: std::ops::Range<u32>,
        dim: u32,
        deadline: Duration,
        gate: Option<&str>,
        exclude: &[[u8; 32]],
    ) -> Result<crate::stage::RemoteStage, ManagerError> {
        self.inner
            .open_stage(swarm, layers, dim, deadline, gate, exclude)
            .await
    }

    /// The swarm grants this node holds (ADR-038 E10 / E9d).
    pub fn grants(&self) -> Arc<crate::grant::GrantStore> {
        Arc::clone(&self.inner.cfg.grants)
    }

    /// This node's swarm public key.
    pub fn node_key(&self) -> [u8; 32] {
        self.inner.cfg.identity.public_key()
    }

    /// The swarms this node is in (swarm id, base digest, first file name, layer count), sorted by swarm id.
    pub fn joined_models(&self) -> Vec<JoinedModel> {
        let mut v: Vec<JoinedModel> = self
            .inner
            .joined
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .iter()
            .map(|(k, j)| JoinedModel {
                swarm: *k,
                base: j.base,
                name: j
                    .files
                    .first()
                    .and_then(|f| f.file_name())
                    .map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or_default(),
                layers: j.layers,
            })
            .collect();
        v.sort_unstable();
        v
    }

    /// A handle that can run [`FetchHandle::fetch`] without holding the manager (it does not stop the swarm when
    /// dropped).
    pub fn fetch_handle(&self) -> FetchHandle {
        FetchHandle {
            inner: Arc::clone(&self.inner),
        }
    }

    /// Publish a blob (a `.nxz` training update) on the topic of `base_sha256`. Returns its SHA-256.
    ///
    /// # Errors
    /// [`ManagerError::Killed`], [`ManagerError::Disabled`] when `share_nxu` is off, or
    /// [`ManagerError::Topic`] for size and room limits.
    pub fn publish_blob(
        &self,
        base_sha256: [u8; 32],
        bytes: Vec<u8>,
    ) -> Result<[u8; 32], ManagerError> {
        self.publish_kind(topic::TopicKind::Nxu, base_sha256, bytes)
    }

    /// Publish a signed `.nxn` profile on the profile topic of `base_sha256` (SWM-17). Returns its SHA-256.
    ///
    /// # Errors
    /// [`ManagerError::Killed`], [`ManagerError::Disabled`] when `share_nxn` is off, or [`ManagerError::Topic`]
    /// above 4 MiB or without room.
    ///
    /// # Security
    /// The swarm does not read the profile; receivers verify signature and base digest before using it.
    pub fn publish_profile(
        &self,
        base_sha256: [u8; 32],
        bytes: Vec<u8>,
    ) -> Result<[u8; 32], ManagerError> {
        self.publish_kind(topic::TopicKind::Nxn, base_sha256, bytes)
    }

    /// Share this node's redacted public diagnostics report on the one diagnostics topic (DIAG-6), replacing the
    /// report shared before, so a node holds at most one. Returns its SHA-256.
    ///
    /// # Errors
    /// [`ManagerError::Killed`], [`ManagerError::Disabled`] when `share_diag` is off, or [`ManagerError::Topic`]
    /// above 64 KiB.
    ///
    /// # Security
    /// The report is PUBLIC: any authenticated peer may read it. The caller must pass only a report built and
    /// checked by the runtime's redaction allow-list. Replacing (not adding) keeps what a node serves bounded.
    pub fn publish_diagnostics(&self, bytes: Vec<u8>) -> Result<[u8; 32], ManagerError> {
        if kill::is_engaged() {
            return Err(ManagerError::Killed);
        }
        if !self
            .inner
            .switches
            .advertisable(&topic::TopicKind::Diag.cap())
        {
            return Err(ManagerError::Disabled);
        }
        let t = topic::TopicKind::Diag.id(&topic::DIAG_BASE);
        // SECURITY: size check happens before the old report is dropped, so a refused report leaves the old one.
        if bytes.is_empty() || bytes.len() as u64 > topic::MAX_DIAG_BYTES {
            return Err(ManagerError::Topic(topic::TopicError::TooLarge));
        }
        self.inner.topics.clear(&t);
        self.publish_kind(topic::TopicKind::Diag, topic::DIAG_BASE, bytes)
    }

    /// Stop sharing this node's diagnostics report (when the user turns sharing off or deletes the log). Works even
    /// while the switch is off, so withdrawing can never be refused.
    pub fn withdraw_diagnostics(&self) {
        self.inner
            .topics
            .clear(&topic::TopicKind::Diag.id(&topic::DIAG_BASE));
    }

    /// Collect the public diagnostics reports other nodes share (DIAG-6). Each report arrives once, after its SHA-256
    /// and the 64 KiB cap are checked; drop the receiver to stop.
    ///
    /// # Errors
    /// [`ManagerError::Killed`], or [`ManagerError::Disabled`] when `share_diag` is off.
    ///
    /// # Security
    /// Reports come from strangers: the caller must validate each against the strict report schema and cap how
    /// many it keeps per node and in total.
    pub fn subscribe_diagnostics(
        &self,
    ) -> Result<tokio::sync::mpsc::Receiver<topic::ReceivedBlob>, ManagerError> {
        self.subscribe_kind(topic::TopicKind::Diag, topic::DIAG_BASE)
    }

    /// Share a signed site-learning bundle on the one sites topic (SL-7b). Returns its SHA-256. A node holds at
    /// most [`topic::MAX_HAVE`] blobs per topic; the caller replaces older bundles of the same site.
    ///
    /// # Errors
    /// [`ManagerError::Killed`], [`ManagerError::Disabled`] when `share_sites` is off, or [`ManagerError::Topic`]
    /// above 64 MiB or without room.
    ///
    /// # Security
    /// The swarm does not read bundles; receivers verify the Ed25519 signature and their own trusted-publisher list.
    pub fn publish_site_bundle(&self, bytes: Vec<u8>) -> Result<[u8; 32], ManagerError> {
        self.publish_kind(topic::TopicKind::Sites, topic::SITES_BASE, bytes)
    }

    /// Stop sharing one site bundle (replaced by a newer crawl, or the site was forgotten). Never refused.
    pub fn unpublish_site_bundle(&self, sha256: &[u8; 32]) -> bool {
        self.inner
            .topics
            .remove(&topic::TopicKind::Sites.id(&topic::SITES_BASE), sha256)
    }

    /// Stop sharing every site bundle this node published (switch turned off). Never refused.
    pub fn withdraw_site_bundles(&self) {
        self.inner
            .topics
            .clear(&topic::TopicKind::Sites.id(&topic::SITES_BASE));
    }

    /// Collect site bundles other nodes share (SL-7b). Each arrives once after its SHA-256 and the 64 MiB cap are
    /// checked; drop the receiver to stop.
    ///
    /// # Errors
    /// [`ManagerError::Killed`], or [`ManagerError::Disabled`] when `share_sites` is off.
    ///
    /// # Security
    /// Bundles come from strangers: the caller verifies signature + trusted publisher before importing, and calls
    /// [`SwarmManager::report_bad_blob`] only for a provably bad one (malformed or bad signature).
    pub fn subscribe_site_bundles(
        &self,
    ) -> Result<tokio::sync::mpsc::Receiver<topic::ReceivedBlob>, ManagerError> {
        self.subscribe_kind(topic::TopicKind::Sites, topic::SITES_BASE)
    }

    /// Share a signed embodied pack (EMB-15) on the one skills topic. Returns its SHA-256.
    ///
    /// # Errors
    /// [`ManagerError::Killed`], [`ManagerError::Disabled`] when `share_skills` is off, or [`ManagerError::Topic`]
    /// above 64 MiB or without room.
    ///
    /// # Security
    /// The swarm does not read packs; receivers verify the Ed25519 head, segment digests, Merkle root and their own
    /// trusted-publisher list.
    pub fn publish_skill_pack(&self, bytes: Vec<u8>) -> Result<[u8; 32], ManagerError> {
        self.publish_kind(topic::TopicKind::Skills, topic::SKILLS_BASE, bytes)
    }

    /// Stop sharing one embodied pack (replaced by a newer one). Never refused.
    pub fn unpublish_skill_pack(&self, sha256: &[u8; 32]) -> bool {
        self.inner
            .topics
            .remove(&topic::TopicKind::Skills.id(&topic::SKILLS_BASE), sha256)
    }

    /// Stop sharing every embodied pack this node published (switch turned off). Never refused.
    pub fn withdraw_skill_packs(&self) {
        self.inner
            .topics
            .clear(&topic::TopicKind::Skills.id(&topic::SKILLS_BASE));
    }

    /// Collect embodied packs other nodes share (EMB-15). Each arrives once after its SHA-256 and the 64 MiB cap
    /// are checked; drop the receiver to stop.
    ///
    /// # Errors
    /// [`ManagerError::Killed`], or [`ManagerError::Disabled`] when `share_skills` is off.
    ///
    /// # Security
    /// Packs come from strangers: the caller verifies before importing and calls
    /// [`SwarmManager::report_bad_blob`] only for a provably bad one.
    pub fn subscribe_skill_packs(
        &self,
    ) -> Result<tokio::sync::mpsc::Receiver<topic::ReceivedBlob>, ManagerError> {
        self.subscribe_kind(topic::TopicKind::Skills, topic::SKILLS_BASE)
    }

    /// Share a signed experience-memory lesson bundle (LRN-9b) on the one lessons topic. Returns its SHA-256.
    ///
    /// # Errors
    /// [`ManagerError::Killed`], [`ManagerError::Disabled`] when `share_lessons` is off, or [`ManagerError::Topic`]
    /// above 16 MiB or without room.
    ///
    /// # Security
    /// The swarm does not parse bundles; receivers verify the Ed25519 signature, secret-free constraints, and their
    /// own trusted-publisher list (`catdb.json`).
    pub fn publish_lesson_bundle(&self, bytes: Vec<u8>) -> Result<[u8; 32], ManagerError> {
        self.publish_kind(topic::TopicKind::Lessons, topic::LESSONS_BASE, bytes)
    }

    /// Stop sharing one lesson bundle (replaced by a newer one). Never refused.
    pub fn unpublish_lesson_bundle(&self, sha256: &[u8; 32]) -> bool {
        self.inner
            .topics
            .remove(&topic::TopicKind::Lessons.id(&topic::LESSONS_BASE), sha256)
    }

    /// Stop sharing every lesson bundle this node published (switch turned off). Never refused.
    pub fn withdraw_lesson_bundles(&self) {
        self.inner
            .topics
            .clear(&topic::TopicKind::Lessons.id(&topic::LESSONS_BASE));
    }

    /// Collect lesson bundles other nodes share (LRN-9b). Each arrives once after its SHA-256 and the 16 MiB cap
    /// are checked; drop the receiver to stop.
    ///
    /// # Errors
    /// [`ManagerError::Killed`], or [`ManagerError::Disabled`] when `share_lessons` is off.
    pub fn subscribe_lesson_bundles(
        &self,
    ) -> Result<tokio::sync::mpsc::Receiver<topic::ReceivedBlob>, ManagerError> {
        self.subscribe_kind(topic::TopicKind::Lessons, topic::LESSONS_BASE)
    }

    fn publish_kind(
        &self,
        kind: topic::TopicKind,
        base_sha256: [u8; 32],
        bytes: Vec<u8>,
    ) -> Result<[u8; 32], ManagerError> {
        if kill::is_engaged() {
            return Err(ManagerError::Killed);
        }
        // SECURITY: the topic kind's own switch must be on to offer it (deny by default, SWM-D3).
        if !self.inner.switches.advertisable(&kind.cap()) {
            return Err(ManagerError::Disabled);
        }
        Ok(self
            .inner
            .topics
            .publish_kind(kind, kind.id(&base_sha256), bytes)?)
    }

    /// Pull signed `.nxn` profiles other peers publish for `base_sha256` (SWM-17). Each arrives once, after its
    /// SHA-256 and the 4 MiB cap are checked; drop the receiver to stop.
    ///
    /// # Errors
    /// [`ManagerError::Killed`], or [`ManagerError::Disabled`] when `share_nxn` is off.
    ///
    /// # Security
    /// The bytes are untrusted: the caller must verify them (`nxn::parse_and_verify` with its trusted keys and the
    /// loaded base digest) and call [`SwarmManager::report_bad_blob`] for a profile that fails (SWM-SR-6).
    pub fn subscribe_profiles(
        &self,
        base_sha256: [u8; 32],
    ) -> Result<tokio::sync::mpsc::Receiver<topic::ReceivedBlob>, ManagerError> {
        self.subscribe_kind(topic::TopicKind::Nxn, base_sha256)
    }

    /// Pull blobs other peers publish on the topic of `base_sha256`. Each blob arrives once, after its SHA-256 is
    /// checked; drop the receiver to stop. Blobs this node published are not delivered.
    ///
    /// # Errors
    /// [`ManagerError::Killed`], or [`ManagerError::Disabled`] when `share_nxu` is off.
    ///
    /// # Security
    /// Taking part in a topic needs the same switch as offering one (`share_nxu`, SWM-D3). What a blob means is the
    /// caller's to verify (signature, base, size of the update).
    pub fn subscribe_blobs(
        &self,
        base_sha256: [u8; 32],
    ) -> Result<tokio::sync::mpsc::Receiver<topic::ReceivedBlob>, ManagerError> {
        self.subscribe_kind(topic::TopicKind::Nxu, base_sha256)
    }

    fn subscribe_kind(
        &self,
        kind: topic::TopicKind,
        base_sha256: [u8; 32],
    ) -> Result<tokio::sync::mpsc::Receiver<topic::ReceivedBlob>, ManagerError> {
        if kill::is_engaged() {
            return Err(ManagerError::Killed);
        }
        // SECURITY: taking part needs the same switch as offering (SWM-D3).
        if !self.inner.switches.advertisable(&kind.cap()) {
            return Err(ManagerError::Disabled);
        }
        let t = kind.id(&base_sha256);
        let (tx, rx) = tokio::sync::mpsc::channel(8);
        let mut sub = Subscription {
            kind,
            tx,
            seen: std::collections::HashSet::new(),
            order: std::collections::VecDeque::new(),
        };
        // Our own blobs on this topic are never delivered back.
        for r in self.inner.topics.held(&t) {
            sub.remember(r.sha256);
        }
        let first = self
            .inner
            .subs
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .insert(t, sub)
            .is_none();
        if first {
            let inner = Arc::clone(&self.inner);
            let task = tokio::spawn(async move {
                loop {
                    if !inner.pull_round(t).await {
                        return;
                    }
                    tokio::time::sleep(inner.cfg.announce_every).await;
                }
            });
            self.inner
                .tasks
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .push(task);
        }
        Ok(rx)
    }

    /// Open sessions to up to `FETCH_PEERS` peers that advertise community seeding (`CSH-12b`), banned peers left
    /// out. The caller speaks the block protocol on them and verifies every block against its CID; a peer that
    /// sends a bad block should be reported with [`SwarmManager::report_bad_blob`].
    pub async fn community_sessions(&self, deadline: Duration) -> Vec<Session> {
        self.inner.community_sessions(deadline).await
    }

    /// Record that a blob from `node` failed the caller's checks (bad signature, wrong base): a strike; three
    /// strikes and the peer is refused (SWM-SR-6).
    pub fn report_bad_blob(&self, node: [u8; 32]) {
        self.inner.strike(node);
    }

    /// Status for the route and the desktop.
    pub fn status(&self) -> ManagerStatus {
        let i = &self.inner;
        ManagerStatus {
            node_id: i.cfg.identity.node_id(),
            running: !kill::is_engaged(),
            peers: i.table.len(),
            swarms: self.swarms().iter().map(hex::encode).collect(),
            public_address: (*i.public.lock().unwrap_or_else(|p| p.into_inner()))
                .map(crate::addr::redact_for_log),
            banned_peers: i
                .strikes
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .values()
                .filter(|n| **n >= MAX_STRIKES)
                .count(),
            downloaded_bytes: i.downloaded.load(std::sync::atomic::Ordering::SeqCst),
            relay_connected: i.relay.lock().unwrap_or_else(|p| p.into_inner()).is_some(),
        }
    }

    /// Stop every task and close the endpoint.
    pub fn stop(&self) {
        self.inner.abort_tasks();
        self.inner.endpoint.close();
    }
}

impl Drop for SwarmManager {
    fn drop(&mut self) {
        self.stop();
    }
}

impl Inner {
    /// Serve slices, the directory and topics to an authenticated caller (direct or relayed); banned peers are cut.
    fn serve(&self, s: Session, directory: &Arc<Directory>) {
        if self.is_banned(&s.peer_key()) {
            s.close();
            return;
        }
        tokio::spawn(discovery::serve_node_session_community(
            s,
            Some(Arc::clone(&self.slices)),
            Some(Arc::clone(directory)),
            Some(Arc::clone(&self.topics)),
            self.stages.clone(),
            self.community.clone(),
        ));
    }

    /// Resolve a pinned rendezvous or relay `host:port` to the first address this node may dial.
    ///
    /// # Security
    /// Public addresses only, unless lab mode (tests) or the operator-only `private_servers` switch, which admits
    /// private LAN addresses but never loopback or other reserved ranges (CWE-918). The server must still prove the
    /// pinned key in the TLS handshake (CWE-295).
    async fn pinned_server_addr(&self, hp: &str) -> Option<SocketAddr> {
        let widen = self.cfg.lab || self.cfg.private_servers;
        let addrs = crate::client::resolve_server(hp, widen).await.ok()?;
        // Same family as the swarm socket (Windows resolvers can list IPv6 first; SWM-13).
        let family_v4 = self
            .endpoint
            .local_addr()
            .map(|l| l.is_ipv4())
            .unwrap_or(true);
        addrs
            .into_iter()
            .filter(|a| a.is_ipv4() == family_v4)
            .find(|a| {
                self.cfg.lab
                    || crate::addr::is_public_ip(a.ip())
                    || (self.cfg.private_servers && crate::addr::is_lan_ip(a.ip()))
            })
    }

    /// Register at the first pinned relay that answers and serve relayed calls until that relay session ends.
    ///
    /// # Security
    /// The relay's key is pinned from settings (CWE-295); relayed callers prove their own key end to end and get
    /// the same caller policy and ban list as direct callers (CWE-290, SWM-12).
    async fn relay_round(&self, directory: &Arc<Directory>) {
        for entry in &self.cfg.settings.relays {
            let Some((key, hp)) = parse_rendezvous(entry) else {
                continue;
            };
            let Some(addr) = self.pinned_server_addr(hp).await else {
                continue;
            };
            let Ok(s) = self
                .endpoint
                .connect_server(addr, key, self.cfg.private_servers)
                .await
            else {
                continue;
            };
            if relay::listen(&s).await.is_err() {
                s.close();
                continue;
            }
            let Ok(listener) = relay::RelayListener::start(s.clone(), Arc::clone(&self.endpoint))
            else {
                continue;
            };
            *self.relay.lock().unwrap_or_else(|p| p.into_inner()) = Some(s.clone());
            while let Some(caller) = listener.accept().await {
                self.serve(caller, directory);
            }
            *self.relay.lock().unwrap_or_else(|p| p.into_inner()) = None;
            s.close();
        }
    }

    /// Sessions to community seeders (see [`SwarmManager::community_sessions`]). Nothing is dialled under the kill
    /// switch.
    async fn community_sessions(&self, deadline: Duration) -> Vec<Session> {
        if kill::is_engaged() {
            return Vec::new();
        }
        // Seeders met only at a rendezvous are looked up first (LAN peers are already in the table), as in `fetch`.
        if !self.cfg.settings.rendezvous.is_empty() {
            self.rendezvous(None, &[crate::community::community_swarm()])
                .await;
        }
        self.dial_offering(
            &crate::community::community_swarm(),
            &Capability::ShareCommunity,
            deadline,
        )
        .await
    }

    /// Open sessions to up to [`FETCH_PEERS`] peers offering `cap` for `swarm` (banned peers skipped).
    async fn dial_offering(
        &self,
        swarm: &[u8; 32],
        cap: &Capability,
        deadline: Duration,
    ) -> Vec<Session> {
        self.dial_offering_except(swarm, cap, deadline, &[]).await
    }

    /// As `dial_offering`, never dialing the peers in `exclude` (left out before the dial, not after).
    async fn dial_offering_except(
        &self,
        swarm: &[u8; 32],
        cap: &Capability,
        deadline: Duration,
        exclude: &[[u8; 32]],
    ) -> Vec<Session> {
        self.dial_offering_only(swarm, cap, deadline, exclude, None)
            .await
    }

    /// As `dial_offering_except`, and when `only` is given, dialing only those peers (grant members).
    async fn dial_offering_only(
        &self,
        swarm: &[u8; 32],
        cap: &Capability,
        deadline: Duration,
        exclude: &[[u8; 32]],
        only: Option<&std::collections::HashSet<[u8; 32]>>,
    ) -> Vec<Session> {
        let now = discovery::unix_now();
        let peers: Vec<PeerEntry> = self
            .table
            .offering(swarm, cap, now)
            .into_iter()
            .filter(|p| !self.is_banned(&p.advert.node) && !exclude.contains(&p.advert.node))
            .filter(|p| only.is_none_or(|o| o.contains(&p.advert.node)))
            .take(FETCH_PEERS)
            .collect();
        let mut sessions: Vec<Session> = Vec::new();
        let mut dials = tokio::task::JoinSet::new();
        let via = self.relay.lock().unwrap_or_else(|p| p.into_inner()).clone();
        let direct = !(self.cfg.lab && self.cfg.relay_only);
        for p in peers {
            let ep = Arc::clone(&self.endpoint);
            let via = via.clone();
            dials.spawn(async move {
                // SECURITY: private addresses only for peers heard on the LAN (CWE-918).
                let d = if !direct {
                    Err(crate::transport::TransportError::NoCandidates)
                } else if p.lan {
                    ep.punch_connect_lan(&p.candidates(), p.advert.node, deadline)
                        .await
                } else {
                    ep.punch_connect(&p.candidates(), p.advert.node, deadline)
                        .await
                };
                // No direct path (for example symmetric NATs on both sides): call through the relay (SWM-12).
                match (d, via) {
                    (Ok(s), _) => Ok(s),
                    (Err(e), Some(r)) => relay::connect(&r, &ep, p.advert.node, deadline)
                        .await
                        .map_err(|_| e),
                    (Err(e), None) => Err(e),
                }
            });
        }
        while let Some(r) = dials.join_next().await {
            if let Ok(Ok(s)) = r {
                sessions.push(s);
            }
        }
        sessions
    }

    fn strike(&self, node: [u8; 32]) {
        *self
            .strikes
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .entry(node)
            .or_default() += 1;
    }

    /// One pull round on a subscribed topic: ask peers offering it for their have-lists and fetch new blobs.
    /// Returns `false` when the subscriber has gone away.
    ///
    /// # Security
    /// Blobs are delivered only after their SHA-256 matches; a mismatch strikes the peer (SWM-SR-6). One blob at a
    /// time, so at most 256 MiB is in memory per topic (CWE-400).
    async fn pull_round(&self, topic: [u8; 32]) -> bool {
        if kill::is_engaged() {
            return true;
        }
        let Some(kind) = self
            .subs
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .get(&topic)
            .map(|s| s.kind)
        else {
            return false;
        };
        for s in self
            .dial_offering(&topic, &kind.cap(), Duration::from_secs(10))
            .await
        {
            let Ok(list) = topic::have_list(&s, &topic).await else {
                continue;
            };
            for b in list {
                // SECURITY: entries above the kind's cap are never fetched (CWE-400).
                if b.size > kind.max_blob() {
                    continue;
                }
                let fresh = {
                    let subs = self.subs.lock().unwrap_or_else(|p| p.into_inner());
                    match subs.get(&topic) {
                        Some(sub) => !sub.seen.contains(&b.sha256),
                        None => return false,
                    }
                };
                if !fresh || kill::is_engaged() {
                    continue;
                }
                match topic::get_blob_capped(&s, &topic, b, kind.max_blob()).await {
                    Ok(bytes) => {
                        let tx = {
                            let mut subs = self.subs.lock().unwrap_or_else(|p| p.into_inner());
                            let Some(sub) = subs.get_mut(&topic) else {
                                return false;
                            };
                            sub.remember(b.sha256);
                            sub.tx.clone()
                        };
                        if tx
                            .send(topic::ReceivedBlob {
                                sha256: b.sha256,
                                from_node: s.peer_key(),
                                bytes,
                            })
                            .await
                            .is_err()
                        {
                            self.subs
                                .lock()
                                .unwrap_or_else(|p| p.into_inner())
                                .remove(&topic);
                            return false;
                        }
                    }
                    Err(topic::TopicError::HashMismatch) => {
                        self.strike(s.peer_key());
                        break;
                    }
                    Err(_) => break,
                }
            }
            s.close();
        }
        true
    }

    fn share(&self, manifest: Manifest, files: Vec<PathBuf>) -> Result<[u8; 32], ManagerError> {
        let base = manifest.base_sha256;
        let layers = manifest_layers(&manifest);
        let id = self.slices.add_complete(manifest, files.clone())?;
        self.joined
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .insert(
                id,
                Joined {
                    files,
                    base,
                    layers,
                },
            );
        Ok(id)
    }

    async fn open_stage(
        &self,
        swarm: [u8; 32],
        layers: std::ops::Range<u32>,
        dim: u32,
        deadline: Duration,
        gate: Option<&str>,
        exclude: &[[u8; 32]],
    ) -> Result<crate::stage::RemoteStage, ManagerError> {
        if kill::is_engaged() {
            return Err(ManagerError::Killed);
        }
        if !self.cfg.settings.rendezvous.is_empty() {
            self.rendezvous(None, &[swarm]).await;
        }
        // A live grant that names this node as head fixes who runs the stages (ADR-038 E10): only its stage members,
        // preferring the one assigned exactly these layers. Without a grant the normal peer choice applies.
        let own = self.cfg.identity.public_key();
        let only = self.cfg.grants.head_peers(
            &swarm,
            &own,
            (layers.start, layers.end),
            discovery::unix_now() as i64,
        );
        // SWM-19: a training stage goes to peers offering `train.lora.slice`.
        let cap = if gate == Some(crate::stage::TRAIN_SETTING) {
            Capability::TrainLoraSlice
        } else {
            Capability::RunCubeStage
        };
        for s in self
            .dial_offering_only(&swarm, &cap, deadline, exclude, only.as_ref())
            .await
        {
            if let Ok(st) =
                crate::stage::RemoteStage::open_gated(s, &swarm, layers.clone(), dim, gate).await
            {
                return Ok(st);
            }
        }
        Err(ManagerError::NoPeers)
    }

    async fn fetch(
        &self,
        swarm: [u8; 32],
        dest: &Path,
        names: Vec<String>,
        deadline: Duration,
    ) -> Result<Report, ManagerError> {
        if kill::is_engaged() {
            return Err(ManagerError::Killed);
        }
        // A swarm this node is not in yet is looked up at the rendezvous first (LAN peers are already in the table).
        if !self.cfg.settings.rendezvous.is_empty()
            && !self
                .joined
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .contains_key(&swarm)
        {
            self.rendezvous(None, &[swarm]).await;
        }
        let sessions = self
            .dial_offering(&swarm, &Capability::ShareSlices, deadline)
            .await;
        if sessions.is_empty() {
            return Err(ManagerError::NoPeers);
        }
        let mut manifest = None;
        for s in &sessions {
            if let Ok(m) = exchange::fetch_manifest(s, swarm).await {
                manifest = Some(m);
                break;
            }
        }
        let manifest = manifest.ok_or(ManagerError::NoPeers)?;
        // SECURITY: the disk cap covers every model this manager has downloaded, not just this one (CWE-400).
        let used = self.downloaded.load(std::sync::atomic::Ordering::SeqCst);
        let room = self
            .cfg
            .settings
            .max_disk_mb
            .saturating_mul(1 << 20)
            .saturating_sub(used);
        let opts = DownloadOptions {
            max_total_bytes: room,
            ..Default::default()
        };
        let mut d = Download::open(dest, manifest.clone(), names, opts)?;
        let report = d.run(sessions).await?;
        {
            let mut st = self.strikes.lock().unwrap_or_else(|p| p.into_inner());
            for b in &report.banned {
                if let Ok(Ok(k)) = hex::decode(b).map(<[u8; 32]>::try_from) {
                    *st.entry(k).or_default() += 1;
                }
            }
        }
        if report.complete {
            self.downloaded
                .fetch_add(manifest.total_bytes(), std::sync::atomic::Ordering::SeqCst);
        }
        if report.complete && self.switches.seed {
            let _ = self.share(manifest, report.files.clone());
        }
        Ok(report)
    }

    fn is_banned(&self, node: &[u8; 32]) -> bool {
        self.strikes
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .get(node)
            .is_some_and(|n| *n >= MAX_STRIKES)
    }

    fn abort_tasks(&self) {
        for t in self
            .tasks
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .drain(..)
        {
            t.abort();
        }
    }

    fn advert(&self) -> Option<Vec<u8>> {
        if kill::is_engaged() {
            return None;
        }
        let mut addrs: Vec<SocketAddr> = Vec::new();
        if let Some(p) = *self.public.lock().unwrap_or_else(|p| p.into_inner()) {
            addrs.push(p);
        }
        if let Some(l) = self.lan_addr {
            addrs.push(l);
        }
        // SWM-11: offer inference stages for joined models only when a backend exists and the user switched it on.
        let stage_cap = self.stages.as_ref().map(|_| Capability::RunCubeStage);
        // SWM-19: training stages use the same backend, offered only with the user's training switch on.
        let train_cap = self.stages.as_ref().map(|_| Capability::TrainLoraSlice);
        let caps: Vec<Capability> = [Some(Capability::ShareSlices), stage_cap, train_cap]
            .into_iter()
            .flatten()
            .filter(|c| self.switches.advertisable(c))
            .collect();
        let mut models: Vec<ModelEntry> = self
            .joined
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .keys()
            .take(advert::MAX_MODELS)
            .map(|s| ModelEntry {
                swarm: *s,
                caps: caps.clone(),
            })
            .collect();
        // CSH-12b: community seeders list themselves under one well-known id, only with `share.community` on.
        if self.community.is_some()
            && self.switches.advertisable(&Capability::ShareCommunity)
            && models.len() < advert::MAX_MODELS
        {
            models.push(ModelEntry {
                swarm: crate::community::community_swarm(),
                caps: vec![Capability::ShareCommunity],
            });
        }
        // Blob topics held, each offered with its kind's capability only when the user turned that switch on
        // (`share.nxu` for updates, SWM-14; `share.nxn` for profiles, SWM-17).
        let room = advert::MAX_MODELS.saturating_sub(models.len());
        models.extend(
            self.topics
                .topics()
                .into_iter()
                .filter(|(_, k)| self.switches.advertisable(&k.cap()))
                .take(room)
                .map(|(t, k)| ModelEntry {
                    swarm: t,
                    caps: vec![k.cap()],
                }),
        );
        let seq = self.seq.next().ok()?;
        // RTM-19: fit rows only for swarms this advert lists after the capability filter (readers refuse others).
        let fit = self.fit.as_ref().map(|f| {
            let listed: Vec<[u8; 32]> = models
                .iter()
                .filter(|m| m.caps.iter().any(|c| self.switches.advertisable(c)))
                .map(|m| m.swarm)
                .collect();
            f.restricted_to(&listed)
        });
        advert::build_full(
            &self.cfg.identity,
            seq,
            discovery::unix_now(),
            discovery::ADVERT_VALIDITY_SECS,
            &addrs,
            &models,
            &self.switches,
            self.work,
            fit.as_ref(),
        )
        .ok()
    }

    /// Register this node's advert with every pinned rendezvous and look up every joined swarm.
    async fn rendezvous_round(&self) {
        let Some(ad) = self.advert() else { return };
        let mut swarms: Vec<[u8; 32]> = self
            .joined
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .keys()
            .copied()
            .collect();
        swarms.extend(
            self.subs
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .keys()
                .copied(),
        );
        self.rendezvous(Some(&ad), &swarms).await;
    }

    /// Talk to every pinned rendezvous: register `ad` (if given) and look up `swarms`. Answers are verified advert by
    /// advert by [`discovery::lookup`] (SWM-SR-8).
    async fn rendezvous(&self, ad: Option<&[u8]>, swarms: &[[u8; 32]]) {
        for entry in &self.cfg.settings.rendezvous {
            let Some((key, hp)) = parse_rendezvous(entry) else {
                continue;
            };
            let Some(addr) = self.pinned_server_addr(hp).await else {
                continue;
            };
            let Ok(s) = self
                .endpoint
                .connect_server(addr, key, self.cfg.private_servers)
                .await
            else {
                continue;
            };
            if let Some(Ok(Some(seen))) = match ad {
                Some(ad) => Some(discovery::register(&s, ad).await),
                None => None,
            } {
                // The rendezvous's view of us is a public-address hint when STUN did not answer.
                let mut p = self.public.lock().unwrap_or_else(|p| p.into_inner());
                if p.is_none() && (self.cfg.lab || crate::addr::is_public_ip(seen.ip())) {
                    *p = Some(seen);
                }
            }
            for sw in swarms {
                let _ = discovery::lookup(&s, sw, &self.table).await;
            }
            s.close();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stun_server_address_matches_the_socket_family() {
        let v6: SocketAddr = "[2606:4700::1]:3478".parse().unwrap();
        let v4: SocketAddr = "162.159.207.0:3478".parse().unwrap();
        assert_eq!(first_of_family(&[v6, v4], true), Some(v4));
        assert_eq!(first_of_family(&[v6, v4], false), Some(v6));
        assert_eq!(first_of_family(&[v6], true), None);
    }

    #[test]
    fn lan_ip_is_private_or_none() {
        if let Some(ip) = lan_ip() {
            assert!(crate::addr::is_lan_ip(ip));
        }
    }

    #[test]
    fn needs_consent() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let id = Arc::new(NodeIdentity::ephemeral().unwrap());
        let d = std::env::temp_dir().join(format!("nexus_mgr_{}", std::process::id()));
        let cfg = ManagerConfig::new(SwarmSettings::default(), id, d);
        assert_eq!(
            rt.block_on(SwarmManager::start(cfg)).unwrap_err(),
            ManagerError::Disabled
        );
    }
}
