// =============================================================================
// @security NIST SP 800-53 SI-10 / SC-5, OWASP ASVS L2 V5.1, CWE-20, CWE-400.
// File: crates/nexus-swarm/src/discovery.rs
// Purpose: How NEXUS nodes find each other without anyone typing an address (peer swarm plan SWM-7, decision
//          SWM-D3): signed adverts heard on the local network (multicast), a rendezvous directory that nodes register
//          with, and peer exchange (any node answers "who is in this swarm?" from what it has heard). Also the
//          persistent advert counter so a restart never reuses a sequence number.
// Inputs:  multicast packets from the LAN and directory requests from swarm sessions (untrusted); this node's
//          identity, switches and advert contents (trusted).
// Outputs: a `PeerTable` of verified adverts; announcements; directory answers.
// LAN packet:   "NXSWLAN1" | signed advert envelope (SWM-3), at most 8 KiB, multicast TTL 1.
// Directory (inside a swarm session, same framing as `exchange`):
//          request  = version(1) | type(1) | body      type 16 = register (body: advert envelope)
//                                                      type 17 = lookup   (body: swarm id, 32 bytes)
//          answer   = status(1) | payload               register: observed address; lookup: u16 count, then per
//                                                      entry u16 length | advert envelope | observed address
//          address  = family(1: 0 none, 4, 6) | ip | port(2)
// Security controls:
//   - Listening is the only thing on by default (receive, never send); announcing, registering and answering
//     directory requests need consent (`switches.enabled`) and stop under the kill switch (SWM-D3, SWM-SR-7).
//   - Every advert is verified (signature, domain, network, time window) and replay-checked by sequence number per
//     node; directories hand out the signed adverts themselves, so a directory cannot forge a peer — clients verify
//     each one (SWM-SR-5, SWM-SR-8: directories are not trust anchors).
//   - A node may register only its own advert (the session's proven key must equal the advert's node) (CWE-290).
//   - LAN packets are accepted only from non-public source addresses; multicast TTL is 1 so announcements never
//     leave the local network (CWE-200, NIST SC-7).
//   - Size caps, a capped peer table, per-source rate limits and a cap on lookup answers (CWE-400, CWE-770; SWM-SR-9).
//   - The advert counter is stored atomically and is always above both the stored value and the clock in ms, so a
//     restart or a clock step back cannot replay a number (CWE-294).
// Dependencies: socket2 (reusable multicast socket), tokio, crate modules.
// =============================================================================

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use crate::advert::{self, Advert, AdvertError};
use crate::capability::Capability;
use crate::exchange::{answer_ok, decode_answer, SliceServer, Status, VERSION};
use crate::settings::kill;
use crate::transport::Session;

/// The NEXUS swarm LAN multicast group (administratively scoped, RFC 2365).
pub const LAN_GROUP_V4: Ipv4Addr = Ipv4Addr::new(239, 255, 78, 83);
/// The NEXUS swarm LAN port.
pub const LAN_PORT: u16 = 37478;
/// Prefix of every LAN packet.
pub const LAN_MAGIC: &[u8; 8] = b"NXSWLAN1";
/// Largest LAN packet accepted or sent.
pub const MAX_LAN_PACKET: usize = 8192;
/// How often a node announces itself.
pub const ANNOUNCE_EVERY: Duration = Duration::from_secs(30);
/// Validity of an announced advert (seconds); a few announce periods.
pub const ADVERT_VALIDITY_SECS: u64 = 120;
/// Directory request types (exchange uses 1..=3).
pub const TYPE_REGISTER: u8 = 16;
pub const TYPE_LOOKUP: u8 = 17;
/// Most adverts in one lookup answer.
pub const MAX_LOOKUP: usize = 32;
/// LAN packets accepted per source address per second (burst 20).
const LAN_RATE: f64 = 5.0;

/// Seconds since the Unix epoch.
pub fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// The persistent, strictly increasing advert sequence number.
#[derive(Debug)]
pub struct SeqCounter {
    path: PathBuf,
    last: Mutex<u64>,
}

impl SeqCounter {
    /// Open the counter stored at `path` (missing or damaged means 0).
    pub fn open(path: &Path) -> Self {
        let last = std::fs::read_to_string(path)
            .ok()
            .and_then(|s| s.trim().parse::<u64>().ok())
            .unwrap_or(0);
        Self {
            path: path.to_path_buf(),
            last: Mutex::new(last),
        }
    }

    /// The next number: above the last one and at least the clock in milliseconds; saved before it is returned.
    ///
    /// # Errors
    /// The counter could not be saved (no advert should be sent then).
    pub fn next(&self) -> Result<u64, &'static str> {
        let mut last = self.last.lock().unwrap_or_else(|p| p.into_inner());
        let ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0);
        let n = (*last + 1).max(ms);
        let tmp = self.path.with_extension("tmp");
        std::fs::write(&tmp, n.to_string())
            .and_then(|_| std::fs::rename(&tmp, &self.path))
            .map_err(|_| "swarm-seq-write-failed")?;
        *last = n;
        Ok(n)
    }
}

/// One known peer.
#[derive(Debug, Clone)]
pub struct PeerEntry {
    pub advert: Advert,
    /// The signed envelope, passed on unchanged in lookups.
    pub wire: Vec<u8>,
    /// Address a directory saw it from (a hint, not signed).
    pub observed: Option<SocketAddr>,
    /// Heard on the local network (its private addresses may be dialed with `punch_connect_lan`).
    pub lan: bool,
}

impl PeerEntry {
    /// Addresses to try for this peer: the observed one first, then the advertised ones.
    pub fn candidates(&self) -> Vec<SocketAddr> {
        let mut v: Vec<SocketAddr> = self.observed.into_iter().collect();
        for a in &self.advert.addrs {
            if !v.contains(a) {
                v.push(*a);
            }
        }
        v
    }
}

/// Verified adverts heard from the LAN, directories and peers.
#[derive(Debug)]
pub struct PeerTable {
    own: [u8; 32],
    max: usize,
    entries: Mutex<HashMap<[u8; 32], PeerEntry>>,
    /// Least proof-of-work an advert's key must carry to be kept (NT-10; 0 = none required).
    min_work_bits: std::sync::atomic::AtomicU32,
}

impl PeerTable {
    /// A table for node `own` (its own adverts are ignored), holding at most `max` peers.
    pub fn new(own: [u8; 32], max: usize) -> Self {
        Self {
            own,
            max,
            entries: Mutex::new(HashMap::new()),
            min_work_bits: std::sync::atomic::AtomicU32::new(0),
        }
    }

    /// Require at least `bits` of proof-of-work on every advert kept from now on (NT-10, `min_peer_work_bits`).
    /// Values above [`crate::work::MAX_WORK_BITS`] are capped.
    pub fn set_min_work_bits(&self, bits: u8) {
        let b = u32::from(bits.min(crate::work::MAX_WORK_BITS));
        self.min_work_bits
            .store(b, std::sync::atomic::Ordering::Relaxed);
    }

    /// Verify and keep an advert.
    ///
    /// # Errors
    /// The advert's own error, [`AdvertError::Replayed`] for an old sequence number, [`AdvertError::BookFull`].
    ///
    /// # Security
    /// Signature, network, time and replay checks (SWM-SR-5); capped size (CWE-770).
    pub fn accept(
        &self,
        wire: &[u8],
        observed: Option<SocketAddr>,
        now: u64,
    ) -> Result<Advert, AdvertError> {
        self.accept_from(wire, observed, false, now)
    }

    /// [`PeerTable::accept`] for an advert heard on the local network.
    pub fn accept_lan(&self, wire: &[u8], now: u64) -> Result<Advert, AdvertError> {
        self.accept_from(wire, None, true, now)
    }

    fn accept_from(
        &self,
        wire: &[u8],
        observed: Option<SocketAddr>,
        lan: bool,
        now: u64,
    ) -> Result<Advert, AdvertError> {
        let ad = advert::verify(wire, now)?;
        if ad.node == self.own {
            return Err(AdvertError::Replayed);
        }
        // SECURITY: Sybil cost per identity when the user asks for it (NT-10); checked before the table is touched,
        // so cheap keys cannot fill it (CWE-770).
        if ad.work_bits
            < self
                .min_work_bits
                .load(std::sync::atomic::Ordering::Relaxed)
        {
            return Err(AdvertError::NotEnoughWork);
        }
        let mut e = self.entries.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(old) = e.get(&ad.node) {
            if ad.seq <= old.advert.seq {
                return Err(AdvertError::Replayed);
            }
        } else if e.len() >= self.max {
            e.retain(|_, p| p.advert.expires >= now);
            if e.len() >= self.max {
                return Err(AdvertError::BookFull);
            }
        }
        e.insert(
            ad.node,
            PeerEntry {
                advert: ad.clone(),
                wire: wire.to_vec(),
                observed,
                lan,
            },
        );
        Ok(ad)
    }

    /// Live peers in `swarm` (any capability), newest first.
    pub fn in_swarm(&self, swarm: &[u8; 32], now: u64) -> Vec<PeerEntry> {
        let e = self.entries.lock().unwrap_or_else(|p| p.into_inner());
        let mut v: Vec<PeerEntry> = e
            .values()
            .filter(|p| {
                p.advert.expires >= now && p.advert.models.iter().any(|m| &m.swarm == swarm)
            })
            .cloned()
            .collect();
        v.sort_by_key(|p| std::cmp::Reverse(p.advert.issued));
        v
    }

    /// Live peers offering `cap` in `swarm`.
    pub fn offering(&self, swarm: &[u8; 32], cap: &Capability, now: u64) -> Vec<PeerEntry> {
        self.in_swarm(swarm, now)
            .into_iter()
            .filter(|p| {
                p.advert
                    .models
                    .iter()
                    .any(|m| &m.swarm == swarm && m.caps.contains(cap))
            })
            .collect()
    }

    /// Up to `max` live peers, newest advert first (for the desktop peer list, `SWM-10`).
    pub fn live(&self, now: u64, max: usize) -> Vec<PeerEntry> {
        let e = self.entries.lock().unwrap_or_else(|p| p.into_inner());
        let mut v: Vec<PeerEntry> = e
            .values()
            .filter(|p| p.advert.expires >= now)
            .cloned()
            .collect();
        v.sort_by_key(|p| std::cmp::Reverse(p.advert.issued));
        v.truncate(max);
        v
    }

    /// One peer by node key.
    pub fn get(&self, node: &[u8; 32]) -> Option<PeerEntry> {
        self.entries
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .get(node)
            .cloned()
    }

    /// Drop expired adverts.
    pub fn prune(&self, now: u64) {
        self.entries
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .retain(|_, p| p.advert.expires >= now);
    }

    pub fn len(&self) -> usize {
        self.entries.lock().unwrap_or_else(|p| p.into_inner()).len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// Wrap an advert for the LAN.
pub fn lan_packet(advert_wire: &[u8]) -> Option<Vec<u8>> {
    let mut v = LAN_MAGIC.to_vec();
    v.extend_from_slice(advert_wire);
    (v.len() <= MAX_LAN_PACKET).then_some(v)
}

/// The advert inside a LAN packet.
pub fn parse_lan_packet(p: &[u8]) -> Option<&[u8]> {
    if p.len() > MAX_LAN_PACKET {
        return None;
    }
    p.strip_prefix(LAN_MAGIC.as_slice())
}

/// A UDP socket bound to `port` on all IPv4 addresses that several processes may share, joined to `group`.
///
/// # Errors
/// Socket errors (for example no multicast route).
pub fn lan_socket(group: Ipv4Addr, port: u16) -> std::io::Result<tokio::net::UdpSocket> {
    use socket2::{Domain, Protocol, Socket, Type};
    let s = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))?;
    s.set_reuse_address(true)?;
    s.set_nonblocking(true)?;
    s.bind(&SocketAddr::from((Ipv4Addr::UNSPECIFIED, port)).into())?;
    // Windows can refuse to join on the default interface (no multicast route, or loopback-only
    // hosts); try the loopback interface, and if both fail keep the bound socket: the node then
    // simply hears no multicast adverts (receive-only discovery degrades, nothing opens wider).
    if s.join_multicast_v4(&group, &Ipv4Addr::UNSPECIFIED).is_err() {
        let _ = s.join_multicast_v4(&group, &Ipv4Addr::LOCALHOST);
    }
    // SECURITY: announcements never leave the local network (TTL 1, NIST SC-7).
    s.set_multicast_ttl_v4(1)?;
    s.set_multicast_loop_v4(true)?;
    tokio::net::UdpSocket::from_std(s.into())
}

/// Listen for LAN adverts and add them to `table` until the socket fails. Runs without consent (receive only).
///
/// # Security
/// Non-public sources only, size cap, per-source rate limit with a capped source table (CWE-770); every advert is
/// verified by [`PeerTable::accept`].
pub async fn lan_listen(sock: Arc<tokio::net::UdpSocket>, table: Arc<PeerTable>) {
    let mut buf = vec![0u8; MAX_LAN_PACKET + 1];
    let mut rates: HashMap<IpAddr, (f64, Instant)> = HashMap::new();
    while let Ok((n, src)) = sock.recv_from(&mut buf).await {
        if kill::is_engaged() {
            continue;
        }
        if crate::addr::is_public_ip(src.ip()) || n > MAX_LAN_PACKET {
            continue;
        }
        if rates.len() > 4096 {
            rates.clear();
        }
        let now = Instant::now();
        let (tokens, at) = rates.entry(src.ip()).or_insert((20.0, now));
        *tokens = (*tokens + now.duration_since(*at).as_secs_f64() * LAN_RATE).min(20.0);
        *at = now;
        if *tokens < 1.0 {
            continue;
        }
        *tokens -= 1.0;
        if let Some(wire) = parse_lan_packet(&buf[..n]) {
            let _ = table.accept_lan(wire, unix_now());
        }
    }
}

/// Announce this node on the LAN every `every` while `allowed()` (consent and no kill switch); `make_advert` builds
/// a fresh signed advert each time.
pub async fn lan_announce(
    sock: Arc<tokio::net::UdpSocket>,
    target: SocketAddr,
    every: Duration,
    allowed: impl Fn() -> bool,
    make_advert: impl Fn() -> Option<Vec<u8>>,
) {
    loop {
        // SECURITY: nothing is sent without consent or under the kill switch (SWM-D3, SWM-SR-7).
        if allowed() && !kill::is_engaged() {
            if let Some(p) = make_advert().and_then(|w| lan_packet(&w)) {
                let _ = sock.send_to(&p, target).await;
            }
        }
        tokio::time::sleep(every).await;
    }
}

fn put_addr(out: &mut Vec<u8>, a: Option<SocketAddr>) {
    match a {
        None => out.push(0),
        Some(SocketAddr::V4(v)) => {
            out.push(4);
            out.extend_from_slice(&v.ip().octets());
            out.extend_from_slice(&v.port().to_be_bytes());
        }
        Some(SocketAddr::V6(v)) => {
            out.push(6);
            out.extend_from_slice(&v.ip().octets());
            out.extend_from_slice(&v.port().to_be_bytes());
        }
    }
}

/// Read an address; returns it and the bytes used.
fn get_addr(b: &[u8]) -> Option<(Option<SocketAddr>, usize)> {
    match *b.first()? {
        0 => Some((None, 1)),
        4 if b.len() >= 7 => {
            let ip: [u8; 4] = b[1..5].try_into().ok()?;
            Some((
                Some(SocketAddr::from((
                    Ipv4Addr::from(ip),
                    u16::from_be_bytes([b[5], b[6]]),
                ))),
                7,
            ))
        }
        6 if b.len() >= 19 => {
            let ip: [u8; 16] = b[1..17].try_into().ok()?;
            Some((
                Some(SocketAddr::from((
                    Ipv6Addr::from(ip),
                    u16::from_be_bytes([b[17], b[18]]),
                ))),
                19,
            ))
        }
        _ => None,
    }
}

/// Encode a register request.
pub fn register_request(advert_wire: &[u8]) -> Vec<u8> {
    let mut v = vec![VERSION, TYPE_REGISTER];
    v.extend_from_slice(advert_wire);
    v
}

/// Encode a lookup request.
pub fn lookup_request(swarm: &[u8; 32]) -> Vec<u8> {
    let mut v = vec![VERSION, TYPE_LOOKUP];
    v.extend_from_slice(swarm);
    v
}

/// Answers directory requests: rendezvous (accepts registrations) and peer exchange (lookups from its table).
pub struct Directory {
    table: Arc<PeerTable>,
    /// Accept registrations (a rendezvous server, or a node that offers itself as one).
    pub rendezvous: bool,
    /// Answer anything at all (the node's consent; a dedicated rendezvous server sets it on).
    allowed: Box<dyn Fn() -> bool + Send + Sync>,
}

impl std::fmt::Debug for Directory {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Directory")
            .field("peers", &self.table.len())
            .field("rendezvous", &self.rendezvous)
            .finish_non_exhaustive()
    }
}

impl Directory {
    /// A directory over `table`. `allowed` is checked on every request (consent and switches).
    pub fn new(
        table: Arc<PeerTable>,
        rendezvous: bool,
        allowed: impl Fn() -> bool + Send + Sync + 'static,
    ) -> Self {
        Self {
            table,
            rendezvous,
            allowed: Box::new(allowed),
        }
    }

    /// The table this directory answers from.
    pub fn table(&self) -> &Arc<PeerTable> {
        &self.table
    }

    /// Answer one directory request from `peer`, seen at `observed`.
    pub fn handle(&self, peer: &[u8; 32], observed: SocketAddr, req: &[u8]) -> Vec<u8> {
        if !(self.allowed)() || kill::is_engaged() {
            return vec![Status::Denied as u8];
        }
        if req.len() < 2 || req[0] != VERSION {
            return vec![Status::BadRequest as u8];
        }
        match req[1] {
            TYPE_REGISTER if self.rendezvous => {
                let wire = &req[2..];
                let Ok(ad) = advert::verify(wire, unix_now()) else {
                    return vec![Status::BadRequest as u8];
                };
                // SECURITY: only your own advert can be registered (CWE-290).
                if &ad.node != peer {
                    return vec![Status::Denied as u8];
                }
                match self.table.accept(wire, Some(observed), unix_now()) {
                    Ok(_) | Err(AdvertError::Replayed) => {
                        let mut out = Vec::new();
                        put_addr(&mut out, Some(observed));
                        answer_ok(&out)
                    }
                    Err(AdvertError::BookFull) => vec![Status::Busy as u8],
                    Err(_) => vec![Status::BadRequest as u8],
                }
            }
            TYPE_LOOKUP if req.len() == 34 => {
                let swarm: [u8; 32] = req[2..34].try_into().unwrap_or([0; 32]);
                let mut out = Vec::new();
                let mut entries: Vec<PeerEntry> = self.table.in_swarm(&swarm, unix_now());
                entries.retain(|e| &e.advert.node != peer);
                entries.truncate(MAX_LOOKUP);
                out.extend_from_slice(&(entries.len() as u16).to_be_bytes());
                for e in entries {
                    out.extend_from_slice(&(e.wire.len() as u16).to_be_bytes());
                    out.extend_from_slice(&e.wire);
                    put_addr(&mut out, e.observed);
                }
                answer_ok(&out)
            }
            _ => vec![Status::BadRequest as u8],
        }
    }
}

/// Register this node's advert with a rendezvous; returns the address the rendezvous saw (a public-address hint).
///
/// # Errors
/// The peer's status, or `BadRequest` for a malformed answer.
pub async fn register(session: &Session, advert_wire: &[u8]) -> Result<Option<SocketAddr>, Status> {
    let raw = session
        .request(&register_request(advert_wire))
        .await
        .map_err(|_| Status::BadRequest)?;
    let p = decode_answer(&raw)?;
    match get_addr(p) {
        Some((a, used)) if used == p.len() => Ok(a),
        _ => Err(Status::BadRequest),
    }
}

/// Ask a rendezvous or any peer who is in `swarm`; every advert in the answer is verified into `table`.
/// Returns how many new adverts were accepted.
///
/// # Security
/// The answer is parsed with bounds checks; adverts are verified one by one, so a directory cannot invent peers
/// (SWM-SR-8).
pub async fn lookup(
    session: &Session,
    swarm: &[u8; 32],
    table: &PeerTable,
) -> Result<usize, Status> {
    let raw = session
        .request(&lookup_request(swarm))
        .await
        .map_err(|_| Status::BadRequest)?;
    let p = decode_answer(&raw)?;
    let parsed = parse_lookup(p).ok_or(Status::BadRequest)?;
    let now = unix_now();
    Ok(parsed
        .into_iter()
        .filter(|(w, obs)| table.accept(w, *obs, now).is_ok())
        .count())
}

/// Parse a lookup answer payload into `(advert envelope, observed address)` pairs.
pub fn parse_lookup(p: &[u8]) -> Option<Vec<(Vec<u8>, Option<SocketAddr>)>> {
    if p.len() < 2 {
        return None;
    }
    let count = u16::from_be_bytes([p[0], p[1]]) as usize;
    if count > MAX_LOOKUP {
        return None;
    }
    let mut at = 2usize;
    let mut out = Vec::with_capacity(count);
    for _ in 0..count {
        let len = u16::from_be_bytes([*p.get(at)?, *p.get(at + 1)?]) as usize;
        at += 2;
        if len > crate::envelope::MAX_ENVELOPE_LEN {
            return None;
        }
        let wire = p.get(at..at.checked_add(len)?)?.to_vec();
        at += len;
        let (obs, used) = get_addr(p.get(at..)?)?;
        at += used;
        out.push((wire, obs));
    }
    (at == p.len()).then_some(out)
}

/// Serve one session with the services this node offers: slice exchange (request types 1..=3) and the directory
/// (types 16, 17). Anything else is refused.
pub async fn serve_node_session(
    session: Session,
    slices: Option<Arc<SliceServer>>,
    directory: Option<Arc<Directory>>,
) {
    serve_node_session_with_topics(session, slices, directory, None).await;
}

/// As [`serve_node_session`], also answering blob topic requests (types 32 and 33, `SWM-14`) from `topics`.
pub async fn serve_node_session_with_topics(
    session: Session,
    slices: Option<Arc<SliceServer>>,
    directory: Option<Arc<Directory>>,
    topics: Option<Arc<crate::topic::TopicServer>>,
) {
    serve_node_session_full(session, slices, directory, topics, None).await
}

/// [`serve_node_session_with_topics`] that also answers inference stage requests (`SWM-11`) when `stages` is set.
///
/// # Security
/// Each request is authorized inside the server that answers it (`run.cube.stage` scope for stages); an absent
/// server answers `bad-request`, so a node without inference switched on exposes nothing (NIST AC-3).
pub async fn serve_node_session_full(
    session: Session,
    slices: Option<Arc<SliceServer>>,
    directory: Option<Arc<Directory>>,
    topics: Option<Arc<crate::topic::TopicServer>>,
    stages: Option<Arc<crate::stage::StageServer>>,
) {
    serve_node_session_community(session, slices, directory, topics, stages, None).await
}

/// [`serve_node_session_full`] that also answers community block requests (types 48 and 49, CSH-12) and benchmark record requests (50 and 51, NBS-34) when
/// `community` is set.
///
/// # Security
/// The block server checks `share.community`, consent, the kill switch and the upload cap on every request; an
/// absent server answers `bad-request` (NIST AC-3).
pub async fn serve_node_session_community(
    session: Session,
    slices: Option<Arc<SliceServer>>,
    directory: Option<Arc<Directory>>,
    topics: Option<Arc<crate::topic::TopicServer>>,
    stages: Option<Arc<crate::stage::StageServer>>,
    community: Option<Arc<crate::community::CommunityServer>>,
) {
    while let Some((req, reply)) = session.next_request().await {
        let (slices, directory, topics, stages, community) = (
            slices.clone(),
            directory.clone(),
            topics.clone(),
            stages.clone(),
            community.clone(),
        );
        let peer = session.peer_key();
        let observed = session.remote_address();
        tokio::spawn(async move {
            let ty = req.get(1).copied().unwrap_or(0);
            let ans = match (ty, &slices, &directory) {
                (1..=3, Some(s), _) => s.handle(&peer, &req).await,
                (TYPE_REGISTER | TYPE_LOOKUP, _, Some(d)) => d.handle(&peer, observed, &req),
                (crate::topic::TYPE_HAVE | crate::topic::TYPE_GET, _, _) => match &topics {
                    Some(t) => t.handle(&peer, &req),
                    None => vec![Status::BadRequest as u8],
                },
                (crate::community::TYPE_BLOCK_HAVE..=crate::community::TYPE_DISTIL_GET, _, _) => {
                    match &community {
                        Some(c) => c.handle(&peer, &req),
                        None => vec![Status::BadRequest as u8],
                    }
                }
                (crate::stage::TYPE_STAGE_OPEN..=crate::stage::TYPE_STAGE_EXPERTS, _, _) => {
                    match &stages {
                        Some(st) => st.handle(&peer, &req).await,
                        None => vec![Status::BadRequest as u8],
                    }
                }
                _ => vec![Status::BadRequest as u8],
            };
            let _ = reply.send(&ans).await;
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::advert::ModelEntry;
    use crate::capability::CapabilitySwitches;
    use crate::identity::NodeIdentity;

    fn ad(id: &NodeIdentity, seq: u64, swarm: [u8; 32]) -> Vec<u8> {
        let sw = CapabilitySwitches {
            enabled: true,
            seed: true,
            ..Default::default()
        };
        let models = [ModelEntry {
            swarm,
            caps: vec![Capability::ShareSlices],
        }];
        advert::build(
            id,
            seq,
            unix_now(),
            60,
            &["192.0.2.7:4000".parse().unwrap()],
            &models,
            &sw,
        )
        .unwrap()
    }

    #[test]
    fn table_verifies_replays_and_caps() {
        let me = NodeIdentity::ephemeral().unwrap();
        let t = PeerTable::new(me.public_key(), 2);
        let (a, b, c) = (
            NodeIdentity::ephemeral().unwrap(),
            NodeIdentity::ephemeral().unwrap(),
            NodeIdentity::ephemeral().unwrap(),
        );
        let now = unix_now();
        assert!(t.accept(&ad(&a, 5, [1; 32]), None, now).is_ok());
        assert_eq!(
            t.accept(&ad(&a, 5, [1; 32]), None, now).unwrap_err(),
            AdvertError::Replayed
        );
        assert_eq!(
            t.accept(&ad(&me, 9, [1; 32]), None, now).unwrap_err(),
            AdvertError::Replayed
        );
        assert!(t
            .accept(
                &ad(&b, 1, [2; 32]),
                Some("198.51.100.1:9".parse().unwrap()),
                now
            )
            .is_ok());
        assert_eq!(
            t.accept(&ad(&c, 1, [1; 32]), None, now).unwrap_err(),
            AdvertError::BookFull
        );
        assert_eq!(t.in_swarm(&[1; 32], now).len(), 1);
        let e = t.get(&b.public_key()).unwrap();
        assert_eq!(e.candidates()[0], "198.51.100.1:9".parse().unwrap());
        let mut bad = ad(&c, 1, [1; 32]);
        let k = bad.len() / 2;
        bad[k] ^= 1;
        assert!(t.accept(&bad, None, now).is_err());
    }

    #[test]
    fn a_work_requirement_drops_unstamped_adverts() {
        let me = NodeIdentity::ephemeral().unwrap();
        let t = PeerTable::new(me.public_key(), 8);
        t.set_min_work_bits(8);
        let sw = CapabilitySwitches {
            enabled: true,
            seed: true,
            ..Default::default()
        };
        let models = vec![advert::ModelEntry {
            swarm: [1; 32],
            caps: vec![crate::capability::Capability::ShareSlices],
        }];
        let now = unix_now();
        let cheap = NodeIdentity::ephemeral().unwrap();
        let w = advert::build(&cheap, 1, now, 60, &[], &models, &sw).unwrap();
        assert_eq!(
            t.accept(&w, None, now).unwrap_err(),
            AdvertError::NotEnoughWork
        );
        assert!(t.is_empty());
        let paid = NodeIdentity::ephemeral().unwrap();
        let n = crate::work::mint(&paid.public_key(), 8, crate::work::default_tries(8)).unwrap();
        let w = advert::build_with_work(&paid, 1, now, 60, &[], &models, &sw, Some(n)).unwrap();
        assert!(t.accept(&w, None, now).is_ok());
    }

    #[test]
    fn seq_counter_only_goes_up() {
        let d = std::env::temp_dir().join(format!("nexus_seq_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        let p = d.join("advert-seq");
        let c = SeqCounter::open(&p);
        let (a, b) = (c.next().unwrap(), c.next().unwrap());
        assert!(b > a);
        // A stored value far in the future (clock stepped back) still increases.
        std::fs::write(&p, (u64::MAX / 2).to_string()).unwrap();
        let c = SeqCounter::open(&p);
        assert_eq!(c.next().unwrap(), u64::MAX / 2 + 1);
        assert_eq!(SeqCounter::open(&p).next().unwrap(), u64::MAX / 2 + 2);
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn wire_helpers_are_strict() {
        assert_eq!(
            parse_lan_packet(&lan_packet(b"{}").unwrap()),
            Some(&b"{}"[..])
        );
        assert_eq!(parse_lan_packet(b"NXSWLAN2{}"), None);
        assert!(lan_packet(&vec![0; MAX_LAN_PACKET]).is_none());
        let mut p = vec![0, 2];
        for (w, a) in [
            (b"ab".to_vec(), None),
            (
                b"c".to_vec(),
                Some("[2001:db8::1]:5".parse::<SocketAddr>().unwrap()),
            ),
        ] {
            p.extend_from_slice(&(w.len() as u16).to_be_bytes());
            p.extend_from_slice(&w);
            put_addr(&mut p, a);
        }
        let got = parse_lookup(&p).unwrap();
        assert_eq!(got[1].1, Some("[2001:db8::1]:5".parse().unwrap()));
        assert!(parse_lookup(&p[..p.len() - 1]).is_none());
        let mut extra = p.clone();
        extra.push(0);
        assert!(parse_lookup(&extra).is_none());
        assert!(parse_lookup(&[0, 99]).is_none());
        assert!(parse_lookup(&[0, 1, 0xff, 0xff]).is_none());
        assert_eq!(get_addr(&[9]), None);
        assert_eq!(get_addr(&[4, 1, 2]), None);
    }
}
