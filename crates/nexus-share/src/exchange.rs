// =============================================================================
// File: crates/nexus-share/src/exchange.rs
// Purpose: peer fetch and seeding of share packages (plan row CSH-12, section 7.3): a small request protocol for
//          IPFS blocks (which of these CIDs do you hold / send me this block), the server side that answers from a
//          block store, and a resumable fetch engine that pulls a package's DAG from several peers at once, checks
//          every block against its CID and bans a peer the first time it sends a wrong block.
//          The engine does no I/O itself ("sans-IO"): the swarm session layer (nexus-swarm, request types 48/49)
//          or any other transport moves the bytes; `fetch_from` is a ready driver for synchronous sources.
// Inputs / trust boundaries: requests and answers from peers (UNTRUSTED bytes); the root CID the person chose from
//          a verified manifest (trusted); the local block store.
// Outputs: answers to peers; verified blocks in the local store.
// Wire format (all integers big-endian):
//          request = version(1)=1 | type(1) | body
//            type 48 HAVE: count u16 (1..=256) | count x (len u8 | CID bytes)
//            type 49 GET : len u8 | CID bytes
//          answer  = status(1) | payload; status 0 ok (HAVE: bitmap, bit i = CID i held, LSB first; GET: the block),
//                    1 bad request, 2 not held, 3 denied, 4 busy
// Security controls:
//   - CWE-345 / CWE-494 / NIST SI-7: a block counts only after its hash equals its CID; the peer that sent a wrong
//     block is banned for the rest of the fetch and the block is asked from someone else.
//   - CWE-20 / CWE-125 / CWE-190: strict request lengths, CID parsing with length bounds, no offsets from peers.
//   - CWE-400 / CWE-770: at most 256 CIDs per HAVE, blocks at most 1 MiB, fetch total bytes and block count capped
//     before anything is stored, in-flight requests per peer capped.
//   - CWE-200: a server that may not serve this peer answers `denied` for everything (the authorization decision
//     belongs to the caller, the swarm's `share.community` switch).
//   - Nothing received is executed; blocks are data (CWE-502).
// Dependencies: crate::cid, crate::blocks, crate::unixfs (dag-pb decoding).
// =============================================================================

//! Block exchange protocol, block server and resumable multi-peer fetch.

use std::collections::{HashMap, HashSet, VecDeque};

use crate::blocks::{Blocks, MAX_BLOCK};
use crate::cid::{Cid, CODEC_DAG_PB};

/// Protocol version byte.
pub const VERSION: u8 = 1;
/// Request type: which of these CIDs are held.
pub const TYPE_HAVE: u8 = 48;
/// Request type: one block.
pub const TYPE_GET: u8 = 49;
/// Most CIDs in one HAVE request.
pub const MAX_HAVE: usize = 256;
/// Longest CID in bytes (CIDv1 + sha2-256 is 36).
const MAX_CID_BYTES: usize = 64;

/// Answer status codes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Status {
    Ok = 0,
    BadRequest = 1,
    NotHave = 2,
    Denied = 3,
    Busy = 4,
}

impl Status {
    fn from_u8(b: u8) -> Status {
        match b {
            0 => Status::Ok,
            2 => Status::NotHave,
            3 => Status::Denied,
            4 => Status::Busy,
            _ => Status::BadRequest,
        }
    }
}

/// Encodes a HAVE request.
///
/// # Errors
/// `too_many_cids` above [`MAX_HAVE`], `empty`.
pub fn have_request(cids: &[Cid]) -> Result<Vec<u8>, String> {
    if cids.is_empty() {
        return Err("empty".into());
    }
    if cids.len() > MAX_HAVE {
        return Err("too_many_cids".into());
    }
    let mut r = vec![VERSION, TYPE_HAVE];
    r.extend_from_slice(&(cids.len() as u16).to_be_bytes());
    for c in cids {
        let b = c.to_bytes();
        r.push(b.len() as u8);
        r.extend_from_slice(&b);
    }
    Ok(r)
}

/// Encodes a GET request.
pub fn get_request(cid: &Cid) -> Vec<u8> {
    let b = cid.to_bytes();
    let mut r = vec![VERSION, TYPE_GET, b.len() as u8];
    r.extend_from_slice(&b);
    r
}

fn read_cid(b: &[u8], pos: &mut usize) -> Option<Cid> {
    let len = *b.get(*pos)? as usize;
    *pos += 1;
    // SECURITY: bounded CID length before slicing (CWE-125).
    if len == 0 || len > MAX_CID_BYTES {
        return None;
    }
    let s = b.get(*pos..*pos + len)?;
    *pos += len;
    Cid::from_bytes(s).ok()
}

/// What a server decided about a peer before answering.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Access {
    Allow,
    Deny,
    /// Upload budget used up for now.
    Busy,
}

/// The block that a GET request asks for, or `None` for another or a damaged request (CSH-52).
pub fn asked_block(req: &[u8]) -> Option<Cid> {
    if req.len() < 3 || req[0] != VERSION || req[1] != TYPE_GET {
        return None;
    }
    let mut pos = 2;
    read_cid(req, &mut pos).filter(|_| pos == req.len())
}

/// Answers one request from a store. `access` is the caller's decision for this peer and request.
pub fn serve(store: &dyn Blocks, req: &[u8], access: Access) -> Vec<u8> {
    let err = |s: Status| vec![s as u8];
    if req.len() < 3 || req[0] != VERSION {
        return err(Status::BadRequest);
    }
    match access {
        // SECURITY: a denied peer learns nothing about what is held (CWE-200).
        Access::Deny => return err(Status::Denied),
        Access::Busy if req[1] == TYPE_GET => return err(Status::Busy),
        _ => {}
    }
    match req[1] {
        TYPE_HAVE => {
            let n = u16::from_be_bytes([req[2], *req.get(3).unwrap_or(&0)]) as usize;
            if n == 0 || n > MAX_HAVE {
                return err(Status::BadRequest);
            }
            let mut pos = 4;
            let mut bits = vec![0u8; n.div_ceil(8)];
            for i in 0..n {
                let Some(c) = read_cid(req, &mut pos) else {
                    return err(Status::BadRequest);
                };
                if store.has(&c) {
                    bits[i / 8] |= 1 << (i % 8);
                }
            }
            if pos != req.len() {
                return err(Status::BadRequest);
            }
            let mut a = vec![Status::Ok as u8];
            a.extend_from_slice(&bits);
            a
        }
        TYPE_GET => {
            let mut pos = 2;
            let Some(c) = read_cid(req, &mut pos) else {
                return err(Status::BadRequest);
            };
            if pos != req.len() {
                return err(Status::BadRequest);
            }
            match store.read(&c) {
                Some(b) => {
                    let mut a = Vec::with_capacity(b.len() + 1);
                    a.push(Status::Ok as u8);
                    a.extend_from_slice(&b);
                    a
                }
                None => err(Status::NotHave),
            }
        }
        _ => err(Status::BadRequest),
    }
}

/// Decodes a HAVE answer for `n` CIDs.
///
/// # Errors
/// The peer's status, or `BadRequest` for a malformed answer.
pub fn parse_have(ans: &[u8], n: usize) -> Result<Vec<bool>, Status> {
    let (&s, p) = ans.split_first().ok_or(Status::BadRequest)?;
    if s != 0 {
        return Err(Status::from_u8(s));
    }
    if p.len() != n.div_ceil(8) {
        return Err(Status::BadRequest);
    }
    Ok((0..n).map(|i| p[i / 8] & (1 << (i % 8)) != 0).collect())
}

/// Decodes a GET answer (the block is NOT yet verified).
///
/// # Errors
/// The peer's status, or `BadRequest` for an oversized block.
pub fn parse_get(ans: &[u8]) -> Result<&[u8], Status> {
    let (&s, p) = ans.split_first().ok_or(Status::BadRequest)?;
    if s != 0 {
        return Err(Status::from_u8(s));
    }
    if p.len() > MAX_BLOCK {
        return Err(Status::BadRequest);
    }
    Ok(p)
}

/// Limits of one fetch.
#[derive(Debug, Clone, Copy)]
pub struct FetchLimits {
    pub max_total_bytes: u64,
    pub max_blocks: usize,
    /// Most requests one peer has outstanding.
    pub per_peer: usize,
}

impl Default for FetchLimits {
    fn default() -> Self {
        Self {
            max_total_bytes: 1 << 30,
            max_blocks: 1 << 16,
            per_peer: 8,
        }
    }
}

/// Why a delivered block was not taken.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Refused {
    /// The block did not hash to its CID; the peer is now banned.
    BadBlock,
    /// The block was not asked from this peer (late, duplicate or unsolicited); ignored.
    NotAsked,
    /// The block is genuine but not a valid node, or the DAG broke a limit; the fetch cannot finish.
    Fatal(String),
}

/// Totals of a fetch.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize)]
pub struct FetchReport {
    pub blocks: usize,
    pub bytes: u64,
    /// Blocks already held at the start (resume).
    pub reused: usize,
    pub banned: Vec<String>,
    /// Blocks per peer.
    pub from: Vec<(String, usize)>,
}

/// A resumable fetch of the DAG under one root (sans-IO).
pub struct Fetch<'a> {
    store: &'a dyn Blocks,
    lim: FetchLimits,
    pending: VecDeque<Cid>,
    queued: HashSet<Cid>,
    inflight: HashMap<Cid, String>,
    per_peer: HashMap<String, usize>,
    banned: HashSet<String>,
    seen: usize,
    report: FetchReport,
    from: HashMap<String, usize>,
}

impl<'a> Fetch<'a> {
    /// Starts (or resumes) a fetch: blocks already in `store` are walked, only missing ones are wanted.
    ///
    /// # Errors
    /// `bad_node`, `too_many_blocks`.
    pub fn new(store: &'a dyn Blocks, root: Cid, lim: FetchLimits) -> Result<Self, String> {
        let mut f = Fetch {
            store,
            lim,
            pending: VecDeque::new(),
            queued: HashSet::new(),
            inflight: HashMap::new(),
            per_peer: HashMap::new(),
            banned: HashSet::new(),
            seen: 0,
            report: FetchReport::default(),
            from: HashMap::new(),
        };
        f.walk(root)?;
        Ok(f)
    }

    /// Walks held blocks from `c`; queues the first missing ones.
    fn walk(&mut self, c: Cid) -> Result<(), String> {
        let mut stack = vec![c];
        while let Some(c) = stack.pop() {
            if self.queued.contains(&c) {
                continue;
            }
            self.queued.insert(c);
            self.seen += 1;
            // SECURITY: block count bounded across the whole DAG (CWE-400).
            if self.seen > self.lim.max_blocks {
                return Err("too_many_blocks".into());
            }
            match self.store.read(&c) {
                None => self.pending.push_back(c),
                Some(b) => {
                    self.report.reused += 1;
                    if c.codec == CODEC_DAG_PB {
                        let n = crate::unixfs::decode_node(&b)?;
                        for (child, _, _) in n.links.iter().rev() {
                            stack.push(*child);
                        }
                    }
                }
            }
        }
        Ok(())
    }

    /// True when every block is held.
    pub fn done(&self) -> bool {
        self.pending.is_empty() && self.inflight.is_empty()
    }

    /// Blocks still wanted (not yet asked) and asked.
    pub fn outstanding(&self) -> (usize, usize) {
        (self.pending.len(), self.inflight.len())
    }

    /// True when `peer` was banned.
    pub fn is_banned(&self, peer: &str) -> bool {
        self.banned.contains(peer)
    }

    /// The CIDs to ask `peer` for now (up to its in-flight cap); empty for a banned peer.
    ///
    /// `held` filters by what the peer said it has (from a HAVE answer); `None` means "try anything".
    pub fn assign(&mut self, peer: &str, held: Option<&HashSet<Cid>>) -> Vec<Cid> {
        if self.banned.contains(peer) {
            return Vec::new();
        }
        let busy = self.per_peer.get(peer).copied().unwrap_or(0);
        let room = self.lim.per_peer.saturating_sub(busy);
        let mut out = Vec::new();
        let mut skipped = Vec::new();
        while out.len() < room {
            let Some(c) = self.pending.pop_front() else {
                break;
            };
            if held.is_some_and(|h| !h.contains(&c)) {
                skipped.push(c);
                continue;
            }
            self.inflight.insert(c, peer.to_string());
            out.push(c);
        }
        for c in skipped.into_iter().rev() {
            self.pending.push_front(c);
        }
        *self.per_peer.entry(peer.to_string()).or_insert(0) += out.len();
        out
    }

    fn release(&mut self, cid: &Cid, peer: &str) -> bool {
        match self.inflight.get(cid) {
            Some(p) if p == peer => {
                self.inflight.remove(cid);
                if let Some(n) = self.per_peer.get_mut(peer) {
                    *n = n.saturating_sub(1);
                }
                true
            }
            _ => false,
        }
    }

    /// A peer could not give a block (not held, busy, timeout): it goes back to the queue.
    pub fn failed(&mut self, peer: &str, cid: &Cid) {
        if self.release(cid, peer) {
            self.pending.push_back(*cid);
        }
    }

    /// Takes a block from `peer`.
    ///
    /// # Errors
    /// [`Refused::BadBlock`] (peer banned, block re-queued), [`Refused::NotAsked`], [`Refused::Fatal`].
    pub fn deliver(&mut self, peer: &str, cid: &Cid, block: &[u8]) -> Result<(), Refused> {
        if self.banned.contains(peer) || !self.release(cid, peer) {
            return Err(Refused::NotAsked);
        }
        // SECURITY: hash before anything else; one wrong block bans the peer for this fetch (CWE-345).
        if block.len() > MAX_BLOCK || !cid.verify_block(block) {
            self.ban(peer);
            self.pending.push_front(*cid);
            return Err(Refused::BadBlock);
        }
        // SECURITY: total size cap before storing (CWE-400).
        if self.report.bytes + block.len() as u64 > self.lim.max_total_bytes {
            return Err(Refused::Fatal("too_big".into()));
        }
        let children = if cid.codec == CODEC_DAG_PB {
            crate::unixfs::decode_node(block)
                .map_err(|e| Refused::Fatal(e.into()))?
                .links
                .into_iter()
                .map(|(c, _, _)| c)
                .collect()
        } else {
            Vec::new()
        };
        self.store.write(cid, block).map_err(Refused::Fatal)?;
        self.report.blocks += 1;
        self.report.bytes += block.len() as u64;
        *self.from.entry(peer.to_string()).or_insert(0) += 1;
        for c in children.into_iter().rev() {
            self.walk(c).map_err(Refused::Fatal)?;
        }
        Ok(())
    }

    fn ban(&mut self, peer: &str) {
        if self.banned.insert(peer.to_string()) {
            self.report.banned.push(peer.to_string());
        }
        // Everything else asked from this peer goes back to the queue.
        let mine: Vec<Cid> = self
            .inflight
            .iter()
            .filter(|(_, p)| p.as_str() == peer)
            .map(|(c, _)| *c)
            .collect();
        for c in mine {
            self.inflight.remove(&c);
            self.pending.push_back(c);
        }
        self.per_peer.remove(peer);
    }

    /// The report so far.
    pub fn report(&self) -> FetchReport {
        let mut r = self.report.clone();
        r.from = self.from.iter().map(|(k, v)| (k.clone(), *v)).collect();
        r.from.sort();
        r
    }
}

/// A synchronous block source (a peer session wrapped by the caller, a local folder, a gateway).
pub trait BlockPeer: Sync {
    /// A stable name for reports and bans.
    fn name(&self) -> String;
    /// One request/answer round trip with protocol bytes.
    ///
    /// # Errors
    /// Any transport error text (the block is re-queued).
    fn request(&self, req: &[u8]) -> Result<Vec<u8>, String>;
}

/// Fetches the DAG under `root` into `store` from `peers`, in parallel (one thread per peer), until done or no
/// usable peer is left.
///
/// # Errors
/// `no_peers_left` (with the blocks still missing), fatal codes from [`Fetch::deliver`].
pub fn fetch_from(
    store: &dyn Blocks,
    root: Cid,
    peers: &[&dyn BlockPeer],
    lim: FetchLimits,
) -> Result<FetchReport, String> {
    fetch_from_with_bans(store, root, peers, lim).0
}

/// As [`fetch_from`], also returning the names of the peers banned for bad blocks, on success and on failure, so
/// the caller can penalise them in its own peer table (CSH-12b: swarm strikes).
pub fn fetch_from_with_bans(
    store: &dyn Blocks,
    root: Cid,
    peers: &[&dyn BlockPeer],
    lim: FetchLimits,
) -> (Result<FetchReport, String>, Vec<String>) {
    let f = match Fetch::new(store, root, lim) {
        Ok(f) => std::sync::Mutex::new(f),
        Err(e) => return (Err(e), Vec::new()),
    };
    let fatal = std::sync::Mutex::new(None::<String>);
    std::thread::scope(|s| {
        for p in peers {
            let (f, fatal) = (&f, &fatal);
            s.spawn(move || {
                let name = p.name();
                let mut misses = 0u32;
                loop {
                    if fatal.lock().map(|g| g.is_some()).unwrap_or(true) {
                        return;
                    }
                    let want = {
                        let mut g = f.lock().unwrap_or_else(|e| e.into_inner());
                        if g.done() || g.is_banned(&name) {
                            return;
                        }
                        g.assign(&name, None)
                    };
                    if want.is_empty() {
                        // Others hold the rest in flight; wait a moment and look again.
                        std::thread::sleep(std::time::Duration::from_millis(2));
                        continue;
                    }
                    let mut got_any = false;
                    for c in want {
                        let ans = p.request(&get_request(&c));
                        let mut g = f.lock().unwrap_or_else(|e| e.into_inner());
                        match ans.as_deref().map(parse_get) {
                            Ok(Ok(b)) => match g.deliver(&name, &c, b) {
                                Ok(()) => got_any = true,
                                Err(Refused::Fatal(e)) => {
                                    *fatal.lock().unwrap_or_else(|e| e.into_inner()) = Some(e);
                                    return;
                                }
                                Err(Refused::BadBlock) => return,
                                Err(Refused::NotAsked) => {}
                            },
                            _ => g.failed(&name, &c),
                        }
                    }
                    if got_any {
                        misses = 0;
                    } else {
                        misses += 1;
                        // A peer that gives nothing three rounds in a row stops; others continue.
                        if misses >= 3 {
                            return;
                        }
                    }
                }
            });
        }
    });
    let f = f.into_inner().unwrap_or_else(|e| e.into_inner());
    let report = f.report();
    let banned = report.banned.clone();
    if let Some(e) = fatal.into_inner().unwrap_or_else(|e| e.into_inner()) {
        return (Err(e), banned);
    }
    if !f.done() {
        let (p, i) = f.outstanding();
        return (Err(format!("no_peers_left:{}", p + i)), banned);
    }
    (Ok(report), banned)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::blocks::{load_dag, MemBlocks};
    use crate::car::MemStore;
    use crate::unixfs::{add_dir, BlockSource};

    struct StorePeer<'a> {
        name: &'a str,
        store: &'a MemBlocks,
        corrupt: bool,
        calls: std::sync::atomic::AtomicUsize,
    }

    impl BlockPeer for StorePeer<'_> {
        fn name(&self) -> String {
            self.name.into()
        }
        fn request(&self, req: &[u8]) -> Result<Vec<u8>, String> {
            self.calls
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let mut a = serve(self.store, req, Access::Allow);
            if self.corrupt && a.len() > 2 {
                let l = a.len();
                a[l - 1] ^= 1;
            }
            Ok(a)
        }
    }

    fn sample_dag() -> (Cid, MemBlocks) {
        static N: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let n = N.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let d = std::env::temp_dir().join(format!("nxshare-ex-{}-{n}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(d.join("sub")).unwrap();
        std::fs::write(d.join("a.txt"), vec![b'a'; 600_000]).unwrap();
        std::fs::write(d.join("sub/b.txt"), b"bee").unwrap();
        let mut m = MemStore::default();
        let root = add_dir(&d, &mut m).unwrap().cid;
        let full = MemBlocks::new(1 << 30);
        for c in m.order() {
            full.write(c, BlockSource::get(&m, c).unwrap()).unwrap();
        }
        std::fs::remove_dir_all(&d).unwrap();
        (root, full)
    }

    fn peer<'a>(name: &'a str, store: &'a MemBlocks, corrupt: bool) -> StorePeer<'a> {
        StorePeer {
            name,
            store,
            corrupt,
            calls: Default::default(),
        }
    }

    #[test]
    fn wire_round_trip_and_bounds() {
        let (root, full) = sample_dag();
        let other = Cid::of(crate::cid::CODEC_RAW, b"nope");
        let a = serve(&full, &have_request(&[root, other]).unwrap(), Access::Allow);
        assert_eq!(parse_have(&a, 2).unwrap(), vec![true, false]);
        let b = serve(&full, &get_request(&root), Access::Allow);
        assert!(root.verify_block(parse_get(&b).unwrap()));
        assert_eq!(
            parse_get(&serve(&full, &get_request(&other), Access::Allow)).unwrap_err(),
            Status::NotHave
        );
        assert_eq!(
            parse_get(&serve(&full, &get_request(&root), Access::Deny)).unwrap_err(),
            Status::Denied
        );
        assert_eq!(
            parse_get(&serve(&full, &get_request(&root), Access::Busy)).unwrap_err(),
            Status::Busy
        );
        // HAVE answers even when busy (cheap), never when denied.
        assert!(parse_have(
            &serve(&full, &have_request(&[root]).unwrap(), Access::Busy),
            1
        )
        .is_ok());
        assert_eq!(
            parse_have(
                &serve(&full, &have_request(&[root]).unwrap(), Access::Deny),
                1
            )
            .unwrap_err(),
            Status::Denied
        );
        // Malformed requests.
        for bad in [
            vec![],
            vec![2, TYPE_GET, 1, 0],
            vec![VERSION, TYPE_GET, 200, 1, 2],
            vec![VERSION, TYPE_HAVE, 0, 0],
            vec![VERSION, TYPE_HAVE, 1, 1, 1],
            [get_request(&root), vec![0]].concat(),
            vec![VERSION, 99, 0],
        ] {
            assert_eq!(
                serve(&full, &bad, Access::Allow),
                vec![Status::BadRequest as u8],
                "{bad:?}"
            );
        }
        assert!(have_request(&vec![root; MAX_HAVE + 1]).is_err());
    }

    #[test]
    fn fetch_from_two_peers_bans_the_liar_and_matches() {
        let (root, full) = sample_dag();
        let liar = peer("liar", &full, true);
        let good = peer("good", &full, false);
        let mine = MemBlocks::new(1 << 30);
        let r = fetch_from(&mine, root, &[&liar, &good], FetchLimits::default()).unwrap();
        // Thread timing decides whether the liar got a turn; if it did, it is banned.
        assert!(r.banned.is_empty() || r.banned == vec!["liar".to_string()]);
        // Every block arrived and the DAG is complete and identical.
        let a = load_dag(&mine, &root, 1 << 30, 1 << 16).unwrap();
        let b = load_dag(&full, &root, 1 << 30, 1 << 16).unwrap();
        assert_eq!(a.len(), b.len());
        assert_eq!(a.total_bytes(), b.total_bytes());
        assert!(r.from.iter().all(|(p, _)| p == "good"));
    }

    #[test]
    fn a_wrong_block_bans_the_peer_and_requeues() {
        let (root, full) = sample_dag();
        let store = MemBlocks::new(1 << 30);
        let mut f = Fetch::new(&store, root, FetchLimits::default()).unwrap();
        let w = f.assign("liar", None);
        assert_eq!(w, vec![root]);
        let mut b = full.read(&root).unwrap();
        b[0] ^= 1;
        assert_eq!(f.deliver("liar", &root, &b).unwrap_err(), Refused::BadBlock);
        assert!(f.is_banned("liar"));
        assert!(f.assign("liar", None).is_empty());
        assert_eq!(f.assign("good", None), vec![root]);
        f.deliver("good", &root, &full.read(&root).unwrap())
            .unwrap();
        assert_eq!(f.report().banned, vec!["liar".to_string()]);
        assert!(!f.done());
    }

    #[test]
    fn resume_only_fetches_what_is_missing() {
        let (root, full) = sample_dag();
        let mine = MemBlocks::new(1 << 30);
        // Pretend an earlier run got the root and one leaf.
        mine.write(&root, &full.read(&root).unwrap()).unwrap();
        let first_child = crate::unixfs::decode_node(&full.read(&root).unwrap())
            .unwrap()
            .links[0]
            .0;
        mine.write(&first_child, &full.read(&first_child).unwrap())
            .unwrap();
        let good = peer("good", &full, false);
        let r = fetch_from(&mine, root, &[&good], FetchLimits::default()).unwrap();
        assert!(r.reused >= 2);
        let all = load_dag(&full, &root, 1 << 30, 1 << 16).unwrap().len();
        assert_eq!(r.blocks + r.reused, all);
    }

    #[test]
    fn limits_and_no_peers() {
        let (root, full) = sample_dag();
        let mine = MemBlocks::new(1 << 30);
        let liar = peer("liar", &full, true);
        let e = fetch_from(&mine, root, &[&liar], FetchLimits::default()).unwrap_err();
        assert!(e.starts_with("no_peers_left:"), "{e}");
        let good = peer("good", &full, false);
        let lim = FetchLimits {
            max_total_bytes: 1000,
            ..FetchLimits::default()
        };
        assert_eq!(
            fetch_from(&MemBlocks::new(1 << 30), root, &[&good], lim).unwrap_err(),
            "too_big"
        );
        let lim = FetchLimits {
            max_blocks: 2,
            ..FetchLimits::default()
        };
        assert_eq!(
            fetch_from(&MemBlocks::new(1 << 30), root, &[&good], lim).unwrap_err(),
            "too_many_blocks"
        );
        // Unsolicited blocks are ignored.
        let store = MemBlocks::new(1 << 30);
        let mut f = Fetch::new(&store, root, FetchLimits::default()).unwrap();
        assert_eq!(
            f.deliver("x", &root, &full.read(&root).unwrap())
                .unwrap_err(),
            Refused::NotAsked
        );
    }
}
