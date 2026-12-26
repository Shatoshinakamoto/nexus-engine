// =============================================================================
// File: crates/nexus-bench/src/swarm.rs
// Purpose: passes signed benchmark records from peer to peer without a gateway (plan row NBS-34, section 8.7).
//          Three parts: a bounded store of verified records on disk, the request protocol (list ids, get records),
//          and a sync step that pulls what a peer has and this node lacks. Every node that pulls also serves, so a
//          record reaches everyone and no server is needed.
//          The module does no networking: the swarm session layer (nexus-swarm request types 50 and 51) or a test
//          moves the bytes. Another kind of signed record can use the same store and protocol with its own request types
//          and verifier (`Family`; training records, crate nexus-distil swarm.rs, plan row DST-9).
// Security (summary; details below): CWE-347, CWE-345, CWE-400, CWE-770; NIST SI-7, SC-5.
// Inputs / trust boundaries: requests, answers and records from peers are UNTRUSTED; the store folder is local.
// Outputs: answers to peers; verified records in the local store.
// Wire format (integers big-endian):
//          request = version(1)=1 | type(1) | body
//            type 50 LIST: epoch u64 | after u64      (where the last LIST of this peer ended; 0 | 0 = from the start)
//            type 51 GET : count u8 (1..=32) | count x CID (36 bytes)
//          answer = status(1) | payload; status 0 ok, 1 bad request, 3 denied, 4 busy (as in nexus-share exchange.rs)
//            LIST: epoch u64 | next u64 | more u8 (0/1) | count u16 | count x CID
//            GET : per asked CID, in order: len u32 | record bytes; len 0 = not held; a shorter answer = size budget
//                  reached, ask again for the rest
// Security controls:
//   - CWE-347 / CWE-345 / NIST SI-7: a record is stored only after its bytes match the asked CID and its format,
//     fields and signature verify; it is verified again when the folder is opened.
//   - CWE-400 / CWE-770: caps on records and bytes for the whole store, per signer, and for signers this node does not
//     know; caps on ids per LIST, on answer size and on one sync step.
//   - CWE-613 / CWE-672: every kind has an end of life; old records are dropped, records from the future refused.
//   - CWE-22 / CWE-59: file names are CIDs computed here, never text from a peer; links are not followed.
//   - CWE-367: files are written under a temporary name and renamed.
//   - A record being here proves who signed it, not that it is true; callers apply decentral.rs and host.rs rules.
// Dependencies: crate modules, nexus-share (CID), ring (random epoch), std. No new third-party crates.
// =============================================================================

//! Store, protocol and sync step for benchmark records between peers.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use nexus_pq_sign::hybrid::Policy;
use nexus_share::cid::{Cid, CODEC_RAW};
use ring::rand::{SecureRandom, SystemRandom};

use crate::decentral::{self, unix_secs, SKEW_SECS};
use crate::{host, record};

/// Protocol version byte.
pub const VERSION: u8 = 1;
/// Request type: ids of records held.
pub const TYPE_LIST: u8 = 50;
/// Request type: records by id.
pub const TYPE_GET: u8 = 51;
/// Most ids in one GET.
pub const MAX_GET: usize = 32;
/// Most ids in one LIST answer.
pub const MAX_LIST: usize = 1000;
/// Most record bytes in one GET answer; one record always fits.
pub const MAX_ANSWER: usize = record::MAX_RECORD + 4;
/// Bytes of a CID on the wire (CIDv1, raw, sha2-256).
const CID_LEN: usize = 36;
const DAY: i64 = 86_400;

const OK: u8 = 0;
const BAD_REQUEST: u8 = 1;
const DENIED: u8 = 3;
const BUSY: u8 = 4;

/// What a record is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Kind {
    Job,
    Witness,
    Claim,
    Result,
    Host,
    /// A record of another [`Family`], by the name its verifier gives it.
    Other(&'static str),
}

impl Kind {
    /// Lowercase name for APIs.
    pub fn name(self) -> &'static str {
        match self {
            Kind::Job => "job",
            Kind::Witness => "witness",
            Kind::Claim => "claim",
            Kind::Result => "result",
            Kind::Host => "host",
            Kind::Other(name) => name,
        }
    }

    /// The kind of benchmark record with this name.
    pub fn parse(s: &str) -> Option<Kind> {
        [
            Kind::Job,
            Kind::Witness,
            Kind::Claim,
            Kind::Result,
            Kind::Host,
        ]
        .into_iter()
        .find(|k| k.name() == s)
    }
}

/// Facts about one verified record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Meta {
    pub kind: Kind,
    /// Ed25519 public key (hex) of the signer.
    pub key: String,
    /// Seconds since 1970 after which the record is dropped.
    pub until: i64,
    pub len: usize,
}

/// Verifies record bytes of any kind that travels between peers and says how long to keep them.
///
/// # Errors
/// `unknown_format`, `from_the_future`, `expired`, and the codes of the format's own verifier.
///
/// # Security
/// The format field only chooses the verifier; each verifier checks the format, the canonical text and the signature
/// itself (CWE-347).
pub fn check(bytes: &[u8], policy: Policy, now: i64) -> Result<Meta, String> {
    #[derive(serde::Deserialize)]
    struct Head {
        format: String,
    }
    // SECURITY: size cap before parsing (CWE-400).
    if bytes.len() > record::MAX_RECORD {
        return Err("too_big".into());
    }
    let head: Head = serde_json::from_slice(bytes).map_err(|_| "bad_json")?;
    let secs = |t: &str| unix_secs(t).ok_or_else(|| "bad_time".to_string());
    // Life per kind: jobs and their witnesses 30 days, claims until they lapse (kept one more hour so late peers see
    // who held a shard), results 90 days, host cards until they expire.
    let (kind, key, made, until) = match head.format.as_str() {
        decentral::JOB_FORMAT => {
            let v = decentral::verify_job(bytes, policy)?;
            let t = secs(&v.record.posted_at)?;
            (Kind::Job, v.key, t, t + 30 * DAY)
        }
        decentral::WITNESS_FORMAT => {
            let v = decentral::verify_witness(bytes, policy)?;
            let t = secs(&v.record.seen_at)?;
            (Kind::Witness, v.key, t, t + 30 * DAY)
        }
        decentral::CLAIM_FORMAT => {
            let v = decentral::verify_claim(bytes, policy)?;
            let t = secs(&v.record.claimed_at)?;
            (Kind::Claim, v.key, t, secs(&v.record.expires_at)? + 3600)
        }
        record::RESULT_FORMAT => {
            let v = record::verify_result(bytes, policy)?;
            let t = secs(&v.record.created_at)?;
            (Kind::Result, v.producer_key, t, t + 90 * DAY)
        }
        host::HOST_FORMAT => {
            let v = host::verify_host(bytes, policy)?;
            let t = secs(&v.record.issued_at)?;
            (Kind::Host, v.key, t, secs(&v.record.expires_at)?)
        }
        _ => return Err("unknown_format".into()),
    };
    // SECURITY: a date far ahead would keep a record alive for ever (CWE-613).
    if made > now.saturating_add(SKEW_SECS) {
        return Err("from_the_future".into());
    }
    if until <= now {
        return Err("expired".into());
    }
    Ok(Meta {
        kind,
        key,
        until,
        len: bytes.len(),
    })
}

/// One family of records: how peers ask for them and what makes one valid.
#[derive(Debug, Clone, Copy)]
pub struct Family {
    /// Request type of LIST, and of GET.
    pub list: u8,
    pub get: u8,
    /// Verifies the bytes of one record and says how long to keep it.
    ///
    /// Security: everything a store keeps or passes on went through this function (CWE-347).
    pub check: fn(&[u8], Policy, i64) -> Result<Meta, String>,
}

/// Benchmark records.
pub const BENCH: Family = Family {
    list: TYPE_LIST,
    get: TYPE_GET,
    check,
};

/// Caps of a [`RecordStore`].
#[derive(Debug, Clone, Copy)]
pub struct StoreLimits {
    pub max_records: usize,
    pub max_bytes: u64,
    /// Per signer key, known or not.
    pub key_records: usize,
    pub key_bytes: u64,
    /// Whether records of signers this node does not know are kept, in at most half of each cap.
    pub strangers: bool,
}

impl Default for StoreLimits {
    fn default() -> Self {
        Self {
            max_records: 50_000,
            max_bytes: 512 << 20,
            key_records: 5_000,
            key_bytes: 64 << 20,
            strangers: true,
        }
    }
}

struct Held {
    cid: Cid,
    meta: Meta,
    /// Counted against the share of unknown signers.
    stranger: bool,
}

#[derive(Default)]
struct Index {
    /// Arrival number -> record. Peers page through this order.
    by_seq: BTreeMap<u64, Held>,
    seq_of: HashMap<Cid, u64>,
    next: u64,
    bytes: u64,
    per_key: HashMap<String, (usize, u64)>,
    /// Records and bytes of signers that are not in `known`.
    strangers: (usize, u64),
}

/// Verified records on disk, one file per record, named by CID.
pub struct RecordStore {
    dir: PathBuf,
    family: Family,
    policy: Policy,
    lim: StoreLimits,
    /// Signer keys this node trusts to be real participants. [`StoreLimits::strangers`] decides about the others.
    known: HashSet<String>,
    /// Random per opening: tells a peer that arrival numbers start again.
    epoch: u64,
    index: Mutex<Index>,
}

impl std::fmt::Debug for RecordStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("RecordStore")
    }
}

/// What [`RecordStore::add`] did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Added {
    pub cid: String,
    pub kind: Kind,
    /// False when the record was already here.
    pub new: bool,
}

impl RecordStore {
    /// Opens (or creates) the store in `dir` and verifies everything in it again. Files that no longer verify, are
    /// too old or don't match their name are deleted; other file names are left alone.
    ///
    /// # Errors
    /// `is_link`, `io_error`, `no_random`.
    ///
    /// # Security
    /// The folder is refused when it is a link (CWE-59) and made owner-only on Unix (CWE-732).
    pub fn open(
        dir: &Path,
        policy: Policy,
        lim: StoreLimits,
        known: HashSet<String>,
        now: i64,
    ) -> Result<RecordStore, String> {
        Self::open_family(dir, BENCH, policy, lim, known, now)
    }

    /// As [`RecordStore::open`], for the records of `family`.
    ///
    /// # Errors
    /// The same codes.
    pub fn open_family(
        dir: &Path,
        family: Family,
        policy: Policy,
        lim: StoreLimits,
        known: HashSet<String>,
        now: i64,
    ) -> Result<RecordStore, String> {
        match std::fs::symlink_metadata(dir) {
            Ok(m) if m.file_type().is_symlink() || !m.is_dir() => return Err("is_link".into()),
            Ok(_) => {}
            Err(_) => std::fs::create_dir_all(dir).map_err(|_| "io_error")?,
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))
                .map_err(|_| "io_error")?;
        }
        let mut e = [0u8; 8];
        SystemRandom::new().fill(&mut e).map_err(|_| "no_random")?;
        let s = RecordStore {
            dir: dir.to_path_buf(),
            family,
            policy,
            lim,
            known,
            epoch: u64::from_be_bytes(e) | 1, // never 0, which a peer sends when it has no cursor yet
            index: Mutex::new(Index::default()),
        };
        let mut names: Vec<String> = std::fs::read_dir(dir)
            .map_err(|_| "io_error")?
            .flatten()
            .filter_map(|f| f.file_name().into_string().ok())
            .collect();
        names.sort();
        for n in names {
            if n.starts_with(".tmp-") {
                let _ = std::fs::remove_file(dir.join(&n)); // left by a crash during a write
                continue;
            }
            let Some(cid) = n.strip_suffix(".json").and_then(|c| Cid::parse(c).ok()) else {
                continue;
            };
            let fits = read_file(&dir.join(&n))
                .filter(|b| cid.verify_block(b))
                .and_then(|b| (family.check)(&b, policy, now).ok())
                .is_some_and(|m| s.lock().insert(cid, m, &s.lim, &s.known).is_ok());
            if !fits {
                let _ = std::fs::remove_file(dir.join(&n));
            }
        }
        Ok(s)
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Index> {
        self.index.lock().unwrap_or_else(|p| p.into_inner())
    }

    fn path(&self, cid: &Cid) -> PathBuf {
        self.dir.join(format!("{cid}.json"))
    }

    /// Verifies and keeps one record.
    ///
    /// # Errors
    /// The codes of the family's check; `store_full`, `signer_full`, `strangers_full` at a cap; `stranger` when this
    /// store keeps known signers only; `io_error`.
    pub fn add(&self, bytes: &[u8], now: i64) -> Result<Added, String> {
        let cid = Cid::of(CODEC_RAW, bytes);
        let mut ix = self.lock();
        if let Some(h) = ix.seq_of.get(&cid).and_then(|s| ix.by_seq.get(s)) {
            return Ok(Added {
                cid: cid.to_string(),
                kind: h.meta.kind,
                new: false,
            });
        }
        drop(ix); // signature work runs without the lock, so one peer can't block the others (CWE-400)
        let meta = (self.family.check)(bytes, self.policy, now)?;
        let kind = meta.kind;
        ix = self.lock();
        if ix.seq_of.contains_key(&cid) {
            return Ok(Added {
                cid: cid.to_string(),
                kind,
                new: false,
            });
        }
        for c in ix.expire(now) {
            let _ = std::fs::remove_file(self.path(&c));
        }
        ix.insert(cid, meta, &self.lim, &self.known)?;
        if let Err(e) = self.write(&cid, bytes) {
            ix.remove(&cid);
            return Err(e);
        }
        Ok(Added {
            cid: cid.to_string(),
            kind,
            new: true,
        })
    }

    fn write(&self, cid: &Cid, bytes: &[u8]) -> Result<(), String> {
        let tmp = self.dir.join(format!(".tmp-{cid}"));
        let _ = std::fs::remove_file(&tmp);
        let mut o = std::fs::OpenOptions::new();
        o.write(true).create_new(true); // SECURITY: never through a link someone put there (CWE-59)
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            o.mode(0o600);
        }
        let done = o
            .open(&tmp)
            .and_then(|mut f| f.write_all(bytes))
            .and_then(|()| std::fs::rename(&tmp, self.path(cid)));
        done.map_err(|_| {
            let _ = std::fs::remove_file(&tmp);
            "io_error".to_string()
        })
    }

    /// Drops records past their end of life; returns how many.
    pub fn sweep(&self, now: i64) -> usize {
        let gone = self.lock().expire(now);
        for c in &gone {
            let _ = std::fs::remove_file(self.path(c));
        }
        gone.len()
    }

    /// The bytes of a held record.
    pub fn get(&self, cid: &Cid) -> Option<Vec<u8>> {
        self.lock().seq_of.get(cid)?;
        // SECURITY: bytes changed on disk since they were verified are not handed out (CWE-353).
        read_file(&self.path(cid)).filter(|b| cid.verify_block(b))
    }

    /// Whether a record is held.
    pub fn has(&self, cid: &Cid) -> bool {
        self.lock().seq_of.contains_key(cid)
    }

    /// Records and bytes held.
    pub fn size(&self) -> (usize, u64) {
        let ix = self.lock();
        (ix.by_seq.len(), ix.bytes)
    }

    /// This opening's epoch; arrival numbers from another epoch mean nothing here.
    pub fn epoch(&self) -> u64 {
        self.epoch
    }

    /// Up to `max` records that arrived after `after`, oldest first: `(arrival number, CID, facts)`.
    pub fn page(&self, after: u64, max: usize, kind: Option<Kind>) -> Vec<(u64, String, Meta)> {
        self.lock()
            .by_seq
            .range(after.saturating_add(1)..)
            .filter(|(_, h)| kind.is_none_or(|k| k == h.meta.kind))
            .take(max)
            .map(|(s, h)| (*s, h.cid.to_string(), h.meta.clone()))
            .collect()
    }

    /// Answers one request from a peer.
    ///
    /// Parameters: `allowed` is the swarm layer's decision for this peer, `busy` that the upload cap is used up.
    ///
    /// # Security
    /// A denied peer learns nothing, not even whether its request was well formed (CWE-200). Lengths are exact
    /// (CWE-20), so no byte of a request is ignored.
    pub fn serve(&self, req: &[u8], allowed: bool, busy: bool) -> Vec<u8> {
        if !allowed {
            return vec![DENIED];
        }
        if req.len() < 2 || req[0] != VERSION {
            return vec![BAD_REQUEST];
        }
        let body = &req[2..];
        match req[1] {
            t if t == self.family.list && body.len() == 16 => {
                let (epoch, after) = (be64(body), be64(&body[8..]));
                // A cursor of another epoch is worthless: start over.
                let after = if epoch == self.epoch { after } else { 0 };
                let page = self.page_cids(after);
                let more = page.len() > MAX_LIST;
                let page = &page[..page.len().min(MAX_LIST)];
                let next = page.last().map_or(after, |(s, _)| *s);
                let mut out = vec![OK];
                out.extend_from_slice(&self.epoch.to_be_bytes());
                out.extend_from_slice(&next.to_be_bytes());
                out.push(more as u8);
                out.extend_from_slice(&(page.len() as u16).to_be_bytes());
                for (_, c) in page {
                    out.extend_from_slice(&c.to_bytes());
                }
                out
            }
            t if t == self.family.get => {
                let n = body.first().copied().unwrap_or(0) as usize;
                if n == 0 || n > MAX_GET || body.len() != 1 + n * CID_LEN {
                    return vec![BAD_REQUEST];
                }
                let Ok(cids) = body[1..]
                    .as_chunks::<CID_LEN>()
                    .0
                    .iter()
                    .map(|c| Cid::from_bytes(c.as_slice()))
                    .collect::<Result<Vec<_>, _>>()
                else {
                    return vec![BAD_REQUEST];
                };
                if busy {
                    return vec![BUSY];
                }
                let mut out = vec![OK];
                for c in &cids {
                    let b = self.get(c).unwrap_or_default();
                    // SECURITY: bounded answer (CWE-770); the first record always fits.
                    if out.len() - 1 + 4 + b.len() > MAX_ANSWER {
                        break;
                    }
                    out.extend_from_slice(&(b.len() as u32).to_be_bytes());
                    out.extend_from_slice(&b);
                }
                out
            }
            _ => vec![BAD_REQUEST],
        }
    }

    /// One more than a full page, so the caller knows whether there is more.
    fn page_cids(&self, after: u64) -> Vec<(u64, Cid)> {
        self.lock()
            .by_seq
            .range(after.saturating_add(1)..)
            .take(MAX_LIST + 1)
            .map(|(s, h)| (*s, h.cid))
            .collect()
    }
}

impl Index {
    fn insert(
        &mut self,
        cid: Cid,
        meta: Meta,
        lim: &StoreLimits,
        known: &HashSet<String>,
    ) -> Result<(), String> {
        let len = meta.len as u64;
        let stranger = !known.contains(&meta.key);
        if stranger && !lim.strangers {
            return Err("stranger".into());
        }
        if self.by_seq.len() >= lim.max_records || self.bytes + len > lim.max_bytes {
            return Err("store_full".into());
        }
        let k = self.per_key.get(&meta.key).copied().unwrap_or_default();
        if k.0 >= lim.key_records || k.1 + len > lim.key_bytes {
            return Err("signer_full".into());
        }
        // SECURITY: throw-away keys are free, so a cap per key alone does not stop a flood: signers this node does not
        // know share half of the store and can't push known ones out (CWE-770).
        if stranger
            && (self.strangers.0 >= lim.max_records / 2
                || self.strangers.1 + len > lim.max_bytes / 2)
        {
            return Err("strangers_full".into());
        }
        if stranger {
            self.strangers = (self.strangers.0 + 1, self.strangers.1 + len);
        }
        self.per_key.insert(meta.key.clone(), (k.0 + 1, k.1 + len));
        self.bytes += len;
        self.next += 1;
        self.seq_of.insert(cid, self.next);
        self.by_seq.insert(
            self.next,
            Held {
                cid,
                meta,
                stranger,
            },
        );
        Ok(())
    }

    fn remove(&mut self, cid: &Cid) {
        let Some(h) = self.seq_of.remove(cid).and_then(|s| self.by_seq.remove(&s)) else {
            return;
        };
        let len = h.meta.len as u64;
        self.bytes -= len;
        if h.stranger {
            self.strangers = (self.strangers.0 - 1, self.strangers.1 - len);
        }
        if let Some(k) = self.per_key.get_mut(&h.meta.key) {
            *k = (k.0 - 1, k.1 - len);
            if k.0 == 0 {
                self.per_key.remove(&h.meta.key);
            }
        }
    }

    /// Takes out every record past its end of life and returns the ids.
    fn expire(&mut self, now: i64) -> Vec<Cid> {
        let gone: Vec<Cid> = self
            .by_seq
            .values()
            .filter(|h| h.meta.until <= now)
            .map(|h| h.cid)
            .collect();
        for c in &gone {
            self.remove(c);
        }
        gone
    }
}

/// Reads a regular file of at most one record's size.
fn read_file(p: &Path) -> Option<Vec<u8>> {
    // SECURITY: links and devices are not opened, and the size is capped while reading (CWE-59, CWE-400).
    if !std::fs::symlink_metadata(p).ok()?.is_file() {
        return None;
    }
    let mut b = Vec::new();
    let f = std::fs::File::open(p).ok()?;
    f.take(record::MAX_RECORD as u64 + 1)
        .read_to_end(&mut b)
        .ok()?;
    (b.len() <= record::MAX_RECORD).then_some(b)
}

/// Eight bytes as a big-endian number; callers have checked the length.
fn be64(b: &[u8]) -> u64 {
    b.iter().take(8).fold(0, |n, x| n << 8 | u64::from(*x))
}

// ---- pulling from a peer ----

/// Something that answers requests: a swarm session, or a test.
pub trait RecordPeer {
    /// Sends one request and returns the raw answer.
    ///
    /// # Errors
    /// Any text; it ends this sync step without blaming the peer.
    fn request(&self, req: &[u8]) -> Result<Vec<u8>, String>;
}

/// Where the last LIST of one peer ended. Keep it per peer; the default starts from the beginning.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Cursor {
    pub epoch: u64,
    pub after: u64,
}

/// What one [`pull`] did.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize)]
pub struct PullReport {
    /// Ids the peer listed.
    pub listed: usize,
    /// New records kept.
    pub added: usize,
    /// Records not kept without the peer being at fault (expired, unknown format, a full store).
    pub skipped: usize,
    /// There is more: call again.
    pub more: bool,
}

/// Why a [`pull`] ended early.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PullError {
    /// The peer sent something an honest node never sends; count it against the peer.
    Bad(&'static str),
    /// No blame: connection, switch off, busy.
    Stopped(String),
}

/// Pulls one page of ids from `peer` and the records among them that `store` lacks. The cursor moves on only when the
/// whole page was handled, so an interrupted step is repeated and nothing is missed.
///
/// # Errors
/// [`PullError`].
///
/// # Security
/// Work per call is bounded by one page (CWE-400). A record with other bytes than its id says, or with a wrong
/// signature, is the sender's fault, because every honest node checks both before it serves a record (CWE-345).
pub fn pull(
    peer: &dyn RecordPeer,
    store: &RecordStore,
    cursor: &mut Cursor,
    now: i64,
) -> Result<PullReport, PullError> {
    let ask = |req: &[u8]| -> Result<Vec<u8>, PullError> {
        let a = peer.request(req).map_err(PullError::Stopped)?;
        match a.first() {
            Some(&OK) => Ok(a),
            Some(&DENIED) => Err(PullError::Stopped("denied".into())),
            Some(&BUSY) => Err(PullError::Stopped("busy".into())),
            Some(&BAD_REQUEST) => Err(PullError::Stopped("not_supported".into())), // an older node
            _ => Err(PullError::Bad("bad_answer")),
        }
    };
    let mut req = vec![VERSION, store.family.list];
    req.extend_from_slice(&cursor.epoch.to_be_bytes());
    req.extend_from_slice(&cursor.after.to_be_bytes());
    let a = ask(&req)?;
    let bad = || PullError::Bad("bad_answer");
    if a.len() < 20 {
        return Err(bad());
    }
    let next = Cursor {
        epoch: be64(&a[1..]),
        after: be64(&a[9..]),
    };
    let n = u16::from_be_bytes([a[18], a[19]]) as usize;
    // SECURITY: exact length, bounded count, and "more" only with a cursor that moves, or a peer could keep this node
    // asking for ever (CWE-20, CWE-835).
    let moved = next.epoch != cursor.epoch || next.after > cursor.after;
    if n > MAX_LIST
        || a.len() != 20 + n * CID_LEN
        || a[17] > 1
        || (a[17] == 1 && (n == 0 || !moved))
    {
        return Err(bad());
    }
    let ids = a[20..]
        .as_chunks::<CID_LEN>()
        .0
        .iter()
        .map(|c| Cid::from_bytes(c.as_slice()))
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| bad())?;
    let mut rep = PullReport {
        listed: n,
        more: a[17] == 1,
        ..Default::default()
    };
    let mut want: Vec<Cid> = Vec::new();
    let mut seen = HashSet::new();
    for c in ids {
        if !store.has(&c) && seen.insert(c) {
            want.push(c);
        }
    }
    let mut at = 0;
    while at < want.len() {
        let batch = &want[at..want.len().min(at + MAX_GET)];
        let mut req = vec![VERSION, store.family.get, batch.len() as u8];
        for c in batch {
            req.extend_from_slice(&c.to_bytes());
        }
        let a = ask(&req)?;
        if a.len() > 1 + MAX_ANSWER {
            return Err(bad());
        }
        let (mut rest, mut got) = (&a[1..], 0);
        while !rest.is_empty() {
            let len = rest
                .get(..4)
                .map(|l| u32::from_be_bytes([l[0], l[1], l[2], l[3]]) as usize)
                .ok_or_else(bad)?;
            let bytes = rest.get(4..4 + len).ok_or_else(bad)?;
            let cid = batch.get(got).ok_or_else(bad)?;
            rest = &rest[4 + len..];
            got += 1;
            if len == 0 {
                rep.skipped += 1; // dropped by the peer since it was listed
                continue;
            }
            // SECURITY: the bytes must be the ones asked for (CWE-345).
            if !cid.verify_block(bytes) {
                return Err(PullError::Bad("wrong_record"));
            }
            match store.add(bytes, now) {
                Ok(_) => rep.added += 1,
                Err(e) if e == "bad_signature" || e == "malformed_signature" => {
                    return Err(PullError::Bad("bad_signature"))
                }
                Err(e) if e == "io_error" => return Err(PullError::Stopped(e)),
                Err(_) => rep.skipped += 1,
            }
        }
        if got == 0 {
            return Err(bad()); // no progress
        }
        at += got;
    }
    *cursor = next;
    Ok(rep)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::decentral::{ClaimRecord, WitnessRecord, CLAIM_FORMAT, WITNESS_FORMAT};
    use ring::signature::{Ed25519KeyPair, KeyPair};
    use std::cell::RefCell;

    const CID: &str = "bafkreihdwdcefgh4dqkjv67uzcmw7ojee6xedzdetojuzjevtenxquvyku";
    /// 2026-12-22T08:10:00Z.
    const NOW: i64 = 1_797_927_000;

    fn key(seed: u8) -> Ed25519KeyPair {
        Ed25519KeyPair::from_seed_unchecked(&[seed; 32]).unwrap()
    }

    fn dir(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("nbs34-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        d
    }

    /// A signed witness; `n` makes it unique.
    fn witness(seed: u8, n: i64) -> Vec<u8> {
        let mut w = WitnessRecord {
            format: WITNESS_FORMAT.into(),
            job_cid: CID.into(),
            seen_at: decentral::utc_text(NOW - n).unwrap(),
            sig: None,
        };
        w.sign(&key(seed), None).unwrap()
    }

    fn claim(seed: u8, from: i64, to: i64) -> Vec<u8> {
        let k = key(seed);
        let mut c = ClaimRecord {
            format: CLAIM_FORMAT.into(),
            job_cid: CID.into(),
            shard: 0,
            role: "primary".into(),
            node_key: hex::encode(k.public_key().as_ref()),
            claimed_at: decentral::utc_text(from).unwrap(),
            expires_at: decentral::utc_text(to).unwrap(),
            result_cid: None,
            ticket: None,
            sig: None,
        };
        c.sign(&k, None).unwrap()
    }

    fn open(d: &Path, lim: StoreLimits, known: &[u8]) -> RecordStore {
        let known = known
            .iter()
            .map(|s| hex::encode(key(*s).public_key().as_ref()))
            .collect();
        RecordStore::open(d, Policy::default(), lim, known, NOW).unwrap()
    }

    /// A peer that answers from a store, through a filter that can spoil answers. Counts GET requests.
    struct Peer<'a> {
        store: &'a RecordStore,
        allowed: bool,
        spoil: Box<dyn Fn(u8, Vec<u8>) -> Vec<u8> + 'a>,
        gets: RefCell<usize>,
    }

    impl RecordPeer for Peer<'_> {
        fn request(&self, req: &[u8]) -> Result<Vec<u8>, String> {
            if req[1] == TYPE_GET {
                *self.gets.borrow_mut() += 1;
            }
            Ok((self.spoil)(
                req[1],
                self.store.serve(req, self.allowed, false),
            ))
        }
    }

    fn peer(store: &RecordStore) -> Peer<'_> {
        Peer {
            store,
            allowed: true,
            spoil: Box::new(|_, a| a),
            gets: RefCell::new(0),
        }
    }

    #[test]
    fn records_travel_and_a_third_node_gets_them_without_the_first() {
        let (da, db, dc) = (dir("a"), dir("b"), dir("c"));
        let a = open(&da, StoreLimits::default(), &[]);
        for n in 0..70 {
            a.add(&witness(1, n), NOW).unwrap();
        }
        let b = open(&db, StoreLimits::default(), &[]);
        let mut cur = Cursor::default();
        let p = peer(&a);
        let r = pull(&p, &b, &mut cur, NOW).unwrap();
        assert_eq!((r.listed, r.added, r.skipped, r.more), (70, 70, 0, false));
        assert_eq!(*p.gets.borrow(), 3); // 32 + 32 + 6
                                         // Nothing new: nothing asked. One new record: only that one.
        assert_eq!(pull(&p, &b, &mut cur, NOW).unwrap().listed, 0);
        a.add(&witness(2, 0), NOW).unwrap();
        assert_eq!(pull(&p, &b, &mut cur, NOW).unwrap().added, 1);
        // The third node never meets the first one.
        let c = open(&dc, StoreLimits::default(), &[]);
        let r = pull(&peer(&b), &c, &mut Cursor::default(), NOW).unwrap();
        assert_eq!((r.added, c.size()), (71, b.size()));
        for d in [da, db, dc] {
            std::fs::remove_dir_all(d).unwrap();
        }
    }

    #[test]
    fn long_lists_come_in_pages() {
        let (da, db) = (dir("pa"), dir("pb"));
        let a = open(&da, StoreLimits::default(), &[]);
        for n in 0..(MAX_LIST as i64 + 5) {
            a.add(&witness(1, n), NOW).unwrap();
        }
        let b = open(&db, StoreLimits::default(), &[]);
        let mut cur = Cursor::default();
        let r = pull(&peer(&a), &b, &mut cur, NOW).unwrap();
        assert_eq!((r.added, r.more), (MAX_LIST, true));
        let r = pull(&peer(&a), &b, &mut cur, NOW).unwrap();
        assert_eq!((r.added, r.more), (5, false));
        std::fs::remove_dir_all(da).unwrap();
        std::fs::remove_dir_all(db).unwrap();
    }

    #[test]
    fn a_restarted_peer_is_read_from_the_start_again() {
        let (da, db) = (dir("ra"), dir("rb"));
        let b = open(&db, StoreLimits::default(), &[]);
        let mut cur = Cursor::default();
        {
            let a = open(&da, StoreLimits::default(), &[]);
            a.add(&witness(1, 1), NOW).unwrap();
            pull(&peer(&a), &b, &mut cur, NOW).unwrap();
        }
        let a = open(&da, StoreLimits::default(), &[]);
        assert_eq!(a.size().0, 1); // survived the restart
        a.add(&witness(1, 2), NOW).unwrap();
        let p = peer(&a);
        let r = pull(&p, &b, &mut cur, NOW).unwrap();
        assert_eq!((r.listed, r.added), (2, 1));
        std::fs::remove_dir_all(da).unwrap();
        std::fs::remove_dir_all(db).unwrap();
    }

    #[test]
    fn bad_peers_are_named_and_store_nothing_wrong() {
        let (da, db) = (dir("ba"), dir("bb"));
        let a = open(&da, StoreLimits::default(), &[]);
        a.add(&witness(1, 1), NOW).unwrap();
        let b = open(&db, StoreLimits::default(), &[]);
        type Spoil = fn(u8, Vec<u8>) -> Vec<u8>;
        let cases: [(&str, Spoil); 6] = [
            ("wrong_record", |t, mut v| {
                if t == TYPE_GET {
                    *v.last_mut().unwrap() ^= 1;
                }
                v
            }),
            ("bad_answer", |_, mut v| {
                v.pop();
                v
            }),
            ("bad_answer", |_, _| vec![]),
            ("bad_answer", |t, v| if t == TYPE_GET { vec![0] } else { v }),
            ("bad_answer", |t, mut v| {
                if t == TYPE_GET {
                    v[1..5].copy_from_slice(&u32::MAX.to_be_bytes());
                }
                v
            }),
            // "More" with a cursor that stands still.
            ("bad_answer", |t, mut v| {
                if t == TYPE_LIST {
                    v[1..17].fill(0);
                    v[17] = 1;
                }
                v
            }),
        ];
        for (i, (want, spoil)) in cases.into_iter().enumerate() {
            let mut p = peer(&a);
            p.spoil = Box::new(spoil);
            let mut cur = Cursor::default();
            assert_eq!(
                pull(&p, &b, &mut cur, NOW),
                Err(PullError::Bad(want)),
                "{i}"
            );
            assert_eq!((b.size().0, cur), (0, Cursor::default()), "{i}");
        }
        // A forged signature under a correct CID is the peer's fault too.
        let mut forged = witness(1, 3);
        let at = forged
            .windows(13)
            .position(|w| w == b"\"signature\":\"")
            .unwrap()
            + 13;
        forged[at] = if forged[at] == b'0' { b'1' } else { b'0' };
        assert_eq!(b.add(&forged, NOW), Err("bad_signature".into()));
        // Switched off: no blame.
        let mut p = peer(&a);
        p.allowed = false;
        assert_eq!(
            pull(&p, &b, &mut Cursor::default(), NOW),
            Err(PullError::Stopped("denied".into()))
        );
        std::fs::remove_dir_all(da).unwrap();
        std::fs::remove_dir_all(db).unwrap();
    }

    #[test]
    fn unknown_signers_cannot_fill_the_store() {
        let d = dir("cap");
        let lim = StoreLimits {
            max_records: 6,
            key_records: 2,
            ..Default::default()
        };
        let s = open(&d, lim, &[1, 2]);
        for (seed, n, want) in [
            (3, 0, None),
            (3, 1, None),
            (3, 2, Some("signer_full")),
            (4, 0, None),
            (5, 0, Some("strangers_full")),
            (1, 0, None),
            (1, 1, None),
            (2, 0, None),
            (2, 1, Some("store_full")),
        ] {
            let got = s.add(&witness(seed, n), NOW);
            assert_eq!(got.err().as_deref(), want, "{seed}/{n}");
        }
        std::fs::remove_dir_all(d).unwrap();
    }

    #[test]
    fn old_and_future_records_do_not_stay() {
        let d = dir("old");
        let s = open(&d, StoreLimits::default(), &[]);
        assert_eq!(s.add(&witness(1, 31 * DAY), NOW), Err("expired".into()));
        assert_eq!(
            s.add(&witness(1, -SKEW_SECS - 1), NOW),
            Err("from_the_future".into())
        );
        s.add(&claim(1, NOW, NOW + 600), NOW).unwrap();
        s.add(&witness(1, 0), NOW).unwrap();
        assert_eq!(s.sweep(NOW + 600 + 3599), 0);
        assert_eq!(s.sweep(NOW + 600 + 3600), 1);
        let left = s.page(0, 10, None);
        assert_eq!((left.len(), left[0].2.kind), (1, Kind::Witness));
        assert_eq!(std::fs::read_dir(&d).unwrap().count(), 1);
        std::fs::remove_dir_all(d).unwrap();
    }

    #[test]
    fn a_changed_file_is_not_served_and_not_kept() {
        let d = dir("disk");
        let cid = {
            let s = open(&d, StoreLimits::default(), &[]);
            let cid = Cid::parse(&s.add(&witness(1, 0), NOW).unwrap().cid).unwrap();
            assert!(s.get(&cid).is_some());
            std::fs::write(d.join(format!("{cid}.json")), witness(2, 0)).unwrap();
            assert!(s.get(&cid).is_none());
            cid
        };
        std::fs::write(d.join("notes.txt"), "mine").unwrap();
        std::fs::write(d.join(".tmp-x"), "half").unwrap();
        let s = open(&d, StoreLimits::default(), &[]);
        assert!(!s.has(&cid));
        let left: Vec<_> = std::fs::read_dir(&d)
            .unwrap()
            .map(|f| f.unwrap().file_name())
            .collect();
        assert_eq!(left, ["notes.txt"]);
        std::fs::remove_dir_all(d).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn a_linked_folder_is_refused() {
        let (d, l) = (dir("real"), dir("link"));
        std::fs::create_dir_all(&d).unwrap();
        std::os::unix::fs::symlink(&d, &l).unwrap();
        let r = RecordStore::open(
            &l,
            Policy::default(),
            StoreLimits::default(),
            HashSet::new(),
            NOW,
        );
        assert_eq!(r.err().as_deref(), Some("is_link"));
        std::fs::remove_file(l).unwrap();
        std::fs::remove_dir_all(d).unwrap();
    }

    #[test]
    fn odd_requests_get_a_short_answer() {
        let d = dir("odd");
        let s = open(&d, StoreLimits::default(), &[]);
        s.add(&witness(1, 0), NOW).unwrap();
        for req in [
            &[][..],
            &[1],
            &[2, TYPE_LIST],
            &[1, TYPE_LIST, 0],
            &[1, 48, 0],
            &[1, TYPE_GET],
            &[1, TYPE_GET, 0],
            &[1, TYPE_GET, 33],
            &[1, TYPE_GET, 1, 1, 2, 3],
        ] {
            assert_eq!(s.serve(req, true, false), vec![BAD_REQUEST], "{req:?}");
            assert_eq!(s.serve(req, false, false), vec![DENIED]);
        }
        // Any bytes: no panic, bounded answers.
        let mut x = 7u32;
        for len in 0..400usize {
            let r: Vec<u8> = (0..len)
                .map(|i| {
                    x = x.wrapping_mul(1_103_515_245).wrapping_add(12_345);
                    match i {
                        0 => 1,
                        1 => 50 + (x >> 16) as u8 % 2,
                        _ => (x >> 16) as u8,
                    }
                })
                .collect();
            assert!(s.serve(&r, true, false).len() <= 1 + MAX_ANSWER);
        }
        std::fs::remove_dir_all(d).unwrap();
    }
}
