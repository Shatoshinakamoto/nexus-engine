// =============================================================================
// File: crates/nexus-swarm/src/exchange.rs
// Purpose: Slice exchange for model swarms (peer swarm plan SWM-8): the `manifest / have / chunk` request protocol
//          spoken over an authenticated swarm session (SWM-6), a server that shares the slices this node holds, and a
//          resumable download that fetches the missing slices from several peers at once, rarest first.
// Inputs:  requests and answers from peers (untrusted); the user's own model files and manifests (trusted); the
//          swarm id the user chose (from their own model, a signed catalog or a signed advert).
// Outputs: answers to peers; model files written into the user's chosen folder once every byte is verified.
// Protocol (big-endian):
//          request  = version(1) | type(1) | swarm id(32) [| slice u32 | offset u64 | len u32]   (type 3 only)
//                     type 1 = manifest, 2 = have, 3 = chunk
//          answer   = status(1) | payload   (status 0 = ok; see `Status`)
//          Cancelling a request is resetting its QUIC stream; no message is needed.
// Security controls:
//   - Content addressing: a manifest from a peer is accepted only if it hashes to the swarm id the user asked for;
//     every slice is hashed while it arrives and must match the manifest before it counts as held; every file is
//     hashed again in full before it leaves the partial folder (CWE-345, CWE-494; SWM-D4, SWM-SR-6).
//   - Each slice comes from one peer, so a bad slice is blamed on exactly that peer, which is banned for the rest of
//     the download and gets a strike in the report (SWM-SR-6).
//   - Peers send only numbers (slice index, offset, length); every number is bounds-checked against the manifest
//     before any file is touched, and file paths never come from the network (CWE-22, CWE-20, CWE-125).
//   - Serving checks the user's switches for `share.slices` on every request (deny by default, SWM-SR-7) and a
//     token bucket caps upload bandwidth (CWE-770, CWE-400).
//   - Partial files live in a private `.nexus-swarm-partial/<swarm id>/` folder (0700 on Unix) and are never loaded;
//     final files are created without overwriting anything that already exists (CWE-367, CWE-73).
//   - Downloads are refused when the model is larger than the caller's disk cap (CWE-400).
//   - Model bytes are data: nothing received is executed or deserialized beyond the strict manifest decoder
//     (CWE-502).
// Dependencies: crate modules only (manifest, transport); sha2 (already used for manifests).
// =============================================================================

use std::collections::{HashMap, HashSet, VecDeque};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use sha2::{Digest, Sha256};

use crate::capability::{Capability, CapabilitySwitches};
use crate::manifest::{self, HaveMap, Manifest};
use crate::transport::Session;

/// Protocol version byte.
pub const VERSION: u8 = 1;
/// Largest chunk a peer may ask for or send (4 MiB).
pub const CHUNK_BYTES: u32 = 4 << 20;
/// Name of the private folder for unfinished downloads, inside the destination folder.
pub const PARTIAL_DIR: &str = ".nexus-swarm-partial";
/// How often a download retries a peer that answered "busy" before giving the slice back.
const BUSY_RETRIES: u32 = 20;

/// A request from a peer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Request {
    /// The swarm's manifest.
    Manifest { swarm: [u8; 32] },
    /// Which slices the server holds.
    Have { swarm: [u8; 32] },
    /// `len` bytes at `offset` inside slice `slice`.
    Chunk {
        swarm: [u8; 32],
        slice: u32,
        offset: u64,
        len: u32,
    },
}

/// Answer status codes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Status {
    #[error("swarm-unknown")]
    UnknownSwarm = 1,
    #[error("slice-not-held")]
    NotHave = 2,
    #[error("bad-request")]
    BadRequest = 3,
    #[error("busy")]
    Busy = 4,
    #[error("denied")]
    Denied = 5,
    #[error("too-large")]
    TooLarge = 6,
}

impl Status {
    fn from_u8(b: u8) -> Option<Self> {
        Some(match b {
            1 => Status::UnknownSwarm,
            2 => Status::NotHave,
            3 => Status::BadRequest,
            4 => Status::Busy,
            5 => Status::Denied,
            6 => Status::TooLarge,
            _ => return None,
        })
    }
}

impl Request {
    /// Wire form.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = vec![VERSION];
        match self {
            Request::Manifest { swarm } => {
                out.push(1);
                out.extend_from_slice(swarm);
            }
            Request::Have { swarm } => {
                out.push(2);
                out.extend_from_slice(swarm);
            }
            Request::Chunk {
                swarm,
                slice,
                offset,
                len,
            } => {
                out.push(3);
                out.extend_from_slice(swarm);
                out.extend_from_slice(&slice.to_be_bytes());
                out.extend_from_slice(&offset.to_be_bytes());
                out.extend_from_slice(&len.to_be_bytes());
            }
        }
        out
    }

    /// Parse a peer's request.
    ///
    /// # Security
    /// Exact lengths per type, known version and type only (CWE-20).
    pub fn decode(b: &[u8]) -> Option<Self> {
        if b.len() < 34 || b[0] != VERSION {
            return None;
        }
        let mut swarm = [0u8; 32];
        swarm.copy_from_slice(&b[2..34]);
        match (b[1], b.len()) {
            (1, 34) => Some(Request::Manifest { swarm }),
            (2, 34) => Some(Request::Have { swarm }),
            (3, 50) => Some(Request::Chunk {
                swarm,
                slice: u32::from_be_bytes(b[34..38].try_into().ok()?),
                offset: u64::from_be_bytes(b[38..46].try_into().ok()?),
                len: u32::from_be_bytes(b[46..50].try_into().ok()?),
            }),
            _ => None,
        }
    }
}

/// Build an answer.
pub fn answer_ok(payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(1 + payload.len());
    out.push(0);
    out.extend_from_slice(payload);
    out
}

fn answer_err(s: Status) -> Vec<u8> {
    vec![s as u8]
}

/// Parse an answer: the payload, or the status the peer gave (an unknown status is `BadRequest`).
pub fn decode_answer(b: &[u8]) -> Result<&[u8], Status> {
    match b.split_first() {
        Some((0, rest)) => Ok(rest),
        Some((s, [])) => Err(Status::from_u8(*s).unwrap_or(Status::BadRequest)),
        _ => Err(Status::BadRequest),
    }
}

/// Why a local exchange operation failed (fixed codes, CWE-209).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ExchangeError {
    #[error("exchange-file-mismatch")]
    FileMismatch,
    #[error("exchange-bad-name")]
    BadName,
    #[error("exchange-target-exists")]
    TargetExists,
    #[error("exchange-too-large")]
    TooLarge,
    #[error("exchange-io")]
    Io,
    #[error("exchange-manifest-refused")]
    ManifestRefused,
    #[error("exchange-final-hash-mismatch")]
    FinalHashMismatch,
    #[error("exchange-peer: {0}")]
    Peer(Status),
    #[error("exchange-session-closed")]
    Closed,
}

/// Bytes `[offset, offset + len)` of a slice, as file pieces `(shard, file offset, length)`.
///
/// Returns `None` when the request does not fit the slice (checked arithmetic, CWE-190).
pub fn slice_pieces(
    m: &Manifest,
    slice: usize,
    offset: u64,
    len: u64,
) -> Option<Vec<(u32, u64, u64)>> {
    let s = m.slices.get(slice)?;
    let end = offset.checked_add(len)?;
    if len == 0 || end > s.bytes {
        return None;
    }
    let mut out = Vec::new();
    let mut pos = 0u64; // position of the current range inside the slice
    for r in &s.ranges {
        let (r_start, r_end) = (pos, pos + r.len);
        let (a, b) = (offset.max(r_start), end.min(r_end));
        if a < b {
            out.push((r.shard, r.offset + (a - r_start), b - a));
        }
        pos = r_end;
    }
    Some(out)
}

fn read_pieces(files: &[PathBuf], pieces: &[(u32, u64, u64)]) -> std::io::Result<Vec<u8>> {
    let total: u64 = pieces.iter().map(|p| p.2).sum();
    let mut out = Vec::with_capacity(total as usize);
    for &(shard, off, len) in pieces {
        let mut f = std::fs::File::open(&files[shard as usize])?;
        f.seek(SeekFrom::Start(off))?;
        let start = out.len();
        out.resize(start + len as usize, 0);
        f.read_exact(&mut out[start..])?;
    }
    Ok(out)
}

fn write_pieces(files: &[PathBuf], pieces: &[(u32, u64, u64)], data: &[u8]) -> std::io::Result<()> {
    let mut at = 0usize;
    for &(shard, off, len) in pieces {
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .open(&files[shard as usize])?;
        f.seek(SeekFrom::Start(off))?;
        f.write_all(&data[at..at + len as usize])?;
        at += len as usize;
    }
    Ok(())
}

/// A model this node shares.
#[derive(Debug)]
struct SharedModel {
    manifest: Manifest,
    encoded: Vec<u8>,
    files: Vec<PathBuf>,
    have: HaveMap,
}

/// Upload token bucket (bytes).
#[derive(Debug)]
struct Bucket {
    rate: f64,
    burst: f64,
    tokens: f64,
    at: Instant,
}

impl Bucket {
    fn take(&mut self, n: u64) -> bool {
        let now = Instant::now();
        self.tokens =
            (self.tokens + now.duration_since(self.at).as_secs_f64() * self.rate).min(self.burst);
        self.at = now;
        if self.tokens >= n as f64 {
            self.tokens -= n as f64;
            true
        } else {
            false
        }
    }
}

/// Shares the slices this node holds with peers.
#[derive(Debug)]
pub struct SliceServer {
    models: RwLock<HashMap<[u8; 32], Arc<SharedModel>>>,
    switches: RwLock<CapabilitySwitches>,
    trusted: RwLock<HashSet<[u8; 32]>>,
    bucket: Mutex<Bucket>,
}

impl SliceServer {
    /// A server with the user's switches, trusted peers and upload cap (kbit/s, at least 1).
    pub fn new(
        switches: CapabilitySwitches,
        trusted: HashSet<[u8; 32]>,
        max_upload_kbps: u32,
    ) -> Self {
        let rate = max_upload_kbps.max(1) as f64 * 1000.0 / 8.0;
        let burst = rate.max(CHUNK_BYTES as f64);
        Self {
            models: RwLock::new(HashMap::new()),
            switches: RwLock::new(switches),
            trusted: RwLock::new(trusted),
            bucket: Mutex::new(Bucket {
                rate,
                burst,
                tokens: burst,
                at: Instant::now(),
            }),
        }
    }

    /// Replace the switches (the user changed a setting); applies to the next request.
    pub fn set_switches(&self, s: CapabilitySwitches) {
        *self.switches.write().unwrap_or_else(|p| p.into_inner()) = s;
    }

    /// Share a model whose files are complete on this machine. Returns its swarm id.
    ///
    /// # Errors
    /// [`ExchangeError::FileMismatch`] if the file count or sizes differ from the manifest.
    ///
    /// # Security
    /// The manifest must have been built from these files by this node (or verified against them); only sizes are
    /// checked here, so call it with your own manifest.
    pub fn add_complete(
        &self,
        manifest: Manifest,
        files: Vec<PathBuf>,
    ) -> Result<[u8; 32], ExchangeError> {
        let mut have = HaveMap::new(manifest.slices.len());
        (0..manifest.slices.len()).for_each(|i| have.set(i));
        self.add(manifest, files, have)
    }

    /// Share the verified slices of a partial model (for example a download in progress).
    pub fn add_partial(
        &self,
        manifest: Manifest,
        files: Vec<PathBuf>,
        have: HaveMap,
    ) -> Result<[u8; 32], ExchangeError> {
        self.add(manifest, files, have)
    }

    fn add(
        &self,
        manifest: Manifest,
        files: Vec<PathBuf>,
        have: HaveMap,
    ) -> Result<[u8; 32], ExchangeError> {
        if files.len() != manifest.shards.len() || have.len() != manifest.slices.len() {
            return Err(ExchangeError::FileMismatch);
        }
        for (f, s) in files.iter().zip(&manifest.shards) {
            let meta = std::fs::metadata(f).map_err(|_| ExchangeError::FileMismatch)?;
            if !meta.is_file() || meta.len() != s.bytes {
                return Err(ExchangeError::FileMismatch);
            }
        }
        let id = manifest.swarm_id();
        let encoded = manifest.encode();
        let model = SharedModel {
            manifest,
            encoded,
            files,
            have,
        };
        self.models
            .write()
            .unwrap_or_else(|p| p.into_inner())
            .insert(id, Arc::new(model));
        Ok(id)
    }

    /// Stop sharing a swarm.
    pub fn remove(&self, swarm: &[u8; 32]) {
        self.models
            .write()
            .unwrap_or_else(|p| p.into_inner())
            .remove(swarm);
    }

    /// Whether `peer` may use `cap` now (the user's switches, trusted list and the kill switch). Shared with the topic
    /// server so both answer to the same settings.
    pub(crate) fn allows(&self, cap: &Capability, peer: &[u8; 32]) -> bool {
        let sw = self.switches.read().unwrap_or_else(|p| p.into_inner());
        let trusted = self.trusted.read().unwrap_or_else(|p| p.into_inner());
        sw.authorize(cap, peer, &trusted).is_ok() && !crate::settings::kill::is_engaged()
    }

    /// Whether `cap` is switched on at all, ignoring the peer scope (consent and the kill switch still apply). Used
    /// with a swarm grant, which replaces the scope for one topic only (ADR-038 E9d).
    pub(crate) fn switch_on(&self, cap: &Capability) -> bool {
        let sw = self.switches.read().unwrap_or_else(|p| p.into_inner());
        sw.advertisable(cap) && !crate::settings::kill::is_engaged()
    }

    /// Take `n` bytes from the upload cap; shared with the topic server so one cap covers all uploads (CWE-770).
    pub(crate) fn take_upload(&self, n: u64) -> bool {
        self.bucket
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .take(n)
    }

    /// Answer one request from `peer` (its node key from the session handshake).
    pub async fn handle(&self, peer: &[u8; 32], request: &[u8]) -> Vec<u8> {
        let Some(req) = Request::decode(request) else {
            return answer_err(Status::BadRequest);
        };
        // SECURITY: the user's switches are checked on every request, not only when the session opened (SWM-SR-7).
        {
            let sw = self.switches.read().unwrap_or_else(|p| p.into_inner());
            let trusted = self.trusted.read().unwrap_or_else(|p| p.into_inner());
            if sw
                .authorize(&Capability::ShareSlices, peer, &trusted)
                .is_err()
                || crate::settings::kill::is_engaged()
            {
                return answer_err(Status::Denied);
            }
        }
        let swarm = match &req {
            Request::Manifest { swarm }
            | Request::Have { swarm }
            | Request::Chunk { swarm, .. } => *swarm,
        };
        let Some(model) = self
            .models
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .get(&swarm)
            .cloned()
        else {
            return answer_err(Status::UnknownSwarm);
        };
        match req {
            Request::Manifest { .. } => {
                if model.encoded.len() + 1 > crate::frame::MAX_MESSAGE_BYTES {
                    return answer_err(Status::TooLarge);
                }
                answer_ok(&model.encoded)
            }
            Request::Have { .. } => answer_ok(&model.have.to_bytes()),
            Request::Chunk {
                slice, offset, len, ..
            } => {
                // SECURITY: every number is checked against the manifest before a file is opened (CWE-20, CWE-125).
                if len == 0 || len > CHUNK_BYTES {
                    return answer_err(Status::BadRequest);
                }
                let idx = slice as usize;
                if !model.have.has(idx) {
                    return answer_err(Status::NotHave);
                }
                let Some(pieces) = slice_pieces(&model.manifest, idx, offset, len as u64) else {
                    return answer_err(Status::BadRequest);
                };
                // SECURITY: upload cap (CWE-770).
                if !self
                    .bucket
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .take(len as u64)
                {
                    return answer_err(Status::Busy);
                }
                let files = model.files.clone();
                match tokio::task::spawn_blocking(move || read_pieces(&files, &pieces)).await {
                    Ok(Ok(bytes)) => answer_ok(&bytes),
                    _ => answer_err(Status::NotHave),
                }
            }
        }
    }

    /// Serve every request on one session until it closes.
    pub async fn serve_session(self: Arc<Self>, session: Session) {
        while let Some((req, reply)) = session.next_request().await {
            let me = Arc::clone(&self);
            let peer = session.peer_key();
            tokio::spawn(async move {
                let answer = me.handle(&peer, &req).await;
                let _ = reply.send(&answer).await;
            });
        }
    }
}

/// Ask a peer for a swarm's manifest and accept it only if it matches the swarm id.
///
/// # Security
/// Content addressing: the manifest's digest is bound into the swarm id, so a peer cannot substitute another
/// manifest (CWE-345, SWM-D4).
pub async fn fetch_manifest(session: &Session, swarm: [u8; 32]) -> Result<Manifest, ExchangeError> {
    let raw = session
        .request(&Request::Manifest { swarm }.encode())
        .await
        .map_err(|_| ExchangeError::Closed)?;
    let payload = decode_answer(&raw).map_err(ExchangeError::Peer)?;
    let m = manifest::decode(payload).map_err(|_| ExchangeError::ManifestRefused)?;
    if m.swarm_id() != swarm {
        return Err(ExchangeError::ManifestRefused);
    }
    Ok(m)
}

/// Options for a download.
#[derive(Debug, Clone)]
pub struct DownloadOptions {
    /// Bytes per chunk request (1 ..= `CHUNK_BYTES`).
    pub chunk_bytes: u32,
    /// Slices fetched at once from one peer.
    pub per_peer: usize,
    /// Refuse models larger than this (the user's disk cap).
    pub max_total_bytes: u64,
}

impl Default for DownloadOptions {
    fn default() -> Self {
        Self {
            chunk_bytes: 1 << 20,
            per_peer: 4,
            max_total_bytes: 50 << 30,
        }
    }
}

/// What a download run did.
#[derive(Debug, Clone, Default)]
pub struct Report {
    /// Every slice is held, every file verified and moved into place.
    pub complete: bool,
    /// Final file paths (when complete).
    pub files: Vec<PathBuf>,
    /// Slices fetched from each peer (node id hex).
    pub fetched: HashMap<String, usize>,
    /// Peers that sent a slice that did not match the manifest (node id hex), banned for this run.
    pub banned: Vec<String>,
    /// Slices held after this run.
    pub held: usize,
    /// Slices in the manifest.
    pub total: usize,
}

/// A resumable download of one model.
#[derive(Debug)]
pub struct Download {
    manifest: Arc<Manifest>,
    swarm: [u8; 32],
    final_paths: Vec<PathBuf>,
    part_paths: Vec<PathBuf>,
    have_path: PathBuf,
    partial: PathBuf,
    have: HaveMap,
    options: DownloadOptions,
}

/// A safe single file name: `[A-Za-z0-9._-]`, 1..=128 characters, not starting with `.`.
fn valid_name(n: &str) -> bool {
    (1..=128).contains(&n.len())
        && !n.starts_with('.')
        && n.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'_' || b == b'-')
}

fn atomic_write(path: &Path, data: &[u8]) -> std::io::Result<()> {
    let tmp = path.with_extension("tmp");
    std::fs::write(&tmp, data)?;
    std::fs::rename(&tmp, path)
}

impl Download {
    /// Open (or resume) a download of `manifest` into `dest`, naming the files `names` (one per shard).
    ///
    /// # Errors
    /// [`ExchangeError::BadName`], [`ExchangeError::TargetExists`], [`ExchangeError::TooLarge`], [`ExchangeError::Io`].
    ///
    /// # Security
    /// Names are single safe components (CWE-22); existing files are never overwritten; the partial folder is
    /// private (0700 on Unix); the disk cap is checked before space is reserved (CWE-400).
    pub fn open(
        dest: &Path,
        manifest: Manifest,
        names: Vec<String>,
        options: DownloadOptions,
    ) -> Result<Self, ExchangeError> {
        if names.len() != manifest.shards.len() || !names.iter().all(|n| valid_name(n)) {
            return Err(ExchangeError::BadName);
        }
        if names.iter().collect::<HashSet<_>>().len() != names.len() {
            return Err(ExchangeError::BadName);
        }
        if manifest.total_bytes() > options.max_total_bytes {
            return Err(ExchangeError::TooLarge);
        }
        let options = DownloadOptions {
            chunk_bytes: options.chunk_bytes.clamp(1, CHUNK_BYTES),
            per_peer: options.per_peer.clamp(1, 16),
            ..options
        };
        let final_paths: Vec<PathBuf> = names.iter().map(|n| dest.join(n)).collect();
        if final_paths
            .iter()
            .any(|p| std::fs::symlink_metadata(p).is_ok())
        {
            return Err(ExchangeError::TargetExists);
        }
        let swarm = manifest.swarm_id();
        let partial = dest.join(PARTIAL_DIR).join(hex::encode(swarm));
        std::fs::create_dir_all(&partial).map_err(|_| ExchangeError::Io)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            // SECURITY: unfinished model bytes are private to the user (CWE-732).
            let _ = std::fs::set_permissions(
                dest.join(PARTIAL_DIR),
                std::fs::Permissions::from_mode(0o700),
            );
            std::fs::set_permissions(&partial, std::fs::Permissions::from_mode(0o700))
                .map_err(|_| ExchangeError::Io)?;
        }
        let mut part_paths = Vec::new();
        for (i, s) in manifest.shards.iter().enumerate() {
            let p = partial.join(format!("shard-{i}.part"));
            let f = std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .create(true)
                .truncate(false)
                .open(&p)
                .map_err(|_| ExchangeError::Io)?;
            let len = f.metadata().map_err(|_| ExchangeError::Io)?.len();
            if len != s.bytes {
                f.set_len(s.bytes).map_err(|_| ExchangeError::Io)?;
            }
            part_paths.push(p);
        }
        let have_path = partial.join("have.bin");
        let n = manifest.slices.len();
        // A damaged or foreign progress file just means starting over (fail safe).
        let have = std::fs::read(&have_path)
            .ok()
            .and_then(|b| HaveMap::from_bytes(n, &b))
            .unwrap_or_else(|| HaveMap::new(n));
        Ok(Self {
            manifest: Arc::new(manifest),
            swarm,
            final_paths,
            part_paths,
            have_path,
            partial,
            have,
            options,
        })
    }

    /// The swarm id.
    pub fn swarm_id(&self) -> [u8; 32] {
        self.swarm
    }

    /// Slices held so far.
    pub fn have(&self) -> &HaveMap {
        &self.have
    }

    /// The partial files (shareable with [`SliceServer::add_partial`] together with [`Download::have`]).
    pub fn part_files(&self) -> &[PathBuf] {
        &self.part_paths
    }

    /// Fetch every missing slice that the given peers hold, then finish if the model is complete.
    ///
    /// # Errors
    /// [`ExchangeError::Io`] for local disk errors and [`ExchangeError::FinalHashMismatch`] if a finished file does
    /// not match the manifest (the partial files are then left for inspection, nothing is moved).
    pub async fn run(&mut self, peers: Vec<Session>) -> Result<Report, ExchangeError> {
        let n = self.manifest.slices.len();
        let mut report = Report {
            total: n,
            ..Default::default()
        };
        // Ask each peer what it holds; drop peers that answer badly.
        let mut peer_maps: Vec<(Session, HaveMap)> = Vec::new();
        for s in peers {
            let Ok(raw) = s
                .request(&Request::Have { swarm: self.swarm }.encode())
                .await
            else {
                continue;
            };
            let Ok(payload) = decode_answer(&raw) else {
                continue;
            };
            if let Some(h) = HaveMap::from_bytes(n, payload) {
                peer_maps.push((s, h));
            }
        }
        let maps: Vec<HaveMap> = peer_maps.iter().map(|(_, h)| h.clone()).collect();
        let order = manifest::rarest_first(&self.have, &maps);
        let state = Arc::new(Mutex::new(RunState {
            queue: order.into_iter().collect(),
            have: self.have.clone(),
            banned: HashSet::new(),
            fetched: HashMap::new(),
            io_error: false,
            inflight: 0,
        }));
        let mut tasks = tokio::task::JoinSet::new();
        for (session, map) in peer_maps {
            let map = Arc::new(map);
            for _ in 0..self.options.per_peer {
                let ctx = Worker {
                    session: session.clone(),
                    map: Arc::clone(&map),
                    manifest: Arc::clone(&self.manifest),
                    parts: self.part_paths.clone(),
                    have_path: self.have_path.clone(),
                    swarm: self.swarm,
                    chunk: self.options.chunk_bytes,
                    state: Arc::clone(&state),
                };
                tasks.spawn(ctx.run());
            }
        }
        while tasks.join_next().await.is_some() {}
        let st = state.lock().unwrap_or_else(|p| p.into_inner());
        self.have = st.have.clone();
        report.fetched = st
            .fetched
            .iter()
            .map(|(k, v)| (hex::encode(k), *v))
            .collect();
        report.banned = st.banned.iter().map(hex::encode).collect();
        report.banned.sort();
        report.held = self.have.count();
        if st.io_error {
            return Err(ExchangeError::Io);
        }
        drop(st);
        if report.held == n {
            report.files = self.finish()?;
            report.complete = true;
        }
        Ok(report)
    }

    /// Verify every file in full, then move it into place without overwriting anything.
    fn finish(&self) -> Result<Vec<PathBuf>, ExchangeError> {
        for (p, s) in self.part_paths.iter().zip(&self.manifest.shards) {
            let mut f = std::fs::File::open(p).map_err(|_| ExchangeError::Io)?;
            let mut h = Sha256::new();
            std::io::copy(&mut f, &mut h).map_err(|_| ExchangeError::Io)?;
            // SECURITY: whole-file check before the bytes leave the partial folder (SWM-SR-6, CWE-345).
            if <[u8; 32]>::from(h.finalize()) != s.sha256 {
                return Err(ExchangeError::FinalHashMismatch);
            }
        }
        for (p, f) in self.part_paths.iter().zip(&self.final_paths) {
            // SECURITY: hard_link fails if the target exists, so nothing is overwritten (CWE-367).
            std::fs::hard_link(p, f).map_err(|e| {
                if e.kind() == std::io::ErrorKind::AlreadyExists {
                    ExchangeError::TargetExists
                } else {
                    ExchangeError::Io
                }
            })?;
            let _ = std::fs::remove_file(p);
        }
        let _ = std::fs::remove_file(&self.have_path);
        let _ = std::fs::remove_dir(&self.partial);
        if let Some(parent) = self.partial.parent() {
            let _ = std::fs::remove_dir(parent);
        }
        Ok(self.final_paths.clone())
    }
}

#[derive(Debug)]
struct RunState {
    queue: VecDeque<usize>,
    have: HaveMap,
    banned: HashSet<[u8; 32]>,
    fetched: HashMap<[u8; 32], usize>,
    io_error: bool,
    inflight: usize,
}

struct Worker {
    session: Session,
    map: Arc<HaveMap>,
    manifest: Arc<Manifest>,
    parts: Vec<PathBuf>,
    have_path: PathBuf,
    swarm: [u8; 32],
    chunk: u32,
    state: Arc<Mutex<RunState>>,
}

enum SliceOutcome {
    Held,
    Lied,
    Gone,
    Io,
}

impl Worker {
    /// The next slice this peer holds. While other workers still have slices in flight, wait: one of them may hand
    /// a slice back (its peer lied or left) that this peer can serve.
    async fn next(&self) -> Option<usize> {
        loop {
            {
                let mut st = self.state.lock().unwrap_or_else(|p| p.into_inner());
                if st.banned.contains(&self.session.peer_key()) || st.io_error {
                    return None;
                }
                if let Some(pos) = st.queue.iter().position(|&i| self.map.has(i)) {
                    st.inflight += 1;
                    return st.queue.remove(pos);
                }
                if st.inflight == 0 {
                    return None;
                }
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    async fn run(self) {
        while let Some(i) = self.next().await {
            let outcome = self.fetch(i).await;
            let mut st = self.state.lock().unwrap_or_else(|p| p.into_inner());
            st.inflight -= 1;
            match outcome {
                SliceOutcome::Held => {
                    st.have.set(i);
                    *st.fetched.entry(self.session.peer_key()).or_default() += 1;
                    if atomic_write(&self.have_path, &st.have.to_bytes()).is_err() {
                        st.io_error = true;
                        return;
                    }
                }
                SliceOutcome::Lied => {
                    // SECURITY: the slice came only from this peer, so it is to blame: ban it for this run and hand
                    // the slice to another peer (SWM-SR-6).
                    st.banned.insert(self.session.peer_key());
                    st.queue.push_front(i);
                    return;
                }
                SliceOutcome::Gone => {
                    st.queue.push_front(i);
                    return;
                }
                SliceOutcome::Io => {
                    st.io_error = true;
                    st.queue.push_front(i);
                    return;
                }
            }
        }
    }

    /// Fetch one slice in order, hashing as it arrives and writing into the partial files.
    async fn fetch(&self, i: usize) -> SliceOutcome {
        let slice = &self.manifest.slices[i];
        let mut h = Sha256::new();
        let mut offset = 0u64;
        while offset < slice.bytes {
            let len = (slice.bytes - offset).min(self.chunk as u64) as u32;
            let req = Request::Chunk {
                swarm: self.swarm,
                slice: i as u32,
                offset,
                len,
            }
            .encode();
            let mut tries = 0;
            let data = loop {
                let Ok(raw) = self.session.request(&req).await else {
                    return SliceOutcome::Gone;
                };
                match decode_answer(&raw) {
                    Ok(p) => break p.to_vec(),
                    Err(Status::Busy) if tries < BUSY_RETRIES => {
                        tries += 1;
                        tokio::time::sleep(Duration::from_millis(100 * tries as u64)).await;
                    }
                    Err(_) => return SliceOutcome::Gone,
                }
            };
            // SECURITY: a chunk of the wrong length is a lie, not a transport fault (CWE-20).
            if data.len() != len as usize {
                return SliceOutcome::Lied;
            }
            h.update(&data);
            let Some(pieces) = slice_pieces(&self.manifest, i, offset, len as u64) else {
                return SliceOutcome::Io;
            };
            let parts = self.parts.clone();
            match tokio::task::spawn_blocking(move || write_pieces(&parts, &pieces, &data)).await {
                Ok(Ok(())) => {}
                _ => return SliceOutcome::Io,
            }
            offset += len as u64;
        }
        // SECURITY: the slice counts as held only if its hash matches the manifest (CWE-345, SWM-SR-6).
        if <[u8; 32]>::from(h.finalize()) == slice.sha256 {
            SliceOutcome::Held
        } else {
            SliceOutcome::Lied
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::manifest::{Range, Shard, SourceFormat};

    #[test]
    fn requests_round_trip_and_bad_ones_are_refused() {
        let s = [5u8; 32];
        for r in [
            Request::Manifest { swarm: s },
            Request::Have { swarm: s },
            Request::Chunk {
                swarm: s,
                slice: 7,
                offset: 1 << 40,
                len: 99,
            },
        ] {
            assert_eq!(Request::decode(&r.encode()), Some(r));
        }
        let mut b = Request::Have { swarm: s }.encode();
        b.push(0);
        assert_eq!(Request::decode(&b), None);
        let mut b = Request::Have { swarm: s }.encode();
        b[0] = 2;
        assert_eq!(Request::decode(&b), None);
        let mut b = Request::Have { swarm: s }.encode();
        b[1] = 9;
        assert_eq!(Request::decode(&b), None);
        assert_eq!(Request::decode(&[]), None);
        assert_eq!(decode_answer(&answer_ok(b"x")), Ok(&b"x"[..]));
        assert_eq!(decode_answer(&[4]), Err(Status::Busy));
        assert_eq!(decode_answer(&[4, 1]), Err(Status::BadRequest));
        assert_eq!(decode_answer(&[200]), Err(Status::BadRequest));
        assert_eq!(decode_answer(&[]), Err(Status::BadRequest));
    }

    #[test]
    fn pieces_map_slice_offsets_to_files() {
        let f: Vec<Vec<u8>> = vec![vec![1; 1000], vec![2; 300]];
        let shards = f
            .iter()
            .map(|x| Shard {
                bytes: x.len() as u64,
                sha256: Sha256::digest(x).into(),
            })
            .collect();
        let m = manifest::build(
            SourceFormat::Gguf,
            [0; 32],
            shards,
            vec![(
                "blk.0.core".into(),
                vec![
                    Range {
                        shard: 0,
                        offset: 900,
                        len: 100,
                    },
                    Range {
                        shard: 1,
                        offset: 0,
                        len: 50,
                    },
                ],
            )],
            |s, o, b| {
                b.copy_from_slice(&f[s as usize][o as usize..o as usize + b.len()]);
                Ok(())
            },
        )
        .unwrap();
        assert_eq!(
            slice_pieces(&m, 0, 90, 20),
            Some(vec![(0, 990, 10), (1, 0, 10)])
        );
        assert_eq!(
            slice_pieces(&m, 0, 0, 150),
            Some(vec![(0, 900, 100), (1, 0, 50)])
        );
        assert_eq!(slice_pieces(&m, 0, 100, 50), Some(vec![(1, 0, 50)]));
        assert_eq!(slice_pieces(&m, 0, 100, 51), None);
        assert_eq!(slice_pieces(&m, 0, 0, 0), None);
        assert_eq!(slice_pieces(&m, 0, u64::MAX, 2), None);
        assert_eq!(slice_pieces(&m, 999, 0, 1), None);
        assert!(valid_name("model-00001-of-00002.gguf"));
        for bad in ["", ".hidden", "../x", "a/b", "a\\b", "x y"] {
            assert!(!valid_name(bad), "{bad}");
        }
    }
}
