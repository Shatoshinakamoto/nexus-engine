// =============================================================================
// File: crates/nexus-swarm/src/topic.rs
// Purpose: Blob topics (peer swarm plan SWM-14, transport half; SWM-17 profiles): signed `.nxu` / `.nxz` training
//          updates travel on a topic per base model, and signed `.nxn` Neuro-Synaptic profiles on a second, separate
//          topic per base model. A node holding blobs answers `have` (the list of SHA-256 + size it holds) and `get`
//          (a chunk of one blob); a node pulling them checks size before asking and the SHA-256 of the whole blob
//          before handing it on. What a blob means (signature, base match, aggregation) is the training side's job.
// Inputs:  peer requests on authenticated swarm sessions (untrusted bytes); blobs the local trainer publishes.
// Outputs: answers; verified blobs for the local trainer.
// Security controls:
//   - Content addressing: a blob is delivered only if its SHA-256 equals the have-list entry it was asked for
//     (CWE-345, CWE-494); the have-list itself is untrusted and only names what to ask for.
//   - Deny by default: the topic's own switch (`share.nxu` for updates, `share.nxn` for profiles, both off by
//     default) checked on every request with the trusted-peer scope, consent and the kill switch (NIST AC-3, SWM-D3,
//     SWM-SR-7). A peer allowed neither learns nothing about which topics exist (CWE-200).
//   - Swarm grants (ADR-038 E9d, crate::grant): while a live training grant covers an `.nxu` topic, only its members
//     may read it here (even with scope `all`); a member is allowed with `share.nxu` on even when it is not on the
//     trusted list. Other topics are untouched (CWE-269).
//   - Bounds: fixed-length requests, at most 256 have-list entries, blobs at most 256 MiB, chunks at most 4 MiB,
//     checked arithmetic on offsets (CWE-20, CWE-190, CWE-400); held blobs capped per topic and in total (CWE-770);
//     uploads share the slice server's upload cap.
//   - DIAG-6 (2026-12-07): a third kind, `Diag`, carries redacted public diagnostics reports on ONE fixed topic for
//     all nodes, switch `share.diag` (off by default), at most 64 KiB per report. These reports are public on
//     purpose (owner direction): any authenticated peer may read them; redaction happens in the runtime before
//     publishing, and the collector validates every report as untrusted input.
//   - Topic ids are domain-separated (`NEXUS-SWARM-V1\nnxu-topic\n`, `NEXUS-SWARM-V1\nnxn-topic\n`) so they never
//     collide with model swarm ids or with each other; a profile topic caps blobs at 4 MiB (the `.nxn` file cap).
// Dependencies: sha2 (SHA-256), crate modules.
// =============================================================================

use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, RwLock};

use sha2::{Digest, Sha256};

use crate::capability::Capability;
use crate::exchange::{answer_ok, decode_answer, SliceServer, Status, CHUNK_BYTES, VERSION};
use crate::transport::Session;

/// Request type: the blobs held on a topic.
pub const TYPE_HAVE: u8 = 32;
/// Request type: a chunk of one blob.
pub const TYPE_GET: u8 = 33;
/// Largest blob (256 MiB, the `.nxu` update cap).
pub const MAX_BLOB_BYTES: u64 = 256 << 20;
/// Most entries in one have-list (and most blobs held per topic).
pub const MAX_HAVE: usize = 256;
/// Most bytes held for all topics together (1 GiB).
pub const MAX_HELD_BYTES: u64 = 1 << 30;

/// Largest profile blob (4 MiB, the `.nxn` whole-file cap in `nexus-runtime`).
pub const MAX_PROFILE_BYTES: u64 = 4 << 20;

/// Largest public diagnostics report (64 KiB; the runtime's reports are a few KiB). Small on purpose: anyone may
/// ask for it, so a node never serves much to strangers (CWE-400).
pub const MAX_DIAG_BYTES: u64 = 64 << 10;

/// Base of the one public diagnostics topic every node shares (DIAG-6). Diagnostics are not tied to a model, so
/// the topic is fixed: `TopicKind::Diag.id(&DIAG_BASE)`.
pub const DIAG_BASE: [u8; 32] = [0; 32];

/// Largest site-learning bundle (64 MiB, the `nexus-sitelearn` bundle cap).
pub const MAX_SITE_BYTES: u64 = 64 << 20;

/// Base of the one site-learning topic (SL-7b): sites are not tied to a model, so the topic is fixed:
/// `TopicKind::Sites.id(&SITES_BASE)`.
pub const SITES_BASE: [u8; 32] = [0; 32];

/// Largest embodied pack (64 MiB, the `nexus-embodb` pack cap).
pub const MAX_SKILL_PACK_BYTES: u64 = 64 << 20;

/// Base of the one embodied-pack topic (EMB-15): packs name their apps inside, so the topic is fixed:
/// `TopicKind::Skills.id(&SKILLS_BASE)`.
pub const SKILLS_BASE: [u8; 32] = [0; 32];

/// Largest signed lesson bundle (16 MiB, compact JSON summary bundle in `nexus-catdb`).
pub const MAX_LESSON_BUNDLE_BYTES: u64 = 16 << 20;

/// Base of the one lessons topic (LRN-9b): `TopicKind::Lessons.id(&LESSONS_BASE)`.
pub const LESSONS_BASE: [u8; 32] = [0; 32];

/// What a topic carries; each kind has its own id domain, switch and size cap.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TopicKind {
    /// Training updates (`.nxu` / `.nxz`), switch `share.nxu` (SWM-14).
    Nxu,
    /// Neuro-Synaptic profiles (`.nxn`), switch `share.nxn` (SWM-17).
    Nxn,
    /// Redacted public diagnostics reports, switch `share.diag` (DIAG-6).
    Diag,
    /// Signed site-learning bundles, switch `share.sites` (SL-7b).
    Sites,
    /// Signed embodied packs (screen atlas + skills), switch `share.skills` (EMB-15).
    Skills,
    /// Signed experience-memory lesson bundles, switch `share.lessons` (LRN-9b).
    Lessons,
}

impl TopicKind {
    /// The capability that must allow a peer before it may read this kind of topic.
    pub fn cap(self) -> Capability {
        match self {
            TopicKind::Nxu => Capability::ShareNxu,
            TopicKind::Nxn => Capability::ShareNxn,
            TopicKind::Diag => Capability::ShareDiag,
            TopicKind::Sites => Capability::ShareSites,
            TopicKind::Skills => Capability::ShareSkills,
            TopicKind::Lessons => Capability::ShareLessons,
        }
    }

    /// Largest blob of this kind.
    pub fn max_blob(self) -> u64 {
        match self {
            TopicKind::Nxu => MAX_BLOB_BYTES,
            TopicKind::Nxn => MAX_PROFILE_BYTES,
            TopicKind::Diag => MAX_DIAG_BYTES,
            TopicKind::Sites => MAX_SITE_BYTES,
            TopicKind::Skills => MAX_SKILL_PACK_BYTES,
            TopicKind::Lessons => MAX_LESSON_BUNDLE_BYTES,
        }
    }

    /// The topic of a base model for this kind.
    pub fn id(self, base_sha256: &[u8; 32]) -> [u8; 32] {
        match self {
            TopicKind::Nxu => topic_id(base_sha256),
            TopicKind::Nxn => profile_topic_id(base_sha256),
            TopicKind::Diag => diag_topic_id(base_sha256),
            TopicKind::Sites => sites_topic_id(base_sha256),
            TopicKind::Skills => skills_topic_id(base_sha256),
            TopicKind::Lessons => lessons_topic_id(base_sha256),
        }
    }
}

/// The diagnostics topic: `SHA-256("NEXUS-SWARM-V1\ndiag-topic\n" || base)`, with `base` = [`DIAG_BASE`] (DIAG-6).
pub fn diag_topic_id(base: &[u8; 32]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"NEXUS-SWARM-V1\ndiag-topic\n");
    h.update(base);
    h.finalize().into()
}

/// The embodied-pack topic: `SHA-256("NEXUS-SWARM-V1\nskills-topic\n" || base)`, `base` = [`SKILLS_BASE`] (EMB-15).
pub fn skills_topic_id(base: &[u8; 32]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"NEXUS-SWARM-V1\nskills-topic\n");
    h.update(base);
    h.finalize().into()
}

/// The lessons topic: `SHA-256("NEXUS-SWARM-V1\nlessons-topic\n" || base)`, `base` = [`LESSONS_BASE`] (LRN-9b).
pub fn lessons_topic_id(base: &[u8; 32]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"NEXUS-SWARM-V1\nlessons-topic\n");
    h.update(base);
    h.finalize().into()
}

/// The site-learning topic: `SHA-256("NEXUS-SWARM-V1\nsites-topic\n" || base)`, `base` = [`SITES_BASE`] (SL-7b).
pub fn sites_topic_id(base: &[u8; 32]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"NEXUS-SWARM-V1\nsites-topic\n");
    h.update(base);
    h.finalize().into()
}

/// The update topic of a base model: `SHA-256("NEXUS-SWARM-V1\nnxu-topic\n" || base_sha256)`.
pub fn topic_id(base_sha256: &[u8; 32]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"NEXUS-SWARM-V1\nnxu-topic\n");
    h.update(base_sha256);
    h.finalize().into()
}

/// The profile topic of a base model: `SHA-256("NEXUS-SWARM-V1\nnxn-topic\n" || base_sha256)` (SWM-17).
pub fn profile_topic_id(base_sha256: &[u8; 32]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"NEXUS-SWARM-V1\nnxn-topic\n");
    h.update(base_sha256);
    h.finalize().into()
}

/// One have-list entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct BlobRef {
    pub sha256: [u8; 32],
    pub size: u64,
}

/// A verified blob from a peer.
#[derive(Debug, Clone)]
pub struct ReceivedBlob {
    pub sha256: [u8; 32],
    /// The sending peer's authenticated node key (from the session handshake).
    pub from_node: [u8; 32],
    pub bytes: Vec<u8>,
}

/// Why a topic operation failed (fixed codes, CWE-209).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum TopicError {
    #[error("topic-blob-too-large")]
    TooLarge,
    #[error("topic-hash-mismatch")]
    HashMismatch,
    #[error("topic-peer: {0}")]
    Peer(Status),
    #[error("topic-session-closed")]
    Closed,
    #[error("topic-kind-mismatch")]
    WrongKind,
}

/// Encode a have request.
pub fn have_request(topic: &[u8; 32]) -> Vec<u8> {
    let mut b = vec![VERSION, TYPE_HAVE];
    b.extend_from_slice(topic);
    b
}

/// Encode a get request.
pub fn get_request(topic: &[u8; 32], sha256: &[u8; 32], offset: u64, len: u32) -> Vec<u8> {
    let mut b = vec![VERSION, TYPE_GET];
    b.extend_from_slice(topic);
    b.extend_from_slice(sha256);
    b.extend_from_slice(&offset.to_be_bytes());
    b.extend_from_slice(&len.to_be_bytes());
    b
}

/// Parse a have-list answer payload.
///
/// # Security
/// Count capped at [`MAX_HAVE`], exact length, sizes above [`MAX_BLOB_BYTES`] or zero refused (CWE-20, CWE-400).
pub fn parse_have(p: &[u8]) -> Option<Vec<BlobRef>> {
    let n = u16::from_be_bytes(p.get(..2)?.try_into().ok()?) as usize;
    if n > MAX_HAVE || p.len() != 2 + n * 40 {
        return None;
    }
    let mut out = Vec::with_capacity(n);
    for e in p[2..].as_chunks::<40>().0 {
        let size = u64::from_be_bytes(e[32..40].try_into().ok()?);
        if size == 0 || size > MAX_BLOB_BYTES {
            return None;
        }
        out.push(BlobRef {
            sha256: e[..32].try_into().ok()?,
            size,
        });
    }
    Some(out)
}

/// The blobs held on one topic, oldest first, and what the topic carries.
#[derive(Debug)]
struct HeldList {
    kind: TopicKind,
    list: VecDeque<(BlobRef, Arc<Vec<u8>>)>,
}

/// Blobs this node shares, per topic.
#[derive(Debug)]
pub struct TopicServer {
    held: RwLock<HashMap<[u8; 32], HeldList>>,
    slices: Arc<SliceServer>,
    grants: Option<Arc<crate::grant::GrantStore>>,
}

impl TopicServer {
    /// A server that uses `slices` for the user's switches, trusted list and upload cap.
    pub fn new(slices: Arc<SliceServer>) -> Self {
        Self {
            held: RwLock::new(HashMap::new()),
            slices,
            grants: None,
        }
    }

    /// Check training grants on every request (ADR-038 E9d).
    pub fn with_grants(mut self, grants: Arc<crate::grant::GrantStore>) -> Self {
        self.grants = Some(grants);
        self
    }

    /// Whether `peer` may read a held topic of `kind`: a live training grant on an `.nxu` topic decides alone,
    /// otherwise the kind's switch and the peer scope.
    fn allowed(&self, kind: TopicKind, topic: &[u8; 32], peer: &[u8; 32]) -> bool {
        if kind == TopicKind::Nxu {
            if let Some(g) = &self.grants {
                match g.topic_rule(topic, peer, crate::discovery::unix_now() as i64) {
                    // SECURITY: grant members only, with the user's `share.nxu` switch on (ADR-038 E9d, NIST AC-3).
                    crate::grant::Rule::Allow => return self.slices.switch_on(&kind.cap()),
                    crate::grant::Rule::Deny => return false,
                    crate::grant::Rule::NoGrant => {}
                }
            }
        }
        self.slices.allows(&kind.cap(), peer)
    }

    /// Hold a blob on a topic (oldest blobs of the topic are dropped past [`MAX_HAVE`], oldest of the topic, then
    /// refused, past [`MAX_HELD_BYTES`]). Returns its SHA-256.
    ///
    /// # Errors
    /// [`TopicError::TooLarge`] for an empty blob, one above [`MAX_BLOB_BYTES`], or no room.
    pub fn publish(&self, topic: [u8; 32], bytes: Vec<u8>) -> Result<[u8; 32], TopicError> {
        self.publish_kind(TopicKind::Nxu, topic, bytes)
    }

    /// Hold a blob on a topic of `kind` (same rules as [`TopicServer::publish`], with the kind's size cap).
    ///
    /// # Errors
    /// [`TopicError::TooLarge`] for an empty blob, one above the kind's cap, or no room;
    /// [`TopicError::WrongKind`] when the topic already holds blobs of another kind.
    ///
    /// # Security
    /// The kind decides which switch guards the topic, so a topic never changes kind once it holds blobs (NIST AC-3).
    pub fn publish_kind(
        &self,
        kind: TopicKind,
        topic: [u8; 32],
        bytes: Vec<u8>,
    ) -> Result<[u8; 32], TopicError> {
        let size = bytes.len() as u64;
        // SECURITY: per-kind size cap before hashing or storing (CWE-400).
        if size == 0 || size > kind.max_blob() {
            return Err(TopicError::TooLarge);
        }
        let sha256: [u8; 32] = Sha256::digest(&bytes).into();
        let mut held = self.held.write().unwrap_or_else(|p| p.into_inner());
        let total: u64 = held
            .values()
            .flat_map(|h| h.list.iter())
            .map(|(r, _)| r.size)
            .sum();
        let entry = held.entry(topic).or_insert_with(|| HeldList {
            kind,
            list: VecDeque::new(),
        });
        if entry.kind != kind {
            if !entry.list.is_empty() {
                return Err(TopicError::WrongKind);
            }
            entry.kind = kind;
        }
        let list = &mut entry.list;
        if list.iter().any(|(r, _)| r.sha256 == sha256) {
            return Ok(sha256);
        }
        let mut total = total;
        while list.len() >= MAX_HAVE || (total + size > MAX_HELD_BYTES && !list.is_empty()) {
            if let Some((r, _)) = list.pop_front() {
                total -= r.size;
            }
        }
        if total + size > MAX_HELD_BYTES {
            return Err(TopicError::TooLarge);
        }
        list.push_back((BlobRef { sha256, size }, Arc::new(bytes)));
        Ok(sha256)
    }

    /// The blobs held on a topic.
    pub fn held(&self, topic: &[u8; 32]) -> Vec<BlobRef> {
        self.held
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .get(topic)
            .map(|h| h.list.iter().map(|(r, _)| *r).collect())
            .unwrap_or_default()
    }

    /// Stop holding one blob of a topic (e.g. an older bundle of a site that was learned again). True if it was held.
    pub fn remove(&self, topic: &[u8; 32], sha256: &[u8; 32]) -> bool {
        let mut held = self.held.write().unwrap_or_else(|p| p.into_inner());
        let Some(h) = held.get_mut(topic) else {
            return false;
        };
        let before = h.list.len();
        h.list.retain(|(r, _)| &r.sha256 != sha256);
        before != h.list.len()
    }

    /// Stop holding every blob of a topic.
    pub fn clear(&self, topic: &[u8; 32]) {
        self.held
            .write()
            .unwrap_or_else(|p| p.into_inner())
            .remove(topic);
    }

    /// Topics with at least one blob held, with their kind.
    pub fn topics(&self) -> Vec<([u8; 32], TopicKind)> {
        self.held
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .iter()
            .filter(|(_, h)| !h.list.is_empty())
            .map(|(k, h)| (*k, h.kind))
            .collect()
    }

    /// Answer one topic request from `peer`.
    pub fn handle(&self, peer: &[u8; 32], req: &[u8]) -> Vec<u8> {
        let err = |s: Status| vec![s as u8];
        if req.len() < 34 || req[0] != VERSION {
            return err(Status::BadRequest);
        }
        let topic: [u8; 32] = req[2..34].try_into().unwrap_or([0; 32]);
        let held = self.held.read().unwrap_or_else(|p| p.into_inner());
        let Some(h) = held.get(&topic) else {
            // SECURITY: a peer allowed no topic kind is told "denied", never whether the topic exists (CWE-200).
            let any = [
                TopicKind::Nxu,
                TopicKind::Nxn,
                TopicKind::Diag,
                TopicKind::Sites,
                TopicKind::Skills,
                TopicKind::Lessons,
            ]
            .iter()
            .any(|k| self.slices.allows(&k.cap(), peer));
            return err(if any {
                Status::UnknownSwarm
            } else {
                Status::Denied
            });
        };
        // SECURITY: the topic kind's own switch (`share.nxu` or `share.nxn`), scope, consent and kill checked on
        // every request (SWM-SR-7, SWM-17).
        if !self.allowed(h.kind, &topic, peer) {
            return err(Status::Denied);
        }
        let list = &h.list;
        match (req[1], req.len()) {
            (TYPE_HAVE, 34) => {
                let mut p = (list.len() as u16).to_be_bytes().to_vec();
                for (r, _) in list {
                    p.extend_from_slice(&r.sha256);
                    p.extend_from_slice(&r.size.to_be_bytes());
                }
                answer_ok(&p)
            }
            (TYPE_GET, 78) => {
                let sha: [u8; 32] = req[34..66].try_into().unwrap_or([0; 32]);
                let offset = u64::from_be_bytes(req[66..74].try_into().unwrap_or([0; 8]));
                let len = u32::from_be_bytes(req[74..78].try_into().unwrap_or([0; 4]));
                let Some((_, blob)) = list.iter().find(|(r, _)| r.sha256 == sha) else {
                    return err(Status::NotHave);
                };
                // SECURITY: bounds with checked arithmetic before slicing (CWE-20, CWE-125, CWE-190).
                let end = offset.checked_add(len as u64);
                if len == 0 || len > CHUNK_BYTES || end.is_none_or(|e| e > blob.len() as u64) {
                    return err(Status::BadRequest);
                }
                // SECURITY: one upload cap for slices and topics (CWE-770).
                if !self.slices.take_upload(len as u64) {
                    return err(Status::Busy);
                }
                answer_ok(&blob[offset as usize..(offset + len as u64) as usize])
            }
            _ => err(Status::BadRequest),
        }
    }
}

/// Ask a peer which blobs it holds on `topic`.
///
/// # Errors
/// The peer's status, [`TopicError::Closed`], or `Peer(BadRequest)` for a malformed list.
pub async fn have_list(session: &Session, topic: &[u8; 32]) -> Result<Vec<BlobRef>, TopicError> {
    let raw = session
        .request(&have_request(topic))
        .await
        .map_err(|_| TopicError::Closed)?;
    let p = decode_answer(&raw).map_err(TopicError::Peer)?;
    parse_have(p).ok_or(TopicError::Peer(Status::BadRequest))
}

/// Download one blob and check its SHA-256.
///
/// # Errors
/// [`TopicError::TooLarge`] above [`MAX_BLOB_BYTES`], [`TopicError::HashMismatch`] when the bytes do not hash to
/// `blob.sha256` (the caller should strike the peer), peer and session errors.
///
/// # Security
/// The size is checked before any allocation, each chunk must be exactly the size asked for, and nothing is
/// returned unless the whole blob matches (CWE-345, CWE-400).
pub async fn get_blob(
    session: &Session,
    topic: &[u8; 32],
    blob: BlobRef,
) -> Result<Vec<u8>, TopicError> {
    get_blob_capped(session, topic, blob, MAX_BLOB_BYTES).await
}

/// [`get_blob`] with a smaller size cap (for example [`MAX_PROFILE_BYTES`] on a profile topic).
///
/// # Errors
/// As [`get_blob`]; [`TopicError::TooLarge`] above `max` (never above [`MAX_BLOB_BYTES`]).
pub async fn get_blob_capped(
    session: &Session,
    topic: &[u8; 32],
    blob: BlobRef,
    max: u64,
) -> Result<Vec<u8>, TopicError> {
    // SECURITY: the caller's cap is checked before any allocation (CWE-400).
    if blob.size == 0 || blob.size > max.min(MAX_BLOB_BYTES) {
        return Err(TopicError::TooLarge);
    }
    let mut out = Vec::with_capacity(blob.size as usize);
    let mut h = Sha256::new();
    while (out.len() as u64) < blob.size {
        let off = out.len() as u64;
        let len = (blob.size - off).min(CHUNK_BYTES as u64) as u32;
        let mut tries = 0;
        let chunk = loop {
            let raw = session
                .request(&get_request(topic, &blob.sha256, off, len))
                .await
                .map_err(|_| TopicError::Closed)?;
            match decode_answer(&raw) {
                Ok(c) => break c.to_vec(),
                // Upload cap on the other side: wait a little, a bounded number of times.
                Err(Status::Busy) if tries < 20 => {
                    tries += 1;
                    tokio::time::sleep(std::time::Duration::from_millis(250)).await;
                }
                Err(s) => return Err(TopicError::Peer(s)),
            }
        };
        if chunk.len() != len as usize {
            return Err(TopicError::HashMismatch);
        }
        h.update(&chunk);
        out.extend_from_slice(&chunk);
    }
    if <[u8; 32]>::from(h.finalize()) != blob.sha256 {
        return Err(TopicError::HashMismatch);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::capability::CapabilitySwitches;

    fn server(share_nxu: bool) -> TopicServer {
        let sw = CapabilitySwitches {
            enabled: true,
            share_nxu,
            ..Default::default()
        };
        TopicServer::new(Arc::new(SliceServer::new(
            sw,
            Default::default(),
            1_000_000,
        )))
    }

    #[test]
    fn topics_are_domain_separated() {
        assert_ne!(topic_id(&[1; 32]), topic_id(&[2; 32]));
        assert_ne!(
            topic_id(&[1; 32]),
            <[u8; 32]>::from(Sha256::digest([1u8; 32]))
        );
    }

    #[test]
    fn have_and_get_answer_within_bounds() {
        let s = server(true);
        let t = topic_id(&[7; 32]);
        let sha = s.publish(t, vec![5; 1000]).unwrap();
        let peer = [9; 32];
        let have = parse_have(decode_answer(&s.handle(&peer, &have_request(&t))).unwrap()).unwrap();
        assert_eq!(
            have,
            vec![BlobRef {
                sha256: sha,
                size: 1000
            }]
        );
        assert_eq!(
            decode_answer(&s.handle(&peer, &get_request(&t, &sha, 990, 10))).unwrap(),
            &[5; 10]
        );
        for bad in [
            get_request(&t, &sha, 995, 10),
            get_request(&t, &sha, u64::MAX, 2),
            get_request(&t, &sha, 0, 0),
            get_request(&t, &sha, 0, CHUNK_BYTES + 1),
        ] {
            assert_eq!(
                decode_answer(&s.handle(&peer, &bad)).unwrap_err(),
                Status::BadRequest
            );
        }
        assert_eq!(
            decode_answer(&s.handle(&peer, &get_request(&t, &[0; 32], 0, 1))).unwrap_err(),
            Status::NotHave
        );
        assert_eq!(
            decode_answer(&s.handle(&peer, &have_request(&[3; 32]))).unwrap_err(),
            Status::UnknownSwarm
        );
        assert_eq!(
            decode_answer(&s.handle(&peer, &[VERSION, TYPE_HAVE])).unwrap_err(),
            Status::BadRequest
        );
    }

    #[test]
    fn training_grant_limits_its_topic_to_members() {
        use crate::grant::{Grant, GrantKind, GrantStore, Member, Role};
        let now = crate::discovery::unix_now() as i64;
        let store = Arc::new(GrantStore::new());
        let (a, b) = ([1u8; 32], [2u8; 32]);
        store
            .accept(
                Grant {
                    kind: GrantKind::Training,
                    grant_id: [1; 16],
                    gateway_id: "gw".into(),
                    issuer: [7; 32],
                    model_sha256: [7; 32],
                    swarm_id: None,
                    members: vec![
                        Member {
                            key: a,
                            role: Role::Peer,
                            layers: None,
                        },
                        Member {
                            key: b,
                            role: Role::Peer,
                            layers: None,
                        },
                    ],
                    trust: "public".into(),
                    not_before: now - 10,
                    expires: now + 600,
                    nonce: [3; 16],
                    single_use: false,
                },
                now,
            )
            .unwrap();
        let s = server(true).with_grants(Arc::clone(&store));
        let t = topic_id(&[7; 32]);
        s.publish(t, vec![1; 10]).unwrap();
        let other = topic_id(&[8; 32]);
        s.publish(other, vec![1; 10]).unwrap();
        assert!(decode_answer(&s.handle(&b, &have_request(&t))).is_ok());
        assert_eq!(
            decode_answer(&s.handle(&[9; 32], &have_request(&t))).unwrap_err(),
            Status::Denied
        );
        // Other topics are untouched by the grant.
        assert!(decode_answer(&s.handle(&[9; 32], &have_request(&other))).is_ok());
        // `share.nxu` off: a grant does not turn it on.
        let off = server(false).with_grants(store);
        off.publish(t, vec![1; 10]).unwrap();
        assert_eq!(
            decode_answer(&off.handle(&b, &have_request(&t))).unwrap_err(),
            Status::Denied
        );
    }

    #[test]
    fn denied_without_share_nxu() {
        let s = server(false);
        let t = topic_id(&[7; 32]);
        s.publish(t, vec![1; 10]).unwrap();
        assert_eq!(
            decode_answer(&s.handle(&[9; 32], &have_request(&t))).unwrap_err(),
            Status::Denied
        );
    }

    fn server_caps(share_nxu: bool, share_nxn: bool) -> TopicServer {
        let sw = CapabilitySwitches {
            enabled: true,
            share_nxu,
            share_nxn,
            ..Default::default()
        };
        TopicServer::new(Arc::new(SliceServer::new(
            sw,
            Default::default(),
            1_000_000,
        )))
    }

    #[test]
    fn profile_topics_have_their_own_switch_cap_and_domain() {
        let base = [7; 32];
        assert_ne!(profile_topic_id(&base), topic_id(&base));
        assert_eq!(TopicKind::Nxn.id(&base), profile_topic_id(&base));
        let peer = [9; 32];
        // Profiles shared, updates not: the profile topic answers, the update topic is denied.
        let s = server_caps(false, true);
        let tn = profile_topic_id(&base);
        let tu = topic_id(&base);
        s.publish_kind(TopicKind::Nxn, tn, vec![1; 100]).unwrap();
        s.publish(tu, vec![2; 100]).unwrap();
        assert_eq!(
            parse_have(decode_answer(&s.handle(&peer, &have_request(&tn))).unwrap())
                .unwrap()
                .len(),
            1
        );
        assert_eq!(
            decode_answer(&s.handle(&peer, &have_request(&tu))).unwrap_err(),
            Status::Denied
        );
        // And the other way round.
        let s = server_caps(true, false);
        s.publish_kind(TopicKind::Nxn, tn, vec![1; 100]).unwrap();
        assert_eq!(
            decode_answer(&s.handle(&peer, &have_request(&tn))).unwrap_err(),
            Status::Denied
        );
        // Nothing shared: an unknown topic is "denied", not "unknown" (no existence oracle).
        let s = server_caps(false, false);
        assert_eq!(
            decode_answer(&s.handle(&peer, &have_request(&[3; 32]))).unwrap_err(),
            Status::Denied
        );
        // Size cap of a profile topic, and a topic never changes kind while it holds blobs.
        let s = server_caps(true, true);
        assert_eq!(
            s.publish_kind(TopicKind::Nxn, tn, vec![0; MAX_PROFILE_BYTES as usize + 1])
                .unwrap_err(),
            TopicError::TooLarge
        );
        s.publish_kind(TopicKind::Nxn, tn, vec![1; 10]).unwrap();
        assert_eq!(
            s.publish(tn, vec![2; 10]).unwrap_err(),
            TopicError::WrongKind
        );
        assert_eq!(s.topics(), vec![(tn, TopicKind::Nxn)]);
    }

    /// EMB-15: the skills topic has its own switch (`share.skills`), id domain and 64 MiB cap.
    #[test]
    fn skills_topic_has_its_own_switch_cap_and_domain() {
        let ts = TopicKind::Skills.id(&SKILLS_BASE);
        assert_eq!(ts, skills_topic_id(&SKILLS_BASE));
        assert_ne!(ts, sites_topic_id(&SKILLS_BASE));
        assert_ne!(ts, diag_topic_id(&SKILLS_BASE));
        let peer = [9; 32];
        let on = |share_skills: bool| {
            let sw = CapabilitySwitches {
                enabled: true,
                share_nxu: true,
                share_nxn: true,
                share_diag: true,
                share_sites: true,
                share_skills,
                ..Default::default()
            };
            TopicServer::new(Arc::new(SliceServer::new(
                sw,
                Default::default(),
                1_000_000,
            )))
        };
        let s = on(true);
        let a = s.publish_kind(TopicKind::Skills, ts, vec![1; 100]).unwrap();
        assert_eq!(
            parse_have(decode_answer(&s.handle(&peer, &have_request(&ts))).unwrap())
                .unwrap()
                .len(),
            1
        );
        assert!(s.remove(&ts, &a));
        assert_eq!(
            s.publish_kind(
                TopicKind::Skills,
                ts,
                vec![0; MAX_SKILL_PACK_BYTES as usize + 1]
            )
            .unwrap_err(),
            TopicError::TooLarge
        );
        // Every other share switch on, `share.skills` off: denied.
        let s = on(false);
        s.publish_kind(TopicKind::Skills, ts, vec![1; 100]).unwrap();
        assert_eq!(
            decode_answer(&s.handle(&peer, &have_request(&ts))).unwrap_err(),
            Status::Denied
        );
    }

    /// LRN-9b: the lessons topic has its own switch (`share.lessons`), id domain and 16 MiB cap, and one bundle can
    /// be withdrawn without touching the others.
    #[test]
    fn lessons_topic_has_its_own_switch_cap_domain_and_remove() {
        let tl = TopicKind::Lessons.id(&LESSONS_BASE);
        assert_eq!(tl, lessons_topic_id(&LESSONS_BASE));
        assert_ne!(tl, skills_topic_id(&LESSONS_BASE));
        assert_ne!(tl, sites_topic_id(&LESSONS_BASE));
        assert_ne!(tl, diag_topic_id(&LESSONS_BASE));
        let peer = [9; 32];
        let on = |share_lessons: bool| {
            let sw = CapabilitySwitches {
                enabled: true,
                share_nxu: true,
                share_nxn: true,
                share_diag: true,
                share_sites: true,
                share_skills: true,
                share_lessons,
                ..Default::default()
            };
            TopicServer::new(Arc::new(SliceServer::new(
                sw,
                Default::default(),
                1_000_000,
            )))
        };
        let s = on(true);
        let a = s
            .publish_kind(TopicKind::Lessons, tl, vec![1; 100])
            .unwrap();
        let b = s
            .publish_kind(TopicKind::Lessons, tl, vec![2; 100])
            .unwrap();
        assert_eq!(
            parse_have(decode_answer(&s.handle(&peer, &have_request(&tl))).unwrap())
                .unwrap()
                .len(),
            2
        );
        assert!(s.remove(&tl, &a));
        assert_eq!(
            s.held(&tl).iter().map(|r| r.sha256).collect::<Vec<_>>(),
            vec![b]
        );
        assert_eq!(
            s.publish_kind(
                TopicKind::Lessons,
                tl,
                vec![0; MAX_LESSON_BUNDLE_BYTES as usize + 1]
            )
            .unwrap_err(),
            TopicError::TooLarge
        );
        // Every other share switch on, `share.lessons` off: denied.
        let s = on(false);
        s.publish_kind(TopicKind::Lessons, tl, vec![1; 100])
            .unwrap();
        assert_eq!(
            decode_answer(&s.handle(&peer, &have_request(&tl))).unwrap_err(),
            Status::Denied
        );
    }

    /// SL-7b: the sites topic has its own switch (`share.sites`), id domain and 64 MiB cap, and one bundle can be
    /// withdrawn without touching the others.
    #[test]
    fn sites_topic_has_its_own_switch_cap_domain_and_remove() {
        let ts = TopicKind::Sites.id(&SITES_BASE);
        assert_eq!(ts, sites_topic_id(&SITES_BASE));
        assert_ne!(ts, diag_topic_id(&SITES_BASE));
        assert_ne!(ts, topic_id(&SITES_BASE));
        let peer = [9; 32];
        let on = |share_sites: bool| {
            let sw = CapabilitySwitches {
                enabled: true,
                share_nxu: true,
                share_nxn: true,
                share_diag: true,
                share_sites,
                ..Default::default()
            };
            TopicServer::new(Arc::new(SliceServer::new(
                sw,
                Default::default(),
                1_000_000,
            )))
        };
        let s = on(true);
        let a = s.publish_kind(TopicKind::Sites, ts, vec![1; 100]).unwrap();
        let b = s.publish_kind(TopicKind::Sites, ts, vec![2; 100]).unwrap();
        assert_eq!(
            parse_have(decode_answer(&s.handle(&peer, &have_request(&ts))).unwrap())
                .unwrap()
                .len(),
            2
        );
        assert!(s.remove(&ts, &a));
        assert!(!s.remove(&ts, &a));
        assert_eq!(
            s.held(&ts).iter().map(|r| r.sha256).collect::<Vec<_>>(),
            vec![b]
        );
        assert_eq!(
            s.publish_kind(TopicKind::Sites, ts, vec![0; MAX_SITE_BYTES as usize + 1])
                .unwrap_err(),
            TopicError::TooLarge
        );
        // Every other share switch on, `share.sites` off: denied.
        let s = on(false);
        s.publish_kind(TopicKind::Sites, ts, vec![1; 100]).unwrap();
        assert_eq!(
            decode_answer(&s.handle(&peer, &have_request(&ts))).unwrap_err(),
            Status::Denied
        );
    }

    /// DIAG-6: the diagnostics topic answers any authenticated peer only while `share.diag` is on, is denied
    /// otherwise (even with the other share switches on), has its own id domain and a 64 KiB cap.
    #[test]
    fn diag_topic_has_its_own_switch_cap_and_domain() {
        let td = TopicKind::Diag.id(&DIAG_BASE);
        assert_eq!(td, diag_topic_id(&DIAG_BASE));
        assert_ne!(td, topic_id(&DIAG_BASE));
        assert_ne!(td, profile_topic_id(&DIAG_BASE));
        let peer = [9; 32];
        let on = |share_diag: bool| {
            let sw = CapabilitySwitches {
                enabled: true,
                share_nxu: true,
                share_nxn: true,
                share_diag,
                ..Default::default()
            };
            TopicServer::new(Arc::new(SliceServer::new(
                sw,
                Default::default(),
                1_000_000,
            )))
        };
        let s = on(true);
        s.publish_kind(TopicKind::Diag, td, vec![1; 100]).unwrap();
        assert_eq!(
            parse_have(decode_answer(&s.handle(&peer, &have_request(&td))).unwrap())
                .unwrap()
                .len(),
            1
        );
        assert_eq!(
            s.publish_kind(TopicKind::Diag, td, vec![0; MAX_DIAG_BYTES as usize + 1])
                .unwrap_err(),
            TopicError::TooLarge
        );
        let s = on(false);
        s.publish_kind(TopicKind::Diag, td, vec![1; 100]).unwrap();
        assert_eq!(
            decode_answer(&s.handle(&peer, &have_request(&td))).unwrap_err(),
            Status::Denied
        );
        // A node sharing only diagnostics says "unknown" for other topics, not "denied".
        let sw = CapabilitySwitches {
            enabled: true,
            share_diag: true,
            ..Default::default()
        };
        let s = TopicServer::new(Arc::new(SliceServer::new(
            sw,
            Default::default(),
            1_000_000,
        )));
        assert_eq!(
            decode_answer(&s.handle(&peer, &have_request(&[3; 32]))).unwrap_err(),
            Status::UnknownSwarm
        );
    }

    #[test]
    fn caps_hold() {
        let s = server(true);
        let t = topic_id(&[1; 32]);
        assert_eq!(s.publish(t, Vec::new()).unwrap_err(), TopicError::TooLarge);
        assert_eq!(
            s.publish(t, vec![0; MAX_BLOB_BYTES as usize + 1])
                .unwrap_err(),
            TopicError::TooLarge
        );
        for i in 0..(MAX_HAVE + 5) {
            s.publish(t, (i as u32).to_be_bytes().to_vec()).unwrap();
        }
        let have =
            parse_have(decode_answer(&s.handle(&[9; 32], &have_request(&t))).unwrap()).unwrap();
        assert_eq!(have.len(), MAX_HAVE);
        // A have-list claiming too many entries or a huge blob is refused.
        let mut p = 300u16.to_be_bytes().to_vec();
        p.extend(std::iter::repeat_n(0u8, 300 * 40));
        assert!(parse_have(&p).is_none());
        let mut p = 1u16.to_be_bytes().to_vec();
        p.extend_from_slice(&[0; 32]);
        p.extend_from_slice(&(MAX_BLOB_BYTES + 1).to_be_bytes());
        assert!(parse_have(&p).is_none());
    }
}
