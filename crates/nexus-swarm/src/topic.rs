// =============================================================================
// File: crates/nexus-swarm/src/topic.rs
// Purpose: Blob topics (peer swarm plan SWM-14, transport half): signed `.nxu` / `.nxz` training updates travel on a
//          topic per base model. A node holding blobs answers `have` (the list of SHA-256 + size it holds) and `get`
//          (a chunk of one blob); a node pulling them checks size before asking and the SHA-256 of the whole blob
//          before handing it on. What a blob means (signature, base match, aggregation) is the training side's job.
// Inputs:  peer requests on authenticated swarm sessions (untrusted bytes); blobs the local trainer publishes.
// Outputs: answers; verified blobs for the local trainer.
// Security controls:
//   - Content addressing: a blob is delivered only if its SHA-256 equals the have-list entry it was asked for
//     (CWE-345, CWE-494); the have-list itself is untrusted and only names what to ask for.
//   - Deny by default: `share.nxu` (off by default) checked on every request with the trusted-peer scope, consent
//     and the kill switch (NIST AC-3, SWM-D3, SWM-SR-7).
//   - Bounds: fixed-length requests, at most 256 have-list entries, blobs at most 256 MiB, chunks at most 4 MiB,
//     checked arithmetic on offsets (CWE-20, CWE-190, CWE-400); held blobs capped per topic and in total (CWE-770);
//     uploads share the slice server's upload cap.
//   - Topic ids are domain-separated (`NEXUS-SWARM-V1\nnxu-topic\n`) so they never collide with model swarm ids.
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

/// The topic of a base model: `SHA-256("NEXUS-SWARM-V1\nnxu-topic\n" || base_sha256)`.
pub fn topic_id(base_sha256: &[u8; 32]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"NEXUS-SWARM-V1\nnxu-topic\n");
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
    for e in p[2..].chunks_exact(40) {
        let size = u64::from_be_bytes(e[32..40].try_into().ok()?);
        if size == 0 || size > MAX_BLOB_BYTES {
            return None;
        }
        out.push(BlobRef { sha256: e[..32].try_into().ok()?, size });
    }
    Some(out)
}

/// The blobs held on one topic, oldest first.
type HeldList = VecDeque<(BlobRef, Arc<Vec<u8>>)>;

/// Blobs this node shares, per topic.
#[derive(Debug)]
pub struct TopicServer {
    held: RwLock<HashMap<[u8; 32], HeldList>>,
    slices: Arc<SliceServer>,
}

impl TopicServer {
    /// A server that uses `slices` for the user's switches, trusted list and upload cap.
    pub fn new(slices: Arc<SliceServer>) -> Self {
        Self { held: RwLock::new(HashMap::new()), slices }
    }

    /// Hold a blob on a topic (oldest blobs of the topic are dropped past [`MAX_HAVE`], oldest of the topic, then
    /// refused, past [`MAX_HELD_BYTES`]). Returns its SHA-256.
    ///
    /// # Errors
    /// [`TopicError::TooLarge`] for an empty blob, one above [`MAX_BLOB_BYTES`], or no room.
    pub fn publish(&self, topic: [u8; 32], bytes: Vec<u8>) -> Result<[u8; 32], TopicError> {
        let size = bytes.len() as u64;
        if size == 0 || size > MAX_BLOB_BYTES {
            return Err(TopicError::TooLarge);
        }
        let sha256: [u8; 32] = Sha256::digest(&bytes).into();
        let mut held = self.held.write().unwrap_or_else(|p| p.into_inner());
        let total: u64 = held.values().flatten().map(|(r, _)| r.size).sum();
        let list = held.entry(topic).or_default();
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
        self.held.read().unwrap_or_else(|p| p.into_inner()).get(topic).map(|l| l.iter().map(|(r, _)| *r).collect()).unwrap_or_default()
    }

    /// Stop holding every blob of a topic.
    pub fn clear(&self, topic: &[u8; 32]) {
        self.held.write().unwrap_or_else(|p| p.into_inner()).remove(topic);
    }

    /// Topics with at least one blob held.
    pub fn topics(&self) -> Vec<[u8; 32]> {
        self.held.read().unwrap_or_else(|p| p.into_inner()).iter().filter(|(_, l)| !l.is_empty()).map(|(k, _)| *k).collect()
    }

    /// Answer one topic request from `peer`.
    pub fn handle(&self, peer: &[u8; 32], req: &[u8]) -> Vec<u8> {
        let err = |s: Status| vec![s as u8];
        if req.len() < 34 || req[0] != VERSION {
            return err(Status::BadRequest);
        }
        // SECURITY: `share.nxu`, scope, consent and kill checked on every request (SWM-SR-7).
        if !self.slices.allows(&Capability::ShareNxu, peer) {
            return err(Status::Denied);
        }
        let topic: [u8; 32] = req[2..34].try_into().unwrap_or([0; 32]);
        let held = self.held.read().unwrap_or_else(|p| p.into_inner());
        let Some(list) = held.get(&topic) else { return err(Status::UnknownSwarm) };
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
                let Some((_, blob)) = list.iter().find(|(r, _)| r.sha256 == sha) else { return err(Status::NotHave) };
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
    let raw = session.request(&have_request(topic)).await.map_err(|_| TopicError::Closed)?;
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
pub async fn get_blob(session: &Session, topic: &[u8; 32], blob: BlobRef) -> Result<Vec<u8>, TopicError> {
    if blob.size == 0 || blob.size > MAX_BLOB_BYTES {
        return Err(TopicError::TooLarge);
    }
    let mut out = Vec::with_capacity(blob.size as usize);
    let mut h = Sha256::new();
    while (out.len() as u64) < blob.size {
        let off = out.len() as u64;
        let len = (blob.size - off).min(CHUNK_BYTES as u64) as u32;
        let mut tries = 0;
        let chunk = loop {
            let raw = session.request(&get_request(topic, &blob.sha256, off, len)).await.map_err(|_| TopicError::Closed)?;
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
        let sw = CapabilitySwitches { enabled: true, share_nxu, ..Default::default() };
        TopicServer::new(Arc::new(SliceServer::new(sw, Default::default(), 1_000_000)))
    }

    #[test]
    fn topics_are_domain_separated() {
        assert_ne!(topic_id(&[1; 32]), topic_id(&[2; 32]));
        assert_ne!(topic_id(&[1; 32]), <[u8; 32]>::from(Sha256::digest([1u8; 32])));
    }

    #[test]
    fn have_and_get_answer_within_bounds() {
        let s = server(true);
        let t = topic_id(&[7; 32]);
        let sha = s.publish(t, vec![5; 1000]).unwrap();
        let peer = [9; 32];
        let have = parse_have(decode_answer(&s.handle(&peer, &have_request(&t))).unwrap()).unwrap();
        assert_eq!(have, vec![BlobRef { sha256: sha, size: 1000 }]);
        assert_eq!(decode_answer(&s.handle(&peer, &get_request(&t, &sha, 990, 10))).unwrap(), &[5; 10]);
        for bad in [get_request(&t, &sha, 995, 10), get_request(&t, &sha, u64::MAX, 2), get_request(&t, &sha, 0, 0), get_request(&t, &sha, 0, CHUNK_BYTES + 1)] {
            assert_eq!(decode_answer(&s.handle(&peer, &bad)).unwrap_err(), Status::BadRequest);
        }
        assert_eq!(decode_answer(&s.handle(&peer, &get_request(&t, &[0; 32], 0, 1))).unwrap_err(), Status::NotHave);
        assert_eq!(decode_answer(&s.handle(&peer, &have_request(&[3; 32]))).unwrap_err(), Status::UnknownSwarm);
        assert_eq!(decode_answer(&s.handle(&peer, &[VERSION, TYPE_HAVE])).unwrap_err(), Status::BadRequest);
    }

    #[test]
    fn denied_without_share_nxu() {
        let s = server(false);
        let t = topic_id(&[7; 32]);
        s.publish(t, vec![1; 10]).unwrap();
        assert_eq!(decode_answer(&s.handle(&[9; 32], &have_request(&t))).unwrap_err(), Status::Denied);
    }

    #[test]
    fn caps_hold() {
        let s = server(true);
        let t = topic_id(&[1; 32]);
        assert_eq!(s.publish(t, Vec::new()).unwrap_err(), TopicError::TooLarge);
        assert_eq!(s.publish(t, vec![0; MAX_BLOB_BYTES as usize + 1]).unwrap_err(), TopicError::TooLarge);
        for i in 0..(MAX_HAVE + 5) {
            s.publish(t, (i as u32).to_be_bytes().to_vec()).unwrap();
        }
        let have = parse_have(decode_answer(&s.handle(&[9; 32], &have_request(&t))).unwrap()).unwrap();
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
