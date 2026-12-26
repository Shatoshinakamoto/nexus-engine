// =============================================================================
// File: crates/nexus-swarm/src/community.rs
// Purpose: the swarm side of community package seeding (community sharing hub plan row CSH-12,
//          docs/features/community-sharing-hub.md): routes block requests (types 48 HAVE and 49 GET of the
//          `nexus-share` block protocol) from authenticated swarm sessions to a block store, after the user's
//          `share.community` switch, consent, kill switch and upload cap have been checked; and the client call a
//          fetching node uses on a session. The block protocol itself (encoding, store, verification, fetch
//          engine) lives in crate `nexus-share` (exchange.rs); this module never parses CIDs or touches files.
//          Types 50 and 51 (benchmark records, crate `nexus-bench` swarm.rs, plan row NBS-34) and 52 and 53 (training
//          records, crate `nexus-distil` swarm.rs, plan row DST-9) take the same way.
// Inputs:  requests from peers on authenticated sessions (untrusted bytes); the store adapter the runtime installs.
// Outputs: answers to peers; raw answers for the fetch engine, which verifies every block against its CID.
// Security controls:
//   - Deny by default (NIST AC-3, SWM-SR-7): `share.community` (off by default) checked on every request with
//     consent and the kill switch; a denied peer gets `denied` and learns nothing about what is held (CWE-200).
//   - One upload cap for slices, topics and blocks (CWE-770): each GET takes a 256 KiB share of the token bucket
//     before the store is asked; when empty the peer gets `busy`.
//   - Requests are bounded before dispatch (at most 16 KiB; a HAVE of 256 CIDs is about 9.5 KiB) (CWE-400).
//   - Content addressing is the receiver's job (nexus-share Fetch::deliver hashes every block, CWE-345).
// Dependencies: crate modules only (capability, exchange, transport).
// =============================================================================

//! Block requests for community share packages over swarm sessions.

use std::sync::Arc;

use crate::capability::Capability;
use crate::exchange::SliceServer;
use crate::transport::Session;

/// Request type: which of these CIDs are held (nexus-share `exchange::TYPE_HAVE`).
pub const TYPE_BLOCK_HAVE: u8 = 48;
/// Request type: one block (nexus-share `exchange::TYPE_GET`).
pub const TYPE_BLOCK_GET: u8 = 49;
/// Request type: ids of benchmark records held (nexus-bench `swarm::TYPE_LIST`, NBS-34).
pub const TYPE_BENCH_LIST: u8 = 50;
/// Request type: benchmark records by id (nexus-bench `swarm::TYPE_GET`).
pub const TYPE_BENCH_GET: u8 = 51;
/// Request type: ids of training records held (nexus-distil `swarm::TYPE_LIST`, DST-9).
pub const TYPE_DISTIL_LIST: u8 = 52;
/// Request type: training records by id (nexus-distil `swarm::TYPE_GET`).
pub const TYPE_DISTIL_GET: u8 = 53;
/// Largest request passed to the store.
pub const MAX_REQUEST: usize = 16 * 1024;
/// Upload budget charged per block request (one UnixFS leaf).
pub const GET_CHARGE: u64 = 256 * 1024;

/// Seed text for [`community_swarm`]: every NEXUS node that seeds community packages lists itself under this one
/// swarm id in its advert, with capability `share.community` (CSH-12b).
const COMMUNITY_SWARM_SEED: &[u8] = b"NEXUS-SHARE-COMMUNITY-V1";

/// The well-known swarm id under which community seeders advertise (`SHA-256("NEXUS-SHARE-COMMUNITY-V1")`).
///
/// One shared id (not one per package) keeps adverts small and does not tell the network which packages a node
/// holds; a fetcher asks HAVE first (CWE-200: a peer that has `share.community` off answers `denied` to everyone).
pub fn community_swarm() -> [u8; 32] {
    use sha2::Digest;
    sha2::Sha256::digest(COMMUNITY_SWARM_SEED).into()
}

/// The store adapter given to the manager by the runtime (`ManagerConfig::community`). A wrapper so the config
/// stays `Clone + Debug`.
#[derive(Clone)]
pub struct CommunityHook(pub Arc<dyn BlockAnswer>);

impl std::fmt::Debug for CommunityHook {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("CommunityHook")
    }
}

/// The decision handed to the store adapter (maps to nexus-share `exchange::Access`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BlockAccess {
    Allow,
    Deny,
    Busy,
}

/// The store side, installed by the runtime (for example a nexus-share `DiskBlocks` wrapped in `exchange::serve`).
pub trait BlockAnswer: Send + Sync {
    /// Answers one block request; must honour `access` (denied: answer `denied` without looking).
    fn answer(&self, req: &[u8], access: BlockAccess) -> Vec<u8>;
}

/// Answers block requests from peers.
pub struct CommunityServer {
    slices: Arc<SliceServer>,
    store: Arc<dyn BlockAnswer>,
}

impl std::fmt::Debug for CommunityServer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("CommunityServer")
    }
}

impl CommunityServer {
    /// A server that uses `slices` for the user's switches, trusted list and upload cap.
    pub fn new(slices: Arc<SliceServer>, store: Arc<dyn BlockAnswer>) -> Self {
        Self { slices, store }
    }

    /// Answer one request from `peer`.
    pub fn handle(&self, peer: &[u8; 32], req: &[u8]) -> Vec<u8> {
        // SECURITY: bounded before dispatch (CWE-400); status byte 1 = bad request in the block protocol.
        if req.len() < 3 || req.len() > MAX_REQUEST {
            return vec![1];
        }
        // SECURITY: switch, consent and kill switch on every request (NIST AC-3, SWM-SR-7).
        let access = if !self.slices.allows(&Capability::ShareCommunity, peer) {
            BlockAccess::Deny
        } else if (req[1] == TYPE_BLOCK_GET && !self.slices.take_upload(GET_CHARGE))
            // One answer with records holds up to 512 KiB (NBS-34, DST-9).
            || (matches!(req[1], TYPE_BENCH_GET | TYPE_DISTIL_GET)
                && !self.slices.take_upload(2 * GET_CHARGE))
        {
            // SECURITY: shared upload cap (CWE-770).
            BlockAccess::Busy
        } else {
            BlockAccess::Allow
        };
        if access == BlockAccess::Deny {
            return vec![3];
        }
        self.store.answer(req, access)
    }
}

/// Sends one block-protocol request on a session and returns the raw answer (verify blocks before use).
///
/// # Errors
/// `closed` when the session or stream failed.
pub async fn request(session: &Session, req: &[u8]) -> Result<Vec<u8>, &'static str> {
    session.request(req).await.map_err(|_| "closed")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::capability::CapabilitySwitches;

    struct Echo;
    impl BlockAnswer for Echo {
        fn answer(&self, _req: &[u8], access: BlockAccess) -> Vec<u8> {
            match access {
                BlockAccess::Allow => vec![0, 42],
                BlockAccess::Busy => vec![4],
                BlockAccess::Deny => vec![3],
            }
        }
    }

    #[test]
    fn community_swarm_id_is_fixed() {
        // SHA-256 of the seed text; a change would split the network into two community swarms.
        assert_eq!(
            hex::encode(community_swarm()),
            hex::encode(<[u8; 32]>::from(<sha2::Sha256 as sha2::Digest>::digest(
                b"NEXUS-SHARE-COMMUNITY-V1"
            )))
        );
        assert_ne!(community_swarm(), [0u8; 32]);
    }

    fn server(on: bool) -> CommunityServer {
        let slices = Arc::new(SliceServer::new(
            CapabilitySwitches {
                enabled: true,
                share_community: on,
                ..Default::default()
            },
            Default::default(),
            u32::MAX,
        ));
        CommunityServer::new(slices, Arc::new(Echo))
    }

    #[test]
    fn switch_decides_and_bounds_hold() {
        let peer = [7u8; 32];
        let req = [1u8, TYPE_BLOCK_GET, 0];
        assert_eq!(server(false).handle(&peer, &req), vec![3]);
        assert_eq!(server(true).handle(&peer, &req), vec![0, 42]);
        assert_eq!(server(true).handle(&peer, &[1, 49]), vec![1]);
        assert_eq!(
            server(true).handle(&peer, &vec![1u8; MAX_REQUEST + 1]),
            vec![1]
        );
    }
}
