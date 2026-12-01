//! File: crates/nexus-swarm/src/servers.rs
//!
//! Purpose: the default NEXUS STUN list (decision `SWM-D9`). Every entry, its reason, who asked for it and the
//! date it was added are documented in `docs/files/nexus-stun-servers.md`; change both together.
//!
//! Separation from P2P-AI (`SWM-D1`): this list is NEXUS's own. It is not read from, or published to, the P2P-AI
//! master registry. Plain public STUN servers are stateless and serve anyone, so listing one that P2P-AI also lists
//! shares no communication between the networks. NEXUS's own `nexus-stuns` servers join this list once deployed
//! (`SWM-2`), and the list then becomes a signed file.
//!
//! Security controls: entries are DNS names resolved at query time through [`crate::client::resolve_server`],
//! which refuses non-public answers (CWE-918); the user can replace the list in settings (`SWM-5`).

/// Default STUN servers as `host:port`, in the order they are tried.
pub const DEFAULT_STUN_SERVERS: &[&str] = &[
    // Cloudflare's public STUN service (anycast, UDP 3478).
    "stun.cloudflare.com:3478",
    // Google's public STUN service; a second operator on different addresses, needed to classify the NAT mapping.
    "stun.l.google.com:19302",
    // A second Google host, used when one of the first two is unreachable.
    "stun1.l.google.com:19302",
];
