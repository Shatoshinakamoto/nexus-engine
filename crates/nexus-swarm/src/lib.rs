//! @security NIST SP 800-53 SI-10 / SC-5, OWASP ASVS L2 V5.1, CWE-20, CWE-400.
//! File: crates/nexus-swarm/src/lib.rs
//!
//! Purpose: the NEXUS-owned peering layer for automatic peering and model slice swarms
//! (`docs/roadmap/PEER-SWARM-PLAN.md`). `SWM-1` holds NEXUS's own STUN stack:
//! - [`stun`]: the RFC 8489 Binding message codec (parse and build), with FINGERPRINT (CRC-32) support;
//! - [`client`]: a STUN client that learns this node's public address (and whether its NAT mapping is the same for
//!   every server, which decides whether hole punching can work);
//! - [`responder`]: a STUN responder that a NEXUS node or a public NEXUS STUN server (`SWM-2`) runs;
//! - [`addr`]: address classification (public vs. private, loopback, reserved) used by both sides;
//! - [`servers`]: the default NEXUS STUN list (documented in `docs/files/nexus-stun-servers.md`).
//!
//! `SWM-3` / `SWM-15` add the node identity and signed adverts:
//! - [`identity`]: the node's Ed25519 swarm key (separate from every other NEXUS or P2P-AI key);
//! - [`envelope`]: canonical JSON and the domain-separated signed envelope (`NEXUS-SWARM-V1`);
//! - [`advert`]: signed, short-lived, replay-protected adverts listing addresses and per-model capabilities;
//! - [`capability`]: the closed capability set for every runtime and the deny-by-default switches with the
//!   `Trusted` / `All` peer scope.
//!
//! `SWM-4` adds [`manifest`]: slice manifests that cover every byte of a model's files, swarm ids, `have` bitmaps
//! and rarest-first ordering.
//!
//! `SWM-5` adds [`settings`]: the `swarm.json` switches (all off until the user accepts the consent text), the
//! peer scope for shared inference and training, and the process-wide kill switch.
//!
//! Separation from P2P-AI (decision `SWM-D1`, `SWM-D2`): this crate contains no P2P-AI code and reads no P2P-AI
//! file, key, list or directory. Every request it sends carries `SOFTWARE: nexus-swarm/1`.
//!
//! Inputs/outputs and trust boundaries: every byte that arrives on a UDP socket is untrusted (internet). The parser
//! enforces lengths and counts before it allocates (`SWM-SR-1`, CWE-20, CWE-787, CWE-400). The responder never sends
//! more than the request plus one address attribute and rate-limits per source prefix (`SWM-SR-2`, CWE-406,
//! CWE-770). The client only accepts answers from the server it asked with its own 96-bit CSPRNG transaction id
//! (`SWM-SR-3`, CWE-290, CWE-330).
//!
//! STUN carries no secrets and is unauthenticated by design (RFC 8489 section 16); NEXUS never trusts a STUN answer
//! for anything except "this is what the server saw", and peer sessions are authenticated separately (`SWM-6`).
//!
//! ADR-038 E10 / E9d adds [`grant`]: short-lived swarm grants from an issuer the user pinned (a P2P-AI gateway's
//! key) that trust their members only for one swarm or training topic. The user pins the key in `swarm.json`; this
//! crate still reads no P2P-AI file or key (`SWM-D1`).
//!
//! Dependencies: tokio (sockets, timers) and ring (CSPRNG), both already pinned in the workspace.

pub mod addr;
pub mod advert;
pub mod capability;
pub mod client;
pub mod community;
pub mod discovery;
pub mod envelope;
pub mod exchange;
// RTM-19 (opt-in, 2026-12-07): fit facts in adverts + routing score. Remove this line and the file to drop it.
pub mod fit_route;
pub mod frame;
pub mod grant;
pub mod identity;
pub mod manager;
pub mod manifest;
pub mod mdns;
pub mod mdns_discovery;
pub mod relay;
pub mod responder;
pub mod ring;
pub mod servers;
pub mod settings;
pub mod stage;
pub mod stun;
pub mod tofu;
pub mod topic;
pub mod transport;
pub mod work;

/// The protocol name NEXUS puts in the STUN SOFTWARE attribute and in every later swarm message domain.
///
/// SECURITY: a fixed, NEXUS-only label (decision `SWM-D2`) so NEXUS traffic is never confused with the P2P-AI
/// network's; it carries no version of the host program, so it does not help fingerprint a vulnerable build
/// (CWE-200).
pub const SOFTWARE: &str = "nexus-swarm/1";
