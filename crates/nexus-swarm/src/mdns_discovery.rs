//! **Not connected (PRC-78):** no program, route or page uses this module yet; only its tests or examples do.
// File: crates/nexus-swarm/src/mdns_discovery.rs
//
// Status: library with tests. No NEXUS program uses it yet: the running swarm finds peers on the local network with
// `crate::discovery` only, announces nothing by mDNS and pins no keys (there is no setting for it).
//
// Purpose: wire the standards-compliant mDNS/DNS-SD codec (`crate::mdns`, RFC 6762/6763) and the
// trust-on-first-use key pin store (`crate::tofu`) onto the hardened LAN multicast socket built in
// `crate::discovery`, so that a NEXUS node (a) is discoverable on the local link by any standard
// DNS-SD browser (Avahi, Bonjour, `dns-sd`) under `_nexus._udp.local`, and (b) remembers the
// Ed25519 identity key each discovered peer first advertised and refuses, fail-closed, a later key
// change under the same name (LAN MITM / impersonation detection). This is roadmap P02
// (mDNS-DNS-SD-ZeroConf + LAN-TLS-Ed25519-TOFU) joined into one discovery path for a program to call.
//
// Inputs / trust boundary: untrusted multicast datagrams from the local link. Everything parsed here
// is attacker-controlled. A discovered peer is a HINT only: its addresses must still pass the same
// non-public-source and rate-limit checks `discovery.rs` applies, and its identity is authoritative
// only once its signed advert verifies (CWE-345). TOFU adds continuity on top of that - it detects a
// key *change*, it is not first-contact authentication.
//
// Outputs: our own DNS-SD announcement datagrams (sent only with consent and no kill switch), and
// pinned (reference -> key) records in a `TofuStore`.
//
// Security controls:
//   - Receive path rejects public sources and oversized datagrams, and is rate-limited per source
//     with a capped source table (CWE-400, CWE-770), mirroring `discovery::lan_listen`.
//   - Announce path is gated on caller consent and the global kill switch (NIST SC-7; SWM-D3).
//   - A discovered peer is accepted as a pin candidate only if it carries a syntactically valid
//     32-byte Ed25519 key in its TXT (strict 64-char lowercase hex, CWE-20); anything else is
//     dropped, never pinned.
//   - A key change under a known reference returns `TofuOutcome::Conflict` and the store is left
//     unchanged; callers must not dial a conflicting peer (CWE-295, CWE-345).
//   - Announcements use multicast TTL 1 (set by `discovery::lan_socket`), so they never leave the
//     local link (NIST SC-7).
//
// Dependencies: `crate::mdns` (wire codec), `crate::tofu` (pin store), `crate::discovery`
// (hardened socket), `crate::addr` (public-IP test), `crate::settings::kill`, tokio (sockets/timers)
// - all already in the workspace; no new third-party dependency.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::mdns::{self, Discovered, Message, ServiceInstance};
use crate::settings::kill;
use crate::tofu::{TofuError, TofuOutcome, TofuStore};

/// TXT key carrying the node's Ed25519 public key as 64 lowercase hex characters (RFC 6763 section
/// 6). This is the identity TOFU pins; it is the same key that signs the node's advert.
pub const TXT_KEY_NODE: &str = "nxk";

/// TXT key carrying the swarm id as lowercase hex (optional; lets a browser pre-filter by swarm).
pub const TXT_KEY_SWARM: &str = "swarm";

/// Upper bound on an accepted datagram: the mDNS message cap (RFC 6762 section 17 keeps messages
/// well under this). Larger datagrams are dropped before parsing (CWE-400).
pub const MAX_DATAGRAM: usize = mdns::MAX_MESSAGE;

/// Default record TTL for our announcements, in seconds (RFC 6762 section 10 recommends 120).
pub const DEFAULT_TTL: u32 = 120;

/// Token-bucket refill rate per source, in datagrams per second (matches `discovery`'s LAN rate).
const INGEST_RATE: f64 = 5.0;
/// Token-bucket ceiling per source (short bursts allowed, then throttled).
const INGEST_BURST: f64 = 20.0;
/// Cap on the per-source rate table so a flood of spoofed sources cannot grow it without bound
/// (CWE-770); cleared wholesale when exceeded, exactly as `discovery::lan_listen` does.
const MAX_RATE_SOURCES: usize = 4096;

/// Why a received datagram was not turned into peers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IngestError {
    /// The source address is public; LAN discovery only ever processes link-local/private sources.
    PublicSource,
    /// The datagram exceeded [`MAX_DATAGRAM`].
    TooLarge,
    /// The bytes did not parse as a well-formed mDNS message.
    Parse,
}

/// A peer learned from an mDNS response, carrying the Ed25519 identity key it advertised.
///
/// The addresses and port are dialing *hints*; they are trusted only after the peer's signed advert
/// verifies and only through the non-public-source / rate-limit checks `discovery.rs` enforces.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MdnsPeer {
    /// The full DNS-SD instance name (`<instance>._nexus._udp.local`) - the stable reference TOFU
    /// pins the key under.
    pub reference: String,
    /// The 32-byte Ed25519 public key the peer advertised (decoded from the `nxk` TXT value).
    pub node_key: [u8; 32],
    /// The swarm id (hex) if the peer advertised one.
    pub swarm: Option<String>,
    /// Advertised addresses (hints only).
    pub addrs: Vec<IpAddr>,
    /// Advertised service port, if an SRV record was seen.
    pub port: Option<u16>,
}

/// Parses a strict 64-character lowercase-hex Ed25519 key into 32 bytes.
///
/// SECURITY: rejects uppercase, non-hex, and any length but 64 so a malformed or ambiguous key is
/// never pinned (CWE-20). Mirrors the key validation in `tofu::from_json`.
fn parse_node_key(hex_key: &str) -> Option<[u8; 32]> {
    if hex_key.len() != 64
        || hex_key
            .bytes()
            .any(|b| !b.is_ascii_hexdigit() || b.is_ascii_uppercase())
    {
        return None;
    }
    let bytes = hex::decode(hex_key).ok()?;
    let arr: [u8; 32] = bytes.try_into().ok()?;
    Some(arr)
}

/// Turns a discovered DNS-SD instance into an [`MdnsPeer`], or `None` if it carries no valid node
/// key. Fail-closed: a discovered instance without a parseable `nxk` TXT value is not a pin
/// candidate and is dropped here (CWE-345 - no identity, no trust decision).
pub fn peer_from_discovered(d: &Discovered) -> Option<MdnsPeer> {
    let mut node_hex: Option<&str> = None;
    let mut swarm: Option<String> = None;
    for (k, v) in &d.txt {
        if k == TXT_KEY_NODE {
            node_hex = Some(v.as_str());
        } else if k == TXT_KEY_SWARM {
            swarm = Some(v.clone());
        }
    }
    let node_key = parse_node_key(node_hex?)?;
    Some(MdnsPeer {
        reference: d.instance.clone(),
        node_key,
        swarm,
        addrs: d.addrs.clone(),
        port: d.port,
    })
}

/// Extracts every verifiable NEXUS peer from a parsed mDNS message (those carrying a valid node key).
pub fn peers_in_message(msg: &Message) -> Vec<MdnsPeer> {
    match mdns::extract_instances(msg, mdns::NEXUS_SERVICE_TYPE) {
        Ok(found) => found.iter().filter_map(peer_from_discovered).collect(),
        // A malformed service type is a programming error, not attacker input; treat as "no peers".
        Err(_) => Vec::new(),
    }
}

/// Builds the DNS-SD service instance that announces this node, carrying its identity key (and
/// optional swarm id) in TXT so peers can pin it.
///
/// `instance` is the node's short label (one DNS-SD label), `host` its `.local` host name, `port`
/// the NEXUS service port, `addrs` its link-local/private addresses, `node_key` its Ed25519 public
/// key, `swarm` the optional swarm id (hex).
pub fn our_service_instance(
    instance: &str,
    host: &str,
    port: u16,
    addrs: Vec<IpAddr>,
    node_key: &[u8; 32],
    swarm: Option<&str>,
    ttl: u32,
) -> ServiceInstance {
    // SECURITY: the node key is public by design (it is what verifies the advert); publishing it in
    // TXT is what lets a peer detect a later key swap. No secret is placed here (CWE-200).
    let mut txt = vec![(TXT_KEY_NODE.to_string(), hex::encode(node_key))];
    if let Some(s) = swarm {
        txt.push((TXT_KEY_SWARM.to_string(), s.to_string()));
    }
    ServiceInstance {
        instance: instance.to_string(),
        service_type: mdns::NEXUS_SERVICE_TYPE.to_string(),
        host: host.to_string(),
        port,
        addrs,
        txt,
        ttl,
    }
}

/// Encodes our announcement datagram, or an error if a name/TXT is invalid or over-long.
pub fn announcement_bytes(instance: &ServiceInstance) -> Result<Vec<u8>, mdns::MdnsError> {
    instance.announcement()?.encode()
}

/// Encodes a DNS-SD browse query for the NEXUS service type.
pub fn browse_query_bytes() -> Result<Vec<u8>, mdns::MdnsError> {
    mdns::browse_query(mdns::NEXUS_SERVICE_TYPE)?.encode()
}

/// Pins a discovered peer's key under its instance name, trust-on-first-use.
///
/// SECURITY: returns [`TofuOutcome::Conflict`] without changing the store when the peer presents a
/// different key than the one pinned for its name; the caller MUST treat a conflict as a refusal and
/// NOT dial the peer (CWE-295, CWE-345).
pub fn pin_peer(
    store: &mut TofuStore,
    peer: &MdnsPeer,
    now: u64,
) -> Result<TofuOutcome, TofuError> {
    store.observe(&peer.reference, &peer.node_key, now)
}

/// Processes one received datagram end to end: validates source and size, parses it, extracts
/// verifiable peers, and pins each. Returns the per-peer TOFU outcomes.
///
/// SECURITY (defense in depth - the receive loop also enforces these): drops public sources
/// (`crate::addr::is_public_ip`) and datagrams over [`MAX_DATAGRAM`] before parsing (CWE-400,
/// CWE-918 review surface). A conflicting peer is returned as [`TofuOutcome::Conflict`] so the
/// caller can alert and decline; the store is left unchanged for it.
pub fn ingest_datagram(
    store: &mut TofuStore,
    src: IpAddr,
    buf: &[u8],
    now: u64,
) -> Result<Vec<(MdnsPeer, TofuOutcome)>, IngestError> {
    if crate::addr::is_public_ip(src) {
        return Err(IngestError::PublicSource);
    }
    if buf.len() > MAX_DATAGRAM {
        return Err(IngestError::TooLarge);
    }
    let msg = Message::parse(buf).map_err(|_| IngestError::Parse)?;
    let mut out = Vec::new();
    for peer in peers_in_message(&msg) {
        // A bad reference (e.g. an over-long instance name) is simply skipped, never fatal.
        if let Ok(outcome) = pin_peer(store, &peer, now) {
            out.push((peer, outcome));
        }
    }
    Ok(out)
}

/// Opens the hardened mDNS multicast socket (224.0.0.251:5353, reuse-address, TTL 1, multicast loop
/// on), reusing `discovery::lan_socket` so the socket hardening lives in one place.
///
/// # Errors
/// Socket errors (for example no multicast route); on a host with no multicast the bound socket is
/// still returned by `lan_socket`, so discovery degrades to receive-only rather than failing.
pub fn mdns_socket() -> std::io::Result<tokio::net::UdpSocket> {
    crate::discovery::lan_socket(mdns::MDNS_GROUP_V4, mdns::MDNS_PORT)
}

/// The multicast destination for our announcements and browse queries.
fn mdns_target() -> SocketAddr {
    SocketAddr::from((mdns::MDNS_GROUP_V4, mdns::MDNS_PORT))
}

/// Announces this node on the LAN every `every` while `allowed()` returns true and the kill switch is
/// not engaged. `make_instance` builds a fresh [`ServiceInstance`] each tick (so addresses/port can
/// change). Runs until the task is dropped.
///
/// SECURITY: nothing is sent without consent or under the kill switch (NIST SC-7; SWM-D3, SWM-SR-7).
/// TTL 1 (from `lan_socket`) keeps announcements on the local link.
pub async fn announce_loop(
    sock: Arc<tokio::net::UdpSocket>,
    every: Duration,
    allowed: impl Fn() -> bool,
    make_instance: impl Fn() -> Option<ServiceInstance>,
) {
    let target = mdns_target();
    loop {
        if allowed() && !kill::is_engaged() {
            if let Some(inst) = make_instance() {
                if let Ok(bytes) = announcement_bytes(&inst) {
                    let _ = sock.send_to(&bytes, target).await;
                }
            }
        }
        tokio::time::sleep(every).await;
    }
}

/// Listens for mDNS responses and pins discovered peers into `store` until the socket fails. Receive
/// only - runs without consent, like `discovery::lan_listen`. `on_peer` is called for each peer and
/// its TOFU outcome (so a caller can log a conflict or enqueue a verify-advert step); it must not
/// block.
///
/// SECURITY: public sources and oversized datagrams are dropped; each source is rate-limited with a
/// capped table (CWE-400, CWE-770); a key conflict is surfaced as [`TofuOutcome::Conflict`] and the
/// store is left unchanged (CWE-345).
pub async fn browse_loop(
    sock: Arc<tokio::net::UdpSocket>,
    store: Arc<std::sync::Mutex<TofuStore>>,
    mut on_peer: impl FnMut(&MdnsPeer, &TofuOutcome),
) {
    let mut buf = vec![0u8; MAX_DATAGRAM + 1];
    let mut rates: HashMap<IpAddr, (f64, Instant)> = HashMap::new();
    while let Ok((n, src)) = sock.recv_from(&mut buf).await {
        if kill::is_engaged() {
            continue;
        }
        if crate::addr::is_public_ip(src.ip()) || n > MAX_DATAGRAM {
            continue;
        }
        if rates.len() > MAX_RATE_SOURCES {
            rates.clear();
        }
        let tnow = Instant::now();
        let (tokens, at) = rates.entry(src.ip()).or_insert((INGEST_BURST, tnow));
        *tokens =
            (*tokens + tnow.duration_since(*at).as_secs_f64() * INGEST_RATE).min(INGEST_BURST);
        *at = tnow;
        if *tokens < 1.0 {
            continue;
        }
        *tokens -= 1.0;
        let now = crate::discovery::unix_now();
        // Hold the store lock only for the pin step; `on_peer` runs after we have the outcomes.
        let results = {
            let Ok(mut guard) = store.lock() else {
                // A poisoned lock means another task panicked mid-write; fail closed for this
                // datagram rather than risk acting on half-updated state (CWE-667).
                continue;
            };
            match ingest_datagram(&mut guard, src.ip(), &buf[..n], now) {
                Ok(r) => r,
                Err(_) => continue,
            }
        };
        for (peer, outcome) in &results {
            on_peer(peer, outcome);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(byte: u8) -> [u8; 32] {
        [byte; 32]
    }

    fn instance_for(label: &str, k: &[u8; 32]) -> ServiceInstance {
        our_service_instance(
            label,
            "node-test.local",
            7777,
            vec![IpAddr::from([10, 0, 0, 5])],
            k,
            Some("abcd"),
            DEFAULT_TTL,
        )
    }

    #[test]
    fn announcement_round_trips_to_a_pinnable_peer() {
        // End to end over the wire codec: build -> encode -> parse -> extract -> peer -> pin.
        let k = key(0x11);
        let inst = instance_for("alpha", &k);
        let bytes = announcement_bytes(&inst).expect("encode");

        let mut store = TofuStore::new();
        let results = ingest_datagram(&mut store, IpAddr::from([10, 0, 0, 5]), &bytes, 1_000)
            .expect("ingest");
        assert_eq!(results.len(), 1);
        let (peer, outcome) = &results[0];
        assert_eq!(peer.node_key, k);
        assert_eq!(peer.swarm.as_deref(), Some("abcd"));
        assert_eq!(peer.port, Some(7777));
        assert!(peer.addrs.contains(&IpAddr::from([10, 0, 0, 5])));
        assert_eq!(*outcome, TofuOutcome::Pinned);
        // The key is now pinned under the instance reference.
        assert_eq!(store.pinned(&peer.reference), Some(hex::encode(k).as_str()));
    }

    #[test]
    fn same_key_re_announcement_is_a_match() {
        let k = key(0x22);
        let bytes = announcement_bytes(&instance_for("beta", &k)).expect("encode");
        let mut store = TofuStore::new();
        let src = IpAddr::from([192, 168, 1, 2]);
        let first = ingest_datagram(&mut store, src, &bytes, 10).expect("ingest");
        assert_eq!(first[0].1, TofuOutcome::Pinned);
        let second = ingest_datagram(&mut store, src, &bytes, 20).expect("ingest");
        assert_eq!(second[0].1, TofuOutcome::Match);
    }

    #[test]
    fn changed_key_under_same_name_conflicts_and_does_not_repin() {
        // Pin one key, then the same instance name announces a DIFFERENT key (impersonation).
        let k1 = key(0x33);
        let k2 = key(0x44);
        let mut store = TofuStore::new();
        let src = IpAddr::from([10, 1, 1, 1]);
        let b1 = announcement_bytes(&instance_for("gamma", &k1)).expect("encode");
        let b2 = announcement_bytes(&instance_for("gamma", &k2)).expect("encode");
        ingest_datagram(&mut store, src, &b1, 1).expect("ingest");
        let r = ingest_datagram(&mut store, src, &b2, 2).expect("ingest");
        assert_eq!(r.len(), 1);
        match &r[0].1 {
            TofuOutcome::Conflict { pinned, seen } => {
                assert_eq!(pinned, &hex::encode(k1));
                assert_eq!(seen, &hex::encode(k2));
            }
            other => panic!("expected Conflict, got {other:?}"),
        }
        // Fail-closed: the original pin is intact, the impostor key was not written.
        assert_eq!(
            store.pinned(&r[0].0.reference),
            Some(hex::encode(k1).as_str())
        );
    }

    #[test]
    fn public_source_is_rejected() {
        let mut store = TofuStore::new();
        let bytes = announcement_bytes(&instance_for("delta", &key(1))).expect("encode");
        let err = ingest_datagram(&mut store, IpAddr::from([8, 8, 8, 8]), &bytes, 1).unwrap_err();
        assert_eq!(err, IngestError::PublicSource);
        assert!(store.is_empty());
    }

    #[test]
    fn oversized_datagram_is_rejected() {
        let mut store = TofuStore::new();
        let big = vec![0u8; MAX_DATAGRAM + 1];
        let err = ingest_datagram(&mut store, IpAddr::from([10, 0, 0, 1]), &big, 1).unwrap_err();
        assert_eq!(err, IngestError::TooLarge);
    }

    #[test]
    fn garbage_datagram_is_a_parse_error_not_a_panic() {
        let mut store = TofuStore::new();
        let junk = [0xffu8; 12];
        let err = ingest_datagram(&mut store, IpAddr::from([10, 0, 0, 1]), &junk, 1).unwrap_err();
        assert_eq!(err, IngestError::Parse);
    }

    #[test]
    fn instance_without_node_key_is_dropped() {
        // A DNS-SD instance for our type but with no `nxk` TXT is not a pin candidate.
        let inst = ServiceInstance {
            instance: "nokey".to_string(),
            service_type: mdns::NEXUS_SERVICE_TYPE.to_string(),
            host: "h.local".to_string(),
            port: 1,
            addrs: vec![IpAddr::from([10, 0, 0, 9])],
            txt: vec![("other".to_string(), "x".to_string())],
            ttl: DEFAULT_TTL,
        };
        let bytes = announcement_bytes(&inst).expect("encode");
        let mut store = TofuStore::new();
        let r =
            ingest_datagram(&mut store, IpAddr::from([10, 0, 0, 9]), &bytes, 1).expect("ingest");
        assert!(r.is_empty());
        assert!(store.is_empty());
    }

    #[test]
    fn malformed_node_key_is_rejected() {
        assert!(parse_node_key("nothex").is_none());
        assert!(parse_node_key(&"AB".repeat(32)).is_none()); // uppercase
        assert!(parse_node_key(&"ab".repeat(31)).is_none()); // too short (62 chars)
        assert!(parse_node_key(&"ab".repeat(33)).is_none()); // too long (66 chars)
        assert_eq!(parse_node_key(&"00".repeat(32)), Some([0u8; 32]));
    }

    #[test]
    fn browse_query_encodes_for_the_nexus_type() {
        let bytes = browse_query_bytes().expect("encode");
        let msg = Message::parse(&bytes).expect("parse");
        assert!(!msg.response);
        assert_eq!(msg.questions.len(), 1);
        assert!(msg.questions[0]
            .name
            .to_string()
            .eq_ignore_ascii_case(mdns::NEXUS_SERVICE_TYPE));
    }

    #[test]
    fn two_peers_in_one_message_both_pin() {
        // Merge two announcements into one message (as a combined response might carry).
        let ka = key(0xaa);
        let kb = key(0xbb);
        let mut msg = instance_for("one", &ka).announcement().expect("a");
        let other = instance_for("two", &kb).announcement().expect("b");
        msg.answers.extend(other.answers);
        let bytes = msg.encode().expect("encode");
        let mut store = TofuStore::new();
        let r =
            ingest_datagram(&mut store, IpAddr::from([10, 0, 0, 2]), &bytes, 1).expect("ingest");
        assert_eq!(r.len(), 2);
        assert!(r.iter().all(|(_, o)| *o == TofuOutcome::Pinned));
        assert_eq!(store.len(), 2);
    }
}
