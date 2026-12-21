//! File: crates/nexus-swarm/src/advert.rs
//!
//! Purpose: signed node adverts (tasks `SWM-3` and `SWM-15`). An advert says "node K can be reached at these
//! addresses and offers these capabilities for these model swarms", is valid for at most ten minutes and carries a
//! counter that only goes up. Adverts travel on the LAN, through NEXUS rendezvous servers and between peers
//! (`SWM-7`); none of those carriers is trusted, the signature is.
//!
//! Body schema (canonical JSON inside an [`crate::envelope`] of type `advert`, all keys required, no others):
//! `network` = `nexus-swarm/1`; `node` = signer's key hex; `seq` = counter; `issued`, `expires` = Unix seconds;
//! `addrs` = up to 8 `ip:port` strings; `models` = up to 64 `{ "swarm": <64 hex>, "caps": [names] }`.
//! Optional (NT-10, 2026-12-07): `work` = proof-of-work nonce for the node key ([`crate::work`]); adverts without it
//! carry 0 bits. Older readers refuse adverts that carry `work`, so it is only sent when the user turns it on.
//! Optional (RTM-19, 2026-12-07): `fit` = the node's signed fit facts ([`crate::fit_route`]); same opt-in rule.
//!
//! Security controls:
//! - CWE-347 / CWE-294 (`SWM-SR-5`): signature checked by [`crate::envelope::open`]; the body's `node` must equal the
//!   signer; expired or not-yet-valid adverts refused (60 s clock skew allowed); validity at most 600 s; an
//!   [`AdvertBook`] refuses a counter that is not higher than the last one seen from that key (replay).
//! - `SWM-D1` / `SWM-D2`: `network` must be exactly `nexus-swarm/1`, so adverts of other networks (P2P-AI) are refused.
//! - CWE-20 / CWE-400: exact key sets, closed capability names ([`crate::capability`]), count caps; the book has a
//!   hard entry cap and prunes expired entries.
//! - Addresses are carried as data only; whether one may be dialled (public, swarm port) is decided at dial time
//!   (`SWM-SR-8`, CWE-918).
//! - Building an advert filters capabilities through the local switches, so a node never advertises what it would
//!   refuse (`SWM-15`).
//!
//! Dependencies: serde_json, hex.

use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;

use serde_json::{json, Value};

use crate::capability::{Capability, CapabilitySwitches};
use crate::envelope::{self, EnvelopeError, MessageType};
use crate::identity::NodeIdentity;

/// The network name every NEXUS swarm advert carries.
pub const NETWORK: &str = "nexus-swarm/1";
/// Longest advert validity, seconds.
pub const MAX_VALIDITY_SECS: u64 = 600;
/// Clock skew tolerated on `issued`, seconds.
pub const MAX_SKEW_SECS: u64 = 60;
/// Most addresses per advert.
pub const MAX_ADDRS: usize = 8;
/// Most models per advert.
pub const MAX_MODELS: usize = 64;
/// Most capabilities per model.
pub const MAX_CAPS: usize = 16;

/// One model swarm a node takes part in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModelEntry {
    /// The swarm id (`SWM-D4`, computed in `SWM-4`).
    pub swarm: [u8; 32],
    pub caps: Vec<Capability>,
}

/// A verified advert.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Advert {
    pub node: [u8; 32],
    pub seq: u64,
    pub issued: u64,
    pub expires: u64,
    pub addrs: Vec<SocketAddr>,
    pub models: Vec<ModelEntry>,
    /// Proof-of-work bits of the node key's stamp (0 without one, NT-10).
    pub work_bits: u32,
    /// Fit facts (bandwidth, RAM, measured decode per swarm), when the node sent them (RTM-19).
    pub fit: Option<crate::fit_route::FitSummary>,
}

/// Why an advert was refused (fixed codes, CWE-209).
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum AdvertError {
    #[error("{0}")]
    Envelope(#[from] EnvelopeError),
    #[error("advert-bad-shape")]
    BadShape,
    #[error("advert-wrong-network")]
    WrongNetwork,
    #[error("advert-node-mismatch")]
    NodeMismatch,
    #[error("advert-bad-time")]
    BadTime,
    #[error("advert-expired")]
    Expired,
    #[error("advert-too-many")]
    TooMany,
    #[error("advert-bad-capability")]
    BadCapability,
    #[error("advert-replayed")]
    Replayed,
    #[error("advert-book-full")]
    BookFull,
    #[error("advert-not-enough-work")]
    NotEnoughWork,
}

/// Build and sign an advert.
///
/// # Parameters
/// - `models`: the swarms this node is in, with the capabilities it could offer; each list is filtered through
///   `switches`, and models left with no capability are dropped.
///
/// # Errors
/// [`AdvertError::TooMany`] above the count caps, [`AdvertError::BadTime`] for a validity of 0 or above
/// [`MAX_VALIDITY_SECS`].
pub fn build(
    id: &NodeIdentity,
    seq: u64,
    now: u64,
    validity_secs: u64,
    addrs: &[SocketAddr],
    models: &[ModelEntry],
    switches: &CapabilitySwitches,
) -> Result<Vec<u8>, AdvertError> {
    build_with_work(id, seq, now, validity_secs, addrs, models, switches, None)
}

/// [`build`] with an optional proof-of-work nonce for the node key (NT-10; mint it with [`crate::work::mint`]).
#[allow(clippy::too_many_arguments)]
pub fn build_with_work(
    id: &NodeIdentity,
    seq: u64,
    now: u64,
    validity_secs: u64,
    addrs: &[SocketAddr],
    models: &[ModelEntry],
    switches: &CapabilitySwitches,
    work: Option<u64>,
) -> Result<Vec<u8>, AdvertError> {
    build_full(
        id,
        seq,
        now,
        validity_secs,
        addrs,
        models,
        switches,
        work,
        None,
    )
}

/// [`build_with_work`] with optional fit facts (RTM-19). Rows of `fit` must name swarms that stay in the advert
/// after the capability filter.
///
/// # Errors
/// As [`build`], plus [`AdvertError::BadShape`] / [`AdvertError::TooMany`] for fit facts readers would refuse.
#[allow(clippy::too_many_arguments)]
pub fn build_full(
    id: &NodeIdentity,
    seq: u64,
    now: u64,
    validity_secs: u64,
    addrs: &[SocketAddr],
    models: &[ModelEntry],
    switches: &CapabilitySwitches,
    work: Option<u64>,
    fit: Option<&crate::fit_route::FitSummary>,
) -> Result<Vec<u8>, AdvertError> {
    if validity_secs == 0 || validity_secs > MAX_VALIDITY_SECS {
        return Err(AdvertError::BadTime);
    }
    if addrs.len() > MAX_ADDRS || models.len() > MAX_MODELS {
        return Err(AdvertError::TooMany);
    }
    let mut ms = Vec::new();
    let mut listed = Vec::new();
    for m in models {
        // SECURITY: advertise only what the switches would allow (SWM-15).
        let caps: Vec<String> = m
            .caps
            .iter()
            .filter(|c| switches.advertisable(c))
            .map(|c| c.name())
            .collect();
        if caps.len() > MAX_CAPS {
            return Err(AdvertError::TooMany);
        }
        if !caps.is_empty() {
            listed.push(m.swarm);
            ms.push(json!({"swarm": hex::encode(m.swarm), "caps": caps}));
        }
    }
    let mut body = json!({
        "network": NETWORK,
        "node": id.node_id(),
        "seq": seq,
        "issued": now,
        "expires": now + validity_secs,
        "addrs": addrs.iter().map(|a| a.to_string()).collect::<Vec<_>>(),
        "models": ms,
    });
    if let Some(n) = work {
        body["work"] = json!(n);
    }
    if let Some(f) = fit {
        // SECURITY: never send fit facts that readers would refuse (CWE-20).
        f.check(&listed)?;
        body["fit"] = f.to_json();
    }
    Ok(envelope::seal(id, MessageType::Advert, &body)?)
}

/// Decode 64 lowercase hex characters.
fn hex32(s: &str) -> Option<[u8; 32]> {
    if s.len() != 64
        || !s
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return None;
    }
    hex::decode(s).ok()?.try_into().ok()
}

/// Check that `v` is an object with exactly `keys`.
fn exact_keys<'a>(
    v: &'a Value,
    keys: &[&str],
) -> Result<&'a serde_json::Map<String, Value>, AdvertError> {
    let m = v.as_object().ok_or(AdvertError::BadShape)?;
    if m.len() != keys.len() || !keys.iter().all(|k| m.contains_key(*k)) {
        return Err(AdvertError::BadShape);
    }
    Ok(m)
}

/// Verify an advert's envelope and body at time `now` (Unix seconds). Replay is checked by [`AdvertBook`].
pub fn verify(wire: &[u8], now: u64) -> Result<Advert, AdvertError> {
    let opened = envelope::open(wire, MessageType::Advert)?;
    // `work` (NT-10) and `fit` (RTM-19) are the optional keys; every other key is required and nothing else is
    // allowed.
    let has_work = opened.body.get("work").is_some();
    let has_fit = opened.body.get("fit").is_some();
    let mut keys = vec![
        "network", "node", "seq", "issued", "expires", "addrs", "models",
    ];
    if has_work {
        keys.push("work");
    }
    if has_fit {
        keys.push("fit");
    }
    let m = exact_keys(&opened.body, &keys)?;
    let work_bits = if has_work {
        // SECURITY: one hash per advert, bound to the signer's key (CWE-345).
        crate::work::stamp_bits(
            &opened.node,
            m["work"].as_u64().ok_or(AdvertError::BadShape)?,
        )
    } else {
        0
    };
    if m["network"].as_str() != Some(NETWORK) {
        return Err(AdvertError::WrongNetwork);
    }
    if m["node"].as_str().and_then(hex32) != Some(opened.node) {
        return Err(AdvertError::NodeMismatch);
    }
    let seq = m["seq"].as_u64().ok_or(AdvertError::BadShape)?;
    let issued = m["issued"].as_u64().ok_or(AdvertError::BadShape)?;
    let expires = m["expires"].as_u64().ok_or(AdvertError::BadShape)?;
    if expires <= issued
        || expires - issued > MAX_VALIDITY_SECS
        || issued > now.saturating_add(MAX_SKEW_SECS)
    {
        return Err(AdvertError::BadTime);
    }
    if now > expires {
        return Err(AdvertError::Expired);
    }
    let addrs_v = m["addrs"].as_array().ok_or(AdvertError::BadShape)?;
    if addrs_v.len() > MAX_ADDRS {
        return Err(AdvertError::TooMany);
    }
    let mut addrs = Vec::new();
    for a in addrs_v {
        addrs.push(
            a.as_str()
                .and_then(|s| s.parse().ok())
                .ok_or(AdvertError::BadShape)?,
        );
    }
    let models_v = m["models"].as_array().ok_or(AdvertError::BadShape)?;
    if models_v.len() > MAX_MODELS {
        return Err(AdvertError::TooMany);
    }
    let mut models = Vec::new();
    let mut seen_swarms = HashSet::new();
    for mv in models_v {
        let mm = exact_keys(mv, &["swarm", "caps"])?;
        let swarm = mm["swarm"]
            .as_str()
            .and_then(hex32)
            .ok_or(AdvertError::BadShape)?;
        if !seen_swarms.insert(swarm) {
            return Err(AdvertError::BadShape);
        }
        let caps_v = mm["caps"].as_array().ok_or(AdvertError::BadShape)?;
        if caps_v.is_empty() || caps_v.len() > MAX_CAPS {
            return Err(AdvertError::TooMany);
        }
        let mut caps = Vec::new();
        for c in caps_v {
            let cap = c
                .as_str()
                .and_then(Capability::parse)
                .ok_or(AdvertError::BadCapability)?;
            if caps.contains(&cap) {
                return Err(AdvertError::BadCapability);
            }
            caps.push(cap);
        }
        models.push(ModelEntry { swarm, caps });
    }
    let fit = if has_fit {
        let listed: Vec<[u8; 32]> = models.iter().map(|m| m.swarm).collect();
        Some(crate::fit_route::parse(&m["fit"], &listed)?)
    } else {
        None
    };
    Ok(Advert {
        node: opened.node,
        seq,
        issued,
        expires,
        addrs,
        models,
        work_bits,
        fit,
    })
}

/// The adverts a node currently knows, one per peer key, with replay protection.
#[derive(Debug)]
pub struct AdvertBook {
    entries: HashMap<[u8; 32], Advert>,
    max_entries: usize,
}

impl AdvertBook {
    /// A book holding at most `max_entries` peers (CWE-400).
    pub fn new(max_entries: usize) -> Self {
        Self {
            entries: HashMap::new(),
            max_entries,
        }
    }

    /// Verify `wire` and store it if it is newer than what is known for that key.
    ///
    /// # Security
    /// A counter not higher than the stored one is a replay and is refused (CWE-294). Note the book only remembers
    /// counters of unexpired adverts; a replay after expiry fails the time check instead.
    pub fn accept(&mut self, wire: &[u8], now: u64) -> Result<&Advert, AdvertError> {
        let ad = verify(wire, now)?;
        if let Some(old) = self.entries.get(&ad.node) {
            if ad.seq <= old.seq {
                return Err(AdvertError::Replayed);
            }
        } else if self.entries.len() >= self.max_entries {
            self.prune(now);
            if self.entries.len() >= self.max_entries {
                return Err(AdvertError::BookFull);
            }
        }
        let node = ad.node;
        self.entries.insert(node, ad);
        Ok(&self.entries[&node])
    }

    /// Drop expired adverts.
    pub fn prune(&mut self, now: u64) {
        self.entries.retain(|_, a| a.expires >= now);
    }

    /// Unexpired adverts that offer `cap` for `swarm`.
    pub fn offering(&self, swarm: &[u8; 32], cap: &Capability, now: u64) -> Vec<&Advert> {
        self.entries
            .values()
            .filter(|a| a.expires >= now)
            .filter(|a| {
                a.models
                    .iter()
                    .any(|m| &m.swarm == swarm && m.caps.contains(cap))
            })
            .collect()
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::capability::{Modality, PeerScope};

    fn switches_all_on() -> CapabilitySwitches {
        CapabilitySwitches {
            enabled: true,
            seed: true,
            share_nxn: true,
            share_diag: true,
            share_sites: true,
            share_skills: true,
            share_lessons: true,
            share_community: true,
            share_nxu: true,
            inference: Some(PeerScope::All),
            training: Some(PeerScope::Trusted),
            ogec_gate_ready: true,
        }
    }

    fn models() -> Vec<ModelEntry> {
        vec![ModelEntry {
            swarm: [7u8; 32],
            caps: vec![
                Capability::ShareSlices,
                Capability::RunCubeStage,
                Capability::RunOgec(Modality::Image),
                Capability::TrainLoraSlice,
            ],
        }]
    }

    #[test]
    fn build_verify_and_filter_by_switches() {
        let id = NodeIdentity::ephemeral().unwrap();
        let addrs: Vec<SocketAddr> = vec!["203.0.113.4:4433".parse().unwrap()];
        let wire = build(&id, 1, 1_000, 300, &addrs, &models(), &switches_all_on()).unwrap();
        let ad = verify(&wire, 1_100).unwrap();
        assert_eq!(ad.node, id.public_key());
        assert_eq!(ad.addrs, addrs);
        assert_eq!(ad.models[0].caps.len(), 4);
        // Only seeding switched on: only share.slices is advertised.
        let only_seed = CapabilitySwitches {
            enabled: true,
            seed: true,
            ..Default::default()
        };
        let wire = build(&id, 2, 1_000, 300, &addrs, &models(), &only_seed).unwrap();
        assert_eq!(
            verify(&wire, 1_000).unwrap().models[0].caps,
            vec![Capability::ShareSlices]
        );
        // Swarm off: the model is dropped entirely.
        let wire = build(
            &id,
            3,
            1_000,
            300,
            &addrs,
            &models(),
            &CapabilitySwitches::default(),
        )
        .unwrap();
        assert!(verify(&wire, 1_000).unwrap().models.is_empty());
    }

    #[test]
    fn work_stamp_is_optional_counted_and_signed() {
        let id = NodeIdentity::ephemeral().unwrap();
        let sw = switches_all_on();
        // No stamp: the old 7-key body, 0 bits.
        let plain = build(&id, 1, 1_000, 300, &[], &models(), &sw).unwrap();
        assert_eq!(verify(&plain, 1_000).unwrap().work_bits, 0);
        // With a stamp: counted for this key.
        let n = crate::work::mint(&id.public_key(), 10, crate::work::default_tries(10)).unwrap();
        let wire = build_with_work(&id, 2, 1_000, 300, &[], &models(), &sw, Some(n)).unwrap();
        assert!(verify(&wire, 1_000).unwrap().work_bits >= 10);
        // SECURITY: the stamp is inside the signed body; editing it breaks the signature (CWE-347).
        let text = String::from_utf8_lossy(&wire).to_string();
        let edited = text.replace(&format!("\"work\":{n}"), &format!("\"work\":{}", n + 1));
        if edited != text {
            assert!(verify(edited.as_bytes(), 1_000).is_err());
        }
    }

    #[test]
    fn time_rules() {
        let id = NodeIdentity::ephemeral().unwrap();
        let sw = switches_all_on();
        assert_eq!(
            build(&id, 1, 1_000, 601, &[], &[], &sw).unwrap_err(),
            AdvertError::BadTime
        );
        let wire = build(&id, 1, 1_000, 300, &[], &[], &sw).unwrap();
        assert_eq!(verify(&wire, 1_301).unwrap_err(), AdvertError::Expired);
        assert_eq!(verify(&wire, 900).unwrap_err(), AdvertError::BadTime); // issued 100 s in the future
        assert!(verify(&wire, 950).is_ok()); // within 60 s skew
    }

    #[test]
    fn foreign_network_and_mismatched_node_are_refused() {
        let id = NodeIdentity::ephemeral().unwrap();
        let other = NodeIdentity::ephemeral().unwrap();
        let mk = |network: &str, node: String| {
            let body = json!({"network": network, "node": node, "seq": 1, "issued": 1000, "expires": 1100,
                              "addrs": [], "models": []});
            envelope::seal(&id, MessageType::Advert, &body).unwrap()
        };
        assert_eq!(
            verify(&mk("p2p-ai/1", id.node_id()), 1000).unwrap_err(),
            AdvertError::WrongNetwork
        );
        assert_eq!(
            verify(&mk(NETWORK, other.node_id()), 1000).unwrap_err(),
            AdvertError::NodeMismatch
        );
        let body = json!({"network": NETWORK, "node": id.node_id(), "seq": 1, "issued": 1000, "expires": 1100,
                          "addrs": [], "models": [{"swarm": "aa".repeat(32), "caps": ["root.shell"]}]});
        let wire = envelope::seal(&id, MessageType::Advert, &body).unwrap();
        assert_eq!(verify(&wire, 1000).unwrap_err(), AdvertError::BadCapability);
        let body = json!({"network": NETWORK, "node": id.node_id(), "seq": 1, "issued": 1000, "expires": 1100,
                          "addrs": [], "models": [], "note": "hi"});
        let wire = envelope::seal(&id, MessageType::Advert, &body).unwrap();
        assert_eq!(verify(&wire, 1000).unwrap_err(), AdvertError::BadShape);
    }

    #[test]
    fn book_refuses_replays_and_caps_size() {
        let a = NodeIdentity::ephemeral().unwrap();
        let b = NodeIdentity::ephemeral().unwrap();
        let sw = switches_all_on();
        let mut book = AdvertBook::new(1);
        let a1 = build(&a, 5, 1_000, 300, &[], &models(), &sw).unwrap();
        assert!(book.accept(&a1, 1_000).is_ok());
        assert_eq!(book.accept(&a1, 1_001).unwrap_err(), AdvertError::Replayed);
        let a0 = build(&a, 4, 1_000, 300, &[], &models(), &sw).unwrap();
        assert_eq!(book.accept(&a0, 1_001).unwrap_err(), AdvertError::Replayed);
        let a2 = build(&a, 6, 1_000, 300, &[], &models(), &sw).unwrap();
        assert!(book.accept(&a2, 1_001).is_ok());
        let b1 = build(&b, 1, 1_000, 300, &[], &models(), &sw).unwrap();
        assert_eq!(book.accept(&b1, 1_001).unwrap_err(), AdvertError::BookFull);
        // After a's advert expires, b fits.
        let b2 = build(&b, 2, 1_400, 300, &[], &models(), &sw).unwrap();
        assert!(book.accept(&b2, 1_400).is_ok());
        assert_eq!(
            book.offering(&[7u8; 32], &Capability::RunCubeStage, 1_400)
                .len(),
            1
        );
        assert!(book
            .offering(&[7u8; 32], &Capability::ShareNxn, 1_400)
            .is_empty());
    }
}
