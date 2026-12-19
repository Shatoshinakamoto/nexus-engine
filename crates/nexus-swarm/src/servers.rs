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
//! Signed lists (`SWM-2`): NEXUS publishes its servers as a [`MessageType::ServerList`] envelope signed with a
//! list key. [`sign_list`] builds one (the `nexus-stuns list sign` command); [`verify_list`] accepts one only from a
//! key the caller pins, within its validity window, with every entry well formed.
//!
//! Security controls: entries are DNS names resolved at query time through [`crate::client::resolve_server`],
//! which refuses non-public answers (CWE-918); the user can replace the list in settings (`SWM-5`); signed lists use
//! the domain-separated envelope (CWE-347), a pinned signer (CWE-295), a bounded validity window and an increasing
//! sequence number the caller compares (CWE-294), and the same entry checks as settings (CWE-20).

use serde_json::{json, Value};

use crate::envelope::{self, MessageType};
use crate::identity::NodeIdentity;

/// Longest validity a signed list may claim (90 days).
pub const MAX_LIST_VALIDITY_SECS: u64 = 90 * 24 * 3600;
/// Most entries in each list.
pub const MAX_LIST_ENTRIES: usize = 16;

/// A verified server list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerList {
    /// The signer's key (one of the pinned keys).
    pub signer: [u8; 32],
    /// Increasing number; keep the highest seen and refuse lower ones.
    pub seq: u64,
    pub issued: u64,
    pub expires: u64,
    /// `host:port` entries.
    pub stun: Vec<String>,
    /// `<node id>@host:port` entries.
    pub rendezvous: Vec<String>,
}

/// Why a signed list was refused (fixed codes, CWE-209).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ListError {
    #[error("list-envelope: {0}")]
    Envelope(#[from] envelope::EnvelopeError),
    #[error("list-untrusted-signer")]
    UntrustedSigner,
    #[error("list-bad-body")]
    BadBody,
    #[error("list-bad-entry")]
    BadEntry,
    #[error("list-expired-or-not-yet-valid")]
    Window,
}

fn valid_entries(stun: &[String], rendezvous: &[String]) -> bool {
    stun.len() <= MAX_LIST_ENTRIES
        && rendezvous.len() <= MAX_LIST_ENTRIES
        && stun.iter().all(|s| crate::settings::valid_host_port(s))
        && rendezvous
            .iter()
            .all(|r| crate::settings::parse_rendezvous(r).is_some())
}

/// Sign a server list with `key` (the NEXUS list key, kept offline).
///
/// # Errors
/// [`ListError::BadEntry`] for malformed or too many entries, [`ListError::Window`] for a validity window that is
/// empty or longer than [`MAX_LIST_VALIDITY_SECS`].
pub fn sign_list(
    key: &NodeIdentity,
    seq: u64,
    issued: u64,
    expires: u64,
    stun: &[String],
    rendezvous: &[String],
) -> Result<Vec<u8>, ListError> {
    if !valid_entries(stun, rendezvous) {
        return Err(ListError::BadEntry);
    }
    if expires <= issued || expires - issued > MAX_LIST_VALIDITY_SECS {
        return Err(ListError::Window);
    }
    let body = json!({"seq": seq, "issued": issued, "expires": expires, "stun": stun, "rendezvous": rendezvous});
    Ok(envelope::seal(key, MessageType::ServerList, &body)?)
}

/// Verify a signed server list.
///
/// # Parameters
/// - `pinned`: list keys the caller trusts (from its own configuration, never from the network).
/// - `now`: Unix seconds.
///
/// # Errors
/// [`ListError`] for a bad envelope or signature, an unpinned signer, an unknown or missing body key, a bad entry, or
/// a time outside the validity window (60 s skew allowed).
///
/// # Security
/// Signature, signer pin, exact body keys, bounded window and entry checks, in that order (CWE-347, CWE-295, CWE-20).
pub fn verify_list(wire: &[u8], pinned: &[[u8; 32]], now: u64) -> Result<ServerList, ListError> {
    let o = envelope::open(wire, MessageType::ServerList)?;
    if !pinned.contains(&o.node) {
        return Err(ListError::UntrustedSigner);
    }
    let m = o.body.as_object().ok_or(ListError::BadBody)?;
    let mut keys: Vec<&str> = m.keys().map(|k| k.as_str()).collect();
    keys.sort_unstable();
    if keys != ["expires", "issued", "rendezvous", "seq", "stun"] {
        return Err(ListError::BadBody);
    }
    let num = |k: &str| m[k].as_u64().ok_or(ListError::BadBody);
    let strings = |k: &str| -> Result<Vec<String>, ListError> {
        m[k].as_array()
            .ok_or(ListError::BadBody)?
            .iter()
            .map(|v| v.as_str().map(str::to_string).ok_or(ListError::BadBody))
            .collect()
    };
    let (seq, issued, expires) = (num("seq")?, num("issued")?, num("expires")?);
    let (stun, rendezvous) = (strings("stun")?, strings("rendezvous")?);
    if !valid_entries(&stun, &rendezvous) {
        return Err(ListError::BadEntry);
    }
    if expires <= issued
        || expires - issued > MAX_LIST_VALIDITY_SECS
        || now + 60 < issued
        || now >= expires
    {
        return Err(ListError::Window);
    }
    Ok(ServerList {
        signer: o.node,
        seq,
        issued,
        expires,
        stun,
        rendezvous,
    })
}

/// The list as JSON, for printing.
pub fn list_json(l: &ServerList) -> Value {
    json!({"signer": hex::encode(l.signer), "seq": l.seq, "issued": l.issued, "expires": l.expires, "stun": l.stun, "rendezvous": l.rendezvous})
}

/// Default STUN servers as `host:port`, in the order they are tried.
pub const DEFAULT_STUN_SERVERS: &[&str] = &[
    // Cloudflare's public STUN service (anycast, UDP 3478).
    "stun.cloudflare.com:3478",
    // Google's public STUN service; a second operator on different addresses, needed to classify the NAT mapping.
    "stun.l.google.com:19302",
    // A second Google host, used when one of the first two is unreachable.
    "stun1.l.google.com:19302",
];

#[cfg(test)]
mod tests {
    use super::*;

    fn entries() -> (Vec<String>, Vec<String>) {
        (
            vec!["stun.example.org:3478".into()],
            vec![format!("{}@rv.example.org:3479", "ab".repeat(32))],
        )
    }

    #[test]
    fn signed_lists_verify_only_from_pinned_keys_in_their_window() {
        let k = NodeIdentity::ephemeral().unwrap();
        let other = NodeIdentity::ephemeral().unwrap();
        let (s, r) = entries();
        let w = sign_list(&k, 3, 1000, 2000, &s, &r).unwrap();
        let l = verify_list(&w, &[k.public_key()], 1500).unwrap();
        assert_eq!(
            (l.seq, l.stun.clone(), l.rendezvous.clone()),
            (3, s.clone(), r.clone())
        );
        assert_eq!(
            verify_list(&w, &[other.public_key()], 1500).unwrap_err(),
            ListError::UntrustedSigner
        );
        assert_eq!(
            verify_list(&w, &[k.public_key()], 2000).unwrap_err(),
            ListError::Window
        );
        assert_eq!(
            verify_list(&w, &[k.public_key()], 900).unwrap_err(),
            ListError::Window
        );
        // Tampering breaks the signature.
        let t = String::from_utf8(w.clone())
            .unwrap()
            .replace("stun.example.org", "evil.example.org");
        assert!(matches!(
            verify_list(t.as_bytes(), &[k.public_key()], 1500),
            Err(ListError::Envelope(_))
        ));
        // An advert envelope is not a list.
        assert!(matches!(
            verify_list(
                &crate::envelope::seal(&k, MessageType::Advert, &json!({})).unwrap(),
                &[k.public_key()],
                1500
            ),
            Err(ListError::Envelope(_))
        ));
    }

    #[test]
    fn bad_lists_are_not_signed_or_accepted() {
        let k = NodeIdentity::ephemeral().unwrap();
        let (s, r) = entries();
        assert_eq!(
            sign_list(&k, 1, 10, 10, &s, &r).unwrap_err(),
            ListError::Window
        );
        assert_eq!(
            sign_list(&k, 1, 0, MAX_LIST_VALIDITY_SECS + 1, &s, &r).unwrap_err(),
            ListError::Window
        );
        assert_eq!(
            sign_list(&k, 1, 0, 10, &["no-port".into()], &r).unwrap_err(),
            ListError::BadEntry
        );
        assert_eq!(
            sign_list(&k, 1, 0, 10, &s, &["rv.example.org:1".into()]).unwrap_err(),
            ListError::BadEntry
        );
        // A correctly signed body with an extra key is refused.
        let body =
            json!({"seq": 1, "issued": 0, "expires": 10, "stun": s, "rendezvous": r, "extra": 1});
        let w = crate::envelope::seal(&k, MessageType::ServerList, &body).unwrap();
        assert_eq!(
            verify_list(&w, &[k.public_key()], 5).unwrap_err(),
            ListError::BadBody
        );
    }
}
