// crates/nexus-swarm/src/tofu.rs
//
// Security references: CWE-295, CWE-322, CWE-345, CWE-400; NIST SP 800-53 IA-3 and SC-23 (details below).
//
// Status: library with tests. Only `crate::mdns_discovery` uses it, which no NEXUS program calls yet, so the running
// swarm keeps no pins.
//
// Purpose: a trust-on-first-use (TOFU) pin store for LAN peers, in the SSH `known_hosts` style. This
// is the store for the engine audit's item #8 "LAN-TLS-Ed25519-TOFU (P02)". When a node that uses it first
// meets a peer on the local network - discovered by mDNS/DNS-SD (`mdns.rs`) or by the proprietary
// NXSWLAN1 multicast (`discovery.rs`) - it pins that peer's raw Ed25519 public key against the
// stable network identity the peer presented (its mDNS instance name, its LAN address, or an
// operator alias). On every later contact under the SAME identity the presented key must match the
// pinned one; a different key is a CONFLICT and is refused, fail-closed - that is the signal of a
// LAN man-in-the-middle or an impersonator reusing a name/address.
//
// Where it fits: a pure, fully-testable store over a JSON file; it never opens a socket. The swarm's
// QUIC sessions already pin raw public keys at the TLS layer (SWM-6), but that binds a connection to
// whatever key is presented; TOFU adds persistent memory across sessions so a peer that changes its
// key under the same LAN identity is noticed. The node id itself is `hex(public_key)` (see
// `identity.rs`), so TOFU is only meaningful keyed on a NON-key identifier (name/address), which is
// exactly what this stores.
//
// Inputs / outputs / trust boundaries:
//   * Inputs: a peer reference (an identity string the caller chose) and a 32-byte Ed25519 key, both
//     derived from UNTRUSTED network data; and a JSON store file the local operator owns.
//   * Output: a TOFU outcome (new pin / match / conflict) and a persisted store.
//
// Security controls (references):
//   * CWE-295 / CWE-322 (improper certificate/key validation, key exchange without authentication):
//     TOFU gives continuity of identity where no PKI exists - a changed key under a known identity
//     is refused rather than silently accepted.
//   * CWE-345 (data authenticity): a pin is authority only for "same key as last time"; initial
//     trust is still the signed advert verified elsewhere. TOFU narrows, never widens, trust.
//   * CWE-59 / CWE-400 / CWE-276 (symlink-refused, size-capped reads; owner-only atomic writes) for
//     the store file, matching `identity.rs` / the rest of the crate.
//   * CWE-20 (input validation): peer refs are length- and charset-bounded; the store is capped.
//   * No `unsafe`; no network, clock or RNG inside (time is caller-supplied for determinism).
//
// Dependencies: serde / serde_json (already crate deps), hex (already a dep), std.

use std::collections::BTreeMap;
use std::fs;
use std::io::Read;
use std::path::Path;

use serde::{Deserialize, Serialize};

/// Largest peer reference accepted (an mDNS instance name, address or alias). Bounds the key space.
pub const MAX_PEER_REF: usize = 256;
/// Largest number of pinned peers one store holds. SECURITY: bounds memory/file growth (CWE-400).
pub const MAX_PINS: usize = 65_536;
/// Largest store file read, in bytes. SECURITY: a hostile/corrupt file cannot exhaust memory.
pub const MAX_STORE_BYTES: u64 = 8 * 1024 * 1024;
/// The store file schema tag, so a future format change is detected not misread.
pub const STORE_SCHEMA: &str = "nexus-swarm-tofu/1";

/// Errors from the TOFU store. Generic messages; no key material or absolute paths echoed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TofuError {
    /// A peer reference was empty, too long, or held control bytes.
    BadRef,
    /// The store held more than [`MAX_PINS`] entries, or adding one would.
    Full,
    /// The file could not be read, was a symlink, was not a regular file, or exceeded the cap.
    Io,
    /// The file did not parse, had the wrong schema, or held a malformed pin.
    Malformed,
}

/// The outcome of observing a peer's key under a reference.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TofuOutcome {
    /// No pin existed for this reference; the key is now pinned (first use).
    Pinned,
    /// A pin existed and the presented key matches it.
    Match,
    /// A pin existed and the presented key DIFFERS - refused, fail-closed. Carries both keys (hex)
    /// so the caller can log/alert; the store is left UNCHANGED.
    Conflict { pinned: String, seen: String },
}

/// One pinned peer record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Pin {
    /// Lowercase hex of the 32-byte Ed25519 public key first seen under this reference.
    pub key: String,
    /// Optional 16-hex ML-DSA-65 key id pinned alongside the classical key (`NTI-106` part 2).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pq_key_id: Option<String>,
    /// Caller-supplied unix time (seconds) when first pinned.
    pub first_seen: u64,
    /// Caller-supplied unix time (seconds) of the most recent matching observation.
    pub last_seen: u64,
}

/// The on-disk shape of the store.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct StoreFile {
    schema: String,
    pins: BTreeMap<String, Pin>,
}

/// A trust-on-first-use pin store mapping a peer reference to its pinned Ed25519 key.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TofuStore {
    pins: BTreeMap<String, Pin>,
}

/// Validates a peer reference: non-empty, within [`MAX_PEER_REF`], printable (no control/NUL).
///
/// SECURITY: refuses control bytes so a reference cannot inject a newline into a log or a field
/// separator into a serialized form (CWE-20, CWE-117).
fn check_ref(peer_ref: &str) -> Result<(), TofuError> {
    if peer_ref.is_empty() || peer_ref.len() > MAX_PEER_REF {
        return Err(TofuError::BadRef);
    }
    if peer_ref.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err(TofuError::BadRef);
    }
    Ok(())
}

/// Validates an optional 16-hex ML-DSA-65 key id.
fn valid_pq_key_id(id: &str) -> bool {
    id.len() == 16
        && id
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

impl TofuStore {
    /// An empty store.
    pub fn new() -> Self {
        TofuStore::default()
    }

    /// Number of pinned peers.
    pub fn len(&self) -> usize {
        self.pins.len()
    }

    /// Whether the store is empty.
    pub fn is_empty(&self) -> bool {
        self.pins.is_empty()
    }

    /// The pinned key (hex) for a reference, if any.
    pub fn pinned(&self, peer_ref: &str) -> Option<&str> {
        self.pins.get(peer_ref).map(|p| p.key.as_str())
    }

    /// Observes `key` presented under `peer_ref` at `now` (unix seconds). Pins it on first use,
    /// confirms a match (updating `last_seen`), or returns a [`TofuOutcome::Conflict`] WITHOUT
    /// changing the store when a different key is presented under a known reference.
    ///
    /// SECURITY: fail-closed - a key change is never silently accepted; replacing a pin is a
    /// separate, explicit operator action ([`TofuStore::repin`]). Comparison is on the exact 32-byte
    /// key (CWE-295).
    pub fn observe(
        &mut self,
        peer_ref: &str,
        key: &[u8; 32],
        now: u64,
    ) -> Result<TofuOutcome, TofuError> {
        self.observe_pq(peer_ref, key, None, now)
    }

    /// Observes `key` and an optional ML-DSA-65 key id (`NTI-106` part 2). Once a `pq_key_id` is
    /// pinned for `peer_ref`, presenting a different key id or omitting it (downgrade) returns
    /// [`TofuOutcome::Conflict`] without altering the store. Upgrading a classical-only pin to a
    /// pinned `pq_key_id` is monotonic and allowed when the Ed25519 key matches.
    pub fn observe_pq(
        &mut self,
        peer_ref: &str,
        key: &[u8; 32],
        pq_key_id: Option<&str>,
        now: u64,
    ) -> Result<TofuOutcome, TofuError> {
        check_ref(peer_ref)?;
        if let Some(id) = pq_key_id {
            if !valid_pq_key_id(id) {
                return Err(TofuError::Malformed);
            }
        }
        let key_hex = hex::encode(key);
        match self.pins.get_mut(peer_ref) {
            Some(pin) if pin.key == key_hex => {
                match (pin.pq_key_id.as_deref(), pq_key_id) {
                    (Some(pinned_pq), Some(seen_pq)) if pinned_pq != seen_pq => {
                        return Ok(TofuOutcome::Conflict {
                            pinned: format!("{}:{pinned_pq}", pin.key),
                            seen: format!("{key_hex}:{seen_pq}"),
                        });
                    }
                    (Some(pinned_pq), None) => {
                        return Ok(TofuOutcome::Conflict {
                            pinned: format!("{}:{pinned_pq}", pin.key),
                            seen: format!("{key_hex}:none"),
                        });
                    }
                    (None, Some(seen_pq)) => {
                        pin.pq_key_id = Some(seen_pq.to_string());
                    }
                    _ => {}
                }
                // Same key: refresh last_seen, never move first_seen backwards/forwards unsafely.
                if now > pin.last_seen {
                    pin.last_seen = now;
                }
                Ok(TofuOutcome::Match)
            }
            Some(pin) => Ok(TofuOutcome::Conflict {
                pinned: pin.key.clone(),
                seen: key_hex,
            }),
            None => {
                if self.pins.len() >= MAX_PINS {
                    return Err(TofuError::Full);
                }
                self.pins.insert(
                    peer_ref.to_string(),
                    Pin {
                        key: key_hex,
                        pq_key_id: pq_key_id.map(str::to_string),
                        first_seen: now,
                        last_seen: now,
                    },
                );
                Ok(TofuOutcome::Pinned)
            }
        }
    }

    /// Explicitly replaces (or creates) the pin for `peer_ref` with `key`. This is the ONLY way a
    /// pinned key changes; it exists for a deliberate operator decision (a peer legitimately rotated
    /// its key), never as an automatic response to a conflict.
    ///
    /// SECURITY: isolating key replacement behind an explicit call keeps `observe` fail-closed; an
    /// attacker's key cannot overwrite a pin just by presenting it (CWE-295, CWE-322).
    pub fn repin(&mut self, peer_ref: &str, key: &[u8; 32], now: u64) -> Result<(), TofuError> {
        self.repin_pq(peer_ref, key, None, now)
    }

    /// Explicitly replaces (or creates) the pin for `peer_ref` with `key` and optional `pq_key_id`.
    pub fn repin_pq(
        &mut self,
        peer_ref: &str,
        key: &[u8; 32],
        pq_key_id: Option<&str>,
        now: u64,
    ) -> Result<(), TofuError> {
        check_ref(peer_ref)?;
        if let Some(id) = pq_key_id {
            if !valid_pq_key_id(id) {
                return Err(TofuError::Malformed);
            }
        }
        if !self.pins.contains_key(peer_ref) && self.pins.len() >= MAX_PINS {
            return Err(TofuError::Full);
        }
        self.pins.insert(
            peer_ref.to_string(),
            Pin {
                key: hex::encode(key),
                pq_key_id: pq_key_id.map(str::to_string),
                first_seen: now,
                last_seen: now,
            },
        );
        Ok(())
    }

    /// Removes a pin (e.g. a peer that left the network for good). Returns whether one was removed.
    pub fn forget(&mut self, peer_ref: &str) -> bool {
        self.pins.remove(peer_ref).is_some()
    }

    /// The pinned references, sorted (BTreeMap order), for inspection/UI.
    pub fn refs(&self) -> Vec<&str> {
        self.pins.keys().map(|s| s.as_str()).collect()
    }

    /// Serializes the store to canonical JSON bytes (schema-tagged, keys sorted by BTreeMap).
    pub fn to_json(&self) -> Result<Vec<u8>, TofuError> {
        let file = StoreFile {
            schema: STORE_SCHEMA.to_string(),
            pins: self.pins.clone(),
        };
        serde_json::to_vec_pretty(&file).map_err(|_| TofuError::Io)
    }

    /// Parses a store from JSON bytes, validating the schema, every key hex and every reference.
    ///
    /// SECURITY: a wrong schema, a bad key, an over-long/empty/control-laden reference, or more than
    /// [`MAX_PINS`] entries is rejected (CWE-20); the store is never partially loaded from bad input.
    pub fn from_json(bytes: &[u8]) -> Result<Self, TofuError> {
        let file: StoreFile = serde_json::from_slice(bytes).map_err(|_| TofuError::Malformed)?;
        if file.schema != STORE_SCHEMA {
            return Err(TofuError::Malformed);
        }
        if file.pins.len() > MAX_PINS {
            return Err(TofuError::Full);
        }
        for (r, pin) in &file.pins {
            check_ref(r).map_err(|_| TofuError::Malformed)?;
            // The key must be exactly 32 bytes of lowercase hex.
            if pin.key.len() != 64
                || pin
                    .key
                    .bytes()
                    .any(|b| !b.is_ascii_hexdigit() || b.is_ascii_uppercase())
            {
                return Err(TofuError::Malformed);
            }
            if hex::decode(&pin.key)
                .map_err(|_| TofuError::Malformed)?
                .len()
                != 32
            {
                return Err(TofuError::Malformed);
            }
            if let Some(ref pq_id) = pin.pq_key_id {
                if !valid_pq_key_id(pq_id) {
                    return Err(TofuError::Malformed);
                }
            }
        }
        Ok(TofuStore { pins: file.pins })
    }

    /// Loads the store from `path`, returning an empty store if the file does not exist.
    ///
    /// SECURITY: refuses to follow a symlink and refuses a non-regular file (CWE-59), and reads at
    /// most [`MAX_STORE_BYTES`] (CWE-400); a corrupt file is a [`TofuError::Malformed`], not a panic.
    pub fn load(path: &Path) -> Result<Self, TofuError> {
        let meta = match fs::symlink_metadata(path) {
            Ok(m) => m,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(TofuStore::new()),
            Err(_) => return Err(TofuError::Io),
        };
        if !meta.file_type().is_file() {
            // A symlink or anything that is not a regular file is refused (CWE-59).
            return Err(TofuError::Io);
        }
        if meta.len() > MAX_STORE_BYTES {
            return Err(TofuError::Io);
        }
        let f = fs::File::open(path).map_err(|_| TofuError::Io)?;
        let mut buf = Vec::with_capacity(meta.len() as usize + 1);
        // take(cap+1) so an unexpected grow-during-read is still bounded.
        f.take(MAX_STORE_BYTES + 1)
            .read_to_end(&mut buf)
            .map_err(|_| TofuError::Io)?;
        if buf.len() as u64 > MAX_STORE_BYTES {
            return Err(TofuError::Io);
        }
        TofuStore::from_json(&buf)
    }

    /// Writes the store to `path` atomically and owner-only.
    ///
    /// SECURITY: writes a sibling temp file with mode 0600 on Unix (CWE-276), fsync-free rename so a
    /// concurrent reader sees either the old or the new whole file, never a torn one (CWE-367).
    pub fn save(&self, path: &Path) -> Result<(), TofuError> {
        let bytes = self.to_json()?;
        let dir = path.parent().unwrap_or_else(|| Path::new("."));
        if !dir.as_os_str().is_empty() {
            fs::create_dir_all(dir).map_err(|_| TofuError::Io)?;
        }
        let tmp = path.with_extension("tmp");
        write_private(&tmp, &bytes)?;
        fs::rename(&tmp, path).map_err(|_| TofuError::Io)?;
        Ok(())
    }
}

/// Writes `bytes` to `path` with owner-only permissions where the platform supports it.
fn write_private(path: &Path, bytes: &[u8]) -> Result<(), TofuError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        let mut f = fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600) // SECURITY: owner read/write only (CWE-276)
            .open(path)
            .map_err(|_| TofuError::Io)?;
        use std::io::Write;
        f.write_all(bytes).map_err(|_| TofuError::Io)
    }
    #[cfg(not(unix))]
    {
        fs::write(path, bytes).map_err(|_| TofuError::Io)
    }
}

#[cfg(test)]
mod tests {
    //! Security unit tests: the TOFU contract (first-use pin, match, fail-closed conflict), the
    //! explicit-replace rule, persistence round-trip, and malformed/oversized inputs.
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    static N: AtomicU64 = AtomicU64::new(0);

    fn tmp_path(name: &str) -> std::path::PathBuf {
        let n = N.fetch_add(1, Ordering::Relaxed);
        std::env::temp_dir().join(format!("nexus-tofu-{}-{}-{}", std::process::id(), n, name))
    }

    fn key(b: u8) -> [u8; 32] {
        [b; 32]
    }

    #[test]
    fn first_use_pins_then_matches() {
        let mut s = TofuStore::new();
        assert_eq!(
            s.observe("node-ab12._nexus._udp.local", &key(1), 100)
                .unwrap(),
            TofuOutcome::Pinned
        );
        assert_eq!(
            s.observe("node-ab12._nexus._udp.local", &key(1), 200)
                .unwrap(),
            TofuOutcome::Match
        );
        assert_eq!(s.len(), 1);
        assert_eq!(
            s.pinned("node-ab12._nexus._udp.local"),
            Some(hex::encode(key(1)).as_str())
        );
    }

    #[test]
    fn changed_key_is_a_conflict_and_store_is_unchanged() {
        let mut s = TofuStore::new();
        s.observe("peer", &key(1), 1).unwrap();
        let out = s.observe("peer", &key(2), 2).unwrap();
        match out {
            TofuOutcome::Conflict { pinned, seen } => {
                assert_eq!(pinned, hex::encode(key(1)));
                assert_eq!(seen, hex::encode(key(2)));
            }
            other => panic!("expected conflict, got {other:?}"),
        }
        // Fail-closed: the original pin is intact.
        assert_eq!(s.pinned("peer"), Some(hex::encode(key(1)).as_str()));
    }

    #[test]
    fn repin_is_the_only_way_to_change_a_key() {
        let mut s = TofuStore::new();
        s.observe("peer", &key(1), 1).unwrap();
        s.repin("peer", &key(2), 5).unwrap();
        assert_eq!(s.pinned("peer"), Some(hex::encode(key(2)).as_str()));
        // After an explicit repin, the new key now matches.
        assert_eq!(s.observe("peer", &key(2), 6).unwrap(), TofuOutcome::Match);
    }

    #[test]
    fn last_seen_updates_but_first_seen_is_stable() {
        let mut s = TofuStore::new();
        s.observe("peer", &key(7), 100).unwrap();
        s.observe("peer", &key(7), 500).unwrap();
        let bytes = s.to_json().unwrap();
        let back = TofuStore::from_json(&bytes).unwrap();
        // Reach into the reloaded record via JSON round-trip.
        let v: serde_json::Value = serde_json::from_slice(&back.to_json().unwrap()).unwrap();
        let pin = &v["pins"]["peer"];
        assert_eq!(pin["first_seen"], 100);
        assert_eq!(pin["last_seen"], 500);
    }

    #[test]
    fn bad_ref_is_rejected() {
        let mut s = TofuStore::new();
        assert_eq!(s.observe("", &key(1), 1), Err(TofuError::BadRef));
        assert_eq!(s.observe("a\nb", &key(1), 1), Err(TofuError::BadRef)); // newline (log-injection)
        let long = "x".repeat(MAX_PEER_REF + 1);
        assert_eq!(s.observe(&long, &key(1), 1), Err(TofuError::BadRef));
    }

    #[test]
    fn persistence_roundtrip_through_disk() {
        let path = tmp_path("store.json");
        let mut s = TofuStore::new();
        s.observe("a._nexus._udp.local", &key(1), 10).unwrap();
        s.observe("b._nexus._udp.local", &key(2), 20).unwrap();
        s.save(&path).unwrap();
        let loaded = TofuStore::load(&path).unwrap();
        assert_eq!(loaded.len(), 2);
        assert_eq!(
            loaded.pinned("a._nexus._udp.local"),
            Some(hex::encode(key(1)).as_str())
        );
        // A conflict survives reload too.
        let mut l2 = loaded;
        assert!(matches!(
            l2.observe("a._nexus._udp.local", &key(9), 30).unwrap(),
            TofuOutcome::Conflict { .. }
        ));
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn load_missing_file_is_empty() {
        let path = tmp_path("does-not-exist.json");
        assert!(TofuStore::load(&path).unwrap().is_empty());
    }

    #[test]
    fn from_json_rejects_wrong_schema_and_bad_key() {
        assert_eq!(
            TofuStore::from_json(b"{\"schema\":\"other\",\"pins\":{}}"),
            Err(TofuError::Malformed)
        );
        let bad_key = br#"{"schema":"nexus-swarm-tofu/1","pins":{"p":{"key":"zz","first_seen":1,"last_seen":1}}}"#;
        assert_eq!(TofuStore::from_json(bad_key), Err(TofuError::Malformed));
        // Uppercase hex is rejected (canonical form is lowercase).
        let upper = format!(
            "{{\"schema\":\"nexus-swarm-tofu/1\",\"pins\":{{\"p\":{{\"key\":\"{}\",\"first_seen\":1,\"last_seen\":1}}}}}}",
            "AB".repeat(32)
        );
        assert_eq!(
            TofuStore::from_json(upper.as_bytes()),
            Err(TofuError::Malformed)
        );
    }

    #[test]
    fn forget_and_refs() {
        let mut s = TofuStore::new();
        s.observe("z", &key(1), 1).unwrap();
        s.observe("a", &key(2), 1).unwrap();
        assert_eq!(s.refs(), vec!["a", "z"]); // BTreeMap sorted
        assert!(s.forget("a"));
        assert!(!s.forget("a"));
        assert_eq!(s.refs(), vec!["z"]);
    }

    #[test]
    fn pq_key_pinning_upgrades_monotonically_and_blocks_downgrade() {
        let mut s = TofuStore::new();
        // Classical-first pin upgrades cleanly to PQ-pinned when Ed25519 matches.
        assert_eq!(s.observe("peer", &key(1), 10).unwrap(), TofuOutcome::Pinned);
        assert_eq!(
            s.observe_pq("peer", &key(1), Some("0123456789abcdef"), 11)
                .unwrap(),
            TofuOutcome::Match
        );
        // Same PQ key id matches; different or stripped PQ key id conflicts fail-closed.
        assert_eq!(
            s.observe_pq("peer", &key(1), Some("0123456789abcdef"), 12)
                .unwrap(),
            TofuOutcome::Match
        );
        assert!(matches!(
            s.observe_pq("peer", &key(1), Some("fedcba9876543210"), 13)
                .unwrap(),
            TofuOutcome::Conflict { .. }
        ));
        assert!(matches!(
            s.observe("peer", &key(1), 14).unwrap(),
            TofuOutcome::Conflict { .. }
        ));
        // Bad PQ key id format is rejected.
        assert_eq!(
            s.observe_pq("peer2", &key(2), Some("BAD"), 15),
            Err(TofuError::Malformed)
        );
        // JSON round-trip preserves pq_key_id.
        let mut reloaded = TofuStore::from_json(&s.to_json().unwrap()).unwrap();
        assert!(matches!(
            reloaded.observe("peer", &key(1), 16).unwrap(),
            TofuOutcome::Conflict { .. }
        ));
    }
}
