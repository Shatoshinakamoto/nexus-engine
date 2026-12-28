//! File: crates/nexus-mesh/src/lib.rs
//!
//! Security references in this file: NIST AC-3, NIST SC-8, CWE-200, CWE-312, CWE-359, CWE-400, CWE-770, CWE-209 (cited in the comments below).
//!
//! Purpose: the opt-in fourth mode **private knowledge mesh** (encyclopedia Domain VI,
//! `CAP-201`..`CAP-240`, API `CAP-537`/`CAP-538`). A small set of NEXUS nodes that one owner or
//! team controls share verified dataset rows, knowledge-graph claims and `.nxskill` capsules
//! without a cloud service:
//!
//! - [`config`]: the declarative `nexus-mesh.toml` (node, peers, namespaces, airlock, quarantine,
//!   sync windows, bandwidth, subscriptions). Off unless `enabled = true`.
//! - [`identity`]: per-node Ed25519 keys, certificates signed by the team's offline cluster CA,
//!   a mutual signed handshake, and short-lived guest delegation certificates.
//! - [`namespace`]: per-namespace AES-256-GCM keys derived with HKDF from one master key, plus
//!   the per-namespace peer allow-list.
//! - [`scrubber`]: the mandatory, fail-closed pre-egress scrubber (secrets, high entropy, PII,
//!   paths) and the raw-conversation filter.
//! - [`frame`]: the binary `NXMF` frame every mesh artefact travels in (length + SHA-256).
//! - [`skill`]: signed `.nxskill` capsules (micro-cells, centroids, claims, rows, held-out tests).
//! - [`store`]: the SQLite mesh store: encrypted rows, Merkle buckets, claims with conflict links,
//!   quarantine, tombstones, reputation, honey tokens, task claims and the hash-chained audit log.
//! - [`bundle`]: signed `.nxbundle` deltas for air-gapped transfer and store-and-forward relays.
//! - [`cas`]: 4 KiB content-addressed page storage (dedup) and a static-folder skill registry.
//! - [`brain`]: the passphrase-encrypted `.nxbrain` personal backup.
//!
//! Inputs/outputs and trust boundaries: peers, capsules and bundles are untrusted until their
//! signature, certificate chain, namespace ACL and quarantine checks pass; the config file and
//! master key are owner-controlled local inputs.
//!
//! Security controls (summary; details in each module and `docs/features/knowledge-mesh.md`):
//! deny by default (mesh off, every peer must be CA-certified and listed per namespace, NIST AC-3,
//! AC-6); signatures with domain separation `NEXUS-MESH-V1` (NIST SC-8, SC-13, SP 800-57 key
//! separation from the swarm key `SWM-D2`); encryption at rest per namespace (SC-28); mandatory
//! egress scrubbing (CWE-200, CWE-312, CWE-359); bounded sizes everywhere (CWE-400, CWE-770);
//! hash-chained append-only audit (AU-9, AU-10); fixed error codes that never echo secrets
//! (CWE-209, CWE-532); key files that only the current user can read (CWE-732).
//!
//! Dependencies: ring, rusqlite, serde/serde_json, sha2, hex, regex, toml, and nexus-pq-sign for
//! private key files on Unix and Windows (see Cargo.toml).

pub mod advisory;
pub mod anchor;
pub mod brain;
pub mod branch;
pub mod bundle;
pub mod cas;
pub mod config;
pub mod consult;
/// Fourth mode Domain VI deep-grid engines (CAP-6861..7860), opt-in, test-fixture keys only.
pub mod deep;
pub mod diloco;
pub mod dp;
pub mod frame;
pub mod gossip;
pub mod hwkey;
// CAP-280: hardware-keyed page-encrypted SQLite-NX state database (feature `sqlite-nx`).
#[cfg(feature = "sqlite-nx")]
pub mod hwdb;
pub mod identity;
pub mod leaderboard;
pub mod memaudit;
pub mod namespace;
pub mod node;
pub mod oci;
// NTI-93 (2026-12-27): hybrid post-quantum ML-KEM-768 step inside the
// Noise_IK channel.  Opt-in via the `pq` feature; see
// docs/research/nti93-noise-post-quantum.md and pq_mlke.rs for the
// wire format and security analysis.
#[cfg(feature = "pq")]
pub mod pq_mlke;
pub mod preview;
pub mod profile;
pub mod reexec;
pub mod schema;
pub mod scrubber;
pub mod skill;
pub mod store;
pub mod sweep;
pub mod telemetry;
pub mod threshold;
pub mod transport;
pub mod twin;
/// CAP-225 zero-knowledge verifier receipts (opt-in feature `zk`).
#[cfg(feature = "zk")]
pub mod zkreceipt;

/// A mesh error: a fixed reason code that is safe to show to users and log.
///
/// Security: codes never include key bytes, row contents, paths or peer input (CWE-209, CWE-532).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MeshError(pub &'static str);

impl std::fmt::Display for MeshError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.0)
    }
}

impl std::error::Error for MeshError {}

/// Result alias for the crate.
pub type Result<T> = std::result::Result<T, MeshError>;

/// Milliseconds since the Unix epoch (0 if the clock is before 1970).
pub fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// SHA-256 helper returning the 32-byte digest.
pub fn sha256(parts: &[&[u8]]) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    for p in parts {
        // SECURITY: each part is length-prefixed so ("ab","c") and ("a","bc") never collide
        // (canonicalisation flaw, CWE-345).
        h.update((p.len() as u64).to_le_bytes());
        h.update(p);
    }
    h.finalize().into()
}

/// Validates a lower-case hex string of exactly `bytes` bytes and decodes it.
pub fn parse_hex<const N: usize>(s: &str) -> Result<[u8; N]> {
    // SECURITY: strict allow-list (lower-case hex, exact length) at the trust boundary (CWE-20).
    if s.len() != N * 2
        || !s
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(MeshError("bad_hex"));
    }
    let v = hex::decode(s).map_err(|_| MeshError("bad_hex"))?;
    let mut out = [0u8; N];
    out.copy_from_slice(&v);
    Ok(out)
}

/// Writes `bytes` to `path` atomically (temporary file in the same folder, then rename), so a
/// crash never leaves a half-written file (CAP-1201..1208 crash recovery; CWE-367 avoided by
/// creating the temporary file with `create_new`).
///
/// For files that carry no readable secret: the configuration, certificates, approvals, encrypted
/// bundles and backups, registry pages. On Unix they are 0600 where the file system can keep that.
/// On Windows they keep the permissions of their folder, because many of them are made to be
/// handed on (a bundle on a stick, a registry in a shared folder) and an access list for one
/// account would lock the receiver out. Keys go through [`write_private`].
pub fn write_atomic(path: &std::path::Path, bytes: &[u8]) -> Result<()> {
    write_through(path, bytes, |tmp| {
        let f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(tmp)
            .map_err(|_| MeshError("io"))?;
        #[cfg(unix)]
        restrict_file(tmp);
        Ok(f)
    })
}

/// Writes key material to `path` atomically, readable by the current user only: mode 0600 on Unix,
/// an access list with one entry for this account on Windows. Used for the node key, the Noise key,
/// the master key (also the hardware-sealed one) and for what a backup restore writes.
///
/// Errors: `key_permissions` when the system refuses to make the file private (no key byte was
/// written then), `io` for every other write error, `bad_path`, `rng`.
///
/// Security: the temporary file is made private before the first byte is written, and the rename
/// keeps its access list, so there is no moment in which another account can read the key. A
/// refusal is an error, never a key with the permissions of its folder (CWE-732, CWE-636, NIST AC-3).
pub fn write_private(path: &std::path::Path, bytes: &[u8]) -> Result<()> {
    write_through(path, bytes, |tmp| {
        nexus_pq_sign::key_file::create_private(tmp).map_err(|e| {
            // The helper gives fixed codes; only this one says that the permissions were the reason.
            if e == "key-permissions" {
                MeshError("key_permissions")
            } else {
                MeshError("io")
            }
        })
    })
}

/// The shared part of [`write_atomic`] and [`write_private`]: `create` opens the new temporary file
/// in the folder of `path`; the bytes are written, flushed to disk and renamed into place. The
/// temporary file is removed on every error, so no copy of a key stays behind.
fn write_through(
    path: &std::path::Path,
    bytes: &[u8],
    create: impl FnOnce(&std::path::Path) -> Result<std::fs::File>,
) -> Result<()> {
    use std::io::Write;
    let dir = path.parent().ok_or(MeshError("bad_path"))?;
    std::fs::create_dir_all(dir).map_err(|_| MeshError("io"))?;
    let mut rnd = [0u8; 8];
    ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut rnd)
        .map_err(|_| MeshError("rng"))?;
    let tmp = dir.join(format!(".tmp-{}", hex::encode(rnd)));
    let mut f = create(&tmp)?;
    let written = f.write_all(bytes).and_then(|()| f.sync_all());
    // Closed before the rename and the removal: Windows does neither with a file that is still open here.
    drop(f);
    written
        .and_then(|()| std::fs::rename(&tmp, path))
        .map_err(|_| {
            let _ = std::fs::remove_file(&tmp);
            MeshError("io")
        })
}

/// Restricts an existing file to its owner: mode 0600 on Unix, an access list with one entry for
/// the current user on Windows. For files that another library creates (the SQLite store) and for
/// encrypted images; key files use [`write_private`], which is private from the first moment.
///
/// Security: CWE-732, NIST AC-3. A failure is not reported, so never rely on this for a key. In the
/// store the item contents are encrypted per namespace; ids, names and the audit log are not.
pub fn restrict_file(path: &std::path::Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
    }
    #[cfg(windows)]
    {
        let _ = nexus_pq_sign::winacl::restrict_to_owner(path);
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = path;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nexus_pq_sign::key_file::check_private;

    /// A new folder under the system's temporary folder.
    fn folder(name: &str) -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!("nexus-mesh-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    /// Runs on Unix and on Windows: `check_private` reads the mode there and the access list here.
    /// The files are made by the code that the node uses, not by hand.
    #[test]
    fn every_key_file_is_private_to_its_user() {
        let d = folder("keys");
        identity::MeshIdentity::load_or_create(&d.join("identity.pk8")).unwrap();
        identity::MeshIdentity::generate()
            .unwrap()
            .save(&d.join("ca.pk8"))
            .unwrap();
        transport::NoiseKey::load_or_create(&d.join("noise.key")).unwrap();
        write_private(&d.join("master.key"), &[7u8; 32]).unwrap();
        for name in ["identity.pk8", "ca.pk8", "noise.key", "master.key"] {
            check_private(&d.join(name)).unwrap_or_else(|e| panic!("{name}: {e}"));
        }
        assert_eq!(std::fs::read(d.join("master.key")).unwrap(), [7u8; 32]);
        std::fs::remove_dir_all(&d).unwrap();
    }

    /// A write that cannot finish leaves no temporary file, because it could hold a key.
    #[test]
    fn a_failed_write_leaves_nothing_behind() {
        let d = folder("failed");
        // A folder with a file in it stands where the key should go, so the last step (rename) fails.
        let target = d.join("master.key");
        std::fs::create_dir_all(target.join("inner")).unwrap();
        assert_eq!(write_private(&target, b"secret"), Err(MeshError("io")));
        assert_eq!(write_atomic(&target, b"text"), Err(MeshError("io")));
        let left: Vec<_> = std::fs::read_dir(&d)
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert_eq!(left, ["master.key"]);
        std::fs::remove_dir_all(&d).unwrap();
    }
}
