//! File: crates/nexus-swarm/src/identity.rs
//!
//! Purpose: the NEXUS swarm node identity (task `SWM-3`): one Ed25519 key per installation that signs every swarm
//! message and, from `SWM-6`, is the key inside the node's self-signed TLS certificate. Peers know a node by the hex
//! of its public key (its "node id").
//!
//! Inputs/outputs: the key file path (default `<config>/nexus/swarm/identity.pk8`, chosen by the caller); returns a
//! [`NodeIdentity`] that signs bytes. Trust boundary: the local file system (the key file is a secret).
//!
//! Security controls:
//! - NIST SP 800-57 5.2 / `SWM-D2`: this key is used only for the swarm. It is never the `.nxu` update-signing key,
//!   the media provenance key or any P2P-AI key, so a signature made for one purpose cannot be replayed in another.
//! - CWE-732 / NIST SC-12: a new key file is readable by its owner only before the first key byte is written (0600 on
//!   Unix, an owner-only access list on Windows), and so is the folder when this code makes it (0700 / owner-only;
//!   `nexus_pq_sign::key_file`). Until SWM-20 the Windows side relied on the user profile, which does not cover a
//!   settings folder on another drive. Atomic create through a temporary file and `hard_link`, so a concurrent start
//!   never overwrites a key.
//! - A present but unreadable or malformed key is an error and is never silently replaced (that would change the
//!   node's identity and break every trust entry peers hold for it).
//! - Key bytes never appear in errors or logs (CWE-532); errors are fixed reason codes.
//! - Ed25519 from `ring` (vetted implementation); key generation from the OS CSPRNG (CWE-330).
//!
//! Dependencies: ring (already pinned `=0.17.14`), hex, nexus-pq-sign (the workspace's rules for private key files).

use std::io::Write;
use std::path::Path;

use nexus_pq_sign::key_file;

use ring::rand::SystemRandom;
use ring::signature::{Ed25519KeyPair, KeyPair, UnparsedPublicKey, ED25519};

/// A node's swarm identity: an Ed25519 key pair.
pub struct NodeIdentity {
    pair: Ed25519KeyPair,
}

impl std::fmt::Debug for NodeIdentity {
    // SECURITY: never print key material (CWE-532).
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NodeIdentity")
            .field("node_id", &self.node_id())
            .finish()
    }
}

/// Restrict a path's permissions on Unix; a no-op elsewhere.
#[cfg(unix)]
fn restrict(path: &Path, mode: u32) -> std::io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))
}
#[cfg(not(unix))]
fn restrict(_path: &Path, _mode: u32) -> std::io::Result<()> {
    Ok(())
}

impl NodeIdentity {
    /// Load the key at `path`, creating it (and its folder) on first use.
    ///
    /// # Errors
    /// A fixed reason code: `swarm-key-unreadable`, `swarm-key-malformed`, `swarm-key-path-invalid`,
    /// `swarm-key-folder-unavailable`, `swarm-key-folder-permissions`, `swarm-key-generation-failed`,
    /// `swarm-key-write-failed`, `swarm-key-permissions`.
    ///
    /// # Security
    /// See the module header (0700 / 0600, atomic create, never replaced, never logged).
    pub fn load_or_create(path: &Path) -> Result<Self, &'static str> {
        if path.exists() {
            return Self::load(path);
        }
        let dir = path.parent().ok_or("swarm-key-path-invalid")?;
        let existed = dir.exists();
        std::fs::create_dir_all(dir).map_err(|_| "swarm-key-folder-unavailable")?;
        // SECURITY: a folder made here is for its owner only, on Windows through an access list that its files inherit
        // (CWE-732). On Unix a folder that other swarm files made first is tightened as well.
        key_file::lock_new_dir(dir, existed).map_err(|_| "swarm-key-folder-permissions")?;
        restrict(dir, 0o700).map_err(|_| "swarm-key-folder-permissions")?;
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new())
            .map_err(|_| "swarm-key-generation-failed")?;
        let name = path
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or("swarm-key-path-invalid")?;
        let tmp = dir.join(format!("{name}.tmp-{}", std::process::id()));
        // Left over from a start that stopped half way with the same process id: it was never a key in use.
        let _ = std::fs::remove_file(&tmp);
        // SECURITY: private before the first key byte is written, and never an existing file (CWE-732, CWE-59).
        let mut f = key_file::create_private(&tmp).map_err(|e| match e.as_str() {
            "key-permissions" => "swarm-key-permissions",
            _ => "swarm-key-write-failed",
        })?;
        let written = f.write_all(pkcs8.as_ref()).and_then(|()| f.sync_all());
        drop(f);
        if written.is_err() {
            let _ = std::fs::remove_file(&tmp);
            return Err("swarm-key-write-failed");
        }
        // `hard_link` fails if another process created the key first: use theirs, never overwrite.
        let linked = std::fs::hard_link(&tmp, path);
        let _ = std::fs::remove_file(&tmp);
        if linked.is_err() && !path.exists() {
            return Err("swarm-key-write-failed");
        }
        Self::load(path)
    }

    /// Load an existing key; never creates one.
    pub fn load(path: &Path) -> Result<Self, &'static str> {
        let bytes = std::fs::read(path).map_err(|_| "swarm-key-unreadable")?;
        let pair = Ed25519KeyPair::from_pkcs8(&bytes).map_err(|_| "swarm-key-malformed")?;
        Ok(Self { pair })
    }

    /// A throw-away identity held only in memory (tests and lab tools).
    pub fn ephemeral() -> Result<Self, &'static str> {
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new())
            .map_err(|_| "swarm-key-generation-failed")?;
        let pair = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).map_err(|_| "swarm-key-malformed")?;
        Ok(Self { pair })
    }

    /// The 32-byte public key.
    pub fn public_key(&self) -> [u8; 32] {
        let mut k = [0u8; 32];
        k.copy_from_slice(self.pair.public_key().as_ref());
        k
    }

    /// The node id: lowercase hex of the public key (64 characters).
    pub fn node_id(&self) -> String {
        hex::encode(self.public_key())
    }

    /// Sign `msg` (callers pass domain-separated bytes, see [`crate::envelope`]).
    pub fn sign(&self, msg: &[u8]) -> [u8; 64] {
        let mut s = [0u8; 64];
        s.copy_from_slice(self.pair.sign(msg).as_ref());
        s
    }
}

/// Verify an Ed25519 signature by a 32-byte public key.
///
/// # Security
/// `ring`'s verifier (strict encoding checks); returns only true or false (CWE-347).
pub fn verify(public_key: &[u8; 32], msg: &[u8], sig: &[u8; 64]) -> bool {
    UnparsedPublicKey::new(&ED25519, public_key)
        .verify(msg, sig)
        .is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn creates_once_and_reloads_the_same_key() {
        let dir = std::env::temp_dir().join(format!("nexus-swarm-id-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let path = dir.join("swarm").join("identity.pk8");
        let a = NodeIdentity::load_or_create(&path).unwrap();
        let b = NodeIdentity::load_or_create(&path).unwrap();
        assert_eq!(a.node_id(), b.node_id());
        assert_eq!(a.node_id().len(), 64);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
                0o600
            );
            assert_eq!(
                std::fs::metadata(path.parent().unwrap())
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o777,
                0o700
            );
        }
        // The key is private by the same check the signing keys use, on every platform, and nothing is left beside it.
        key_file::check_private(&path).unwrap();
        assert_eq!(
            std::fs::read_dir(path.parent().unwrap()).unwrap().count(),
            1
        );
        // A leftover of a start that stopped half way does not get in the way of a new key.
        let again = dir.join("again").join("identity.pk8");
        std::fs::create_dir_all(again.parent().unwrap()).unwrap();
        let leftover = again.with_file_name(format!("identity.pk8.tmp-{}", std::process::id()));
        std::fs::write(&leftover, b"half").unwrap();
        assert_ne!(
            NodeIdentity::load_or_create(&again).unwrap().node_id(),
            a.node_id()
        );
        assert!(!leftover.exists());
        // A corrupted key is an error, never replaced.
        std::fs::write(&path, b"not a key").unwrap();
        assert_eq!(
            NodeIdentity::load_or_create(&path).unwrap_err(),
            "swarm-key-malformed"
        );
        assert_eq!(std::fs::read(&path).unwrap(), b"not a key");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn signs_and_verifies() {
        let id = NodeIdentity::ephemeral().unwrap();
        let sig = id.sign(b"hello");
        assert!(verify(&id.public_key(), b"hello", &sig));
        assert!(!verify(&id.public_key(), b"hellp", &sig));
        assert!(!format!("{id:?}").contains("pkcs8"));
    }
}
