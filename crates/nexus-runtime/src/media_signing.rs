// =============================================================================
// File: crates/nexus-runtime/src/media_signing.rs
// Purpose: The Ed25519 signing keys of this installation. The first use is the
//          provenance mark: each mark written by `media_provenance.rs` is signed,
//          so it can be checked for tampering and for having been made by this
//          installation. Other signed files, such as `.nxu` model updates, use the
//          same type through `load_or_create_at`, with a key file of their own.
// Inputs:  The models folder (the provenance key lives in
//          `<models>/provenance-signing/`) or the path of another key file, and
//          the bytes to sign (for a mark: its canonical JSON).
// Outputs: A `MarkSignature` (algorithm, key id, public key, signature), or a
//          verdict on one.
// Trust boundary: the key file is local and owner-only; the bytes to verify come
//          from files that anyone may have edited (untrusted).
// Security controls:
//   - CWE-327 / NIST SC-13: Ed25519 from `ring` (vetted library, no home-made
//     crypto). The key is generated from the operating system's random source
//     (`ring::rand::SystemRandom`), never derived from a password or a constant.
//   - CWE-732 / NIST SC-12: the PKCS#8 key file can be read by its owner only (mode
//     0600 on Unix, a DACL for the current user on Windows, both in `key_file`). A
//     folder that this code creates is owner-only too; a folder that already
//     exists keeps its permissions. The key is written to a temporary file that is
//     then hard-linked into place, so no half-written key appears and no existing
//     key is replaced. A key file that other users can read or write is refused.
//     The private key is never logged or returned by any route. Only the public
//     key is served.
//   - CWE-347: `verify` checks the signature over the exact bytes, and the caller
//     separately compares the embedded public key with this installation's key
//     (`trusted`): a valid signature by an unknown key is "valid but not ours".
//   - NIST SC-13 (post-quantum): a `.nxu` update key can carry an ML-DSA-65
//     companion key (`with_pq`, `pq_signing`). Provenance marks are signed with
//     Ed25519 only.
//   - CWE-345 note (limit): the mark is still removable by re-encoding, and anyone
//     with the key file can sign. This is a tamper seal, not a C2PA manifest; see
//     docs/features/real-media-production.md. The C2PA manifest is a separate,
//     opt-in layer with its own certificate and key (`c2pa_manifest.rs`, build
//     feature `c2pa`). TODO(security): keep the key in a FIDO-locked or OS key
//     store (see the code-signing plan).
// Dependencies: `ring` 0.17.14 (already in the tree through rustls; pinned),
//          `key_file` and `pq_signing` of this workspace.
// =============================================================================

use std::path::{Path, PathBuf};

use ring::rand::SystemRandom;
use ring::signature::{Ed25519KeyPair, KeyPair, UnparsedPublicKey, ED25519};
use serde::{Deserialize, Serialize};

use crate::media_provenance::sha256_hex;

/// Folder and file of the key below the models folder.
pub const KEY_DIR: &str = "provenance-signing";
const KEY_FILE: &str = "ed25519.pk8";

/// The signature carried in a mark.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MarkSignature {
    pub alg: String,
    /// First 16 hex characters of the SHA-256 of the public key.
    pub key_id: String,
    /// Public key, 64 hex characters.
    pub public_key: String,
    /// Signature, 128 hex characters.
    pub sig: String,
}

/// This installation's signing key.
pub struct SigningKey {
    pair: Ed25519KeyPair,
    /// NTI-91: optional ML-DSA-65 companion. Only `.nxu` update keys get one (`nxu::load_update_key`); a media
    /// provenance key never does, so marks stay Ed25519-only.
    pq: Option<crate::pq_signing::PqSigningKey>,
}

impl std::fmt::Debug for SigningKey {
    // SECURITY: the key never prints.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SigningKey")
            .field("key_id", &self.key_id())
            .finish()
    }
}

fn key_path(models_dir: &Path) -> PathBuf {
    models_dir.join(KEY_DIR).join(KEY_FILE)
}

// Owner-only creation and the "is it still private?" check live in `crate::key_file` (Unix modes, Windows DACLs).

impl SigningKey {
    /// Loads the key, creating it on first use.
    ///
    /// Errors never include key bytes. A key file that is present but unreadable
    /// or malformed is an error (the caller then signs nothing and says so); it is
    /// never silently replaced, because replacing it would orphan every earlier mark.
    pub fn load_or_create(models_dir: &Path) -> Result<Self, String> {
        Self::load_or_create_at(&key_path(models_dir))
    }

    /// Same as [`SigningKey::load_or_create`], for a key file at `path` (used by the
    /// `.nxu` update signer in `nxu.rs`, which keeps a separate key so a media
    /// provenance key can never sign a model update and vice versa).
    ///
    /// SECURITY: same controls as `load_or_create` (0700 folder, 0600 file, atomic
    /// create, never replaced, never logged; CWE-732, NIST SC-12).
    pub fn load_or_create_at(path: &Path) -> Result<Self, String> {
        let path = path.to_path_buf();
        if path.exists() {
            // SECURITY (NTI-PC-91): refuse a key that anyone else can read or replace (CWE-732, CWE-345).
            crate::key_file::check_private(&path).map_err(|e| format!("signing-{e}"))?;
            let bytes = std::fs::read(&path).map_err(|_| "signing-key-unreadable".to_string())?;
            let pair = Ed25519KeyPair::from_pkcs8(&bytes)
                .map_err(|_| "signing-key-malformed".to_string())?;
            return Ok(Self { pair, pq: None });
        }
        // A bare file name ("k.pk8") has an empty parent: it means the current folder (it failed before 2026-12-07).
        let dir = match path.parent() {
            Some(d) if d.as_os_str().is_empty() => Path::new("."),
            Some(d) => d,
            None => return Err("signing-key-path-invalid".into()),
        };
        // SECURITY: a folder this call creates is made owner-only (0700). An existing folder the caller chose (their
        // working folder, for example) is left as it is: its permissions are theirs to set, and the key file itself is
        // still created 0600 below (CWE-732). Before 2026-12-07 any existing parent folder was changed to 0700.
        let existed = dir.exists();
        std::fs::create_dir_all(dir).map_err(|_| "signing-key-folder-unavailable".to_string())?;
        crate::key_file::lock_new_dir(dir, existed).map_err(|e| format!("signing-{e}"))?;
        let rng = SystemRandom::new();
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng)
            .map_err(|_| "signing-key-generation-failed".to_string())?;
        let file_name = path
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or("signing-key-path-invalid")?;
        let tmp = dir.join(format!("{file_name}.tmp-{}", std::process::id()));
        // SECURITY: owner-only (0600 / protected owner DACL on Windows) BEFORE the key bytes are written (CWE-732).
        let wrote = crate::key_file::create_private(&tmp).and_then(|mut f| {
            use std::io::Write;
            f.write_all(pkcs8.as_ref())
                .and_then(|_| f.sync_all())
                .map_err(|_| "key-write-failed".to_string())
        });
        if let Err(e) = wrote {
            let _ = std::fs::remove_file(&tmp);
            return Err(format!("signing-{e}"));
        }
        // `hard_link` fails when another process created the key first: use theirs, never overwrite.
        let linked = std::fs::hard_link(&tmp, &path);
        let _ = std::fs::remove_file(&tmp);
        if linked.is_err() && !path.exists() {
            return Err("signing-key-write-failed".into());
        }
        // A racing process may have created the key: it must pass the same check (CWE-367).
        crate::key_file::check_private(&path).map_err(|e| format!("signing-{e}"))?;
        let bytes = std::fs::read(&path).map_err(|_| "signing-key-unreadable".to_string())?;
        let pair =
            Ed25519KeyPair::from_pkcs8(&bytes).map_err(|_| "signing-key-malformed".to_string())?;
        Ok(Self { pair, pq: None })
    }

    pub fn public_key_hex(&self) -> String {
        hex::encode(self.pair.public_key().as_ref())
    }

    /// Attaches an ML-DSA-65 companion key (NTI-91): `.nxu` files signed with the result are format v2, carrying
    /// both an Ed25519 and an ML-DSA-65 signature that must both verify.
    pub fn with_pq(mut self, pq: crate::pq_signing::PqSigningKey) -> Self {
        self.pq = Some(pq);
        self
    }

    /// The ML-DSA-65 companion key, if any.
    pub fn pq(&self) -> Option<&crate::pq_signing::PqSigningKey> {
        self.pq.as_ref()
    }

    pub fn key_id(&self) -> String {
        key_id_of(self.pair.public_key().as_ref())
    }

    /// Signs `msg` (the canonical mark bytes).
    pub fn sign(&self, msg: &[u8]) -> MarkSignature {
        MarkSignature {
            alg: "ed25519".into(),
            key_id: self.key_id(),
            public_key: self.public_key_hex(),
            sig: hex::encode(self.pair.sign(msg).as_ref()),
        }
    }
}

fn key_id_of(public: &[u8]) -> String {
    sha256_hex(public)[..16].to_string()
}

/// Verifies a signature over `msg` against the public key it carries.
///
/// Returns the key id on success. Whether that key is THIS installation's key is a
/// separate question for the caller (`public_key_hex`).
pub fn verify(sig: &MarkSignature, msg: &[u8]) -> Result<String, &'static str> {
    if sig.alg != "ed25519" {
        return Err("signature-algorithm-unsupported");
    }
    let public = hex::decode(&sig.public_key).map_err(|_| "signature-key-malformed")?;
    let raw = hex::decode(&sig.sig).map_err(|_| "signature-malformed")?;
    if public.len() != 32 || raw.len() != 64 {
        return Err("signature-length-invalid");
    }
    if key_id_of(&public) != sig.key_id {
        return Err("signature-key-id-mismatch");
    }
    UnparsedPublicKey::new(&ED25519, &public)
        .verify(msg, &raw)
        .map_err(|_| "signature-invalid")?;
    Ok(sig.key_id.clone())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("nexus_sign_{tag}_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn a_key_is_created_once_reused_and_owner_only() {
        let d = tmp("create");
        let a = SigningKey::load_or_create(&d).unwrap();
        let b = SigningKey::load_or_create(&d).unwrap();
        assert_eq!(
            a.public_key_hex(),
            b.public_key_hex(),
            "the same key is reused"
        );
        assert_eq!(a.public_key_hex().len(), 64);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let m = std::fs::metadata(key_path(&d))
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(m, 0o600, "key file mode {m:o}");
            let dm = std::fs::metadata(d.join(KEY_DIR))
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(dm, 0o700);
        }
        assert!(
            !format!("{a:?}").contains(&a.public_key_hex()) || format!("{a:?}").contains("key_id")
        );
        let _ = std::fs::remove_dir_all(&d);
    }

    /// 2026-12-07: `load_or_create_at` makes a folder it creates owner-only but leaves an existing folder's
    /// permissions alone; the key file is 0600 either way.
    #[cfg(unix)]
    #[test]
    fn key_at_path_leaves_an_existing_folder_alone() {
        use std::os::unix::fs::PermissionsExt;
        let d = tmp("at-existing");
        std::fs::create_dir_all(&d).unwrap();
        std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o755)).unwrap();
        let k = d.join("k.pk8");
        SigningKey::load_or_create_at(&k).unwrap();
        let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&d), 0o755, "existing folder unchanged");
        assert_eq!(mode(&k), 0o600);
        let fresh = d.join("new-sub");
        SigningKey::load_or_create_at(&fresh.join("k.pk8")).unwrap();
        assert_eq!(mode(&fresh), 0o700, "created folder is owner-only");
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn a_signature_verifies_and_every_change_breaks_it() {
        let d = tmp("verify");
        let k = SigningKey::load_or_create(&d).unwrap();
        let s = k.sign(b"the mark");
        assert_eq!(verify(&s, b"the mark").unwrap(), k.key_id());
        assert_eq!(verify(&s, b"the mark!"), Err("signature-invalid"));
        let mut bad = s.clone();
        bad.sig = format!("{:0>128}", "0");
        assert_eq!(verify(&bad, b"the mark"), Err("signature-invalid"));
        let mut other = s.clone();
        other.key_id = "0000000000000000".into();
        assert_eq!(
            verify(&other, b"the mark"),
            Err("signature-key-id-mismatch")
        );
        let mut alg = s.clone();
        alg.alg = "rsa".into();
        assert_eq!(
            verify(&alg, b"the mark"),
            Err("signature-algorithm-unsupported")
        );
        let mut short = s.clone();
        short.sig = "ab".into();
        assert_eq!(verify(&short, b"the mark"), Err("signature-length-invalid"));
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn a_malformed_key_file_is_an_error_and_is_not_replaced() {
        let d = tmp("bad");
        std::fs::create_dir_all(d.join(KEY_DIR)).unwrap();
        std::fs::write(key_path(&d), b"not a key").unwrap();
        // NTI-PC-91: a key file others can read (0644 from a plain write) is refused before it is even parsed.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(key_path(&d), std::fs::Permissions::from_mode(0o644)).unwrap();
            assert_eq!(
                SigningKey::load_or_create(&d).unwrap_err(),
                "signing-key-file-not-private"
            );
            std::fs::set_permissions(key_path(&d), std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        assert_eq!(
            SigningKey::load_or_create(&d).unwrap_err(),
            "signing-key-malformed"
        );
        assert_eq!(
            std::fs::read(key_path(&d)).unwrap(),
            b"not a key",
            "never overwritten"
        );
        let _ = std::fs::remove_dir_all(&d);
    }
}
