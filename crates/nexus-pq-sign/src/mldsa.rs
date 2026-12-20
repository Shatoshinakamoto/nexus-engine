// =============================================================================
// File: crates/nexus-pq-sign/src/mldsa.rs (moved from crates/nexus-runtime/src/pq_signing.rs for NTI-106; nexus-runtime
//       re-exports it as `nexus_runtime::pq_signing`, so every NTI-91 path keeps working)
// Purpose: ML-DSA-65 (FIPS 204) signing key and verifier for hybrid post-quantum signatures (NTI-91). The `.nxu`
//          update format v2 carries an Ed25519 signature AND an ML-DSA-65 signature over the same bytes; both must
//          verify. This module owns only the ML-DSA half: key file handling, signing and verification. The Ed25519
//          half stays with each format (`media_signing` for `.nxu`; [`crate::hybrid`] for the JSON envelopes).
// Inputs / trust boundaries: a key file path chosen by the local user (trusted location, created owner-only);
//          public keys and signatures read from `.nxu` files (UNTRUSTED: any peer may have written them).
// Outputs: hex public keys, hex signatures, key ids, and a yes/no verification result.
// Security controls:
//   - NIST FIPS 204 / SP 800-131A / CNSA 2.0: ML-DSA-65 (security category 3), "pure" mode, empty context string;
//     the message is already domain-separated by the caller (`NEXUS-NXU-V2\n`).
//   - CWE-327: vetted library only (aws-lc-rs 1.20.0, the AWS-LC FIPS-validated code base); no home-made crypto.
//   - CWE-732 / NIST SC-12: key folder 0700 when created here, key file 0600 (owner-only DACL on Windows, via
//     `key_file`; a key others can read or replace is refused), created atomically with a hard link so
//     a racing process never overwrites an existing key; a malformed key is an error, never silently replaced.
//   - CWE-20 / CWE-400: verification checks exact hex lengths (public key 1,952 bytes, signature 3,309 bytes)
//     before decoding, so oversize input never reaches the library.
//   - CWE-532: errors are fixed codes; key bytes never print (Debug shows the key id only).
// Dependencies: aws-lc-rs (workspace pin, also the rustls provider since NTI-92), sha2, hex.
// =============================================================================

//! ML-DSA-65 keys and signatures for hybrid (Ed25519 + ML-DSA-65) artifacts.

use std::path::{Path, PathBuf};

use aws_lc_rs::signature::{
    KeyPair, PqdsaKeyPair, UnparsedPublicKey, ML_DSA_65, ML_DSA_65_SIGNING,
};
use sha2::{Digest, Sha256};

/// Algorithm label written into signed manifests.
pub const ALG: &str = "ml-dsa-65";
/// ML-DSA-65 public key length in bytes (FIPS 204 table 2).
pub const PUBLIC_KEY_BYTES: usize = 1952;
/// ML-DSA-65 signature length in bytes (FIPS 204 table 2).
pub const SIGNATURE_BYTES: usize = 3309;
/// File name of the ML-DSA-65 key, kept in the same folder as the Ed25519 update key.
pub const KEY_FILE: &str = "mldsa65.pk8";

/// An ML-DSA-65 signing key loaded from (or created at) a PKCS#8 file.
pub struct PqSigningKey {
    pair: PqdsaKeyPair,
}

impl std::fmt::Debug for PqSigningKey {
    // SECURITY: the private key never prints (CWE-532).
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PqSigningKey")
            .field("key_id", &self.key_id())
            .finish()
    }
}

/// The ML-DSA-65 key file that pairs with the Ed25519 key at `ed25519_path` (same folder, [`KEY_FILE`]).
pub fn key_path_beside(ed25519_path: &Path) -> PathBuf {
    match ed25519_path.parent() {
        Some(d) if !d.as_os_str().is_empty() => d.join(KEY_FILE),
        _ => PathBuf::from(KEY_FILE),
    }
}

impl PqSigningKey {
    /// Generates a new key in memory (tests and throw-away signers).
    ///
    /// # Errors
    /// `pq-key-generation-failed` if the library cannot generate a key.
    pub fn generate() -> Result<Self, String> {
        let pair = PqdsaKeyPair::generate(&ML_DSA_65_SIGNING)
            .map_err(|_| "pq-key-generation-failed".to_string())?;
        Ok(Self { pair })
    }

    /// Loads the key at `path`, creating it on first use.
    ///
    /// # Errors
    /// Fixed codes (`pq-key-unreadable`, `pq-key-malformed`, `pq-key-write-failed`, ...). A present but malformed
    /// key is an error and is NEVER replaced, because replacing it would change this signer's identity.
    ///
    /// # Security
    /// 0700 folder when created here, 0600 file, atomic create via hard link (CWE-732, CWE-367, NIST SC-12).
    pub fn load_or_create_at(path: &Path) -> Result<Self, String> {
        if path.exists() {
            return Self::load_at(path);
        }
        let dir = match path.parent() {
            Some(d) if d.as_os_str().is_empty() => Path::new("."),
            Some(d) => d,
            None => return Err("pq-key-path-invalid".into()),
        };
        let existed = dir.exists();
        std::fs::create_dir_all(dir).map_err(|_| "pq-key-folder-unavailable".to_string())?;
        // SECURITY: a folder created here is owner-only (0700 / owner-only inherited DACL on Windows); a folder the
        // user chose keeps its own permissions, the key file itself is still made private.
        crate::key_file::lock_new_dir(dir, existed).map_err(|e| format!("pq-{e}"))?;
        let pair = PqdsaKeyPair::generate(&ML_DSA_65_SIGNING)
            .map_err(|_| "pq-key-generation-failed".to_string())?;
        let pkcs8 = pair
            .to_pkcs8v1()
            .map_err(|_| "pq-key-generation-failed".to_string())?;
        let file_name = path
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or("pq-key-path-invalid")?;
        let tmp = dir.join(format!("{file_name}.tmp-{}", std::process::id()));
        // SECURITY: create_new (CWE-59), then owner-only (0600 / protected owner DACL on Windows) BEFORE the key
        // bytes are written (CWE-732; NTI-PC-91 found the Windows path only inherited the folder ACL).
        let wrote = crate::key_file::create_private(&tmp).and_then(|mut f| {
            use std::io::Write;
            f.write_all(pkcs8.as_ref())
                .and_then(|_| f.sync_all())
                .map_err(|_| "key-write-failed".to_string())
        });
        if let Err(e) = wrote {
            let _ = std::fs::remove_file(&tmp);
            return Err(format!("pq-{e}"));
        }
        // `hard_link` fails if another process created the key first: use theirs, never overwrite (CWE-367).
        let linked = std::fs::hard_link(&tmp, path);
        let _ = std::fs::remove_file(&tmp);
        if linked.is_err() && !path.exists() {
            return Err("pq-key-write-failed".into());
        }
        Self::load_at(path)
    }

    /// Loads an existing key; never creates one.
    ///
    /// # Errors
    /// `pq-key-unreadable` or `pq-key-malformed`.
    pub fn load_at(path: &Path) -> Result<Self, String> {
        let meta = std::fs::metadata(path).map_err(|_| "pq-key-unreadable".to_string())?;
        // SECURITY (NTI-PC-91): refuse a key that anyone else can read or replace (CWE-732, CWE-345).
        crate::key_file::check_private(path).map_err(|e| format!("pq-{e}"))?;
        // SECURITY: a PKCS#8 ML-DSA-65 key is a few KB; refuse anything large before reading (CWE-400).
        if !meta.is_file() || meta.len() > 16 * 1024 {
            return Err("pq-key-malformed".into());
        }
        let bytes = std::fs::read(path).map_err(|_| "pq-key-unreadable".to_string())?;
        let pair = PqdsaKeyPair::from_pkcs8(&ML_DSA_65_SIGNING, &bytes)
            .map_err(|_| "pq-key-malformed".to_string())?;
        Ok(Self { pair })
    }

    /// Public key, lowercase hex (3,904 characters).
    pub fn public_key_hex(&self) -> String {
        hex::encode(self.pair.public_key().as_ref())
    }

    /// Key id: first 16 hex characters of the SHA-256 of the raw public key (same rule as Ed25519 key ids).
    pub fn key_id(&self) -> String {
        key_id(self.pair.public_key().as_ref())
    }

    /// Signs `msg`; returns the signature as lowercase hex (6,618 characters).
    ///
    /// # Errors
    /// `pq-sign-failed` if the library refuses (should not happen for a loaded key).
    pub fn sign_hex(&self, msg: &[u8]) -> Result<String, String> {
        let mut sig = vec![0u8; SIGNATURE_BYTES];
        let n = self
            .pair
            .sign(msg, &mut sig)
            .map_err(|_| "pq-sign-failed".to_string())?;
        if n != SIGNATURE_BYTES {
            return Err("pq-sign-failed".into());
        }
        Ok(hex::encode(sig))
    }
}

/// Key id of a raw ML-DSA-65 public key.
pub fn key_id(public: &[u8]) -> String {
    hex::encode(Sha256::digest(public))[..16].to_string()
}

/// Key id of a hex public key (empty string when the hex is not valid).
pub fn key_id_hex(public_hex: &str) -> String {
    hex::decode(public_hex)
        .map(|b| key_id(&b))
        .unwrap_or_default()
}

/// True when `s` is lowercase hex of exactly `len` characters.
fn is_lower_hex(s: &str, len: usize) -> bool {
    s.len() == len
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// True when `s` has the shape of an ML-DSA-65 public key in lowercase hex.
pub fn is_public_key_hex(s: &str) -> bool {
    is_lower_hex(s, PUBLIC_KEY_BYTES * 2)
}

/// True when `s` has the shape of an ML-DSA-65 signature in lowercase hex.
pub fn is_signature_hex(s: &str) -> bool {
    is_lower_hex(s, SIGNATURE_BYTES * 2)
}

/// Verifies an ML-DSA-65 signature (both arguments lowercase hex) over `msg`.
///
/// # Security
/// Lengths are checked before decoding (CWE-400); any failure returns `false` (fail closed, CWE-347).
pub fn verify_hex(public_hex: &str, msg: &[u8], sig_hex: &str) -> bool {
    if !is_public_key_hex(public_hex) || !is_signature_hex(sig_hex) {
        return false;
    }
    let (Ok(pk), Ok(sig)) = (hex::decode(public_hex), hex::decode(sig_hex)) else {
        return false;
    };
    UnparsedPublicKey::new(&ML_DSA_65, &pk)
        .verify(msg, &sig)
        .is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scratch(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("nexus-pq-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        d
    }

    #[test]
    fn sizes_match_fips_204() {
        let k = PqSigningKey::generate().unwrap();
        assert_eq!(k.public_key_hex().len(), PUBLIC_KEY_BYTES * 2);
        assert_eq!(k.sign_hex(b"m").unwrap().len(), SIGNATURE_BYTES * 2);
    }

    #[test]
    fn sign_verify_and_tamper() {
        let k = PqSigningKey::generate().unwrap();
        let pk = k.public_key_hex();
        let sig = k.sign_hex(b"NEXUS-NXU-V2\nhello").unwrap();
        assert!(verify_hex(&pk, b"NEXUS-NXU-V2\nhello", &sig));
        assert!(
            !verify_hex(&pk, b"NEXUS-NXU-V2\nhellO", &sig),
            "changed message must fail"
        );
        let mut bad = sig.clone().into_bytes();
        bad[10] = if bad[10] == b'0' { b'1' } else { b'0' };
        assert!(!verify_hex(
            &pk,
            b"NEXUS-NXU-V2\nhello",
            &String::from_utf8(bad).unwrap()
        ));
        let other = PqSigningKey::generate().unwrap().public_key_hex();
        assert!(
            !verify_hex(&other, b"NEXUS-NXU-V2\nhello", &sig),
            "other key must fail"
        );
        // Malformed shapes never reach the library.
        assert!(!verify_hex(&pk[..100], b"x", &sig));
        assert!(!verify_hex(&pk, b"x", &sig[..100]));
        assert!(!verify_hex(
            &pk.to_uppercase(),
            b"NEXUS-NXU-V2\nhello",
            &sig
        ));
    }

    #[test]
    fn key_file_created_once_and_reloaded() {
        let d = scratch("file");
        let p = d.join("update-signing").join(KEY_FILE);
        let a = PqSigningKey::load_or_create_at(&p).unwrap();
        let b = PqSigningKey::load_or_create_at(&p).unwrap();
        assert_eq!(a.public_key_hex(), b.public_key_hex());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                std::fs::metadata(&p).unwrap().permissions().mode() & 0o777,
                0o600
            );
            assert_eq!(
                std::fs::metadata(p.parent().unwrap())
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o777,
                0o700
            );
        }
        // NTI-PC-91: a key others can read or change is refused, not silently re-locked.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o660)).unwrap();
            assert_eq!(
                PqSigningKey::load_or_create_at(&p).unwrap_err(),
                "pq-key-file-not-private"
            );
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        // A damaged key is an error and is never replaced.
        std::fs::write(&p, b"not a key").unwrap();
        assert_eq!(
            PqSigningKey::load_or_create_at(&p).unwrap_err(),
            "pq-key-malformed"
        );
        assert_eq!(std::fs::read(&p).unwrap(), b"not a key");
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn beside_path() {
        assert_eq!(
            key_path_beside(Path::new("/a/b/ed25519.pk8")),
            PathBuf::from("/a/b").join(KEY_FILE)
        );
        assert_eq!(
            key_path_beside(Path::new("ed25519.pk8")),
            PathBuf::from(KEY_FILE)
        );
    }
}
