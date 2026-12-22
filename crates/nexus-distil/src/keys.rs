// =============================================================================
// File: crates/nexus-distil/src/keys.rs
// Purpose: the local signing key of the distillation ledger: an Ed25519 PKCS#8 file, created on first use, and the
//          optional ML-DSA-65 key beside it.
// Inputs / trust boundaries: a folder on this machine chosen by the person.
// Security controls: CWE-732 / NIST SC-12 (owner-only file, checked on every load), CWE-59 (links refused), CWE-338
//          (system random source), CWE-532 (fixed error codes, no key bytes).
// Dependencies: ring (key generation), nexus-pq-sign (private files, ML-DSA-65).
// =============================================================================

//! Owner-only signing keys.

use std::io::Write;
use std::path::Path;

use ring::rand::SystemRandom;
use ring::signature::Ed25519KeyPair;

use nexus_pq_sign::key_file;
use nexus_pq_sign::mldsa::{key_path_beside, PqSigningKey};

/// Key file name inside the key folder.
pub const KEY_FILE: &str = "distil-ed25519.pk8";

/// Loads the Ed25519 key of `dir`, creating folder and key on first use; with `pq` also the ML-DSA-65 key.
///
/// # Errors
/// `key_folder`, `key_unreadable`, `key_malformed`, `key_generation`, `key_write_failed`, permission codes.
///
/// # Security
/// Use one key folder per machine. The same key on two machines signs two records for one place in the chain, which
/// other peers see as a rewritten history.
pub fn load(dir: &Path, pq: bool) -> Result<(Ed25519KeyPair, Option<PqSigningKey>), String> {
    let existed = dir.exists();
    std::fs::create_dir_all(dir).map_err(|_| "key_folder")?;
    key_file::lock_new_dir(dir, existed)?;
    let path = dir.join(KEY_FILE);
    let ed = match std::fs::symlink_metadata(&path) {
        Ok(m) => {
            // SECURITY: a small regular file that only this account can read (CWE-59, CWE-732).
            if !m.is_file() || m.len() > 4096 {
                return Err("key_unreadable".into());
            }
            key_file::check_private(&path)?;
            let b = std::fs::read(&path).map_err(|_| "key_unreadable")?;
            Ed25519KeyPair::from_pkcs8(&b).map_err(|_| "key_malformed")?
        }
        Err(_) => {
            let pk = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new())
                .map_err(|_| "key_generation")?;
            let mut f = key_file::create_private(&path)?;
            f.write_all(pk.as_ref())
                .and_then(|()| f.sync_all())
                .map_err(|_| "key_write_failed")?;
            Ed25519KeyPair::from_pkcs8(pk.as_ref()).map_err(|_| "key_malformed")?
        }
    };
    let pq = pq
        .then(|| PqSigningKey::load_or_create_at(&key_path_beside(&path)))
        .transpose()?;
    Ok((ed, pq))
}
