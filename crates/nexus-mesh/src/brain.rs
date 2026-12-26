//! File: crates/nexus-mesh/src/brain.rs
//!
//! Purpose: the `.nxbrain` personal knowledge backup (`CAP-240`): one passphrase-encrypted file
//! with the whole mesh store (rows, claims, skills, audit log), the namespace master key, the
//! node identity and `nexus-mesh.toml`, restorable on a new computer.
//!
//! Layout: `b"NXBRAIN1" | iterations u32 LE | salt 16 | nonce 12 | AES-256-GCM(ciphertext+tag)`;
//! the plaintext is four u32-length-prefixed fields (database, master key, identity PKCS#8,
//! config text). The 40-byte header is the AEAD associated data.
//!
//! Key derivation: PBKDF2-HMAC-SHA256 with 600 000 iterations (OWASP 2023 guidance, NIST
//! SP 800-132, FIPS-approved). The encyclopedia names Argon2id; PBKDF2 is used on purpose
//! because it is in `ring` (already vetted and pinned) and FIPS-approved, while Argon2 would add
//! a new crate. Documented in docs/features/knowledge-mesh.md.
//!
//! Trust boundary: the backup file and the passphrase are inputs from the owner; a restored file
//! may have been tampered with (AEAD detects it).
//!
//! Security controls: SC-28 / SC-13 (AES-256-GCM, PBKDF2), passphrase length 12..=1024 (NIST
//! SP 800-63B 3.1.1.2 sets 8 as the floor; 12 is stricter), random salt and nonce from the OS
//! CSPRNG, iteration count bounded on read (100 000..=10 000 000) so a crafted file cannot
//! lower security or burn CPU forever (CWE-916, CWE-400), restore refuses to overwrite existing
//! files (CWE-73), store and keys written owner-only (CWE-732).
//!
//! Dependencies: ring, rusqlite (VACUUM INTO for a consistent snapshot).

use std::num::NonZeroU32;
use std::path::Path;

use ring::aead::{Aad, LessSafeKey, Nonce, UnboundKey, AES_256_GCM};
use ring::pbkdf2;
use ring::rand::{SecureRandom, SystemRandom};

use crate::frame::{self, FieldReader};
use crate::store::Store;
use crate::{MeshError, Result};

/// Magic.
pub const MAGIC: &[u8; 8] = b"NXBRAIN1";
/// Default PBKDF2 iterations.
pub const ITERATIONS: u32 = 600_000;
/// Largest backup read (2 GiB).
pub const MAX_BRAIN: u64 = 2 << 30;

fn check_pass(p: &str) -> Result<()> {
    let n = p.chars().count();
    if (12..=1024).contains(&n) {
        Ok(())
    } else {
        Err(MeshError("weak_passphrase"))
    }
}

fn derive(pass: &str, salt: &[u8; 16], iters: u32) -> Result<LessSafeKey> {
    let mut k = [0u8; 32];
    let it = NonZeroU32::new(iters).ok_or(MeshError("bad_iterations"))?;
    pbkdf2::derive(
        pbkdf2::PBKDF2_HMAC_SHA256,
        it,
        salt,
        pass.as_bytes(),
        &mut k,
    );
    Ok(LessSafeKey::new(
        UnboundKey::new(&AES_256_GCM, &k).map_err(|_| MeshError("kdf"))?,
    ))
}

/// Everything a restore writes.
#[derive(Debug)]
pub struct BrainContents {
    /// SQLite database bytes.
    pub db: Vec<u8>,
    /// Master key (32 bytes) or empty when the node holds only namespace keys.
    pub master_key: Vec<u8>,
    /// Identity PKCS#8.
    pub identity: Vec<u8>,
    /// Config text.
    pub config: String,
}

/// Exports `store` to a `.nxbrain` byte string.
///
/// `master_key`: the 32-byte master key (the caller loaded it); `identity_pkcs8`: the node key;
/// `config_text`: `nexus-mesh.toml`; `iterations`: normally [`ITERATIONS`].
pub fn export(
    store: &Store,
    master_key: &[u8],
    identity_pkcs8: &[u8],
    config_text: &str,
    pass: &str,
    iterations: u32,
) -> Result<Vec<u8>> {
    check_pass(pass)?;
    if !(100_000..=10_000_000).contains(&iterations) {
        return Err(MeshError("bad_iterations"));
    }
    // Consistent snapshot of the live database into a private temporary folder.
    let tmpdir = std::env::temp_dir().join(format!("nxbrain-{}", hex::encode(rand16()?)));
    std::fs::create_dir(&tmpdir).map_err(|_| MeshError("io"))?;
    let snap = tmpdir.join("snap.db");
    let res = (|| {
        // SECURITY: the path is bound as a parameter, never spliced into SQL (CWE-89).
        store
            .conn()
            .execute(
                "VACUUM INTO ?1",
                rusqlite::params![snap.to_string_lossy().to_string()],
            )
            .map_err(|_| MeshError("store"))?;
        std::fs::read(&snap).map_err(|_| MeshError("io"))
    })();
    let _ = std::fs::remove_dir_all(&tmpdir);
    let db = res?;
    let mut pt = Vec::with_capacity(db.len() + 4096);
    frame::put_field(&mut pt, &db)?;
    frame::put_field(&mut pt, master_key)?;
    frame::put_field(&mut pt, identity_pkcs8)?;
    frame::put_field(&mut pt, config_text.as_bytes())?;
    let salt = rand16()?;
    let mut nonce = [0u8; 12];
    SystemRandom::new()
        .fill(&mut nonce)
        .map_err(|_| MeshError("rng"))?;
    let mut header = Vec::with_capacity(40);
    header.extend_from_slice(MAGIC);
    header.extend_from_slice(&iterations.to_le_bytes());
    header.extend_from_slice(&salt);
    header.extend_from_slice(&nonce);
    let key = derive(pass, &salt, iterations)?;
    key.seal_in_place_append_tag(
        Nonce::assume_unique_for_key(nonce),
        Aad::from(&header),
        &mut pt,
    )
    .map_err(|_| MeshError("seal"))?;
    header.extend_from_slice(&pt);
    Ok(header)
}

fn rand16() -> Result<[u8; 16]> {
    let mut s = [0u8; 16];
    SystemRandom::new()
        .fill(&mut s)
        .map_err(|_| MeshError("rng"))?;
    Ok(s)
}

/// Decrypts a `.nxbrain`. Errors: `brain_format`, `bad_iterations`, `brain_open` (wrong
/// passphrase or tampered file; deliberately not distinguished, CWE-209).
pub fn open(bytes: &[u8], pass: &str) -> Result<BrainContents> {
    check_pass(pass)?;
    if bytes.len() < 40 + 16 || &bytes[..8] != MAGIC || bytes.len() as u64 > MAX_BRAIN {
        return Err(MeshError("brain_format"));
    }
    let iters = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
    if !(100_000..=10_000_000).contains(&iters) {
        return Err(MeshError("bad_iterations"));
    }
    let mut salt = [0u8; 16];
    salt.copy_from_slice(&bytes[12..28]);
    let mut nonce = [0u8; 12];
    nonce.copy_from_slice(&bytes[28..40]);
    let key = derive(pass, &salt, iters)?;
    let mut buf = bytes[40..].to_vec();
    let pt = key
        .open_in_place(
            Nonce::assume_unique_for_key(nonce),
            Aad::from(&bytes[..40]),
            &mut buf,
        )
        .map_err(|_| MeshError("brain_open"))?;
    let mut rd = FieldReader::new(pt);
    let (db, mk, id, cfg) = (
        rd.field()?.to_vec(),
        rd.field()?.to_vec(),
        rd.field()?.to_vec(),
        rd.field()?.to_vec(),
    );
    if !rd.done() || !(mk.is_empty() || mk.len() == 32) {
        return Err(MeshError("brain_format"));
    }
    Ok(BrainContents {
        db,
        master_key: mk,
        identity: id,
        config: String::from_utf8(cfg).map_err(|_| MeshError("brain_format"))?,
    })
}

/// Restores a backup into an empty mesh folder: `mesh.db`, `master.key`, `identity.pk8`,
/// `nexus-mesh.toml`. Refuses when any of them exists (never overwrites, CWE-73).
pub fn restore(bytes: &[u8], pass: &str, dir: &Path) -> Result<()> {
    let c = open(bytes, pass)?;
    let files = ["mesh.db", "master.key", "identity.pk8", "nexus-mesh.toml"];
    if files.iter().any(|f| dir.join(f).exists()) {
        return Err(MeshError("restore_target_not_empty"));
    }
    // Validate before writing anything.
    crate::identity::MeshIdentity::from_pkcs8(&c.identity)?;
    crate::config::MeshConfig::parse(&c.config)?;
    // SECURITY: the store and both keys are owner-only from their first byte, on Windows too (CWE-732).
    crate::write_private(&dir.join("mesh.db"), &c.db)?;
    if !c.master_key.is_empty() {
        crate::write_private(&dir.join("master.key"), &c.master_key)?;
    }
    crate::write_private(&dir.join("identity.pk8"), &c.identity)?;
    crate::write_atomic(&dir.join("nexus-mesh.toml"), c.config.as_bytes())?;
    Ok(())
}
