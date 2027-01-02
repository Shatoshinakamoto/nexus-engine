//! **Not connected (PRC-78):** no program, route or page uses this module yet; only its tests or examples do.
// =============================================================================
// File: crates/nexus-mesh/src/hwdb.rs
// Purpose: Hardware-keyed encrypted SQLite-NX state database (encyclopedia CAP-280): the
//          SQLite-NX page codec (`nexus_store::sqlite_nx::page_codec`, AES-256-GCM per SQLite
//          page) keyed by a 32-byte database key that is itself sealed by a hardware `Sealer`
//          (the machine's TPM 2.0 on Windows, `hwkey::open_tpm`, the same scheme as CAP-236).
//          `save_state_db` writes `<name>.nxpc` (page-encrypted image) and keeps the sealed key
//          in a separate blob; `open_state_db` unseals the key in the TPM and opens the image in
//          memory only. Copying both files to another machine gives nothing: no other TPM can
//          unseal the key.
// Inputs:  an open SqliteNx database; file paths chosen by the operator (not by a remote
//          caller); a Sealer. Outputs: two files on disk; a decrypted in-memory database.
// Trust boundaries: the files on disk are untrusted on read (size-checked, authenticated);
//          the TPM is trusted to keep its private key non-exportable.
// Security controls: NIST SC-28 (data at rest), SC-12 / SP 800-57 (key sealed by hardware),
//          SC-13 / SP 800-38D (AES-256-GCM via ring, fresh CSPRNG nonce per page), CWE-345
//          (every page and the header authenticated), CWE-312 (no plaintext page or key on disk),
//          CWE-400 (image read capped at MAX_IMAGE_BYTES), CWE-732 (owner-only files via
//          `restrict_file`), fail closed on any unseal/decrypt error (CWE-636).
// Build:   cargo feature `sqlite-nx` (pulls `nexus-store/sqlite-nx`); the TPM sealer also needs
//          feature `tpm` on Windows. Verified on the owner's PC (FM-PC-VII-3).
// Dependencies: nexus-store (workspace), ring via the page codec; no new crate.
// =============================================================================

use crate::hwkey::{load_master, Sealer};
use crate::{MeshError, Result};
use nexus_store::sqlite_nx::SqliteNx;
use std::path::Path;

/// Largest encrypted image read back (CWE-400): 1 GiB is far above any agent state database.
pub const MAX_IMAGE_BYTES: u64 = 1 << 30;

/// Writes `db` as a page-encrypted image at `image_path`, keyed by the database key sealed at
/// `key_blob_path` (created and sealed by `sealer` on first use).
///
/// * `db_id`: 16 bytes bound into every page's associated data (a per-database identifier).
///
/// Errors: the sealer's codes (`tpm_unseal`, `hardware_key_unavailable`, ...), `db_codec`, `io`.
///
/// Security: the key exists in memory only for the call (CWE-312); the image is written
/// atomically and made owner-only (CWE-732).
pub fn save_state_db(
    db: &SqliteNx,
    image_path: &Path,
    key_blob_path: &Path,
    sealer: &dyn Sealer,
    db_id: &[u8; 16],
) -> Result<()> {
    let k = load_master(key_blob_path, sealer)?;
    let blob = db
        .export_encrypted(&k, db_id)
        .map_err(|_| MeshError("db_codec"))?;
    crate::write_atomic(image_path, &blob)?;
    crate::restrict_file(image_path);
    Ok(())
}

/// Opens a page-encrypted state database written by [`save_state_db`]. The database key is
/// unsealed by `sealer`; the decrypted image lives only in memory.
///
/// * `seal_key`: the SQLite-NX ledger chain key (as for `SqliteNx::open`).
///
/// Errors: `db_missing` (no image), `db_too_large`, the sealer's codes (a key sealed by
/// another TPM gives `tpm_unseal`), `db_codec` (any changed, swapped or dropped page, or a
/// wrong key), `io`.
///
/// Security: fail closed; nothing is decrypted to disk (CWE-312, NIST SC-28).
pub fn open_state_db(
    image_path: &Path,
    key_blob_path: &Path,
    sealer: &dyn Sealer,
    seal_key: &[u8],
) -> Result<SqliteNx> {
    let meta = match std::fs::metadata(image_path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Err(MeshError("db_missing")),
        Err(_) => return Err(MeshError("io")),
    };
    if meta.len() > MAX_IMAGE_BYTES {
        return Err(MeshError("db_too_large"));
    }
    // An absent key blob must not create a fresh key (that would silently "open" nothing).
    if !key_blob_path.exists() {
        return Err(MeshError("db_key_missing"));
    }
    let k = load_master(key_blob_path, sealer)?;
    let blob = std::fs::read(image_path).map_err(|_| MeshError("io"))?;
    SqliteNx::open_encrypted(&blob, &k, seal_key).map_err(|_| MeshError("db_codec"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use nexus_store::sqlite_nx::ledger::ClaimInput;
    use ring::aead::{Aad, LessSafeKey, Nonce, UnboundKey, AES_256_GCM};

    /// Software stand-in for the TPM (cloud unit tests only): AES-256-GCM under a key held in memory.
    struct SoftSealer([u8; 32]);
    impl Sealer for SoftSealer {
        fn kind(&self) -> &'static str {
            "soft-test"
        }
        fn seal(&self, key: &[u8; 32]) -> Result<Vec<u8>> {
            let k = LessSafeKey::new(UnboundKey::new(&AES_256_GCM, &self.0).unwrap());
            let mut out = key.to_vec();
            k.seal_in_place_append_tag(
                Nonce::assume_unique_for_key([0; 12]),
                Aad::empty(),
                &mut out,
            )
            .unwrap();
            Ok(out)
        }
        fn unseal(&self, blob: &[u8]) -> Result<[u8; 32]> {
            let k = LessSafeKey::new(UnboundKey::new(&AES_256_GCM, &self.0).unwrap());
            let mut b = blob.to_vec();
            let p = k
                .open_in_place(Nonce::assume_unique_for_key([0; 12]), Aad::empty(), &mut b)
                .map_err(|_| MeshError("tpm_unseal"))?;
            p.try_into().map_err(|_| MeshError("tpm_unseal"))
        }
    }

    #[test]
    fn soft_sealed_state_db_round_trip_and_refusals() {
        let dir = std::env::temp_dir().join(format!("nexus-hwdb-unit-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let (img, kb) = (dir.join("state.db.nxpc"), dir.join("state.key.tpm"));
        let a = SoftSealer([1; 32]);
        let db = SqliteNx::open_in_memory(b"unit-test-ledger-chain-key-32-bytes!").unwrap();
        for i in 0..50 {
            let c = ClaimInput {
                subject: format!("s{i}"),
                predicate: "p".into(),
                object: "plain-secret-text".into(),
                valid_from: 0,
                valid_until: None,
                span: None,
            };
            db.record_claim("t", &c, 10 + i).unwrap();
        }
        assert_eq!(
            open_state_db(&img, &kb, &a, b"unit-test-ledger-chain-key-32-bytes!")
                .err()
                .unwrap()
                .0,
            "db_missing"
        );
        save_state_db(&db, &img, &kb, &a, &[3; 16]).unwrap();
        let disk = std::fs::read(&img).unwrap();
        assert!(!disk.windows(17).any(|w| w == b"plain-secret-text"));
        let re = open_state_db(&img, &kb, &a, b"unit-test-ledger-chain-key-32-bytes!").unwrap();
        assert_eq!(
            re.claims_as_of("t", "s7", None, 1, 1000).unwrap(),
            db.claims_as_of("t", "s7", None, 1, 1000).unwrap()
        );
        assert_eq!(
            open_state_db(
                &img,
                &kb,
                &SoftSealer([2; 32]),
                b"unit-test-ledger-chain-key-32-bytes!"
            )
            .err()
            .unwrap()
            .0,
            "tpm_unseal"
        );
        let mut bad = disk.clone();
        let n = bad.len();
        bad[n - 5] ^= 1;
        std::fs::write(&img, &bad).unwrap();
        assert_eq!(
            open_state_db(&img, &kb, &a, b"unit-test-ledger-chain-key-32-bytes!")
                .err()
                .unwrap()
                .0,
            "db_codec"
        );
        std::fs::remove_file(&kb).unwrap();
        assert_eq!(
            open_state_db(&img, &kb, &a, b"unit-test-ledger-chain-key-32-bytes!")
                .err()
                .unwrap()
                .0,
            "db_key_missing"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}
