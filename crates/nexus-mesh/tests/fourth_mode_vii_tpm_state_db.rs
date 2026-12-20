//! Fourth mode Domain VII CAP-280: the SQLite-NX state database encrypted page by page
//! (AES-256-GCM) with a database key sealed by the machine's TPM 2.0 (`nexus_mesh::hwdb`, features
//! `tpm` + `sqlite-nx`, Windows only). On any other build this file compiles to nothing, so a cloud
//! run can never tick CAP-280. Run on the owner's PC (FM-PC-VII-3):
//!
//! ```text
//! cargo test -p nexus-mesh --features tpm,sqlite-nx --test fourth_mode_vii_tpm_state_db -- --nocapture --test-threads=1
//! ```
//!
//! Security: two fixed test key names (`NEXUS-Mesh-fmpcvii3-a|b-ecdh*`) in the Platform Crypto
//! Provider, reused across runs; temp folders are removed. No real data is used.
//!
//! Security: test-only code, never shipped in a binary or package (NIST SP 800-218 PW.8 developer testing).
#![cfg(all(windows, feature = "tpm", feature = "sqlite-nx"))]

use nexus_mesh::hwdb::{open_state_db, save_state_db};
use nexus_mesh::hwkey::open_tpm;
use nexus_store::sqlite_nx::ledger::ClaimInput;
use nexus_store::sqlite_nx::SqliteNx;

/// CAP-280: Hardware-encrypted SQLite page codec: a SQLite-NX state database is written as a page-encrypted image (AES-256-GCM per SQLite page, header and page index authenticated) keyed by a database key sealed to a non-exportable TPM 2.0 ECDH key; no plaintext row or key reaches the disk, a reopen through the TPM gives identical query results and an intact ledger chain, a different TPM key (the files copied to another machine) is refused with tpm_unseal, a changed page byte is refused, and a missing key blob is refused instead of creating a new key.
#[test]
fn cap280_tpm_keyed_page_encrypted_state_db() {
    let dir = std::env::temp_dir().join(format!("nexus-fmpcvii3-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let (img, kb) = (dir.join("state.db.nxpc"), dir.join("state.key.tpm"));
    let a = open_tpm("fmpcvii3-a").expect("TPM ECDH key (P-384 or P-256)");
    let db = SqliteNx::open_in_memory(b"fmpc-vii3-ledger-chain-key-32-bytes!").unwrap();
    for i in 0..200 {
        let c = ClaimInput {
            subject: format!("s{i}"),
            predicate: "p".into(),
            object: "plaintext-row-marker".into(),
            valid_from: 0,
            valid_until: None,
            span: None,
        };
        db.record_claim("t", &c, 10 + i).unwrap();
    }
    save_state_db(&db, &img, &kb, a.as_ref(), &[0x42; 16]).unwrap();
    let disk = std::fs::read(&img).unwrap();
    let key_blob = std::fs::read(&kb).unwrap();
    eprintln!(
        "CAP-280: image {} B, sealed key {} B",
        disk.len(),
        key_blob.len()
    );
    assert!(
        !disk.windows(20).any(|w| w == b"plaintext-row-marker"),
        "no plaintext row on disk"
    );
    assert!(
        !disk.windows(16).any(|w| w == b"SQLite format 3\0"),
        "no plaintext SQLite header on disk"
    );
    let re = open_state_db(
        &img,
        &kb,
        a.as_ref(),
        b"fmpc-vii3-ledger-chain-key-32-bytes!",
    )
    .unwrap();
    assert_eq!(
        re.claims_as_of("t", "s123", None, 1, 1000).unwrap(),
        db.claims_as_of("t", "s123", None, 1, 1000).unwrap()
    );
    assert!(re.verify_chain("t").unwrap().broken.is_empty());
    // Same files, another TPM key: stands in for the folder copied to another machine.
    let b = open_tpm("fmpcvii3-b").unwrap();
    assert_eq!(
        open_state_db(
            &img,
            &kb,
            b.as_ref(),
            b"fmpc-vii3-ledger-chain-key-32-bytes!"
        )
        .err()
        .unwrap()
        .0,
        "tpm_unseal"
    );
    // A changed page byte is refused (authenticated pages).
    let mut bad = disk.clone();
    let n = bad.len();
    bad[n / 2] ^= 1;
    std::fs::write(&img, &bad).unwrap();
    assert_eq!(
        open_state_db(
            &img,
            &kb,
            a.as_ref(),
            b"fmpc-vii3-ledger-chain-key-32-bytes!"
        )
        .err()
        .unwrap()
        .0,
        "db_codec"
    );
    std::fs::write(&img, &disk).unwrap();
    assert!(open_state_db(
        &img,
        &kb,
        a.as_ref(),
        b"fmpc-vii3-ledger-chain-key-32-bytes!"
    )
    .is_ok());
    // A missing key blob is refused, never replaced by a fresh key.
    std::fs::remove_file(&kb).unwrap();
    assert_eq!(
        open_state_db(
            &img,
            &kb,
            a.as_ref(),
            b"fmpc-vii3-ledger-chain-key-32-bytes!"
        )
        .err()
        .unwrap()
        .0,
        "db_key_missing"
    );
    let _ = std::fs::remove_dir_all(&dir);
}
