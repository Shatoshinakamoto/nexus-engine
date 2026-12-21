//! Fourth mode Domain VI CAP-236: the mesh master key sealed by the machine's TPM 2.0
//! (`nexus_mesh::hwkey`, feature `tpm`, Windows only). Windows + TPM only; on any other build
//! this file compiles to nothing, so a cloud run can never tick CAP-236. Run on the owner's PC:
//!
//! ```text
//! cargo test -p nexus-mesh --features tpm --test fourth_mode_mesh_tpm -- --nocapture --test-threads=1
//! ```
//!
//! Security: uses two fixed test key names (`NEXUS-Mesh-fmpc13-it-a|b-ecdh*`) in the Platform Crypto
//! Provider, so repeated runs reuse them instead of piling up keys; temp folders are removed.
//!
//! Security: test-only code, never shipped in a binary or package (NIST SP 800-218 PW.8 developer testing).
#![cfg(all(windows, feature = "tpm"))]

use nexus_mesh::hwkey::{load_master, open_tpm, wrap};

/// CAP-236: Hardware-sealed mesh master key: with key_protection = "tpm" the 32-byte master key is wrapped to a non-exportable TPM 2.0 ECDH key (P-384, P-256 fallback; HKDF-SHA-384 + AES-256-GCM) and only the wrapped blob is stored; first open creates it, a reopen unwraps the same key without rewriting the blob, the blob never holds the key in the clear, and a different TPM key (a copied folder on another machine) is refused with tpm_unseal while the original still opens.
#[test]
fn cap236_tpm_sealed_master_key() {
    let dir = std::env::temp_dir().join(format!("nexus-fmpc13-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let blob_path = dir.join("master.key.tpm");
    let a = open_tpm("fmpc13-it-a").expect("TPM ECDH key (P-384 or P-256)");
    assert_eq!(a.kind(), "tpm");
    // First open creates and seals.
    let k1 = load_master(&blob_path, a.as_ref()).unwrap();
    let blob1 = std::fs::read(&blob_path).unwrap();
    let p = wrap::parse(&blob1).unwrap();
    eprintln!(
        "CAP-236: curve {:?}, kdf {:?}, blob {} B",
        p.curve,
        p.kdf,
        blob1.len()
    );
    assert!(
        !blob1.windows(32).any(|w| w == k1),
        "key never stored in the clear"
    );
    // Reopen: same key, blob untouched.
    let k2 = load_master(&blob_path, a.as_ref()).unwrap();
    assert_eq!(k1, k2);
    assert_eq!(
        std::fs::read(&blob_path).unwrap(),
        blob1,
        "reopen does not reseal"
    );
    // A different TPM key stands in for the same folder copied to another machine.
    let b = open_tpm("fmpc13-it-b").unwrap();
    assert_eq!(
        load_master(&blob_path, b.as_ref()).unwrap_err().0,
        "tpm_unseal"
    );
    // The original key still opens it (the refusal came from the key, not the file).
    assert_eq!(load_master(&blob_path, a.as_ref()).unwrap(), k1);
    // A changed byte is refused.
    let mut bad = blob1.clone();
    let last = bad.len() - 1;
    bad[last] ^= 1;
    std::fs::write(&blob_path, &bad).unwrap();
    assert!(load_master(&blob_path, a.as_ref()).is_err());
    let _ = std::fs::remove_dir_all(&dir);
}
