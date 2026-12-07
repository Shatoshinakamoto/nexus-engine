//! master_list_vectors -- the desktop core verifies the master's signed lists byte for byte as the master registry
//! signs them (ADR-032 phase 5). The vectors in tests/data/master/ were made by the registry's own signer
//! (make_vectors.mjs, fixed TEST-ONLY seeds), so a mismatch in canonical JSON or signing shows up here.
//!
//! Security checks: tampered lists, another root key, the wrong kind, expired and future lists, and an expired
//! certificate are all refused (CWE-345, CWE-347, CWE-294).

use base64::Engine as _;
use nexus_p2p_core::master_list::{
    master_source, master_stuns_from, verify_master_list, VerifyError,
};
use std::fs;

fn data(name: &str) -> String {
    fs::read_to_string(format!(
        "{}/tests/data/master/{name}",
        env!("CARGO_MANIFEST_DIR")
    ))
    .unwrap()
}

fn root() -> ([u8; 32], i64, String) {
    let k: serde_json::Value = serde_json::from_str(&data("keys.json")).unwrap();
    let b64 = k["root_public_key"].as_str().unwrap().to_string();
    let b = base64::engine::general_purpose::STANDARD
        .decode(&b64)
        .unwrap();
    let mut a = [0u8; 32];
    a.copy_from_slice(&b);
    (a, k["now"].as_i64().unwrap(), b64)
}

#[test]
fn registry_signed_list_verifies() {
    let (r, now, _) = root();
    let (items, exp) =
        verify_master_list(&data("stuns-ok.json"), &[r], "stuns_list", now + 10).unwrap();
    assert_eq!(items.len(), 2);
    assert_eq!(exp, now + 3600);
    // Odd strings (control characters, quotes, backslash, non-ASCII, U+2028) canonicalize to the same bytes.
    assert!(verify_master_list(&data("stuns-odd.json"), &[r], "stuns_list", now).is_ok());
    // A second root key during rotation: either may vouch.
    assert!(verify_master_list(&data("stuns-ok.json"), &[[7u8; 32], r], "stuns_list", now).is_ok());
}

#[test]
fn tampered_or_foreign_lists_are_refused() {
    let (r, now, _) = root();
    let ok = data("stuns-ok.json");
    let tampered = ok.replace("\"port\":3478", "\"port\":3477");
    assert_eq!(
        verify_master_list(&tampered, &[r], "stuns_list", now),
        Err(VerifyError::BadSig)
    );
    let cert_tampered = ok.replace("\"not_after\":", "\"not_after\":1");
    assert!(matches!(
        verify_master_list(&cert_tampered, &[r], "stuns_list", now),
        Err(VerifyError::BadCert) | Err(VerifyError::Malformed)
    ));
    assert_eq!(
        verify_master_list(&data("stuns-other-root.json"), &[r], "stuns_list", now),
        Err(VerifyError::BadCert)
    );
    assert_eq!(
        verify_master_list(&data("gateways-ok.json"), &[r], "stuns_list", now),
        Err(VerifyError::WrongKind)
    );
    // Duplicate key smuggling: refused before any signature check.
    let dup = ok.replacen("{\"list\":", "{\"sig\":\"x\",\"list\":", 1);
    assert_eq!(
        verify_master_list(&dup, &[r], "stuns_list", now),
        Err(VerifyError::Malformed)
    );
    assert_eq!(
        verify_master_list("not json", &[r], "stuns_list", now),
        Err(VerifyError::Malformed)
    );
}

#[test]
fn time_windows_are_enforced() {
    let (r, now, _) = root();
    let ok = data("stuns-ok.json");
    assert_eq!(
        verify_master_list(&ok, &[r], "stuns_list", now + 3600),
        Err(VerifyError::ListExpired)
    );
    assert_eq!(
        verify_master_list(&ok, &[r], "stuns_list", now - 301),
        Err(VerifyError::ListExpired)
    );
    // The certificate began a day before `now` and lasts 90 days.
    assert_eq!(
        verify_master_list(&ok, &[r], "stuns_list", now - 86401),
        Err(VerifyError::CertExpired)
    );
    assert_eq!(
        verify_master_list(&ok, &[r], "stuns_list", now + 89 * 86400),
        Err(VerifyError::CertExpired)
    );
}

#[test]
fn page_view_and_setup_preset() {
    let (_, now, b64) = root();
    let src = master_source(&format!(
        "P2P_MASTER_REGISTRY_URL=https://registry.example.org\nP2P_MASTER_ROOT_KEYS={b64}\n"
    ));
    let v = master_stuns_from(&src, &data("stuns-ok.json"), now);
    assert_eq!(v.state, "ok");
    assert_eq!(v.registry, "registry.example.org");
    assert_eq!(v.preset, "stun1.example.org:3478,203.0.113.7:3479");
    assert_eq!(v.servers[0].operator, "project");
    let bad = master_stuns_from(&src, &data("stuns-other-root.json"), now);
    assert_eq!(bad.state, "error");
    assert!(bad.servers.is_empty() && bad.preset.is_empty());
    assert!(bad.error.contains("signature"));
}
