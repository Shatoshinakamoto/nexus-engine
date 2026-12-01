// =============================================================================
// File: crates/nexus-p2p-profile/tests/advert_fields_vectors.rs
// Security: NIST SP 800-53 SI-10 / IA-5, CWE-20, CWE-295, CWE-347.
// Purpose: Replays P2P-AI's shared discovery vectors for the optional signed
//          advert fields added by P2P-AI ADR-037 on 2026-12-01:
//          `offers` (exactly {"sandbox": bool}) and `tls_pin_sha256` (exactly
//          64 lowercase hex). Accepted vectors must verify and expose the
//          field; every refused vector must fail with `bad_shape`.
// Inputs: `tests/vectors/p2p-ai-advert-fields.json`, a verbatim subset of
//         P2P-AI `decentralized/protocol/vectors/vectors.json` (keys `now`,
//         `advert_offers`, `advert_offers_refused`, `advert_tls_pin`,
//         `advert_tls_pin_refused`; source file SHA-256
//         9225f63e7d994c3d8d0b981ad8959c5cdec2ab11bed6fa372e8af6187e9c36fc at
//         P2P-AI main e655253f). Refresh it by copying those keys again.
// Dependencies: serde_json (workspace, already used by these tests).
// =============================================================================

use nexus_p2p_profile::verify_p2p_advert;
use serde_json::Value;

/// Loads the vendored vector subset; panics (test failure) if it is missing or malformed.
fn vectors() -> Value {
    serde_json::from_str(include_str!("vectors/p2p-ai-advert-fields.json"))
        .expect("vector file is JSON")
}

/// Runs every refused case under `key` and checks it fails closed with `bad_shape`.
fn assert_all_refused(v: &Value, key: &str, now: i64) {
    let cases = v[key].as_array().expect("refused list");
    assert!(!cases.is_empty(), "{key} has no cases");
    for c in cases {
        let name = c["name"].as_str().unwrap_or("?");
        let text = c["text"].as_str().expect("case text");
        assert_eq!(
            verify_p2p_advert(text, now, false).map(|_| ()),
            Err("bad_shape"),
            "{key}/{name} must be refused with bad_shape"
        );
    }
}

#[test]
fn accepts_signed_offers_sandbox() {
    let v = vectors();
    let now = v["now"].as_i64().unwrap();
    let ad = verify_p2p_advert(v["advert_offers"].as_str().unwrap(), now, false)
        .expect("advert_offers must verify");
    assert!(ad.offers_sandbox);
    assert_eq!(ad.tls_pin_sha256, None);
}

#[test]
fn accepts_signed_tls_pin() {
    let v = vectors();
    let now = v["now"].as_i64().unwrap();
    let text = v["advert_tls_pin"].as_str().unwrap();
    let ad = verify_p2p_advert(text, now, false).expect("advert_tls_pin must verify");
    let expected: Value = serde_json::from_str(text).unwrap();
    assert_eq!(
        ad.tls_pin_sha256.as_deref(),
        expected["tls_pin_sha256"].as_str()
    );
    assert_eq!(
        ad.offers_sandbox,
        expected["offers"]["sandbox"].as_bool().unwrap_or(false)
    );
}

#[test]
fn refuses_malformed_offers() {
    let v = vectors();
    assert_all_refused(&v, "advert_offers_refused", v["now"].as_i64().unwrap());
}

#[test]
fn refuses_malformed_tls_pin() {
    let v = vectors();
    assert_all_refused(&v, "advert_tls_pin_refused", v["now"].as_i64().unwrap());
}

#[test]
fn tampering_with_the_new_fields_breaks_the_signature() {
    // SECURITY: the fields are inside the signed body; flipping one must fail Ed25519 (CWE-347).
    let v = vectors();
    let now = v["now"].as_i64().unwrap();
    let flipped = v["advert_offers"]
        .as_str()
        .unwrap()
        .replace("\"sandbox\":true", "\"sandbox\":false");
    assert_eq!(
        verify_p2p_advert(&flipped, now, false).map(|_| ()),
        Err("bad_signature")
    );
}
