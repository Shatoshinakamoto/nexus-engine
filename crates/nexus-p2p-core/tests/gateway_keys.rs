//! Tests for the Gateway view's API key client (src/keys.rs), without a gateway.
//!
//! Trust boundaries exercised: the name, cap, trust level and key id from the webview are allow-listed (CWE-20); only
//! user keys can be requested (NIST AC-6); the root admin key cannot be deleted; the gateway's answers are joined into
//! fixed rows with bounded text (CWE-400, CWE-79); the key file is written new and owner-only (CWE-59, CWE-522). The
//! live path is tested on the PC against a real gateway.

use nexus_p2p_core::admin::AdminError;
use nexus_p2p_core::issue::{write_owner_only, WriteError};
use nexus_p2p_core::keys::{create_body, key_file_text, key_id_ok, name_ok, parse_keys, MAX_CAP};
use std::fs;

#[test]
fn names_ids_and_bodies() {
    assert!(name_ok("alice@example.org"));
    assert!(name_ok("Team 7_b-c"));
    assert!(!name_ok(""));
    assert!(!name_ok(&"a".repeat(65)));
    assert!(!name_ok("alice\nadmin"));
    assert!(!name_ok("<script>"));
    assert!(key_id_ok("k0123456789"));
    assert!(
        !key_id_ok("admin-root"),
        "the root key is never deletable from the app"
    );
    assert!(!key_id_ok("k0123456789/data"));
    assert!(!key_id_ok("K0123456789"));
    let b: serde_json::Value =
        serde_json::from_str(&create_body("alice", Some(5000), Some("trusted")).unwrap()).unwrap();
    assert_eq!(b["role"], "user", "only user keys are made from the app");
    assert_eq!(b["monthly_token_cap"], 5000);
    assert_eq!(b["min_trust"], "trusted");
    let d: serde_json::Value =
        serde_json::from_str(&create_body("bob", None, None).unwrap()).unwrap();
    assert!(d.get("monthly_token_cap").is_none() && d.get("min_trust").is_none());
    assert!(matches!(
        create_body("bob", Some(-1), None),
        Err(AdminError::Invalid(_))
    ));
    assert!(matches!(
        create_body("bob", Some(MAX_CAP + 1), None),
        Err(AdminError::Invalid(_))
    ));
    assert!(matches!(
        create_body("bob", None, Some("admin")),
        Err(AdminError::Invalid(_))
    ));
    assert!(matches!(
        create_body("bad\u{0}", None, None),
        Err(AdminError::Invalid(_))
    ));
}

#[test]
fn keys_and_usage_are_joined_and_bounded() {
    let long = "x".repeat(300);
    let keys = format!(
        r#"{{"keys":[
          {{"id":"admin-root","name":"root","role":"admin","monthly_cap":null,"rps":null,"models":null,"min_trust":"trusted"}},
          {{"id":"k0123456789","name":"alice\u0007{long}","role":"user","monthly_cap":100000,"rps":null,"models":null,"min_trust":"public"}},
          {{"name":"no id"}}]}}"#
    );
    let usage = r#"{"usage":[{"key_id":"k0123456789","total_tokens":420,"requests":3},{"key_id":"admin-root","total_tokens":0,"requests":0}]}"#;
    let rows = parse_keys(&keys, usage).unwrap();
    assert_eq!(rows.len(), 2, "an entry without an id is dropped");
    assert_eq!(rows[0].monthly_cap, None);
    let a = &rows[1];
    assert_eq!(
        (a.total_tokens, a.requests, a.monthly_cap),
        (420, 3, Some(100000))
    );
    assert_eq!(a.min_trust, "public");
    assert!(
        a.name.starts_with("alice") && a.name.chars().count() == 64 && !a.name.contains('\u{7}')
    );
    assert!(matches!(
        parse_keys("<html>", usage),
        Err(AdminError::Answer)
    ));
}

#[test]
fn key_file_is_new_and_owner_only() {
    let d = std::env::temp_dir().join(format!("p2p-keys-{}", std::process::id()));
    let _ = fs::remove_dir_all(&d);
    fs::create_dir_all(&d).unwrap();
    let p = d.join("alice.key");
    let text = key_file_text("alice", "k0123456789", "p2p-dummy_not_a_secret");
    assert!(text.contains("P2P_API_KEY=p2p-dummy_not_a_secret\n"));
    write_owner_only(&p, &text).unwrap();
    assert_eq!(fs::read_to_string(&p).unwrap(), text);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            fs::metadata(&p).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }
    assert_eq!(
        write_owner_only(&p, "again"),
        Err(WriteError::Exists),
        "never overwrites"
    );
    assert_eq!(
        write_owner_only(std::path::Path::new("rel.key"), "x"),
        Err(WriteError::Relative)
    );
    let _ = fs::remove_dir_all(&d);
}
