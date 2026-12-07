//! Tests for the Gateway view's node approval client (src/admin.rs), without a gateway.
//!
//! Trust boundaries exercised: values from the webview (peer id, trust level) are allow-listed (CWE-20); the
//! gateway's answer is parsed into fixed types and other people's node names are bounded (CWE-400, CWE-79); the admin
//! key never shows in debug output or errors (CWE-532). The certificate is the throwaway test CA also used in
//! join_issue.rs; the admin key is a fixed dummy. The live path is tested on the PC against a real gateway.

use nexus_p2p_core::admin::{
    api_port, approve_body, parse_attached, peer_id_ok, Admin, AdminError,
};
use std::fs;

const PEER: &str = "0123456789abcdef0123456789abcdef01234567";
const KEY: &str = "dummy-admin-key-not-a-secret-0123456789";
const CA: &str = include_str!("data/test-ca.pem");

#[test]
fn peer_ids_and_bodies() {
    assert!(peer_id_ok(PEER));
    assert!(!peer_id_ok(&PEER.to_uppercase()));
    assert!(!peer_id_ok(&PEER[..39]));
    assert!(!peer_id_ok("../../v1/admin/keys/0123456789abcdef0123"));
    assert_eq!(
        approve_body(PEER, None).unwrap(),
        format!("{{\"peer_id\":\"{PEER}\"}}")
    );
    assert!(approve_body(PEER, Some("trusted"))
        .unwrap()
        .contains("\"trust\":\"trusted\""));
    assert!(matches!(
        approve_body(PEER, Some("root")),
        Err(AdminError::Invalid(_))
    ));
    assert!(matches!(
        approve_body("not-a-peer", None),
        Err(AdminError::Invalid(_))
    ));
}

#[test]
fn attached_answer_is_typed_and_bounded() {
    let long = "x".repeat(500);
    let body = format!(
        r#"{{"approval_required":true,"nodes":[
          {{"peer_id":"{PEER}","node_name":"alice\u0007{long}","capabilities_received":true,"routed":false,
            "approved":false,"claimed":{{"vram_gb":24,"ram_gb":64,"cpu_cores":16}},"models":["qwen2.5-coder:7b"],"last_seen_s":3}},
          {{"peer_id":"BAD","node_name":"evil"}}],
          "approvals":[]}}"#
    );
    let a = parse_attached(&body).unwrap();
    assert!(a.approval_required);
    assert_eq!(a.nodes.len(), 1, "the malformed peer id is dropped");
    let n = &a.nodes[0];
    assert_eq!(n.approved, Some(false));
    assert_eq!(n.claimed.vram_gb, 24.0);
    assert!(
        n.node_name.starts_with("alice")
            && n.node_name.chars().count() == 80
            && !n.node_name.contains('\u{7}')
    );
    assert!(matches!(parse_attached("<html>"), Err(AdminError::Answer)));
}

#[test]
fn api_port_from_env() {
    assert_eq!(api_port(""), 8080);
    assert_eq!(api_port("GATEWAY_API_PORT=18080\n"), 18080);
    assert_eq!(api_port("GATEWAY_API_PORT=nope\n"), 8080);
}

#[test]
fn setup_folder_checks_and_no_key_in_output() {
    let d = std::env::temp_dir().join(format!("p2p-admin-{}", std::process::id()));
    let _ = fs::remove_dir_all(&d);
    fs::create_dir_all(d.join("secrets")).unwrap();
    fs::create_dir_all(d.join("tls/ca")).unwrap();
    assert!(
        matches!(Admin::from_setup(&d), Err(AdminError::Setup(_))),
        "no .env"
    );
    // Port 9 (discard) on loopback: nothing listens there in the test environment.
    fs::write(d.join(".env"), "GATEWAY_API_PORT=9\n").unwrap();
    assert!(
        matches!(Admin::from_setup(&d), Err(AdminError::Setup(_))),
        "no admin key"
    );
    fs::write(d.join("secrets/admin_key"), "short").unwrap();
    fs::write(d.join("tls/ca/ca.pem"), CA).unwrap();
    assert!(
        matches!(Admin::from_setup(&d), Err(AdminError::Setup(_))),
        "short key"
    );
    fs::write(d.join("secrets/admin_key"), format!("{KEY}\n")).unwrap();
    let admin = Admin::from_setup(&d).unwrap();
    assert!(!format!("{admin:?}").contains(KEY));
    let e = admin.attached().unwrap_err();
    assert_eq!(e, AdminError::Unreachable);
    assert!(!e.to_string().contains(KEY));
    assert!(
        matches!(admin.revoke("x"), Err(AdminError::Invalid(_))),
        "checked before any request"
    );
    // ADR-039 follow-up: the slot board actions check the peer id before any request too.
    use nexus_p2p_core::orch::SlotAction;
    for act in [SlotAction::Unblock, SlotAction::Release] {
        assert!(matches!(
            admin.slot_action(act, "../keys"),
            Err(AdminError::Invalid(_))
        ));
        assert_eq!(
            admin.slot_action(act, &"a".repeat(40)).unwrap_err(),
            AdminError::Unreachable
        );
    }
    let _ = fs::remove_dir_all(&d);
}
