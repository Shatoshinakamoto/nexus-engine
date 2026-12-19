// =============================================================================
// File: crates/nexus-runtime/tests/fourth_mode_ix_x_ephemeral.rs
// @security NIST SP 800-53 SC-4 / SC-28 / MP-6 / AC-3 / AU-10, CWE-200 / CWE-226 / CWE-459
// Purpose: FM-V contract test for CAP-383 (zero-retention ephemeral mode, 2026-12-08). It
//          lives in its own test binary because ephemeral mode is a process-wide switch.
// Inputs:  temp directories and files only.
// Dependencies: the crate under test, reqwest/tokio/axum (dev-dependencies).
// =============================================================================

use nexus_runtime::fourth_mode_assurance::*;
use nexus_runtime::fourth_mode_typed_output::NxSigner;
use std::path::PathBuf;

fn tmp(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("nexus_fmv_eph_{name}_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

/// CAP-383: zero-retention ephemeral mode. With the switch on, the runtime serves only the
/// inference / status allow-list: management, state, contract and unknown routes get 403
/// `ephemeral_mode` (even with a valid token), allowed routes still run, and every response
/// carries X-Nexus-Ephemeral. An ephemeral session keeps prompt and output bytes in locked
/// buffers that read back as zero after close, opens the model read-only, and signs a
/// receipt that verifies and says nothing was retained; a session during which a file appears
/// in the data directory reports retained_nothing = false.
#[tokio::test]
async fn cap383_zero_retention_ephemeral_mode() {
    use nexus_runtime::server::{build_router, RuntimeAppState};
    use std::sync::Arc;
    let models = tmp("models");
    let mut st = RuntimeAppState::new(&models, Some(512));
    st.management_token = Some("fmv-383-token".into());
    let app = build_router(Arc::new(st));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let c = nexus_tls::http_client();
    // Before the switch: a management route works with the token.
    let r = c
        .get(format!("{base}/v1/nexus/contracts/trap"))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status().as_u16(), 200);
    assert!(r.headers().get("x-nexus-ephemeral").is_none());

    enable_ephemeral_mode();
    assert!(ephemeral_mode_enabled());
    for (m, p) in [
        ("POST", "/v1/nexus/contracts/trap"),
        ("GET", "/v1/nexus/contracts/trap"),
        ("POST", "/v1/nexus/state/commit"),
        ("POST", "/v1/nexus/verify/proof"),
        ("GET", "/v1/nexus/capabilities/checklist"),
        ("POST", "/api/pull"),
        ("DELETE", "/api/delete"),
        ("GET", "/no/such/route"),
    ] {
        let rq = match m {
            "POST" => c.post(format!("{base}{p}")).json(&serde_json::json!({})),
            "DELETE" => c.delete(format!("{base}{p}")).json(&serde_json::json!({})),
            _ => c.get(format!("{base}{p}")),
        };
        let r = rq.bearer_auth("fmv-383-token").send().await.unwrap();
        assert_eq!(r.status().as_u16(), 403, "{m} {p}");
        assert_eq!(r.headers()["x-nexus-ephemeral"], "zero-retention");
        let v: serde_json::Value = r.json().await.unwrap();
        assert_eq!(v["code"], "ephemeral_mode");
    }
    for p in ["/health", "/api/tags", "/v1/models"] {
        let r = c.get(format!("{base}{p}")).send().await.unwrap();
        assert_ne!(r.status().as_u16(), 403, "{p}");
        assert_eq!(r.headers()["x-nexus-ephemeral"], "zero-retention");
    }
    // An allowed inference route runs (no model loaded: it answers, but not with 403).
    let r = c
        .post(format!("{base}/api/generate"))
        .json(&serde_json::json!({"model": "none", "prompt": "hi", "stream": false}))
        .send()
        .await
        .unwrap();
    assert_ne!(r.status().as_u16(), 403);
    server.abort();

    // Session level.
    let data = tmp("data");
    std::fs::write(data.join("ledger.db"), b"existing state").unwrap();
    std::fs::create_dir_all(data.join("sub")).unwrap();
    std::fs::write(data.join("sub/cache.bin"), [1u8, 2, 3]).unwrap();
    let model = tmp("model").join("m.nxm");
    std::fs::write(&model, vec![7u8; 1 << 16]).unwrap();
    let signer = NxSigner::generate().unwrap();
    let mut s = EphemeralSession::open(&data, &model).unwrap();
    let a = s.hold(b"my secret legal question").unwrap();
    let b = s.hold(b"the model's private answer").unwrap();
    assert_eq!(s.get(a).unwrap(), b"my secret legal question");
    assert_eq!(&s.get(b).unwrap()[..9], b"the model");
    let rc = s.close(&signer).unwrap();
    assert!(rc.retained_nothing && rc.buffers_zeroed);
    #[cfg(target_os = "linux")]
    assert!(rc.buffers_locked, "mlock of small buffers works on Linux");
    assert_eq!(rc.data_dir_digest_before, rc.data_dir_digest_after);
    assert!(rc.verify(&signer.public_key_hex()));
    assert!(!rc.verify(&NxSigner::generate().unwrap().public_key_hex()));
    let mut forged = rc.clone();
    forged.retained_nothing = false;
    assert!(!forged.verify(&signer.public_key_hex()));

    let mut s = EphemeralSession::open(&data, &model).unwrap();
    s.hold(b"x").unwrap();
    std::fs::write(data.join("sub/leak.log"), b"prompt text").unwrap();
    let rc = s.close(&signer).unwrap();
    assert!(!rc.retained_nothing);
    assert_ne!(rc.data_dir_digest_before, rc.data_dir_digest_after);

    // LockedBuf zeroes in place.
    let mut lb = LockedBuf::with_capacity(4096).unwrap();
    lb.as_mut().fill(0xAB);
    lb.zeroize();
    assert!(lb.as_ref().iter().all(|&x| x == 0));
    assert!(LockedBuf::with_capacity(0).is_err());
}
