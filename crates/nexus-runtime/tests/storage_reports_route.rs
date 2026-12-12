// =============================================================================
// @security NIST SP 800-53 AC-3, CWE-306, CWE-200.
// File: crates/nexus-runtime/tests/storage_reports_route.rs
// Scope: storage plan task DRV-11 (drive-health card on Runtime › Safeguards), docs/roadmap/STORAGE-AND-DIAGNOSTICS-PLAN.md.
// Purpose: checks that
//            - `GET /v1/nexus/storage/reports` refuses calls without the management token (401);
//            - with the token it answers, and does not query the drive while `storage_drive_health` is off;
//            - a remembered read report shows up with a finish time;
//            - with the switch on it answers with a drive reading (or a plain "not available" on this machine).
// Trust boundaries: a loopback test server on a random port; a temporary models folder.
// Dependencies: nexus_runtime, reqwest, tokio (dev).
// =============================================================================

use std::sync::Arc;

use nexus_runtime::server::{build_router, RuntimeAppState};

#[tokio::test]
async fn storage_reports_are_management_guarded_and_drive_reading_is_opt_in() {
    let dir = std::env::temp_dir().join(format!("nexus_storage_reports_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let mut state = RuntimeAppState::new(&dir, Some(512));
    state.management_token = Some("test-token".into());
    let state = Arc::new(state);

    let app = build_router(Arc::clone(&state));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!(
        "http://{}/v1/nexus/storage/reports",
        listener.local_addr().unwrap()
    );
    let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let client = nexus_tls::http_client();

    // SECURITY: no token -> refused.
    assert_eq!(client.get(&url).send().await.unwrap().status(), 401);

    // Switch off (default): answers, nothing read from the drive.
    let v: serde_json::Value = client
        .get(&url)
        .bearer_auth("test-token")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(v["drive_note"], "off");
    assert!(v["drive"].is_null());

    // A finished slice run's report is remembered.
    let report = nexus_ollama::storage_guard::StorageGuard::new(
        nexus_ollama::storage_guard::StorageGuardConfig::default(),
        nexus_ollama::storage_guard::DriveKind::SolidState,
    )
    .unwrap()
    .report();
    nexus_runtime::storage_reports::remember_read(report);
    let v: serde_json::Value = client
        .get(&url)
        .bearer_auth("test-token")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(v["read"]["finished_at"].as_u64().unwrap() > 0, "{v}");

    // Switch on: a drive reading is attempted (values or plain missing reasons, never an error).
    state
        .safeguards
        .write()
        .await
        .toggle_safeguard("storage_drive_health", true, None, None, None)
        .unwrap();
    let v: serde_json::Value = client
        .get(&url)
        .bearer_auth("test-token")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(v["drive_note"], "read");
    assert!(v["drive"].is_object(), "{v}");

    server.abort();
    let _ = std::fs::remove_dir_all(&dir);
}
