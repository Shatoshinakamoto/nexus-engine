// =============================================================================
// File: crates/nexus-runtime/tests/strict_offline_switch.rs
// Purpose: The safeguard switch "Strict Offline Mode" (`offline_airgap_lockdown`) acts on the runtime's Offline Mode:
//          it puts Offline Mode on at once, a request to go online is refused while it is on, both are still true
//          after a restart, and Offline Mode stays on when the switch is switched off again.
// Inputs/Outputs: a temporary folder with an empty models folder and a runtime state file (removed on drop); a
//          server on 127.0.0.1 with an OS-assigned port.
// Trust boundary: loopback only. The model lookup is sent without consent, so it can never leave this computer.
// Security controls exercised: network lookups are refused while the strict switch is on, whatever the stored
//          policy says (NIST SC-7, CWE-693); the refusal is fail closed and changes nothing.
// Dependencies: nexus_runtime, nexus_tls, tokio, axum, serde_json (existing dev-dependencies).
// =============================================================================

use nexus_runtime::backend_protocol::OfflinePolicyState;
use nexus_runtime::{build_router, RuntimeAppState};
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::sync::Arc;

/// Per-test folder, deleted on drop.
struct Scratch(PathBuf);

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn scratch(tag: &str) -> Scratch {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("strict_offline_{tag}_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("models")).unwrap();
    Scratch(dir)
}

/// A runtime with its state file in `dir`; calling it twice on one folder is a restart.
struct Runtime {
    state: Arc<RuntimeAppState>,
    base: String,
    client: reqwest::Client,
}

impl Runtime {
    async fn start(dir: &Path) -> Self {
        let state = Arc::new(RuntimeAppState::with_persistence(
            dir.join("models"),
            Some(512),
            Some(dir.join("state.json")),
        ));
        let app = build_router(Arc::clone(&state));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        Self {
            state,
            base,
            client: nexus_tls::http_client(),
        }
    }

    async fn post(&self, path: &str, body: Value) -> (u16, Value) {
        let r = self
            .client
            .post(format!("{}{path}", self.base))
            .json(&body)
            .send()
            .await
            .unwrap();
        let status = r.status().as_u16();
        (status, r.json().await.unwrap_or(Value::Null))
    }

    async fn is_offline(&self) -> bool {
        let r = self
            .client
            .get(format!("{}/v1/nexus/offline", self.base))
            .send()
            .await
            .unwrap();
        r.json::<Value>().await.unwrap()["offline_mode"]
            .as_bool()
            .unwrap()
    }

    async fn go_online(&self) -> (u16, Value) {
        self.post("/v1/nexus/offline", json!({"offline_mode": false}))
            .await
    }

    async fn set_strict(&self, on: bool) {
        let (status, body) = self
            .post(
                "/v1/nexus/safeguards/toggle",
                json!({"id": "offline_airgap_lockdown", "enabled": on}),
            )
            .await;
        assert_eq!(status, 200, "{body}");
        assert_eq!(body["updated"]["enforcement"], "enforced");
    }

    /// What a model lookup without consent answers: `consent-refused` online, `offline-refused` offline.
    async fn lookup_outcome(&self) -> String {
        let (status, body) = self
            .post(
                "/v1/nexus/hub/lookup",
                json!({
                    "repo_id": "example/model",
                    "consent": {"granted": false, "repo": "example/model"}
                }),
            )
            .await;
        assert_eq!(status, 200, "{body}");
        body["outcome"].as_str().unwrap().to_string()
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn strict_offline_acts_at_once_survives_a_restart_and_leaves_offline_mode_on() {
    let s = scratch("switch");
    let rt = Runtime::start(&s.0).await;
    // Without the strict switch, going online is one request.
    assert!(rt.is_offline().await, "the runtime starts offline");
    assert_eq!(rt.go_online().await.0, 200);
    assert!(!rt.is_offline().await);
    assert_eq!(rt.lookup_outcome().await, "consent-refused");

    // Strict on: offline at once, and the request to go online is refused with the reason.
    rt.set_strict(true).await;
    assert!(rt.is_offline().await, "strict must act at once");
    assert_eq!(rt.lookup_outcome().await, "offline-refused");
    let (status, body) = rt.go_online().await;
    assert_eq!(status, 409, "{body}");
    assert!(
        body["error"]
            .as_str()
            .unwrap()
            .contains("Strict Offline Mode"),
        "{body}"
    );
    assert!(rt.is_offline().await);
    // Asking for what is already so is not an error.
    let (status, _) = rt
        .post("/v1/nexus/offline", json!({"offline_mode": true}))
        .await;
    assert_eq!(status, 200);

    // Even when the stored policy says online, the strict switch decides.
    *rt.state.offline_policy.write().await = OfflinePolicyState::new(false, true);
    assert!(rt.is_offline().await);
    assert_eq!(rt.lookup_outcome().await, "offline-refused");

    // Restart: a new runtime on the same state file.
    let again = Runtime::start(&s.0).await;
    *again.state.offline_policy.write().await = OfflinePolicyState::new(false, true);
    assert!(
        again.is_offline().await,
        "the strict switch must survive a restart"
    );
    assert_eq!(again.lookup_outcome().await, "offline-refused");
    assert_eq!(again.go_online().await.0, 409);

    // Strict off: whether the network is used again is a choice of its own.
    again.set_strict(true).await;
    again.set_strict(false).await;
    assert!(
        again.is_offline().await,
        "switching strict off must not go online"
    );
    assert_eq!(again.go_online().await.0, 200);
    assert!(!again.is_offline().await);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_strict_profile_locks_offline_mode_and_a_recorded_switch_does_not() {
    let s = scratch("profile");
    let rt = Runtime::start(&s.0).await;
    assert_eq!(rt.go_online().await.0, 200);

    // A recorded rule about the network changes nothing in the runtime, and says so.
    let (status, body) = rt
        .post(
            "/v1/nexus/safeguards/toggle",
            json!({"id": "network_ssrf_exfiltration", "enabled": true}),
        )
        .await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["updated"]["enforcement"], "recorded_only");
    assert!(!rt.is_offline().await);

    let (status, _) = rt
        .post(
            "/v1/nexus/safeguards/profile",
            json!({"profile_id": "strict_airgap"}),
        )
        .await;
    assert_eq!(status, 200);
    assert!(rt.is_offline().await);
    assert_eq!(rt.go_online().await.0, 409);

    // Back to the defaults: still offline, but the person may go online again.
    let (status, _) = rt
        .post(
            "/v1/nexus/safeguards/profile",
            json!({"profile_id": "standard_safe"}),
        )
        .await;
    assert_eq!(status, 200);
    assert!(rt.is_offline().await);
    assert_eq!(rt.go_online().await.0, 200);
}
