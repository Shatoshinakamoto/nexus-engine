// =============================================================================
// File: crates/nexus-runtime/tests/network_training_desktop_contract.rs
// Purpose: Pins the answer shape of `GET /v1/nexus/network/training` and the toggle body that the NEXUS Desktop
//          Network training card (claude-ui/src/components/NetworkTraining.tsx, lib/networkTraining.ts, roadmap
//          NT-09) reads and sends, against a real router: if a field the window reads is renamed or dropped, this
//          test fails instead of the card silently showing nothing.
// Inputs/Outputs: a per-test scratch folder under CARGO_TARGET_TMPDIR (removed on drop) holding the policy file
//                 (NEXUS_NETWORK_TRAINING) and an empty models folder. Loopback HTTP only; the swarm is never started.
// Security controls exercised: unknown toggle keys refused (CWE-20, CWE-915), unsafe model names refused (CWE-22),
//   the replay list never reaches the window (CWE-200), a model turned off is not shared.
// Dependencies: nexus_runtime, reqwest (dev-dependency), tokio.
// =============================================================================

use nexus_runtime::{build_router, RuntimeAppState};
use std::fs;
use std::path::PathBuf;
use std::sync::Arc;

struct Scratch(PathBuf);
impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn desktop_card_contract_for_network_training() {
    let dir = Scratch(
        PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
            .join(format!("nt_desktop_{}", std::process::id())),
    );
    let _ = fs::remove_dir_all(&dir.0);
    let models = dir.0.join("models");
    fs::create_dir_all(&models).unwrap();
    // SECURITY: the policy file lives in the scratch folder, never in the real per-user configuration.
    std::env::set_var(
        "NEXUS_NETWORK_TRAINING",
        dir.0.join("network-training.json"),
    );

    let state = Arc::new(RuntimeAppState::new(&models, Some(256)));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, build_router(state)).await.unwrap() });
    let url = format!("{base}/v1/nexus/network/training");
    let c = nexus_tls::http_client();
    let get = || async {
        c.get(&url)
            .send()
            .await
            .unwrap()
            .json::<serde_json::Value>()
            .await
            .unwrap()
    };

    // Nothing enabled: the fields the card's header reads.
    let v = get().await;
    assert_eq!(v["ok"], true, "{v}");
    assert!(v["loop_enabled"].is_boolean(), "{v}");
    assert!(v["tick_seconds"].is_u64(), "{v}");
    assert_eq!(v["swarm_running"], false, "{v}");
    for k in [
        "require_dp",
        "max_dp_epsilon_milli",
        "max_rel_norm_milli",
        "method",
        "min_updates",
        "max_pending",
        "round_minutes",
        "trusted_signers_only",
        "max_new_signers",
        "established_hours",
    ] {
        assert!(!v["policy"][k].is_null(), "policy.{k} missing: {v}");
    }
    assert_eq!(v["models"].as_array().unwrap().len(), 0);

    // The exact body the card sends (lib/networkTraining.ts networkToggleBody).
    let post = |body: serde_json::Value| {
        let c = c.clone();
        let url = url.clone();
        async move {
            let r = c.post(url).json(&body).send().await.unwrap();
            (
                r.status().as_u16(),
                r.json::<serde_json::Value>().await.unwrap_or_default(),
            )
        }
    };
    let (st, a) =
        post(serde_json::json!({"model": "tiny", "enabled": true, "publish": false})).await;
    assert_eq!(st, 200, "{a}");

    let v = get().await;
    let m = &v["models"][0];
    assert_eq!(m["model"], "tiny");
    assert_eq!(m["enabled"], true);
    assert_eq!(m["publish"], false);
    let inbox = &m["inbox"];
    for k in ["accepted", "duplicates", "strikes_reported", "rounds"] {
        assert!(inbox[k].is_u64(), "inbox.{k}: {v}");
    }
    assert!(inbox["refused"].is_object(), "{v}");
    assert!(inbox["published"].is_array(), "{v}");
    assert!(inbox["pending"].is_array(), "{v}");
    for k in ["last_round_at", "last_round_id", "last_round_error"] {
        assert!(inbox.get(k).is_some(), "inbox.{k} missing: {v}");
    }
    // Sybil control counts (NT-10) replace the per-signer records.
    for k in [
        "signers_known",
        "signers_established",
        "waiting_new_signers",
        "deferred_new",
    ] {
        assert!(inbox[k].is_u64(), "inbox.{k}: {v}");
    }
    assert_eq!(
        inbox["signers"].as_object().map(|m| m.len()),
        Some(0),
        "{v}"
    );
    // SECURITY: the replay list is emptied before it leaves the runtime (CWE-200).
    assert_eq!(inbox["seen"].as_array().map(Vec::len), Some(0), "{v}");

    // Sharing on, then the model off: the card sends publish=false with enabled=false.
    let (st, _) =
        post(serde_json::json!({"model": "tiny", "enabled": true, "publish": true})).await;
    assert_eq!(st, 200);
    assert_eq!(get().await["models"][0]["publish"], true);
    let (st, _) =
        post(serde_json::json!({"model": "tiny", "enabled": false, "publish": false})).await;
    assert_eq!(st, 200);
    let v = get().await;
    assert_eq!(v["models"][0]["enabled"], false);
    assert_eq!(v["models"][0]["publish"], false);

    // Refusals: extra keys (the endpoint table drops them, the runtime refuses them too) and unsafe names.
    let (st, _) =
        post(serde_json::json!({"model": "tiny", "enabled": true, "require_dp": false})).await;
    assert!(st == 400 || st == 422, "{st}");
    for bad in ["../x", "a/b", "C:x", ".hidden"] {
        let (st, a) = post(serde_json::json!({"model": bad, "enabled": true})).await;
        assert!(st == 400 || st == 422, "{bad}: {st} {a}");
    }
    assert_eq!(get().await["models"].as_array().unwrap().len(), 1);
}
