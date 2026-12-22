// =============================================================================
// File: crates/nexus-runtime/tests/media_plan_route.rs
// Purpose: live HTTP test of the read-only media job plan route `POST /v1/nexus/media/plan`
//          (src/media_plan_route.rs, LTX-E1..E4): off by default (404), then on: a small picture gets a plan
//          with numbers and a time estimate; bad bodies and out-of-range jobs are refused with fixed texts; a
//          proof in this machine's state file changes the basis; the answer carries no filesystem path.
// Security controls exercised: deny by default (NIST AC-3), strict body and range checks (CWE-20, NIST SI-10),
//          no path disclosure and no echo of request text (CWE-200, CWE-209), read-only (nothing is written),
//          cross-origin calls refused by the management guard (CWE-352).
// Dependencies: tokio, reqwest, serde_json (dev-dependencies already used by the runtime tests).
// =============================================================================

use std::sync::Arc;

use nexus_runtime::media_plan::{self, MediaJob, Outcome};
use nexus_runtime::media_plan_route;
use nexus_runtime::server::{build_router, RuntimeAppState};
use serde_json::{json, Value};

#[tokio::test]
async fn media_plan_route_is_off_by_default_then_plans_and_refuses() {
    let dir = std::env::temp_dir().join(format!("nexus-mediaplan-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let state = Arc::new(RuntimeAppState::new(&dir, Some(512)));
    let app = build_router(state);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!(
        "http://{}/v1/nexus/media/plan",
        listener.local_addr().unwrap()
    );
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let c = nexus_tls::http_client();
    let post = |body: Value| c.post(&url).json(&body).send();
    let small = json!({ "job": { "engine": "sd-turbo", "width": 64, "height": 64, "steps": 1 } });

    // SECURITY: deny by default.
    assert_eq!(post(small.clone()).await.unwrap().status().as_u16(), 404);
    media_plan_route::enable();

    // SECURITY: the path is under the runtime's management guard, so a call that a web page on another origin
    // makes through the user's browser is refused before the planner runs (CWE-352, CWE-346).
    let r = c
        .post(&url)
        .header("origin", "https://evil.example")
        .json(&small)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status().as_u16(), 403);

    // A plan with numbers; the default decoder is filled in; nothing is written.
    let r = post(small.clone()).await.unwrap();
    assert_eq!(r.status().as_u16(), 200);
    let text = r.text().await.unwrap();
    assert!(
        !text.contains(dir.to_string_lossy().as_ref()),
        "no paths in the answer"
    );
    let v: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(v["job"]["decode"], "banded", "{v}");
    assert_eq!(v["cells"], 64);
    assert_eq!(v["mode"], "cautious");
    assert!(v["available_bytes"].as_u64().unwrap() > 0);
    assert!(v["need_bytes"].as_u64().unwrap() > 0);
    assert!(v["eta"]["total_s"].as_f64().unwrap() > 0.0);
    assert_eq!(v["eta"]["calibrated"], false);
    assert!(v["reasons"].as_array().is_some_and(|a| !a.is_empty()));
    assert!(
        !media_plan_route::state_path(&dir).exists(),
        "the route is read-only"
    );

    // Refusals: every one is a 400 with a fixed text that does not echo the request.
    let bad = [
        json!({}),
        json!({ "job": { "engine": "sd-turbo", "width": 64, "height": 64, "steps": 1 }, "path": "/etc/passwd" }),
        json!({ "job": { "engine": "sd-turbo", "width": 64, "height": 64, "steps": 1, "model": "x" } }),
        json!({ "job": { "engine": "../../etc/passwd", "width": 64, "height": 64, "steps": 1 } }),
        json!({ "job": { "engine": "sd-turbo", "width": 65, "height": 64, "steps": 1 } }),
        json!({ "job": { "engine": "sd-turbo", "width": 4096, "height": 4096, "steps": 1 } }),
        json!({ "job": { "engine": "sd-turbo", "width": 64, "height": 64, "steps": 0 } }),
        json!({ "job": { "engine": "sd-turbo", "width": 64, "height": 64, "steps": 1, "frames": 4 } }),
        json!({ "job": { "engine": "sd-turbo", "width": -64, "height": 64, "steps": 1 } }),
        json!({ "job": { "engine": "sd-turbo", "width": 64, "height": 64, "steps": 1 }, "mode": "reckless" }),
    ];
    for b in bad {
        let r = post(b.clone()).await.unwrap();
        assert_eq!(r.status().as_u16(), 400, "{b}");
        let t = r.text().await.unwrap();
        assert!(!t.contains("passwd") && !t.contains("reckless"), "{t}");
    }
    let r = c.post(&url).body("{ not json").send().await.unwrap();
    assert!(matches!(r.status().as_u16(), 400 | 415));

    // An engine without measured cells says so, and only Brave with an explicit yes would start it.
    let video =
        json!({ "engine": "video-zero", "width": 256, "height": 256, "frames": 8, "steps": 20 });
    let v: Value = post(json!({ "job": video }))
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(
        (v["verdict"].as_str(), v["admit"].as_bool()),
        (Some("unmeasured"), Some(false))
    );
    let v: Value = post(json!({ "job": video, "mode": "brave" }))
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(v["admit"], false, "Brave without a yes");
    let v: Value = post(json!({ "job": video, "mode": "brave", "confirmed": true }))
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(v["admit"], true);

    // A proof in this machine's state file: the same video job finished here with 1 byte free, so it is proven.
    let mut st = media_plan::State::new();
    let job: MediaJob = serde_json::from_value(video.clone()).unwrap();
    let (_, job) = media_plan::validate(&job).unwrap();
    let id = st.begin(&job, 1, false, 0);
    st.finish(id, Outcome::Finished { peak: None });
    st.save(&media_plan_route::state_path(&dir)).unwrap();
    let v: Value = post(json!({ "job": video }))
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(
        (
            v["verdict"].as_str(),
            v["basis"].as_str(),
            v["admit"].as_bool()
        ),
        (Some("fits"), Some("proven_here"), Some(true)),
        "{v}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}
