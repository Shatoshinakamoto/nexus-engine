// =============================================================================
// File: crates/nexus-runtime/tests/p2p_files_routes.rs
// Purpose: Live HTTP test of the read-only folder listing route (src/p2p_files.rs, NEXUS Desktop P2P-AI Network Files
//          page). Its own test file because the control switch and NEXUS_P2P_GATEWAY_SETUP_DIR are process-wide.
// Security controls exercised: deny by default (NIST AC-3), closed query (CWE-20, CWE-22, CWE-915), names only and
//          contents never read (CWE-200, CWE-532), links reported not followed (CWE-59), entry cap (CWE-400), absolute
//          path not echoed (CWE-200), no write method, foreign Origin refused (CWE-346).
// Dependencies: tokio, reqwest, serde_json (dev-dependencies already used by the runtime tests).
// =============================================================================

use std::sync::Arc;

use nexus_runtime::server::{build_router, RuntimeAppState};
use serde_json::{json, Value};

#[tokio::test]
async fn files_listing_is_closed_names_only_and_bounded() {
    let dir = std::env::temp_dir().join(format!("nexus-p2pfiles-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let state = Arc::new(RuntimeAppState::new(&dir, Some(512)));
    let app = build_router(state);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let c = nexus_tls::http_client();
    let url = format!("{base}/v1/nexus/p2p/control/files");

    // SECURITY: deny by default.
    let r = c.get(format!("{url}?area=node")).send().await.unwrap();
    assert_eq!(r.status().as_u16(), 404);
    assert_eq!(r.json::<Value>().await.unwrap()["code"], "p2p_control_off");
    nexus_runtime::p2p_control::enable();
    std::env::remove_var("NEXUS_P2P_NODE_DIR");
    std::env::remove_var("NEXUS_P2P_GATEWAY_SETUP_DIR");

    // SECURITY: a closed query: no area, other keys, repeats, traversal and encodings are all refused (CWE-22, CWE-915).
    for q in [
        "",
        "?area=",
        "?area=Node",
        "?area=node&area=gateway",
        "?area=node&path=/etc",
        "?path=/etc",
        "?area=..%2f..",
        "?area=node%00",
        "?area=../..",
        "?area=/etc",
        "?dir=node",
        "?area=node&",
        "?%61rea=node",
    ] {
        let r = c.get(format!("{url}{q}")).send().await.unwrap();
        assert_eq!(r.status().as_u16(), 400, "{q}");
        assert_eq!(r.json::<Value>().await.unwrap()["code"], "bad_area", "{q}");
    }

    // A node folder that is not there yet is an empty listing.
    let v: Value = c
        .get(format!("{url}?area=node"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(v["exists"], false);
    assert_eq!(v["entries"].as_array().unwrap().len(), 0);

    // The handout folder holds a file with secret content: the name is listed, the content never is.
    let handout = dir.join(".nexus-p2p-handout");
    std::fs::create_dir_all(&handout).unwrap();
    std::fs::write(
        handout.join("key-alice.txt"),
        "SECRET-CONTENT-must-not-appear",
    )
    .unwrap();
    std::fs::write(handout.join("join\u{1b}[2J.p2pjoin"), "x").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(
            handout.join("key-alice.txt"),
            std::fs::Permissions::from_mode(0o600),
        )
        .unwrap();
        std::os::unix::fs::symlink("/etc/hostname", handout.join("outside-link")).unwrap();
    }
    let r = c.get(format!("{url}?area=handout")).send().await.unwrap();
    let text = r.text().await.unwrap();
    assert!(!text.contains("SECRET-CONTENT"), "contents are never read");
    assert!(
        !text.contains(dir.to_str().unwrap()),
        "the absolute path is not echoed"
    );
    assert!(
        !text.contains('\u{1b}') && !text.contains("\\u001b"),
        "control characters are removed from names"
    );
    let v: Value = serde_json::from_str(&text).unwrap();
    let e = v["entries"].as_array().unwrap();
    let key = e.iter().find(|x| x["name"] == "key-alice.txt").unwrap();
    assert_eq!(key["kind"], "file");
    assert_eq!(key["bytes"], "SECRET-CONTENT-must-not-appear".len());
    #[cfg(unix)]
    {
        assert_eq!(key["owner_only"], true);
        let l = e.iter().find(|x| x["name"] == "outside-link").unwrap();
        assert_eq!(l["kind"], "link");
        assert_eq!(l["bytes"], 0, "a link is reported, never followed");
    }

    // SECURITY: a link planted in place of the node folder is not followed (CWE-59).
    #[cfg(unix)]
    {
        let target = dir.join("elsewhere");
        std::fs::create_dir_all(&target).unwrap();
        std::fs::write(target.join("secret-name.txt"), "x").unwrap();
        std::os::unix::fs::symlink(&target, dir.join(".nexus-p2p-node")).unwrap();
        let v: Value = c
            .get(format!("{url}?area=node"))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(v["exists"], false);
        assert_eq!(v["entries"].as_array().unwrap().len(), 0);
    }

    // The entry cap: 600 files give 500 entries and say so (CWE-400).
    let big = dir.join("setup");
    std::fs::create_dir_all(&big).unwrap();
    std::fs::write(big.join("setup.sh"), "#!/bin/sh\n").unwrap();
    for i in 0..600 {
        std::fs::write(big.join(format!("f{i:04}")), "").unwrap();
    }
    // Gateway without a configured folder fails closed; with one it lists.
    let r = c.get(format!("{url}?area=gateway")).send().await.unwrap();
    assert_eq!(r.status().as_u16(), 409);
    std::env::set_var("NEXUS_P2P_GATEWAY_SETUP_DIR", &big);
    let v: Value = c
        .get(format!("{url}?area=gateway"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(v["count"], 500);
    assert_eq!(v["truncated"], true);

    // SECURITY: read-only, and a foreign Origin is refused by the management guard (CWE-346).
    let r = c
        .post(format!("{url}?area=node"))
        .json(&json!({"delete": true}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status().as_u16(), 405);
    let r = c
        .get(format!("{url}?area=node"))
        .header("Origin", "https://attacker.example")
        .send()
        .await
        .unwrap();
    assert_eq!(r.status().as_u16(), 403);
    let _ = std::fs::remove_dir_all(&dir);
}
