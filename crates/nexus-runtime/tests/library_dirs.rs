//! File: crates/nexus-runtime/tests/library_dirs.rs
//! Purpose: PC findings 2026-12-13 for the NEXUS model library: (b) with a chosen folder (`NEXUS_LIBRARY_DIR`) the
//!          default `~/.cache/nexus/models` stays listed (chosen first, a name is never listed twice), and a bad
//!          chosen folder (relative, `..`) is ignored; the direct names resolve to files inside those roots only.
//! Security: CWE-22 (only absolute folders without `..`), CWE-59 (resolve_direct_name containment).
//!          (a) the fit route (`Estimate memory`) answers for a library model named `hf--owner--name`.
//! Runs in its own process because it sets process environment variables (one test function, so no races).

use nexus_runtime::direct_load::{library_roots, list_direct_models, resolve_direct_name};

#[tokio::test]
async fn chosen_and_default_library_folders_are_both_listed() {
    let base = std::env::temp_dir().join(format!("nexus-libdirs-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    let home = base.join("home");
    let default_lib = home.join(".cache/nexus/models");
    let chosen = base.join("drive-a/nexus-models");
    let models = base.join("models");
    for (dir, file, body) in [
        (
            default_lib.join("hf/acme/old"),
            "old-q4.gguf",
            b"GGUF-old".as_slice(),
        ),
        (
            default_lib.join("hf/acme/both"),
            "both-q4.gguf",
            b"GGUF-default".as_slice(),
        ),
        (
            chosen.join("hf/acme/new"),
            "new-q4.gguf",
            b"GGUF-new".as_slice(),
        ),
        (
            chosen.join("hf/acme/both"),
            "both-q4.gguf",
            b"GGUF-chosen".as_slice(),
        ),
    ] {
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join(file), body).unwrap();
    }
    std::fs::create_dir_all(&models).unwrap();
    std::env::set_var("HOME", &home);
    std::env::set_var("USERPROFILE", &home);
    std::env::remove_var("NEXUS_DIRECT_LIBRARY");

    // Default only.
    std::env::remove_var("NEXUS_LIBRARY_DIR");
    assert_eq!(library_roots(), vec![default_lib.clone()]);

    // Chosen first, default kept.
    std::env::set_var("NEXUS_LIBRARY_DIR", &chosen);
    assert_eq!(library_roots(), vec![chosen.clone(), default_lib.clone()]);
    let names: Vec<String> = list_direct_models(&models)
        .into_iter()
        .map(|m| m.name)
        .filter(|n| n.starts_with("hf--"))
        .collect();
    let mut sorted = names.clone();
    sorted.sort();
    assert_eq!(
        sorted,
        vec!["hf--acme--both", "hf--acme--new", "hf--acme--old"],
        "{names:?}"
    );
    // The chosen folder wins a name both have.
    let both = resolve_direct_name(&models, "hf--acme--both").unwrap();
    assert_eq!(std::fs::read(&both.path).unwrap(), b"GGUF-chosen");
    assert!(resolve_direct_name(&models, "hf--acme--old").is_some());

    // (a) The fit route estimates a library model by its direct name (it is not a path under the models folder).
    let fit_dir = chosen.join("hf/acme/fit");
    std::fs::create_dir_all(&fit_dir).unwrap();
    nexus_ollama::build_synthetic_transformer_gguf(&fit_dir.join("fit-q4.gguf")).unwrap();
    let app = nexus_runtime::build_router(std::sync::Arc::new(
        nexus_runtime::RuntimeAppState::new(&models, Some(512)),
    ));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let client = nexus_tls::http_client();
    let r = client
        .get(format!("http://{addr}/nexus/models/fit?path=hf--acme--fit"))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), reqwest::StatusCode::OK);
    let v: serde_json::Value = r.json().await.unwrap();
    assert!(
        v["fit"]["total_estimated_bytes"].as_u64().unwrap_or(0) > 0,
        "{v}"
    );
    // The window's Estimate memory text is tested against this exact answer: NEXUS_FIT_FIXTURE_OUT=<file> writes it
    // (claude-ui/tests/fixtures/runtime-fit-response.json).
    if let Some(out) = std::env::var_os("NEXUS_FIT_FIXTURE_OUT") {
        std::fs::write(out, serde_json::to_string_pretty(&v).unwrap() + "\n").unwrap();
    }
    let r = client
        .get(format!(
            "http://{addr}/nexus/models/fit?path=hf--acme--nope"
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), reqwest::StatusCode::BAD_REQUEST);
    server.abort();

    // A relative or `..` chosen folder is ignored (default still listed).
    for bad in ["relative/models", "/tmp/../etc"] {
        std::env::set_var("NEXUS_LIBRARY_DIR", bad);
        assert_eq!(library_roots(), vec![default_lib.clone()], "{bad}");
    }
    // The switch turns the library off entirely.
    std::env::set_var("NEXUS_DIRECT_LIBRARY", "0");
    assert!(library_roots().is_empty());
    let _ = std::fs::remove_dir_all(&base);
}
