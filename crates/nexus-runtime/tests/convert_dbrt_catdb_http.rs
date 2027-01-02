// =============================================================================
// Security references in this file: CWE-306, NIST AC-3, CWE-22, CWE-345, CWE-459, CWE-754 (cited in the comments below).
//
// File: crates/nexus-runtime/tests/convert_dbrt_catdb_http.rs
// Purpose: Proves the runtime side of the desktop work in thread "Add .dbrt database model format to desktop"
//          (2026-12-07), over real HTTP on loopback:
//          1. `POST /v1/nexus/jobs/convert` with `format: "dbrt"` turns a GGUF source into a verified `.dbrt` model
//             (compiled like `.nexus`, then packed), leaves no staging file, and the engine loads it.
//          2. Repack jobs between NEXUS containers keep every tensor byte: `.dbrt` -> `.nexus` -> `.nxm`; repacking a
//             container into its own kind is refused.
//          4. NXDB-51: `format: "nxdb"` imports a GGUF into an NXDB model folder (`.nxdbm`, tensor bytes unchanged)
//             and that folder converts back to `.nexus` with the same bytes; a non-GGUF source and an existing
//             output folder are refused, and a refused job never deletes the folder that was already there.
//          3. The opt-in category database (`/v1/nexus/catdb/*`) is off by default (409), and once on it creates a
//             database, teaches categories, routes prompts, and adds routed context to a chat through
//             `nexus_catdb` (the prompt grows) or through a bound model with `auto_bound`, on `/v1/chat/completions`
//             and on `/api/chat` (the desktop's Chat view).
// Inputs/Outputs: synthetic models built in a scratch folder under CARGO_TARGET_TMPDIR (removed on drop), a server
//                 on 127.0.0.1 with an OS-assigned port. No network beyond loopback, no real weights, CPU only.
// Security controls exercised: deny by default (catdb off, CWE-306 / NIST AC-3), name allow-list (CWE-22), weights
//   verified before repack (CWE-345), staging removed (CWE-459), unknown database in a chat refused (CWE-754).
// Dependencies: nexus_runtime, nexus_ollama fixture builders, reqwest + tokio (existing dev-dependencies).
// =============================================================================

use nexus_ollama::{build_synthetic_transformer_gguf, open_dbrt, NexusFile, UniversalContainer};
use nexus_runtime::{build_router, RuntimeAppState};
use serde_json::{json, Value};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;

struct Scratch(PathBuf);
impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn scratch(tag: &str) -> Scratch {
    let p = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("convert_dbrt_{tag}_{}", std::process::id()));
    let _ = fs::remove_dir_all(&p);
    fs::create_dir_all(&p).unwrap();
    Scratch(p)
}

async fn serve(models: &Path) -> String {
    let state = Arc::new(RuntimeAppState::new(models, Some(512)));
    // DRV-15: these tests check conversions, not the drive floor (tested elsewhere).
    state
        .safeguards
        .write()
        .await
        .toggle_safeguard("storage_write_free_floor", false, None, None, None)
        .unwrap();
    let app = build_router(state);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    format!("http://{addr}")
}

async fn post(base: &str, path: &str, body: Value) -> (u16, Value) {
    let r = nexus_tls::http_client()
        .post(format!("{base}{path}"))
        .json(&body)
        .send()
        .await
        .unwrap();
    let st = r.status().as_u16();
    (st, r.json().await.unwrap_or(Value::Null))
}

async fn get(base: &str, path: &str) -> (u16, Value) {
    let r = nexus_tls::http_client()
        .get(format!("{base}{path}"))
        .send()
        .await
        .unwrap();
    let st = r.status().as_u16();
    (st, r.json().await.unwrap_or(Value::Null))
}

async fn convert(base: &str, body: Value) -> Value {
    let (st, v) = post(base, "/v1/nexus/jobs/convert", body).await;
    assert_eq!(st, 202, "{v}");
    let id = v["job"]["id"].as_str().unwrap().to_string();
    for _ in 0..400 {
        let (_, j) = get(base, &format!("/v1/nexus/jobs/{id}")).await;
        if matches!(
            j["state"].as_str(),
            Some("completed" | "failed" | "cancelled")
        ) {
            return j;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    panic!("job {id} did not finish");
}

/// Every tensor's bytes, by name.
fn tensors(f: &NexusFile) -> Vec<(String, Vec<u8>)> {
    f.manifest()
        .tensors
        .iter()
        .map(|t| (t.name.clone(), f.tensor_bytes(t).unwrap().to_vec()))
        .collect()
}

#[tokio::test]
async fn desktop_convert_to_dbrt_and_repack_between_nexus_containers() {
    let s = scratch("conv");
    let models = s.0.join("models");
    fs::create_dir_all(&models).unwrap();
    build_synthetic_transformer_gguf(&models.join("src.gguf")).unwrap();
    let base = serve(&models).await;

    // 1. GGUF -> .dbrt (compiled, gated, packed).
    let j = convert(&base, json!({"source": "src.gguf", "output_name": "tiny.dbrt", "policy": "q8_0", "format": "dbrt", "accept_low_fidelity": true})).await;
    assert_eq!(j["state"], "completed", "{j}");
    let dbrt = models.join("tiny.dbrt");
    let m = open_dbrt(&dbrt).unwrap();
    m.verify_tensors().unwrap();
    let from_dbrt = tensors(m.file());
    assert!(!from_dbrt.is_empty());
    let staging = models.join(".convert-staging");
    assert_eq!(
        fs::read_dir(&staging).map(|d| d.count()).unwrap_or(0),
        0,
        "no staging file left"
    );
    let lineage = fs::read_dir(&models)
        .unwrap()
        .flatten()
        .filter(|e| e.file_name().to_string_lossy().contains("lineage"))
        .count();
    assert!(lineage > 0, "a lineage ledger was written");

    // 2. .dbrt -> .nexus -> .nxm, tensors unchanged.
    let j = convert(
        &base,
        json!({"source": "tiny.dbrt", "output_name": "back", "format": "nexus-v1"}),
    )
    .await;
    assert_eq!(j["state"], "completed", "{j}");
    let back = NexusFile::open(models.join("back.nexus")).unwrap();
    assert_eq!(tensors(&back), from_dbrt, "repack keeps every tensor byte");
    let j = convert(
        &base,
        json!({"source": "back.nexus", "output_name": "wrapped", "format": "nxm-v2"}),
    )
    .await;
    assert_eq!(j["state"], "completed", "{j}");
    match UniversalContainer::open(models.join("wrapped.nxm")).unwrap() {
        UniversalContainer::NxmV2(n) => {
            assert_eq!(tensors(n.embedded_nexus.as_ref().unwrap()), from_dbrt)
        }
        _ => panic!("expected .nxm v2"),
    }
    // Same kind in and out is refused.
    let j = convert(
        &base,
        json!({"source": "tiny.dbrt", "output_name": "again", "format": "dbrt"}),
    )
    .await;
    assert_eq!(j["state"], "failed", "{j}");
    assert!(!models.join("again.dbrt").exists());

    // The engine runs the converted .dbrt model.
    let (st, v) = post(&base, "/v1/chat/completions", json!({"model": "tiny.dbrt", "messages": [{"role": "user", "content": "hello"}], "max_tokens": 2, "temperature": 0.0})).await;
    assert_eq!(st, 200, "{v}");
}

#[tokio::test]
async fn catdb_is_opt_in_and_adds_routed_context_to_chats() {
    let s = scratch("catdb");
    let models = s.0.join("models");
    fs::create_dir_all(&models).unwrap();
    build_synthetic_transformer_gguf(&s.0.join("src.gguf")).unwrap();
    nexus_ollama::compile_gguf(
        &s.0.join("src.gguf"),
        &models.join("tiny.nexus"),
        &nexus_ollama::CompileOptions {
            policy: nexus_ollama::QuantPolicy::Q8_0,
            group_size: 32,
            verify_digest: false,
        },
    )
    .unwrap();
    let base = serve(&models).await;

    // Off by default.
    let (st, v) = get(&base, "/v1/nexus/catdb/config").await;
    assert_eq!((st, v["enabled"].clone()), (200, json!(false)));
    let (st, v) = post(
        &base,
        "/v1/nexus/catdb/op",
        json!({"op": "create", "db": "notes"}),
    )
    .await;
    assert_eq!((st, v["error"].clone()), (409, json!("catdb_disabled")));
    let (st, _) = post(&base, "/v1/chat/completions", json!({"model": "tiny", "messages": [{"role": "user", "content": "hi"}], "max_tokens": 1, "nexus_catdb": "notes"})).await;
    assert_eq!(
        st, 400,
        "an explicit database is refused while the feature is off"
    );

    // On.
    let (st, _) = post(
        &base,
        "/v1/nexus/catdb/config",
        json!({"enabled": true, "auto_bound": false}),
    )
    .await;
    assert_eq!(st, 200);
    let (st, v) = post(
        &base,
        "/v1/nexus/catdb/op",
        json!({"op": "create", "db": "../x"}),
    )
    .await;
    assert_eq!((st, v["error"].clone()), (400, json!("bad_name")));
    let (st, _) = post(
        &base,
        "/v1/nexus/catdb/op",
        json!({"op": "create", "db": "notes", "model": "tiny"}),
    )
    .await;
    assert_eq!(st, 200);
    for (cat, text) in [
        (
            "science/space",
            "The rocket launch put three satellites into low earth orbit for nasa.",
        ),
        (
            "science/space",
            "Orbit insertion burns need precise timing and enough fuel in the rocket stage.",
        ),
        (
            "rec/motorcycles",
            "A motorcycle helmet must be rated for highway speed; gloves protect the hands.",
        ),
    ] {
        let (st, v) = post(
            &base,
            "/v1/nexus/catdb/op",
            json!({"op": "teach", "db": "notes", "category": cat, "text": text, "source": "test"}),
        )
        .await;
        assert_eq!(st, 200, "{v}");
    }
    let (_, v) = post(
        &base,
        "/v1/nexus/catdb/op",
        json!({"op": "classify", "db": "notes", "prompt": "rocket orbit timing"}),
    )
    .await;
    assert_eq!(v["paths"][0]["category"], "science/space", "{v}");
    let (_, v) = post(
        &base,
        "/v1/nexus/catdb/op",
        json!({"op": "context", "db": "notes", "prompt": "rocket orbit timing", "k": 2}),
    )
    .await;
    assert_eq!(v["passages"][0]["scope"], "category", "{v}");
    // Every documented routing mode answers and names itself; an unknown one is refused with a fixed code.
    for mode in ["blended", "route_first", "full", "top1", "top2", "gated"] {
        let (st, v) = post(
            &base,
            "/v1/nexus/catdb/op",
            json!({"op": "context", "db": "notes", "prompt": "rocket orbit timing", "k": 2, "routing_mode": mode}),
        )
        .await;
        assert_eq!(st, 200, "{v}");
        assert_eq!(v["decision"]["mode_used"], mode, "{v}");
    }
    let (st, v) = post(
        &base,
        "/v1/nexus/catdb/op",
        json!({"op": "context", "db": "notes", "prompt": "rocket", "routing_mode": "blended; DROP"}),
    )
    .await;
    assert_eq!(
        (st, v["error"].as_str()),
        (400, Some("bad_routing_mode")),
        "{v}"
    );
    let (_, v) = post(&base, "/v1/nexus/catdb/op", json!({"op": "research_remember", "db": "notes", "url": "https://example.org/a#x", "category": "science/space", "text": "A new launch pad opened near the coast."})).await;
    assert!(v["passage_id"].as_i64().is_some(), "{v}");
    let (_, v) = post(
        &base,
        "/v1/nexus/catdb/op",
        json!({"op": "research_lookup", "db": "notes", "url": "https://EXAMPLE.org/a"}),
    )
    .await;
    assert_eq!(v["status"], "fresh", "{v}");
    let (_, v) = get(&base, "/v1/nexus/catdb/list").await;
    assert_eq!(v["databases"][0]["name"], "notes");

    // Chat: context makes the prompt longer; unknown databases are refused.
    let chat = |extra: Value| {
        let mut b = json!({"model": "tiny", "messages": [{"role": "user", "content": "when is the rocket orbit timing"}], "max_tokens": 1, "temperature": 0.0});
        if let (Some(o), Some(e)) = (b.as_object_mut(), extra.as_object()) {
            o.extend(e.clone());
        }
        b
    };
    let (st, plain) = post(&base, "/v1/chat/completions", chat(json!({}))).await;
    assert_eq!(st, 200, "{plain}");
    let (st, routed) = post(
        &base,
        "/v1/chat/completions",
        chat(json!({"nexus_catdb": "notes"})),
    )
    .await;
    assert_eq!(st, 200, "{routed}");
    let p0 = plain["usage"]["prompt_tokens"].as_u64().unwrap();
    let p1 = routed["usage"]["prompt_tokens"].as_u64().unwrap();
    assert!(
        p1 > p0 + 10,
        "routed context reached the prompt ({p0} -> {p1})"
    );
    let (st, _) = post(
        &base,
        "/v1/chat/completions",
        chat(json!({"nexus_catdb": "missing"})),
    )
    .await;
    assert_eq!(st, 400);
    // auto_bound: the database bound to `tiny` is used without the field.
    let (st, _) = post(
        &base,
        "/v1/nexus/catdb/config",
        json!({"enabled": true, "auto_bound": true}),
    )
    .await;
    assert_eq!(st, 200);
    let (_, auto) = post(&base, "/v1/chat/completions", chat(json!({}))).await;
    assert_eq!(auto["usage"]["prompt_tokens"].as_u64().unwrap(), p1);

    // `/api/chat`, the route of the desktop's own Chat view, gives the same context (2026-12-22: it gave none, so
    // "Use with bound models automatically" did nothing there).
    let ollama = |extra: Value| {
        let mut b = json!({"model": "tiny", "stream": false, "options": {"num_predict": 1, "temperature": 0.0},
            "messages": [{"role": "user", "content": "when is the rocket orbit timing"}]});
        if let (Some(o), Some(e)) = (b.as_object_mut(), extra.as_object()) {
            o.extend(e.clone());
        }
        b
    };
    let tokens = |v: &Value| v["prompt_eval_count"].as_u64().unwrap();
    let (st, auto) = post(&base, "/api/chat", ollama(json!({}))).await;
    assert_eq!(st, 200, "{auto}");
    assert_eq!(tokens(&auto), p1, "auto-bound context on /api/chat");
    let (_, v) = post(
        &base,
        "/v1/nexus/catdb/config",
        json!({"enabled": true, "auto_bound": false}),
    )
    .await;
    assert_eq!(v["auto_bound"], false, "{v}");
    let (_, plain) = post(&base, "/api/chat", ollama(json!({}))).await;
    assert_eq!(tokens(&plain), p0, "nothing is added with the switch off");
    let (_, named) = post(&base, "/api/chat", ollama(json!({"nexus_catdb": "notes"}))).await;
    assert_eq!(tokens(&named), p1, "a named database is used");
    // SECURITY: a name that is not there is refused, never ignored (CWE-754).
    let (st, v) = post(
        &base,
        "/api/chat",
        ollama(json!({"nexus_catdb": "missing"})),
    )
    .await;
    assert_eq!(st, 400, "{v}");
    assert!(v.to_string().contains("catdb: "), "{v}");

    // A damaged settings file adds nothing to a chat that did not ask for a database, and still refuses one that did.
    fs::write(models.join(".nexus-catdb").join("catdb.json"), b"{broken").unwrap();
    for (path, body, count) in [
        ("/api/chat", ollama(json!({})), "/prompt_eval_count"),
        (
            "/v1/chat/completions",
            chat(json!({})),
            "/usage/prompt_tokens",
        ),
    ] {
        let (st, v) = post(&base, path, body.clone()).await;
        assert_eq!(st, 200, "{path}: {v}");
        assert_eq!(v.pointer(count).and_then(Value::as_u64), Some(p0), "{path}");
        let mut asked = body;
        asked["nexus_catdb"] = json!("notes");
        let (st, _) = post(&base, path, asked).await;
        assert_eq!(st, 400, "{path}: an explicit database is refused");
    }
}

/// NXDB-51: GGUF -> NXDB model folder -> `.nexus`, over the real convert job route.
#[tokio::test]
async fn desktop_convert_to_and_from_an_nxdb_model_folder() {
    let s = scratch("nxdb");
    let models = s.0.join("models");
    fs::create_dir_all(&models).unwrap();
    build_synthetic_transformer_gguf(&models.join("src.gguf")).unwrap();
    let base = serve(&models).await;

    // 1. GGUF -> NXDB model folder: bytes unchanged, no staging left, lineage written.
    let j = convert(&base, json!({"source": "src.gguf", "output_name": "tiny.nxdbm", "policy": "q8_0", "format": "nxdb"})).await;
    assert_eq!(j["state"], "completed", "{j}");
    let folder = models.join("tiny.nxdbm");
    assert!(
        folder.join("model.nxdbp").is_file(),
        "the folder holds its schema partition"
    );
    let staging = models.join(".convert-staging");
    assert_eq!(
        fs::read_dir(&staging).map(|d| d.count()).unwrap_or(0),
        0,
        "no staging left"
    );
    let ledger: String = fs::read_dir(&models)
        .unwrap()
        .flatten()
        .filter(|e| e.file_name().to_string_lossy().contains("lineage"))
        .map(|e| fs::read_to_string(e.path()).unwrap_or_default())
        .collect();
    assert!(
        ledger.contains("tiny.nxdbm") && ledger.contains("not-applicable"),
        "lineage names the folder"
    );

    assert!(
        !staging.exists(),
        "the empty staging folder is removed (PC check 2026-12-20)"
    );

    // 1b. The folder chats under its listed name, with or without the suffix being stripped anywhere (PC check
    // 2026-12-20: the name was stripped to `tiny` and the chat answered 404 model_not_found).
    std::env::set_var("NEXUS_DIRECT_LOAD", "1");
    let (st, v) = post(
        &base,
        "/v1/chat/completions",
        json!({"model": "tiny.nxdbm", "messages": [{"role": "user", "content": "hi"}], "max_tokens": 2}),
    )
    .await;
    assert_eq!(st, 200, "chat with the NXDB folder: {v}");

    // 2. NXDB folder -> .nexus: every tensor byte equals the GGUF loaded directly.
    let j = convert(&base, json!({"source": "tiny.nxdbm", "output_name": "back", "format": "nexus-v1", "policy": "q8_0"})).await;
    assert_eq!(j["state"], "completed", "{j}");
    let back = NexusFile::open(models.join("back.nexus")).unwrap();
    let direct = nexus_ollama::open_direct(
        &models.join("src.gguf"),
        &nexus_ollama::DirectLoadOptions::default(),
    )
    .unwrap();
    assert_eq!(
        tensors(&back),
        tensors(&direct),
        "tensor bytes unchanged through NXDB"
    );

    // 3. Refusals: a NEXUS container is not a GGUF; an existing output folder is refused AND kept.
    let j = convert(
        &base,
        json!({"source": "back.nexus", "output_name": "again.nxdbm", "format": "nxdb"}),
    )
    .await;
    assert_eq!(j["state"], "failed", "{j}");
    assert!(!models.join("again.nxdbm").exists());
    let before = fs::read(folder.join("model.nxdbp")).unwrap();
    let j = convert(
        &base,
        json!({"source": "src.gguf", "output_name": "tiny.nxdbm", "format": "nxdb"}),
    )
    .await;
    assert_eq!(j["state"], "failed", "{j}");
    assert_eq!(
        fs::read(folder.join("model.nxdbp")).unwrap(),
        before,
        "the existing folder was not touched"
    );
    // An NXDB folder into NXDB again is refused too.
    let j = convert(
        &base,
        json!({"source": "tiny.nxdbm", "output_name": "twice.nxdbm", "format": "nxdb"}),
    )
    .await;
    assert_eq!(j["state"], "failed", "{j}");
    assert_eq!(
        fs::read_dir(&staging).map(|d| d.count()).unwrap_or(0),
        0,
        "no staging left after refusals"
    );
}
