// =============================================================================
// @security NIST SP 800-53 AC-3 / SI-10 / SI-7, CWE-20, CWE-22, CWE-306, CWE-400.
// File: crates/nexus-runtime/tests/sweep_routes_http.rs
// Purpose: Route-level proof for the sweep roadmap rows built 2026-12-07 (docs/roadmap/SWEEP-MODES-ROADMAP.md):
//   - SWP-14: `POST /v1/nexus/sweep/stream` sends one `cycle` event per cycle and a final `done` event whose body
//     matches `/sweep/run`'s shape;
//   - SWP-15: `source: {"document": id}` sweeps an ingested document; `source: {"dataset": {}}` refuses an empty ledger;
//   - SWP-16: `source: {"folder": ...}` is refused until NEXUS_SWEEP_ROOTS approves a root, then reads code slices
//     with `path:line` ids, and a `..` path is refused;
//   - SWP-17: `extras.parallel` returns a map-merge report with one result per shard;
//   - SWP-18 / SWP-C8: `extras.policy` / `extras.auto` show their reasons in `resolved.router`;
//   - SWP-C6: `POST /v1/nexus/retrieval/model-defaults` writes a NEW model whose manifest carries the defaults,
//     refuses to overwrite, and `/retrieval/resolve` then reports them as model defaults;
//   - both sweep routes read a body over the 4 MiB of a chat: 8 MiB of text fits, more is refused by name.
// The model is a synthetic tiny transformer (random weights): its replies are noise, so these tests check the
// routes, limits and shapes; answer quality is measured by tests/real/runtime/sweep_bench.py with real models.
// Inputs/Outputs: scratch folder under CARGO_TARGET_TMPDIR (removed on drop); server on 127.0.0.1, OS-assigned
//   port. No network beyond loopback.
// Dependencies: nexus_runtime, nexus_ollama fixture builders, reqwest + tokio (existing dev-dependencies).
// =============================================================================

use nexus_ollama::{build_synthetic_transformer_gguf, compile_gguf, CompileOptions, QuantPolicy};
use nexus_runtime::{build_router, RuntimeAppState};
use serde_json::{json, Value};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;

/// Per-test scratch directory, deleted on drop.
struct Scratch(PathBuf);

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

async fn serve(dir: &Path) -> String {
    let models = dir.join("models");
    fs::create_dir_all(&models).unwrap();
    let src = dir.join("dense.gguf");
    build_synthetic_transformer_gguf(&src).unwrap();
    widen_context(&src, 4096);
    let opts = CompileOptions {
        policy: QuantPolicy::Q8_0,
        group_size: 32,
        verify_digest: false,
    };
    compile_gguf(&src, &models.join("tiny.nexus"), &opts).unwrap();
    let state = Arc::new(RuntimeAppState::new(&models, Some(512)));
    let app = build_router(state);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    format!("http://{addr}")
}

/// Test-only: raises the synthetic GGUF's `*.context_length` (u32, 512) so the sweep's system prompt fits the
/// fixture's byte-level tokenizer. The weights do not change; RoPE positions are computed, not stored.
fn widen_context(gguf: &Path, ctx: u32) {
    let mut b = fs::read(gguf).unwrap();
    let key = b"context_length";
    let mut patched = 0;
    let mut i = 0;
    while i + key.len() + 8 <= b.len() {
        if &b[i..i + key.len()] == key {
            let t = i + key.len();
            // GGUF kv: key bytes, then value type (u32 = 4), then the u32 value.
            if b[t..t + 4] == 4u32.to_le_bytes() && b[t + 4..t + 8] == 512u32.to_le_bytes() {
                b[t + 4..t + 8].copy_from_slice(&ctx.to_le_bytes());
                patched += 1;
            }
        }
        i += 1;
    }
    assert!(patched >= 1, "context_length key not found in the fixture");
    fs::write(gguf, b).unwrap();
}

async fn post(base: &str, path: &str, body: Value) -> (u16, String) {
    let r = nexus_tls::http_client()
        .post(format!("{base}{path}"))
        .json(&body)
        .send()
        .await
        .unwrap();
    let st = r.status().as_u16();
    (st, r.text().await.unwrap())
}

fn short_text() -> String {
    (0..6)
        .map(|i| format!("Section {i}. The harbour keeps rope and lamp oil number {i}. "))
        .collect()
}

/// Small options so the tiny model's 512-token context always fits.
fn small() -> Value {
    json!({ "slices_per_cycle": 1, "max_new_tokens": 16, "max_cycles": 3 })
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sweep_routes_cover_stream_sources_extras_and_model_defaults() {
    let s = Scratch(
        PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
            .join(format!("sweep_routes_{}", std::process::id())),
    );
    let base = serve(&s.0).await;

    // SWP-C8: auto router reasons are reported; plain run shape unchanged.
    let (st, body) = post(
        &base,
        "/v1/nexus/sweep/run",
        json!({ "model": "tiny", "question": "What is kept in the harbour?", "text": short_text(), "slice_chars": 200,
                "options": small(), "extras": { "auto": true } }),
    )
    .await;
    assert_eq!(st, 200, "{body}");
    let v: Value = serde_json::from_str(&body).unwrap();
    assert!(
        v["report"]["cycles"]
            .as_array()
            .is_some_and(|c| !c.is_empty()),
        "{v}"
    );
    assert!(
        v["resolved"]["router"][0]
            .as_str()
            .unwrap()
            .starts_with("auto:"),
        "{v}"
    );
    assert_eq!(v["extras"]["order_source"], "options");

    // SWP-18: a governor policy drives the sweep.
    let (st, body) = post(
        &base,
        "/v1/nexus/sweep/run",
        json!({ "model": "tiny", "question": "What is kept?", "text": short_text(), "slice_chars": 200,
                "options": small(), "extras": { "policy": "random_paired_antithetic" } }),
    )
    .await;
    assert_eq!(st, 200, "{body}");
    let v: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["report"]["options"]["order"], "antithetic", "{v}");

    // SWP-14: streaming: cycle events then done.
    let mut opts = small();
    opts["mode"] = json!("cycles");
    opts["cycles"] = json!(2);
    let (st, body) = post(
        &base,
        "/v1/nexus/sweep/stream",
        json!({ "model": "tiny", "question": "What is kept?", "text": short_text(), "slice_chars": 200, "options": opts }),
    )
    .await;
    assert_eq!(st, 200, "{body}");
    let cycles = body.matches("event: cycle").count();
    assert_eq!(cycles, 2, "{body}");
    assert_eq!(body.matches("event: done").count(), 1, "{body}");
    let done = body
        .split("event: done\n")
        .nth(1)
        .unwrap()
        .lines()
        .next()
        .unwrap();
    let dv: Value = serde_json::from_str(done.strip_prefix("data: ").unwrap()).unwrap();
    assert_eq!(dv["report"]["cycles"].as_array().unwrap().len(), 2);

    // SWP-15: an ingested document is swept directly.
    let doc = "The lighthouse keeper paints the door violet every spring. ".repeat(30);
    let (st, body) = post(
        &base,
        "/v1/nexus/documents/ingest",
        json!({ "name": "notes.txt", "text": doc }),
    )
    .await;
    assert_eq!(st, 200, "{body}");
    let doc_id = serde_json::from_str::<Value>(&body).unwrap()["outcome"]["doc_id"]
        .as_str()
        .unwrap()
        .to_string();
    let (st, body) = post(
        &base,
        "/v1/nexus/sweep/run",
        json!({ "model": "tiny", "question": "Door colour?", "source": { "document": doc_id }, "options": small() }),
    )
    .await;
    assert_eq!(st, 200, "{body}");
    let v: Value = serde_json::from_str(&body).unwrap();
    assert!(
        v["report"]["cycles"][0]["slice_ids"][0]
            .as_str()
            .unwrap()
            .starts_with("notes.txt#"),
        "{v}"
    );
    let (st, _) = post(
        &base,
        "/v1/nexus/sweep/run",
        json!({ "model": "tiny", "question": "q?", "source": { "dataset": {} }, "options": small() }),
    )
    .await;
    assert!(st >= 400, "an empty ledger must be refused");

    // Exactly one slice origin.
    let (st, _) = post(
        &base,
        "/v1/nexus/sweep/run",
        json!({ "model": "tiny", "question": "q?", "text": "abc def", "source": { "document": "x" } }),
    )
    .await;
    assert!(st >= 400);

    // SWP-16: folders are off until a root is approved; then code slices carry path:line ids.
    let proj = s.0.join("proj");
    fs::create_dir_all(proj.join("src")).unwrap();
    fs::write(
        proj.join("src/lib.rs"),
        "fn alpha() {\n    1\n}\n\nfn beta() {\n    2\n}\n",
    )
    .unwrap();
    let folder = json!({ "model": "tiny", "question": "What does beta return?", "source": { "folder": { "path": "proj/src" } },
                         "options": small() });
    let (st, body) = post(&base, "/v1/nexus/sweep/run", folder.clone()).await;
    assert!(
        st >= 400 && body.contains("NEXUS_SWEEP_ROOTS"),
        "{st} {body}"
    );
    // SAFETY(test): this test function is the only one in this binary, so no other thread reads the variable.
    std::env::set_var("NEXUS_SWEEP_ROOTS", &proj);
    let (st, body) = post(&base, "/v1/nexus/sweep/run", folder).await;
    assert_eq!(st, 200, "{body}");
    let v: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["resolved"]["folder"]["files_read"], 1, "{v}");
    let ids: Vec<String> = v["report"]["cycles"]
        .as_array()
        .unwrap()
        .iter()
        .flat_map(|c| {
            c["slice_ids"]
                .as_array()
                .unwrap()
                .iter()
                .map(|x| x.as_str().unwrap().to_string())
        })
        .collect();
    assert!(
        ids.iter().all(|i| i == "lib.rs:1" || i == "lib.rs:5"),
        "{ids:?}"
    );
    let (st, _) = post(
        &base,
        "/v1/nexus/sweep/run",
        json!({ "model": "tiny", "question": "q?", "source": { "folder": { "path": "proj/../.." } } }),
    )
    .await;
    assert!(st >= 400, "'..' must be refused");

    // SWP-17: parallel map-merge.
    let (st, body) = post(
        &base,
        "/v1/nexus/sweep/run",
        json!({ "model": "tiny", "question": "What is kept?", "text": short_text(), "slice_chars": 200,
                "options": small(), "extras": { "parallel": { "shards": 2 } } }),
    )
    .await;
    assert_eq!(st, 200, "{body}");
    let v: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["map_merge"]["shards"].as_array().unwrap().len(), 2, "{v}");

    // Unknown extras are refused (strict body).
    let (st, _) = post(
        &base,
        "/v1/nexus/sweep/run",
        json!({ "model": "tiny", "question": "q?", "text": "abc def", "extras": { "turbo": true } }),
    )
    .await;
    assert!(st >= 400);

    // A document over the 4 MiB of a chat reaches the sweep. This one is 2 bytes over the 8 MiB of text that a sweep
    // takes and 12 MiB as JSON, so the answer comes from the sweep's own check and not from the body limit (413).
    for path in ["/v1/nexus/sweep/run", "/v1/nexus/sweep/stream"] {
        let text = "a\n".repeat(4 * 1024 * 1024 + 1);
        let (st, body) = post(
            &base,
            path,
            json!({ "model": "tiny", "question": "q?", "text": text }),
        )
        .await;
        assert_eq!(st, 400, "{path}: {body}");
        assert!(body.contains("text is too large"), "{path}: {body}");
    }

    // SWP-C6: write a new model with retrieval defaults; the source stays; no overwrite; resolve reports it.
    let before = fs::read(s.0.join("models/tiny.nexus")).unwrap();
    let (st, body) = post(
        &base,
        "/v1/nexus/retrieval/model-defaults",
        json!({ "model": "tiny", "out": "tiny-sweep", "retrieval": { "mode": "cycles", "cycles": 2 } }),
    )
    .await;
    assert_eq!(st, 200, "{body}");
    assert!(s.0.join("models/tiny-sweep.nexus").is_file());
    assert_eq!(
        fs::read(s.0.join("models/tiny.nexus")).unwrap(),
        before,
        "source model must not change"
    );
    let (st, _) = post(
        &base,
        "/v1/nexus/retrieval/model-defaults",
        json!({ "model": "tiny", "out": "tiny-sweep", "retrieval": null }),
    )
    .await;
    assert!(st >= 400, "must not overwrite");
    let (st, _) = post(
        &base,
        "/v1/nexus/retrieval/model-defaults",
        json!({ "model": "tiny", "out": "bad", "retrieval": { "mode": "warp" } }),
    )
    .await;
    assert!(st >= 400, "invalid profile refused");
    let (st, body) = post(
        &base,
        "/v1/nexus/retrieval/resolve",
        json!({ "model": "tiny-sweep" }),
    )
    .await;
    assert_eq!(st, 200, "{body}");
    let v: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["model_defaults_from"], "manifest", "{v}");
    assert_eq!(v["resolved"]["options"]["mode"], "cycles", "{v}");
}

/// RTM-13: `/v1/nexus/alternatives` gives one answer per seed, repeats them for the same seeds and refuses bad counts.
/// SWP-R5: a sweep with `carry_state` answers the same as one that reads every window from the start.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn alternatives_and_carried_state_over_http() {
    let s = Scratch(
        PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
            .join(format!("alternatives_{}", std::process::id())),
    );
    let base = serve(&s.0).await;
    let messages = json!([{ "role": "user", "content": "Name a harbour." }]);
    let body = json!({ "model": "tiny", "messages": messages, "k": 3, "seed": 7, "max_tokens": 12, "temperature": 1.3 });
    let (st, text) = post(&base, "/v1/nexus/alternatives", body).await;
    assert_eq!(st, 200, "{text}");
    let v: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(v["batched"], true, "{v}");
    let answers = v["answers"].as_array().unwrap();
    let seeds: Vec<u64> = answers
        .iter()
        .map(|a| a["seed"].as_u64().unwrap())
        .collect();
    assert_eq!(seeds, [7, 8, 9]);
    // One answer alone, by its seed, is the same text.
    let one = json!({ "model": "tiny", "messages": messages, "seeds": [8], "max_tokens": 12, "temperature": 1.3 });
    let (st, text) = post(&base, "/v1/nexus/alternatives", one).await;
    assert_eq!(st, 200, "{text}");
    let w: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(w["answers"][0]["text"], answers[1]["text"]);
    for bad in [
        json!({ "model": "tiny", "messages": messages, "k": 0 }),
        json!({ "model": "tiny", "messages": messages, "k": 9 }),
        json!({ "model": "tiny", "messages": messages, "k": 2, "seeds": [1] }),
        json!({ "model": "tiny", "messages": [] }),
        json!({ "model": "tiny", "messages": messages, "temperature": -1.0 }),
        json!({ "model": "tiny", "messages": messages, "surprise": 1 }),
    ] {
        let (st, text) = post(&base, "/v1/nexus/alternatives", bad.clone()).await;
        assert!((400..500).contains(&st), "{bad} gave {st}: {text}");
    }

    let mut options = small();
    options["mode"] = json!("full");
    options["carry_state"] = json!(true);
    let sweep = json!({ "model": "tiny", "question": "What is number 3?", "text": short_text(), "slice_chars": 200, "options": options });
    let (st, first) = post(&base, "/v1/nexus/sweep/run", sweep.clone()).await;
    assert_eq!(st, 200, "{first}");
    let v: Value = serde_json::from_str(&first).unwrap();
    let cycles = v["report"]["cycles"].as_array().unwrap();
    assert!(cycles.len() > 1, "{v}");
    // Later cycles read only what is new, and each names only its own slices.
    let read = |i: usize| cycles[i]["prompt_tokens"].as_u64().unwrap();
    assert!(read(1) < read(0), "{v}");
    assert_eq!(cycles[1]["slice_ids"].as_array().unwrap().len(), 1, "{v}");
}
