// =============================================================================
// File: crates/nexus-runtime/tests/api_ollama_durations_http.rs
// Purpose: NR (2026-12-21) regression lock for the P2P fit-router under-rating bug. The Ollama-style
//          `/api/chat` and `/api/generate` responses reported `prompt_eval_count`, `eval_count` and
//          `total_duration` but NOT `prompt_eval_duration` / `eval_duration`, so the gateway divided
//          tokens by the whole-job time (load + queue + prefill + decode) and rated NEXUS lanes at a
//          fraction of their real decode speed, sinking their routing rank. This proves over real
//          loopback HTTP, non-streamed AND streamed, that both durations are now present, are
//          nanoseconds, and satisfy prompt_eval_duration + eval_duration == total_duration (within
//          f64->u64 truncation), with a non-zero decode time whenever more than one token is produced.
// Inputs/Outputs: a synthetic model compiled into a scratch dir under CARGO_TARGET_TMPDIR (removed on
//          drop); a server on 127.0.0.1 with an OS-assigned port. No network beyond loopback, no real
//          weights.
// Security controls exercised: additive fields only, no client input echoed (CWE-20); durations carry
//          timing counts only, never prompt or output text (CWE-532 / CWE-200); honest-metrics rule so
//          a downstream scheduler cannot be misled into a resource-skewed routing decision
//          (NIST SP 800-53 SI-10, SSDF PW.4). Trust boundary: loopback HTTP client is untrusted input;
//          only well-formed JSON bodies are sent and only numeric fields are asserted.
// Dependencies: nexus_runtime, nexus_ollama fixture builders, reqwest + tokio (existing dev-deps).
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

async fn post(base: &str, path: &str, body: Value) -> String {
    let r = nexus_tls::http_client()
        .post(format!("{base}{path}"))
        .json(&body)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200, "{path}");
    r.text().await.unwrap()
}

/// Asserts the Ollama duration contract on a single "done" object.
fn assert_durations(path: &str, v: &Value) {
    // SECURITY/correctness: every field the gateway needs to compute a true decode rate must be
    // present and numeric; a missing field is exactly the bug under regression (CWE-20 / SI-10).
    let pe = v
        .get("prompt_eval_duration")
        .and_then(Value::as_u64)
        .unwrap_or_else(|| panic!("{path}: prompt_eval_duration missing/non-numeric in {v}"));
    let ev = v
        .get("eval_duration")
        .and_then(Value::as_u64)
        .unwrap_or_else(|| panic!("{path}: eval_duration missing/non-numeric in {v}"));
    let td = v
        .get("total_duration")
        .and_then(Value::as_u64)
        .unwrap_or_else(|| panic!("{path}: total_duration missing/non-numeric in {v}"));
    let eval_count = v.get("eval_count").and_then(Value::as_u64).unwrap_or(0);

    // prompt_eval + eval == total exactly in real arithmetic; here each is an independent
    // f64 computation (eval = (total_ms - ttft_ms)) truncated to ns, so the sum can differ from
    // total_duration by a few ns of floating-point subtraction/truncation error in either
    // direction. Allow a small slack; the contract that matters to the gateway is that the three
    // are mutually consistent and decode time is attributable.
    const SLACK_NS: u64 = 4;
    assert!(
        pe <= td + SLACK_NS,
        "{path}: prompt_eval_duration {pe} exceeds total_duration {td}"
    );
    assert!(
        ev <= td + SLACK_NS,
        "{path}: eval_duration {ev} exceeds total_duration {td}"
    );
    let sum = pe + ev;
    assert!(
        sum + SLACK_NS >= td && sum <= td + SLACK_NS,
        "{path}: prompt_eval_duration {pe} + eval_duration {ev} = {sum} not ~= total_duration {td}"
    );
    // The point of the fix: with more than one token generated, decode time is non-zero so the
    // gateway can divide eval_count by eval_duration and get a real tok/s (not whole-job time).
    if eval_count >= 2 {
        assert!(
            ev > 0,
            "{path}: eval_duration must be > 0 when eval_count ({eval_count}) >= 2"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn api_chat_and_generate_report_prompt_and_eval_durations() {
    let s = Scratch(
        PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
            .join(format!("ollama_durations_{}", std::process::id())),
    );
    let base = serve(&s.0).await;

    // Non-streamed (asked for, because these routes stream by default): the whole JSON body is one "done" object.
    let chat = json!({"model": "tiny", "stream": false, "messages": [{"role": "user", "content": "hello there"}], "options": {"num_predict": 24, "temperature": 0.0}});
    let gen = json!({"model": "tiny", "stream": false, "prompt": "hello there", "options": {"num_predict": 24, "temperature": 0.0}});
    let chat_obj: Value =
        serde_json::from_str(&post(&base, "/api/chat", chat.clone()).await).unwrap();
    assert_durations("/api/chat (non-stream)", &chat_obj);
    let gen_obj: Value =
        serde_json::from_str(&post(&base, "/api/generate", gen.clone()).await).unwrap();
    assert_durations("/api/generate (non-stream)", &gen_obj);

    // Streamed: the durations ride the final frame (done == true).
    for (path, mut body) in [("/api/chat", chat), ("/api/generate", gen)] {
        body["stream"] = json!(true);
        let text = post(&base, path, body).await;
        let objs: Vec<Value> = text
            .lines()
            .map(|l| l.strip_prefix("data: ").unwrap_or(l))
            .filter_map(|l| serde_json::from_str::<Value>(l).ok())
            .collect();
        let final_obj = objs
            .iter()
            .rfind(|v| v.get("done").and_then(Value::as_bool) == Some(true))
            .unwrap_or_else(|| panic!("{path} (stream): no final done frame"));
        assert_durations(&format!("{path} (stream)"), final_obj);
    }
}
