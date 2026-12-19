// =============================================================================
// File: crates/nexus-runtime/tests/mpi_inject_http.rs
// Purpose: Proves MPI-5 of the mid-prompt injection plan (docs/roadmap/MID-PROMPT-INJECTION-PLAN.md): the
//          Ollama-shaped `/api/chat` and `/api/generate` streams accept `"nexus_inject": true` with the same contract
//          as `/v1/chat/completions` (RCR-4 part 3): the first NDJSON line carries a private session id, injections
//          go to `POST /v1/nexus/sessions/{id}/inject`, the final line lists where they entered, and the id stops
//          working when the stream ends. Also checks that the serial raw-prompt path applies an injection exactly
//          like a longer prompt. MPI-4: a streamed `/v1/chat/completions` request with tools takes injections too
//          (the tool turn is buffered, so the session id comes first and the turn at the end).
// Inputs/Outputs: a synthetic model compiled into a scratch directory under CARGO_TARGET_TMPDIR (removed on drop),
//                 a server on 127.0.0.1 with an OS-assigned port. No network beyond loopback, no real weights.
// Security controls exercised: flag refused without streaming (CWE-20), capability id closed with its stream
//   (CWE-613), uniform 404 afterwards (CWE-204).
// Dependencies: nexus_runtime, nexus_ollama fixture builders, reqwest + tokio (existing dev-dependencies).
// =============================================================================

use nexus_ollama::{build_synthetic_transformer_gguf, compile_gguf, CompileOptions, QuantPolicy};
use nexus_runtime::{build_router, GenParams, NexusEngine, RuntimeAppState, SpecOptions};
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

fn scratch(tag: &str) -> Scratch {
    Scratch(
        PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
            .join(format!("mpi_{tag}_{}", std::process::id())),
    )
}

/// Compiles the synthetic dense model to `<dir>/models/tiny.nexus` and returns the models directory.
fn build_model(dir: &Path) -> PathBuf {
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
    models
}

async fn serve(dir: &Path) -> String {
    let models = build_model(dir);
    let state = Arc::new(RuntimeAppState::new(&models, Some(512)));
    let app = build_router(state);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    format!("http://{addr}")
}

fn lines(body: &str) -> Vec<serde_json::Value> {
    body.lines()
        .filter_map(|l| serde_json::from_str(l).ok())
        .collect()
}

/// Opens an injectable NDJSON stream on `path`, injects once, and checks the whole contract.
async fn ndjson_contract(base: &str, path: &str, body: serde_json::Value) {
    let client = nexus_tls::http_client();
    let mut resp = client
        .post(format!("{base}{path}"))
        .json(&body)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200, "{path}");
    let mut text = String::new();
    while !text.contains('\n') {
        let chunk = resp.chunk().await.unwrap().expect("stream ended early");
        text.push_str(&String::from_utf8_lossy(&chunk));
    }
    let first = lines(&text).into_iter().next().expect("first line");
    let sid = first["nexus_session"]
        .as_str()
        .expect("nexus_session")
        .to_string();
    assert_eq!(sid.len(), 32);
    assert_eq!(
        first["nexus_inject_url"],
        format!("/v1/nexus/sessions/{sid}/inject")
    );
    assert_eq!(first["done"], false);
    let inj = client
        .post(format!("{base}/v1/nexus/sessions/{sid}/inject"))
        .json(&serde_json::json!({ "content": "stop now", "as": "text" }))
        .send()
        .await
        .unwrap();
    let st = inj.status().as_u16();
    assert!(st == 202 || st == 404, "unexpected status {st}");
    while let Some(chunk) = resp.chunk().await.unwrap() {
        text.push_str(&String::from_utf8_lossy(&chunk));
    }
    let all = lines(&text);
    let last = all.last().expect("final line");
    assert_eq!(last["done"], true);
    let applied = last["nexus_injections_applied"]
        .as_array()
        .expect("applied list");
    if st == 202 {
        assert!(applied.len() <= 1);
    } else {
        assert!(applied.is_empty());
    }
    let after = client
        .post(format!("{base}/v1/nexus/sessions/{sid}/inject"))
        .json(&serde_json::json!({ "content": "again", "as": "text" }))
        .send()
        .await
        .unwrap();
    assert_eq!(after.status(), 404, "{path}: id must close with its stream");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ollama_chat_and_generate_streams_take_injections() {
    let s = scratch("ollama");
    let base = serve(&s.0).await;
    ndjson_contract(
        &base,
        "/api/chat",
        serde_json::json!({
            "model": "tiny",
            "messages": [{"role": "user", "content": "hello there"}],
            "stream": true,
            "options": {"num_predict": 200, "temperature": 0.0},
            "nexus_inject": true
        }),
    )
    .await;
    ndjson_contract(
        &base,
        "/api/generate",
        serde_json::json!({
            "model": "tiny",
            "prompt": "hello there",
            "stream": true,
            "options": {"num_predict": 200, "temperature": 0.0},
            "nexus_inject": true
        }),
    )
    .await;
    // The flag needs streaming on both routes.
    let client = nexus_tls::http_client();
    for (path, body) in [
        (
            "/api/chat",
            serde_json::json!({"model": "tiny", "messages": [{"role": "user", "content": "hi"}], "stream": false, "nexus_inject": true}),
        ),
        (
            "/api/generate",
            serde_json::json!({"model": "tiny", "prompt": "hi", "stream": false, "nexus_inject": true}),
        ),
    ] {
        let r = client
            .post(format!("{base}{path}"))
            .json(&body)
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), 400, "{path}");
    }
}

/// An injection queued before the first step enters after 0 emitted tokens and continues exactly like the longer
/// prompt `prompt ++ injected`, on the serial raw-prompt path (`generate_injectable`).
#[test]
fn raw_prompt_injection_equals_a_longer_prompt() {
    let s = scratch("raw");
    let models = build_model(&s.0);
    let engine = NexusEngine::load(models.join("tiny.nexus"), None).unwrap();
    let params = GenParams {
        max_tokens: 24,
        temperature: 0.0,
        ..GenParams::default()
    };
    let injected = engine.tokenizer().encode("stop now", false);
    let injector = engine.new_injector();
    injector.inject(&injected).unwrap();
    let mut got = Vec::new();
    engine
        .generate_injectable("hello there", &params, &injector, |t, _| {
            got.push(t);
            true
        })
        .unwrap();
    assert_eq!(injector.applied_at(), vec![0]);
    let mut ids = engine.prompt_token_ids("hello there").unwrap();
    ids.extend(&injected);
    let mut session = engine
        .begin_session(ids, &params, SpecOptions::off())
        .unwrap();
    session.prefill(usize::MAX).unwrap();
    let mut want = Vec::new();
    while !session.is_done() {
        session
            .step(&mut |t: u32, _: &str| {
                want.push(t);
                true
            })
            .unwrap();
    }
    assert_eq!(got, want);
}

/// SSE `data:` payloads of an OpenAI-shaped stream (`[DONE]` dropped).
fn sse(body: &str) -> Vec<serde_json::Value> {
    body.lines()
        .filter_map(|l| l.strip_prefix("data:"))
        .filter_map(|d| serde_json::from_str(d.trim()).ok())
        .collect()
}

/// MPI-4: a tool-enabled stream opens an injection session before the buffered turn, the final chunk lists where
/// injections entered, and the id closes with the stream. Without streaming the flag is still refused.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tool_enabled_stream_takes_injections() {
    let s = scratch("tools");
    let base = serve(&s.0).await;
    let client = nexus_tls::http_client();
    let tools = serde_json::json!([{
        "type": "function",
        "function": {"name": "get_weather", "description": "Weather for a city",
                     "parameters": {"type": "object", "properties": {"city": {"type": "string"}}, "required": ["city"]}}
    }]);
    let mut resp = client
        .post(format!("{base}/v1/chat/completions"))
        .json(&serde_json::json!({
            "model": "tiny",
            "messages": [{"role": "user", "content": "weather in Paris?"}],
            "tools": tools,
            "stream": true,
            "max_tokens": 200,
            "temperature": 0.0,
            "nexus_inject": true
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    let mut text = String::new();
    while sse(&text).is_empty() {
        let chunk = resp.chunk().await.unwrap().expect("stream ended early");
        text.push_str(&String::from_utf8_lossy(&chunk));
    }
    let first = sse(&text).into_iter().next().unwrap();
    let sid = first["nexus_session"]
        .as_str()
        .expect("nexus_session in the first chunk")
        .to_string();
    assert_eq!(sid.len(), 32);
    let inj = client
        .post(format!("{base}/v1/nexus/sessions/{sid}/inject"))
        .json(&serde_json::json!({ "content": "use Berlin instead", "as": "text" }))
        .send()
        .await
        .unwrap();
    let st = inj.status().as_u16();
    assert!(st == 202 || st == 404, "unexpected status {st}");
    while let Some(chunk) = resp.chunk().await.unwrap() {
        text.push_str(&String::from_utf8_lossy(&chunk));
    }
    assert!(text.contains("[DONE]"));
    let all = sse(&text);
    let last = all.last().expect("final chunk");
    assert!(
        last["choices"][0]["finish_reason"].is_string(),
        "last chunk ends the turn: {last}"
    );
    let applied = last["nexus_injections_applied"]
        .as_array()
        .expect("applied list on the last chunk");
    assert!(applied.len() <= usize::from(st == 202));
    let after = client
        .post(format!("{base}/v1/nexus/sessions/{sid}/inject"))
        .json(&serde_json::json!({ "content": "again", "as": "text" }))
        .send()
        .await
        .unwrap();
    assert_eq!(after.status(), 404, "id must close with its stream");
    let r = client
        .post(format!("{base}/v1/chat/completions"))
        .json(&serde_json::json!({
            "model": "tiny", "messages": [{"role": "user", "content": "hi"}],
            "tools": tools, "stream": false, "nexus_inject": true
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 400, "nexus_inject without streaming is refused");
}

/// MPI-3 over HTTP: the inject route refuses pictures it cannot use, before anything is queued: more than one,
/// pictures with `"as": "text"`, and any picture on a model without a vision encoder.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn inject_route_refuses_pictures_it_cannot_use() {
    let s = scratch("img_refuse");
    let base = serve(&s.0).await;
    let client = nexus_tls::http_client();
    // A 1x1 PNG.
    let png = "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAIAAACQd1PeAAAADElEQVR4nGP4z8AAAAMBAQDJ/pLvAAAAAElFTkSuQmCC";
    // The picture count and the mode are checked before any session lookup, so a well-formed unknown id gets the
    // 400 refusal, never the 404 (deterministic: no running stream needed).
    let ghost = format!("{base}/v1/nexus/sessions/0123456789abcdef0123456789abcdef/inject");
    for (body, want) in [
        (
            serde_json::json!({"content": "look", "images": [png, png]}),
            "at most 1 image",
        ),
        (
            serde_json::json!({"content": "look", "as": "text", "images": [png]}),
            "user_turn",
        ),
    ] {
        let r = client.post(&ghost).json(&body).send().await.unwrap();
        let st = r.status();
        let t = r.text().await.unwrap();
        assert_eq!(st, 400, "{t}");
        assert!(t.contains(want), "{t}");
    }
    // The vision check needs the running stream's model. Since the latency work (LAT-21, LAT-A*) the tiny model
    // writes its whole reply in a few milliseconds, which can be before this request arrives; the route then answers
    // session_not_found (404) for the ended stream, as `ndjson_contract` already allows. Accept that answer only
    // when the stream really has ended (final line done=true); any other answer must be the 400 refusal. The
    // engine-level refusal itself is covered without timing by `mpi_inject_image.rs`.
    let mut resp = client
        .post(format!("{base}/api/chat"))
        .json(&serde_json::json!({
            "model": "tiny", "stream": true, "nexus_inject": true, "options": {"num_predict": 4096},
            "messages": [{"role": "user", "content": "hello"}]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    let mut text = String::new();
    while !text.contains('\n') {
        text.push_str(&String::from_utf8_lossy(
            &resp.chunk().await.unwrap().expect("first line"),
        ));
    }
    let sid = lines(&text)[0]["nexus_session"]
        .as_str()
        .unwrap()
        .to_string();
    let r = client
        .post(format!("{base}/v1/nexus/sessions/{sid}/inject"))
        .json(&serde_json::json!({"content": "look", "images": [png]}))
        .send()
        .await
        .unwrap();
    let st = r.status();
    let t = r.text().await.unwrap();
    if st == 404 {
        assert!(t.contains("session_not_found"), "{t}");
        while let Some(chunk) = resp.chunk().await.unwrap() {
            text.push_str(&String::from_utf8_lossy(&chunk));
        }
        let last = lines(&text).pop().expect("final line");
        assert_eq!(
            last["done"], true,
            "a 404 is only acceptable once the stream has ended"
        );
    } else {
        assert_eq!(st, 400, "{t}");
        assert!(t.contains("no vision encoder"), "{t}");
        // The long reply is not drained: dropping the response closes the stream and the runtime stops.
        drop(resp);
    }
}

/// MPX-1..3 over HTTP: the inject route validates the new fields before any lookup (allow-listed `as` and `when`,
/// raw text cannot wait for the answer, bounded `extend_tokens`), echoes `when` / `extend_tokens` on success, and
/// the final line of an injectable stream reports follow-ups applied and dropped.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn inject_route_takes_when_and_extend_tokens() {
    let s = scratch("mpx");
    let base = serve(&s.0).await;
    let client = nexus_tls::http_client();
    // A well-formed but unknown id: field validation answers 400 first; valid fields reach the uniform 404.
    let ghost = format!("{base}/v1/nexus/sessions/0123456789abcdef0123456789abcdef/inject");
    for bad in [
        serde_json::json!({ "content": "x", "when": "later" }),
        serde_json::json!({ "content": "x", "as": "bogus" }),
        serde_json::json!({ "content": "x", "as": "text", "when": "after_answer" }),
        // MPX-8: a tool result is a turn; it takes no picture.
        serde_json::json!({ "content": "x", "as": "tool_result", "images": ["aGk="] }),
        serde_json::json!({ "content": "x", "extend_tokens": nexus_runtime::MAX_EXTEND_TOKENS + 1 }),
        serde_json::json!({ "content": "x", "extend_tokens": -1 }),
    ] {
        let r = client.post(&ghost).json(&bad).send().await.unwrap();
        assert!(
            r.status().is_client_error() && r.status() != 404,
            "{bad} gave {}",
            r.status()
        );
    }
    for ok in [
        serde_json::json!({ "content": "x", "as": "context", "when": "after_answer", "extend_tokens": 16 }),
        serde_json::json!({ "content": "x", "as": "text", "extend_tokens": 16 }),
        serde_json::json!({ "content": "{\"temp_c\": 21}", "as": "tool_result", "when": "after_answer" }),
    ] {
        let r = client.post(&ghost).json(&ok).send().await.unwrap();
        assert_eq!(r.status(), 404, "{ok}");
    }
    // A live stream: raw text with an extension is accepted (or the stream already ended: uniform 404).
    let mut resp = client
        .post(format!("{base}/api/generate"))
        .json(&serde_json::json!({
            "model": "tiny", "prompt": "hello there", "stream": true,
            "options": {"num_predict": 200, "temperature": 0.0}, "nexus_inject": true
        }))
        .send()
        .await
        .unwrap();
    let mut text = String::new();
    while !text.contains('\n') {
        let chunk = resp.chunk().await.unwrap().expect("stream ended early");
        text.push_str(&String::from_utf8_lossy(&chunk));
    }
    let sid = lines(&text)[0]["nexus_session"]
        .as_str()
        .unwrap()
        .to_string();
    let r = client
        .post(format!("{base}/v1/nexus/sessions/{sid}/inject"))
        .json(&serde_json::json!({ "content": "go on", "as": "text", "extend_tokens": 16 }))
        .send()
        .await
        .unwrap();
    let st = r.status().as_u16();
    assert!(st == 202 || st == 404, "unexpected status {st}");
    if st == 202 {
        let v: serde_json::Value = r.json().await.unwrap();
        assert_eq!(v["when"], "now");
        assert_eq!(v["extend_tokens"], 16);
    }
    while let Some(chunk) = resp.chunk().await.unwrap() {
        text.push_str(&String::from_utf8_lossy(&chunk));
    }
    let last = lines(&text).pop().unwrap();
    assert_eq!(last["done"], true);
    assert!(last["nexus_follow_ups_applied"]
        .as_array()
        .is_some_and(Vec::is_empty));
    assert_eq!(last["nexus_follow_ups_dropped"], 0);
}

/// MPX-9: the params route validates every field before the id lookup (400, not 404), takes valid updates for a
/// live stream (202) and the stream advertises the route in its first line.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn params_route_validates_and_takes_live_updates() {
    let s = scratch("mpx9");
    let base = serve(&s.0).await;
    let client = nexus_tls::http_client();
    let ghost = format!("{base}/v1/nexus/sessions/0123456789abcdef0123456789abcdef/params");
    for bad in [
        serde_json::json!({ "temperature": 0.5, "seed": 7 }),
        serde_json::json!({ "temperature": 0.5, "when": "after_answer" }),
        serde_json::json!({ "logit_bias": { "abc": 1.0 } }),
        serde_json::json!({ "logit_bias": { "-1": 1.0 } }),
        serde_json::json!({ "logit_bias": { "99999999999": 1.0 } }),
        serde_json::json!({ "temperature": "hot" }),
    ] {
        let r = client.post(&ghost).json(&bad).send().await.unwrap();
        assert!(
            r.status().is_client_error() && r.status() != 404,
            "{bad} gave {}",
            r.status()
        );
    }
    let r = client
        .post(&ghost)
        .json(&serde_json::json!({ "temperature": 0.7 }))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 404);
    let mut resp = client
        .post(format!("{base}/api/generate"))
        .json(&serde_json::json!({
            "model": "tiny", "prompt": "hello there", "stream": true,
            "options": {"num_predict": 200, "temperature": 0.0}, "nexus_inject": true
        }))
        .send()
        .await
        .unwrap();
    let mut text = String::new();
    while !text.contains('\n') {
        let chunk = resp.chunk().await.unwrap().expect("stream ended early");
        text.push_str(&String::from_utf8_lossy(&chunk));
    }
    let first = lines(&text)[0].clone();
    let sid = first["nexus_session"].as_str().unwrap().to_string();
    assert_eq!(
        first["nexus_params_url"],
        format!("/v1/nexus/sessions/{sid}/params")
    );
    let url = format!("{base}/v1/nexus/sessions/{sid}/params");
    // A value out of range for this stream is refused by the injector (400) while the stream runs (or 404 once
    // it ended).
    let r = client
        .post(&url)
        .json(&serde_json::json!({ "top_p": 0.0 }))
        .send()
        .await
        .unwrap();
    let st = r.status().as_u16();
    assert!(st == 400 || st == 404, "unexpected status {st}");
    let r = client
        .post(&url)
        .json(&serde_json::json!({ "temperature": 0.9, "repeat_penalty": 1.1, "logit_bias": { "5": -100 }, "stop": ["zz"] }))
        .send()
        .await
        .unwrap();
    let st = r.status().as_u16();
    assert!(st == 202 || st == 404, "unexpected status {st}");
    if st == 202 {
        let v: serde_json::Value = r.json().await.unwrap();
        assert_eq!(v, serde_json::json!({ "params": "queued", "when": "now" }));
    }
    while let Some(chunk) = resp.chunk().await.unwrap() {
        text.push_str(&String::from_utf8_lossy(&chunk));
    }
    assert_eq!(lines(&text).pop().unwrap()["done"], true);
}

/// MPX-10: `/api/chat` with `nexus_linger_secs` returns a linger id; the next turn with `nexus_resume` reports
/// the reused tokens and answers exactly like the same request without it; bad values are refused.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn chat_lingers_and_the_next_turn_resumes() {
    let s = scratch("mpx10");
    let base = serve(&s.0).await;
    let client = nexus_tls::http_client();
    let chat = |body: serde_json::Value| {
        let client = client.clone();
        let url = format!("{base}/api/chat");
        async move { client.post(url).json(&body).send().await.unwrap() }
    };
    for bad in [
        serde_json::json!({"model": "tiny", "stream": false, "messages": [{"role": "user", "content": "hi"}], "nexus_linger_secs": 601}),
        serde_json::json!({"model": "tiny", "stream": false, "messages": [{"role": "user", "content": "hi"}], "nexus_resume": "nope"}),
    ] {
        assert_eq!(chat(bad.clone()).await.status(), 400, "{bad}");
    }
    let opts = serde_json::json!({"num_predict": 12, "temperature": 0.0});
    let first = serde_json::json!([{"role": "user", "content": "hello there"}]);
    let r: serde_json::Value = chat(serde_json::json!({
        "model": "tiny", "stream": false, "options": opts, "messages": first, "nexus_linger_secs": 60
    }))
    .await
    .json()
    .await
    .unwrap();
    let id = r["nexus_linger"]["id"]
        .as_str()
        .expect("linger id")
        .to_string();
    assert_eq!(id.len(), 32);
    assert_eq!(r["nexus_linger"]["expires_in_secs"], 60);
    let answer = r["message"]["content"].as_str().unwrap().to_string();
    let second = serde_json::json!([
        {"role": "user", "content": "hello there"},
        {"role": "assistant", "content": answer},
        {"role": "user", "content": "and more"}
    ]);
    let resumed: serde_json::Value = chat(serde_json::json!({
        "model": "tiny", "stream": false, "options": opts, "messages": second, "nexus_resume": id
    }))
    .await
    .json()
    .await
    .unwrap();
    let plain: serde_json::Value = chat(serde_json::json!({
        "model": "tiny", "stream": false, "options": opts, "messages": second
    }))
    .await
    .json()
    .await
    .unwrap();
    assert!(
        resumed["nexus_resumed_tokens"].as_u64().unwrap_or(0) > 0,
        "{resumed}"
    );
    assert_eq!(resumed["message"]["content"], plain["message"]["content"]);
    assert!(plain.get("nexus_resumed_tokens").is_none());
    // The id resumes once.
    let again: serde_json::Value = chat(serde_json::json!({
        "model": "tiny", "stream": false, "options": opts, "messages": second, "nexus_resume": id
    }))
    .await
    .json()
    .await
    .unwrap();
    assert!(again.get("nexus_resumed_tokens").is_none());
    assert_eq!(again["message"]["content"], plain["message"]["content"]);
}

/// MPX-11: a live `/api/generate` stream is rewound to a new prompt (rollback to 0, then exactly the new prompt's
/// answer) and branched (the branch answers from the shared point); bad bodies are refused before the id lookup.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rewind_and_branch_routes() {
    let s = scratch("mpx11");
    let base = serve(&s.0).await;
    let client = nexus_tls::http_client();
    let ghost = format!("{base}/v1/nexus/sessions/0123456789abcdef0123456789abcdef");
    for bad in [
        serde_json::json!({}),
        serde_json::json!({ "prompt": "a", "messages": [{"role": "user", "content": "b"}] }),
        serde_json::json!({ "messages": [] }),
        serde_json::json!({ "messages": [{"role": "root", "content": "b"}] }),
        serde_json::json!({ "prompt": "" }),
        serde_json::json!({ "prompt": "a", "extra": 1 }),
    ] {
        let r = client
            .post(format!("{ghost}/rewind"))
            .json(&bad)
            .send()
            .await
            .unwrap();
        assert!(
            r.status().is_client_error() && r.status() != 404,
            "{bad} gave {}",
            r.status()
        );
    }
    for bad in [
        serde_json::json!({ "content": "" }),
        serde_json::json!({ "content": "x", "as": "bogus" }),
    ] {
        let r = client
            .post(format!("{ghost}/branch"))
            .json(&bad)
            .send()
            .await
            .unwrap();
        assert!(
            r.status().is_client_error() && r.status() != 404,
            "{bad} gave {}",
            r.status()
        );
    }
    assert_eq!(
        client
            .post(format!("{ghost}/rewind"))
            .json(&serde_json::json!({"prompt": "a"}))
            .send()
            .await
            .unwrap()
            .status(),
        404
    );

    let opts = serde_json::json!({"num_predict": 200, "temperature": 0.0});
    let start = |prompt: &str| {
        let client = client.clone();
        let url = format!("{base}/api/generate");
        let body = serde_json::json!({ "model": "tiny", "prompt": prompt, "stream": true, "options": opts, "nexus_inject": true });
        async move { client.post(url).json(&body).send().await.unwrap() }
    };
    // Rewind.
    let mut resp = start("hello there").await;
    let mut text = String::new();
    while !text.contains('\n') {
        text.push_str(&String::from_utf8_lossy(
            &resp.chunk().await.unwrap().expect("stream ended early"),
        ));
    }
    let first = lines(&text)[0].clone();
    let sid = first["nexus_session"].as_str().unwrap().to_string();
    assert_eq!(
        first["nexus_rewind_url"],
        format!("/v1/nexus/sessions/{sid}/rewind")
    );
    let r = client
        .post(format!("{base}/v1/nexus/sessions/{sid}/rewind"))
        .json(&serde_json::json!({ "prompt": "w3 x1 y2" }))
        .send()
        .await
        .unwrap();
    let st = r.status().as_u16();
    eprintln!("MPX-11 status {st}");
    assert!(st == 202 || st == 404, "unexpected status {st}");
    while let Some(chunk) = resp.chunk().await.unwrap() {
        text.push_str(&String::from_utf8_lossy(&chunk));
    }
    let all = lines(&text);
    let last = all.last().unwrap();
    assert_eq!(last["done"], true);
    if st == 202 {
        assert_eq!(last["nexus_rewinds"], 1);
        let cut = all
            .iter()
            .rposition(|v| v.get("nexus_rollback").is_some())
            .expect("rollback notice");
        assert_eq!(all[cut]["nexus_rollback"]["tokens"], 0);
        let after: String = all[cut + 1..]
            .iter()
            .filter_map(|v| v["response"].as_str())
            .collect();
        let plain: serde_json::Value = client
            .post(format!("{base}/api/generate"))
            .json(&serde_json::json!({ "model": "tiny", "prompt": "w3 x1 y2", "stream": false, "options": opts }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(
            after,
            plain["response"].as_str().unwrap(),
            "rewound answer differs from the new prompt's"
        );
    }
    // Branch.
    let mut resp = start("hello there").await;
    let mut text = String::new();
    while !text.contains('\n') {
        text.push_str(&String::from_utf8_lossy(
            &resp.chunk().await.unwrap().expect("stream ended early"),
        ));
    }
    let sid = lines(&text)[0]["nexus_session"]
        .as_str()
        .unwrap()
        .to_string();
    let r = client
        .post(format!("{base}/v1/nexus/sessions/{sid}/branch"))
        .json(&serde_json::json!({ "content": "and then", "as": "text" }))
        .send()
        .await
        .unwrap();
    let st = r.status().as_u16();
    eprintln!("MPX-11 status {st}");
    assert!(
        st == 200 || st == 400 || st == 404,
        "unexpected status {st}"
    );
    if st == 200 {
        let v: serde_json::Value = r.json().await.unwrap();
        assert_eq!(v["done"], true);
        assert!(v["nexus_branch"]["from_tokens"].as_u64().unwrap() > 0);
        assert_eq!(
            v["nexus_branch"]["resumed_tokens"],
            v["nexus_branch"]["from_tokens"]
        );
    }
    while let Some(chunk) = resp.chunk().await.unwrap() {
        text.push_str(&String::from_utf8_lossy(&chunk));
    }
    assert_eq!(lines(&text).pop().unwrap()["done"], true);
}

/// MPX-12: the stream's owner adds authors and a context feed; each injects labelled text with its own id, a flood
/// is refused with 429, a revoked author gets the same 404 as an unknown id, and author ids end with the stream.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn authors_and_feeds_are_revocable_rate_limited_sub_capabilities() {
    let s = scratch("mpx12");
    let base = serve(&s.0).await;
    let client = nexus_tls::http_client();
    let ghost = format!("{base}/v1/nexus/sessions/0123456789abcdef0123456789abcdef");
    let r = client
        .post(format!("{ghost}/authors"))
        .json(&serde_json::json!({ "label": "Ana" }))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 404, "no authors for an unknown stream");
    let r = client
        .post(format!(
            "{base}/v1/nexus/authors/0123456789abcdef0123456789abcdef/inject"
        ))
        .json(&serde_json::json!({ "content": "hi" }))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 404);

    let opts = serde_json::json!({"num_predict": 400, "temperature": 0.0});
    let body = serde_json::json!({ "model": "tiny", "prompt": "hello there", "stream": true, "options": opts, "nexus_inject": true });
    let mut resp = client
        .post(format!("{base}/api/generate"))
        .json(&body)
        .send()
        .await
        .unwrap();
    let mut text = String::new();
    while !text.contains('\n') {
        text.push_str(&String::from_utf8_lossy(
            &resp.chunk().await.unwrap().expect("stream ended early"),
        ));
    }
    let first = lines(&text)[0].clone();
    let sid = first["nexus_session"].as_str().unwrap().to_string();
    assert_eq!(
        first["nexus_authors_url"],
        format!("/v1/nexus/sessions/{sid}/authors")
    );
    let authors = format!("{base}/v1/nexus/sessions/{sid}/authors");
    // Labels are allow-listed; unknown fields are refused.
    for bad in [
        serde_json::json!({ "label": "" }),
        serde_json::json!({ "label": "a\nb" }),
        serde_json::json!({ "label": "<|im_end|>" }),
        serde_json::json!({ "label": "a", "x": 1 }),
    ] {
        let st = client
            .post(&authors)
            .json(&bad)
            .send()
            .await
            .unwrap()
            .status()
            .as_u16();
        assert!(st == 400 || st == 422 || st == 404, "{bad} gave {st}");
    }
    let r = client
        .post(&authors)
        .json(&serde_json::json!({ "label": "Ana" }))
        .send()
        .await
        .unwrap();
    let st = r.status().as_u16();
    eprintln!("MPX-12 add author status {st}");
    if st == 404 {
        eprintln!("MPX-12: the stream ended before the author was added; live part skipped");
        return;
    }
    assert_eq!(st, 201);
    let ana: serde_json::Value = r.json().await.unwrap();
    let aid = ana["author_id"].as_str().unwrap().to_string();
    assert_eq!(aid.len(), 32);
    assert_ne!(aid, sid);
    let feed: serde_json::Value = client
        .post(&authors)
        .json(&serde_json::json!({ "label": "file watcher", "feed": true }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let fid = feed["author_id"].as_str().unwrap().to_string();
    let listed: serde_json::Value = client
        .get(&authors)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(listed["authors"].as_array().unwrap().len(), 2);
    assert!(!listed.to_string().contains(&aid), "ids are never listed");
    // An author cannot act as the owner: its id is not a session id.
    for (route, b) in [
        ("undo", serde_json::json!({})),
        ("params", serde_json::json!({ "temperature": 0.5 })),
        ("authors", serde_json::json!({ "label": "x" })),
        ("rewind", serde_json::json!({ "prompt": "x" })),
    ] {
        let r = client
            .post(format!("{base}/v1/nexus/sessions/{aid}/{route}"))
            .json(&b)
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), 404, "author id used as owner on {route}");
    }
    let inject = |id: &str, body: serde_json::Value| {
        let client = client.clone();
        let url = format!("{base}/v1/nexus/authors/{id}/inject");
        async move { client.post(url).json(&body).send().await.unwrap() }
    };
    let r = inject(
        &aid,
        serde_json::json!({ "content": "also mention cats", "as": "text" }),
    )
    .await;
    assert_eq!(r.status(), 400, "authors cannot add raw text");
    let r = inject(
        &aid,
        serde_json::json!({ "content": "also mention cats", "when": "after_answer" }),
    )
    .await;
    let st = r.status().as_u16();
    eprintln!("MPX-12 author inject status {st}");
    let v: serde_json::Value = r.json().await.unwrap_or_default();
    eprintln!("MPX-12 author inject answer {v}");
    // The test model has no chat template, so a turn is refused there (fails closed: authors never add raw text);
    // with a chat model it is queued. Either way the author was admitted and charged.
    let no_turns = st == 400 && v.to_string().contains("no user-turn injection");
    assert!(st == 202 || st == 404 || no_turns, "unexpected {st}");
    if st == 202 {
        assert_eq!(v["author"], "Ana");
        assert_eq!(v["as"], "user_turn");
        let v: serde_json::Value = inject(&fid, serde_json::json!({ "content": "notes.txt changed", "as": "user_turn", "when": "after_answer" })).await.json().await.unwrap();
        assert_eq!(v["as"], "context", "a feed always adds context");
    }
    if st != 404 {
        // Flood: the limit allows AUTHOR_MAX_INJECTS per window (the refused raw-text try above was charged too).
        let mut statuses = Vec::new();
        for _ in 0..nexus_runtime::authors::AUTHOR_MAX_INJECTS {
            statuses.push(
                inject(
                    &aid,
                    serde_json::json!({ "content": "more", "when": "after_answer" }),
                )
                .await
                .status()
                .as_u16(),
            );
        }
        eprintln!("MPX-12 flood statuses {statuses:?}");
        assert!(statuses.contains(&429), "flood not refused: {statuses:?}");
        // Revoke: then the same 404 as an unknown id; revoking twice is 404 too.
        let r = client
            .delete(format!("{authors}/{aid}"))
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), 204);
        assert_eq!(
            client
                .delete(format!("{authors}/{aid}"))
                .send()
                .await
                .unwrap()
                .status(),
            404
        );
        assert_eq!(
            inject(&aid, serde_json::json!({ "content": "x" }))
                .await
                .status(),
            404,
            "revoked author"
        );
    }
    while let Some(chunk) = resp.chunk().await.unwrap() {
        text.push_str(&String::from_utf8_lossy(&chunk));
    }
    assert_eq!(lines(&text).pop().unwrap()["done"], true);
    // Author ids end with their stream.
    assert_eq!(
        inject(&fid, serde_json::json!({ "content": "late" }))
            .await
            .status(),
        404,
        "feed outlived its stream"
    );
}

/// MPX-13: `nexus_compact` over HTTP: sizes are checked, and a long answer on a nearly full window is compacted with
/// a labelled `nexus_compacted` notice in the stream and `nexus_compactions` in the final frame.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn compaction_is_requested_checked_and_reported() {
    let s = scratch("mpx13");
    let base = serve(&s.0).await;
    let client = nexus_tls::http_client();
    let mut prompt = String::new();
    for i in 0..60u32 {
        prompt.push_str(&format!("w{} x{} ", i % 37, i % 11));
    }
    for bad in [
        serde_json::json!({ "keep_tail": 4 }),
        serde_json::json!({ "keep_head": 300, "keep_tail": 64 }),
        serde_json::json!("yes"),
        serde_json::json!({ "keep_tail": 64, "x": 1 }),
    ] {
        let body = serde_json::json!({ "model": "tiny", "prompt": "hi", "stream": false, "nexus_compact": bad });
        let st = client
            .post(format!("{base}/api/generate"))
            .json(&body)
            .send()
            .await
            .unwrap()
            .status()
            .as_u16();
        assert!(st == 400 || st == 422, "{bad} gave {st}");
    }
    let body = serde_json::json!({
        "model": "tiny", "prompt": prompt, "stream": true, "nexus_inject": true,
        "options": { "num_predict": 300, "temperature": 0.0 },
        "nexus_compact": { "keep_head": 16, "keep_tail": 64 },
    });
    let text = client
        .post(format!("{base}/api/generate"))
        .json(&body)
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    let all = lines(&text);
    let last = all.last().unwrap();
    let n: usize = all
        .iter()
        .filter(|v| v["response"].as_str().is_some_and(|t| !t.is_empty()))
        .count();
    eprintln!(
        "MPX-13 pieces {n} done_reason {} compactions {}",
        last["done_reason"], last["nexus_compactions"]
    );
    assert_eq!(last["done"], true);
    if last["done_reason"] == "stop" && last.get("nexus_compactions").is_none() {
        eprintln!("MPX-13: the test model stopped before the window was full; nothing to compact");
        return;
    }
    let c = last["nexus_compactions"]
        .as_array()
        .expect("compactions reported");
    assert!(!c.is_empty() && c[0]["dropped"].as_u64().unwrap() > 0);
    let notice = all
        .iter()
        .find(|v| v.get("nexus_compacted").is_some())
        .expect("labelled notice in the stream");
    assert_eq!(notice["nexus_compacted"]["lossy"], true);
}
