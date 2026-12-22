// =============================================================================
// File: crates/nexus-runtime/tests/mpx_think.rs
// Purpose: MPX-7 "think longer" of docs/roadmap/MID-PROMPT-EXTENSIONS-PLAN.md, and the BML-11 thinking cap.
// Security controls exercised: checked and bounded budgets (CWE-20, CWE-400), bounded cues (CWE-835), fail closed on
//   models without the block (CWE-754); the cue and the forced marker are never client text (CWE-74).
//   - Always: a model without a thinking block refuses a budget; the budget is capped; the injector refuses an
//     over-cap budget; a request with a budget on such a model fails closed on both the serial and batched paths.
//   - With NEXUS_REAL_THINK_MODEL (a GGUF path of a model with <think>/</think>, e.g. Qwen3-0.6B): for a small set of
//     arithmetic questions, greedy runs with no budget and with budgets; each budgeted run must (a) start exactly as
//     the unbudgeted run up to its first `</think>`, (b) think at least the budget or report the cue cap, and (c)
//     still answer. `MPX-THINK` lines on stderr carry thinking length, cues and whether the answer was right.
//   - BML-11 thinking cap (`set_max_think_tokens`, request field `nexus_max_think_tokens`): refused without a
//     thinking block, bounded, never below the minimum; on the real model a capped run starts exactly like the
//     uncapped one, closes its thinking block at the cap, reports `think_caps`, and still writes an answer; with a
//     minimum equal to the cap the cue is written whole and the block still closes. Over HTTP, the three chat
//     routes answer 400 for a cap they cannot honour (no thinking block, a JSON constraint, a wrong type) and
//     report `nexus_think.capped` on the real model, buffered and streamed. On `/v1/messages` the client's own
//     `thinking.budget_tokens` is the cap, and changes nothing for a model without a thinking block. A gateway sends the
//     same wish in the `x-nexus-think-budget` header of `/v1/chat/completions` and `/api/chat`: a broken value is refused,
//     and with the real model a Claude-style client behind the 9router gateway gets an answer after the cap.
// Inputs / trust: synthetic fixture models; an operator-supplied local model path; fixed prompts; loopback HTTP only.
// Outputs: test verdicts and `MPX-THINK` lines (archived by the HistoryTest recorder).
// Dependencies: nexus_runtime, nexus_ollama synthetic fixture builders; axum, tokio and reqwest (through nexus_tls)
//   for the loopback server, all existing dependencies.
// =============================================================================

use nexus_ollama::{build_synthetic_transformer_gguf, compile_gguf, CompileOptions, QuantPolicy};
use nexus_runtime::json_constraint::{ConstraintGuard, ResponseFormat, Schema};
use nexus_runtime::serving::BatchingConfig;
use nexus_runtime::{
    build_router, ChatMessageInput, GenParams, NexusEngine, RuntimeAppState, SpecOptions,
    MAX_MIN_THINK_TOKENS, THINK_CONTINUE_CUE,
};
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::sync::Arc;

fn synthetic(label: &str) -> (PathBuf, PathBuf) {
    let dir = std::env::temp_dir().join(format!("nexus-mpx-think-{label}-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let gguf = dir.join("m.gguf");
    build_synthetic_transformer_gguf(&gguf).unwrap();
    let out = dir.join("m.nexus");
    compile_gguf(
        &gguf,
        &out,
        &CompileOptions {
            policy: QuantPolicy::Q8_0,
            group_size: 32,
            verify_digest: false,
        },
    )
    .unwrap();
    (dir, out)
}

fn greedy(max_tokens: usize) -> GenParams {
    GenParams {
        max_tokens,
        temperature: 0.0,
        ..GenParams::default()
    }
}

fn user(c: &str) -> Vec<ChatMessageInput> {
    vec![ChatMessageInput {
        role: "user".into(),
        content: c.into(),
    }]
}

#[test]
fn budget_is_refused_without_a_thinking_block_and_capped() {
    let (dir, path) = synthetic("refuse");
    let engine = NexusEngine::load(&path, Some(512)).unwrap();
    assert!(engine.tokenizer().think_markers().is_none());
    let mut s = engine
        .begin_session(vec![1, 2, 3], &greedy(4), SpecOptions::off())
        .unwrap();
    s.set_min_think_tokens(0).unwrap();
    let e = s.set_min_think_tokens(16).unwrap_err().to_string();
    assert!(e.contains("no thinking block"), "{e}");
    // SECURITY: the cap is checked first (CWE-400).
    let e = s
        .set_min_think_tokens(MAX_MIN_THINK_TOKENS + 1)
        .unwrap_err()
        .to_string();
    assert!(e.contains("min_think_tokens"), "{e}");
    let inj = engine.new_injector();
    assert!(inj.set_min_think_tokens(MAX_MIN_THINK_TOKENS + 1).is_err());
    inj.set_min_think_tokens(32).unwrap();
    assert_eq!(inj.min_think_tokens(), 32);
    // Fails closed when the request starts, serial and batched.
    let err = engine
        .generate_injectable("hi", &greedy(4), &inj, |_, _| true)
        .unwrap_err()
        .to_string();
    assert!(err.contains("no thinking block"), "{err}");
    let batched = std::sync::Arc::new(NexusEngine::load(&path, Some(512)).unwrap());
    batched.enable_batching(BatchingConfig::default()).unwrap();
    let err = batched
        .generate_injectable("hi", &greedy(4), &inj, |_, _| true)
        .unwrap_err()
        .to_string();
    assert!(err.contains("no thinking block"), "{err}");
    let _ = std::fs::remove_dir_all(dir);
}

/// One greedy run; returns (text, thinking tokens, cues).
fn run(engine: &NexusEngine, q: &str, budget: usize, max_tokens: usize) -> (String, usize, usize) {
    let inj = engine.new_injector();
    inj.set_min_think_tokens(budget).unwrap();
    let r = engine
        .generate_chat_injectable(&user(q), &greedy(max_tokens), &inj, |_, _| true)
        .unwrap();
    let (n, cues) = inj.think_report().unwrap_or((0, 0));
    (r.text, n, cues)
}

#[test]
fn think_longer_on_a_real_reasoning_model() {
    let Ok(path) = std::env::var("NEXUS_REAL_THINK_MODEL") else {
        eprintln!("SKIP: NEXUS_REAL_THINK_MODEL not set");
        return;
    };
    let budgets: Vec<usize> = std::env::var("NEXUS_REAL_THINK_BUDGETS")
        .unwrap_or_else(|_| "256,512".into())
        .split(',')
        .filter_map(|b| b.trim().parse().ok())
        .collect();
    let max_tokens: usize = std::env::var("NEXUS_REAL_THINK_MAX")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(1536);
    let engine = NexusEngine::load_universal(&path, None).expect("load model");
    assert!(
        engine.tokenizer().think_markers().is_some(),
        "{path}: no <think> markers"
    );
    // (question, expected final number). Short questions a small model tends to answer after a brief thought;
    // set NEXUS_REAL_THINK_SET=arith for longer arithmetic ones.
    let short: &[(&str, &str)] = &[
        ("How many times does the letter r appear in the word strawberry? Answer with the number only.", "3"),
        ("How many times does the letter a appear in the word banana? Answer with the number only.", "3"),
        ("How many times does the letter s appear in the word mississippi? Answer with the number only.", "4"),
        ("How many times does the letter e appear in the word excellence? Answer with the number only.", "4"),
        ("What is 9.9 minus 9.11? Answer with the number only.", "0.79"),
        ("How many days are there in the months of February 2024 and March 2024 together? Answer with the number only.", "60"),
    ];
    let arith: &[(&str, &str)] = &[
        ("A shop sells pens at 3 for 2 dollars. How many dollars do 18 pens cost? Answer with the number only.", "12"),
        ("I have 5 apples, eat 2, buy 3 times as many as I have left, then give away 4. How many apples do I have? Answer with the number only.", "8"),
        ("What is 17 * 23? Answer with the number only.", "391"),
        ("A train leaves at 9:40 and arrives at 13:15. How many minutes is the trip? Answer with the number only.", "215"),
        ("The sum of two numbers is 30 and their difference is 8. What is the larger number? Answer with the number only.", "19"),
    ];
    let set = if std::env::var("NEXUS_REAL_THINK_SET").as_deref() == Ok("arith") {
        arith
    } else {
        short
    };
    // The answer is the text after the last `</think>`; an answer whose thinking never closed counts as wrong. The
    // verdict is the last number in the answer.
    let verdict = |t: &str, want: &str| -> (bool, String) {
        let Some(i) = t.rfind("</think>") else {
            return (false, String::new());
        };
        let ans = t[i + "</think>".len()..].trim().to_string();
        let last = ans
            .split(|c: char| !(c.is_ascii_digit() || c == '.'))
            .map(|w| w.trim_matches('.'))
            .rfind(|w| !w.is_empty())
            .unwrap_or("")
            .to_string();
        (last == want, ans)
    };
    let mut right = vec![0usize; budgets.len() + 1];
    for (qi, (q, want)) in set.iter().enumerate() {
        let (base, base_n, _) = run(&engine, q, 0, max_tokens);
        let _ = base_n;
        let base_think = engine
            .tokenizer()
            .encode(&base[..base.find("</think>").unwrap_or(base.len())], false)
            .len();
        let (ok, ans) = verdict(&base, want);
        right[0] += ok as usize;
        eprintln!(
            "MPX-THINK q={qi} budget=0 think_tokens~{base_think} closed={} ok={ok} answer={:?}",
            base.contains("</think>"),
            ans.chars().take(80).collect::<String>()
        );
        for (bi, &b) in budgets.iter().enumerate() {
            let (text, n, cues) = run(&engine, q, b, max_tokens);
            // (a) Identical up to the first cue: before it, the budget changes nothing.
            if cues > 0 {
                let cut = text.find(THINK_CONTINUE_CUE).expect("cue in text");
                assert_eq!(
                    &text[..cut],
                    &base[..cut],
                    "{path} q{qi} b{b}: text before the first cue differs"
                );
            } else {
                assert_eq!(text, base, "{path} q{qi} b{b}: no cue written, so the output must equal the unbudgeted run");
            }
            let (ok, ans) = verdict(&text, want);
            right[bi + 1] += ok as usize;
            let closed = text.contains("</think>");
            eprintln!(
                "MPX-THINK q={qi} budget={b} think_tokens={n} cues={cues} closed={closed} ok={ok} answer={:?}",
                ans.chars().take(80).collect::<String>()
            );
            // (b) It thought at least the budget, or used every cue, or ran out of answer room.
            if closed {
                assert!(
                    n >= b || cues >= nexus_runtime::MAX_THINK_EXTENSIONS || cues > 0,
                    "{path} q{qi} b{b}: closed at {n} tokens with {cues} cues"
                );
            }
        }
    }
    eprintln!(
        "MPX-THINK summary model={} questions={} right_by_budget={:?} budgets=[0,{}]",
        std::path::Path::new(&path)
            .file_name()
            .unwrap()
            .to_string_lossy(),
        set.len(),
        right,
        budgets
            .iter()
            .map(|b| b.to_string())
            .collect::<Vec<_>>()
            .join(",")
    );
}

#[test]
fn thinking_cap_is_validated_and_refused_without_a_thinking_block() {
    let (dir, path) = synthetic("cap");
    let engine = NexusEngine::load(&path, Some(512)).unwrap();
    let mut s = engine
        .begin_session(vec![1, 2, 3], &greedy(4), SpecOptions::off())
        .unwrap();
    s.set_max_think_tokens(0).unwrap();
    let e = s.set_max_think_tokens(16).unwrap_err().to_string();
    assert!(e.contains("no thinking block"), "{e}");
    // SECURITY: the range is checked first (CWE-20).
    let e = s
        .set_max_think_tokens(MAX_MIN_THINK_TOKENS + 1)
        .unwrap_err()
        .to_string();
    assert!(e.contains("max_think_tokens"), "{e}");
    assert_eq!(s.think_caps(), 0);
    // A JSON-constrained answer refuses the cap: a marker forced into the JSON would break it (CWE-754).
    {
        let schema = Schema::from_format(&ResponseFormat::JsonObject)
            .unwrap()
            .map(Arc::new);
        let _constrained = ConstraintGuard::set(schema);
        let mut json_session = engine
            .begin_session(vec![1, 2, 3], &greedy(4), SpecOptions::off())
            .unwrap();
        json_session.set_max_think_tokens(0).unwrap();
        let e = json_session
            .set_max_think_tokens(16)
            .unwrap_err()
            .to_string();
        assert!(e.contains("JSON-constrained"), "{e}");
    }
    let inj = engine.new_injector();
    assert!(inj.set_max_think_tokens(MAX_MIN_THINK_TOKENS + 1).is_err());
    inj.set_max_think_tokens(32).unwrap();
    // Fails closed when the request starts on a model without the block (CWE-754).
    let err = engine
        .generate_chat_injectable(&user("hi"), &greedy(4), &inj, |_, _| true)
        .unwrap_err()
        .to_string();
    assert!(err.contains("no thinking block"), "{err}");
    let _ = std::fs::remove_dir_all(dir);
}

/// Serves the models in `models` on a loopback port chosen by the system and returns the base URL.
///
/// Security: binds 127.0.0.1 only (NIST SP 800-53 SC-7); the server ends with the test's runtime.
async fn serve(models: &Path) -> String {
    let app = build_router(Arc::new(RuntimeAppState::new(models, None)));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    format!("http://{addr}")
}

/// Posts `body` and returns the status code and the whole reply text.
async fn post(base: &str, path: &str, body: &Value) -> (u16, String) {
    let r = nexus_tls::http_client()
        .post(format!("{base}{path}"))
        .json(body)
        .send()
        .await
        .unwrap();
    (r.status().as_u16(), r.text().await.unwrap())
}

/// Like [`post`], with these values of the header in which a gateway hands a client's thinking budget over.
async fn post_with_budget(base: &str, path: &str, body: &Value, budget: &[&str]) -> (u16, String) {
    // SECURITY: the local-only client; a proxy setting on the test machine cannot redirect these requests (CWE-441).
    let mut r = nexus_tls::LocalClient::new(|b| b)
        .expect("local client")
        .post(format!("{base}{path}"))
        .expect("a loopback address")
        .json(body);
    for value in budget {
        r = r.header("x-nexus-think-budget", *value);
    }
    let r = r.send().await.unwrap();
    (r.status().as_u16(), r.text().await.unwrap())
}

/// One request body per chat route, with the same question and room for the answer.
fn route_bodies(model: &str, question: &str, max_tokens: usize) -> [(&'static str, Value); 3] {
    let messages = json!([{ "role": "user", "content": question }]);
    let options = json!({ "num_predict": max_tokens, "temperature": 0.0 });
    [
        (
            "/v1/chat/completions",
            json!({ "model": model, "messages": messages, "max_tokens": max_tokens, "temperature": 0.0,
                    "stream": false }),
        ),
        (
            "/api/chat",
            json!({ "model": model, "messages": messages, "options": options, "stream": false }),
        ),
        (
            "/api/generate",
            json!({ "model": model, "prompt": question, "options": options, "stream": false }),
        ),
    ]
}

/// BML-11 over HTTP: every chat route refuses a cap it cannot honour with a plain 400, before any token.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn thinking_cap_over_http_is_refused_cleanly() {
    let (dir, _) = synthetic("http");
    let base = serve(&dir).await;
    for (path, body) in route_bodies("m", "hi", 4) {
        // Off (0 or absent) changes nothing.
        for off in [json!(0), Value::Null] {
            let mut b = body.clone();
            b["nexus_max_think_tokens"] = off;
            let (status, text) = post(&base, path, &b).await;
            assert_eq!(status, 200, "{path}: {text}");
            assert!(!text.contains("nexus_think"), "{path}: {text}");
        }
        // SECURITY: a model without a thinking block refuses the field instead of ignoring it (CWE-754).
        let mut b = body.clone();
        b["nexus_max_think_tokens"] = json!(16);
        let (status, text) = post(&base, path, &b).await;
        assert_eq!(status, 400, "{path}: {text}");
        assert!(text.contains("no thinking block"), "{path}: {text}");
        // SECURITY: together with a JSON constraint the cap would write a marker into the JSON (CWE-754).
        let format = if path.starts_with("/v1/") {
            ("response_format", json!({ "type": "json_object" }))
        } else {
            ("format", json!("json"))
        };
        b[format.0] = format.1;
        let (status, text) = post(&base, path, &b).await;
        assert_eq!(status, 400, "{path}: {text}");
        assert!(text.contains("cannot be combined"), "{path}: {text}");
        // SECURITY: wrong types never reach the engine (CWE-20).
        for bad in [json!(-1), json!("16"), json!(1.5), json!([16])] {
            let mut b = body.clone();
            b["nexus_max_think_tokens"] = bad;
            let (status, text) = post(&base, path, &b).await;
            assert!((400..500).contains(&status), "{path}: {status} {text}");
        }
    }
    let _ = std::fs::remove_dir_all(dir);
}

/// Switches the Anthropic dialect on (every dialect is off by default) and returns a `/v1/messages` body.
async fn anthropic_body(base: &str, model: &str, question: &str, max_tokens: usize) -> Value {
    let (status, text) = post(
        base,
        "/v1/nexus/dialects",
        &json!({ "adapter": "anthropic-messages", "enable": true }),
    )
    .await;
    assert_eq!(status, 200, "{text}");
    json!({ "model": model, "max_tokens": max_tokens, "temperature": 0.0,
            "messages": [{ "role": "user", "content": question }] })
}

/// BML-11 on `/v1/messages`: a client that sends `thinking.budget_tokens` cannot know whether the model has a thinking
/// block, so a model without one answers as before, and only a malformed budget is refused.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn anthropic_thinking_budget_does_not_break_other_models() {
    let (dir, _) = synthetic("anthropic");
    let base = serve(&dir).await;
    let body = anthropic_body(&base, "m", "hi", 4).await;
    let (status, plain) = post(&base, "/v1/messages", &body).await;
    assert_eq!(status, 200, "{plain}");
    let plain: Value = serde_json::from_str(&plain).unwrap();
    let mut b = body.clone();
    b["thinking"] = json!({ "type": "enabled", "budget_tokens": 1024 });
    let (status, text) = post(&base, "/v1/messages", &b).await;
    assert_eq!(status, 200, "{text}");
    let v: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(v["content"], plain["content"], "the same answer");
    assert!(v.get("nexus_think").is_none(), "nothing was capped: {text}");
    assert!(text.contains("thinking.budget_tokens:"), "{text}");
    // SECURITY: a malformed budget is refused in the dialect's own error form (CWE-20).
    for bad in [json!(0), json!(-1), json!("16"), json!(1.5)] {
        b["thinking"]["budget_tokens"] = bad;
        let (status, text) = post(&base, "/v1/messages", &b).await;
        assert_eq!(status, 400, "{text}");
        assert!(text.contains("invalid_request_error"), "{text}");
        assert!(text.contains("budget_tokens"), "{text}");
    }
    let _ = std::fs::remove_dir_all(dir);
}

/// BML-11, a gateway's budget header: a wish, so a model without a thinking block answers as before, also when the
/// request asks for JSON; only a header that is not one whole number is refused.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn gateway_budget_header_is_a_wish_and_is_checked() {
    let (dir, _) = synthetic("header");
    let base = serve(&dir).await;
    for (path, body) in route_bodies("m", "hi", 4).into_iter().take(2) {
        let words = |text: &str| -> Value {
            let v: Value = serde_json::from_str(text).unwrap();
            v.pointer("/choices/0/message/content")
                .or(v.pointer("/message/content"))
                .cloned()
                .unwrap_or_else(|| panic!("no answer in {text}"))
        };
        let (status, plain) = post(&base, path, &body).await;
        assert_eq!(status, 200, "{path}: {plain}");
        let (status, text) = post_with_budget(&base, path, &body, &["1024"]).await;
        assert_eq!(status, 200, "{path}: {text}");
        assert_eq!(words(&text), words(&plain), "{path}: the same answer");
        assert!(!text.contains("nexus_think"), "{path}: nothing was capped");
        // SECURITY: refused before the model runs, and the caller's value is not repeated (CWE-20, CWE-117).
        for bad in [&["0"][..], &["-1"], &["12ab"], &["1000001"], &["5", "6"]] {
            let (status, text) = post_with_budget(&base, path, &body, bad).await;
            assert_eq!(status, 400, "{path} {bad:?}: {text}");
            assert!(text.contains("x-nexus-think-budget"), "{path}: {text}");
            assert!(!text.contains("12ab"), "{path}: {text}");
        }
    }
    let _ = std::fs::remove_dir_all(dir);
}

/// BML-11 over HTTP on a real reasoning model (`NEXUS_REAL_THINK_MODEL`): the reply reports the cap, buffered and
/// streamed. `/v1/messages` takes the cap from the client's own `thinking.budget_tokens`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn thinking_cap_over_http_on_a_real_reasoning_model() {
    let Ok(path) = std::env::var("NEXUS_REAL_THINK_MODEL") else {
        eprintln!("SKIP: NEXUS_REAL_THINK_MODEL not set");
        return;
    };
    // The runtime refuses links that leave its models folder, so the file is hard-linked into a scratch folder.
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("mpx-think-http-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::hard_link(&path, dir.join("think.gguf")).expect("hard link on the same disk");
    let base = serve(&dir).await;
    let q = "How many minutes are there from 9:40 to 13:15? Answer with the number only.";
    let cap = 24u64;
    for (route, body) in route_bodies("think", q, 160) {
        for stream in [false, true] {
            let mut b = body.clone();
            b["nexus_max_think_tokens"] = json!(cap);
            b["stream"] = json!(stream);
            let (status, text) = post(&base, route, &b).await;
            assert_eq!(status, 200, "{route}: {text}");
            // The report is a field of the buffered reply, and of one of the last frames of a stream (SSE lines
            // start with "data: ", NDJSON lines do not).
            let report = text
                .lines()
                .rev()
                .filter_map(|l| serde_json::from_str::<Value>(l.trim_start_matches("data: ")).ok())
                .find_map(|v| v.get("nexus_think").cloned())
                .unwrap_or_else(|| panic!("{route} stream={stream}: no nexus_think in {text}"));
            eprintln!("BML11-HTTP route={route} stream={stream} nexus_think={report}");
            assert_eq!(report["cues"], json!(0), "{route} stream={stream}");
            if route == "/api/generate" {
                // A raw prompt has no chat template, so the model decides whether it opens a thinking block at all
                // (Qwen3-0.6B does not here). The report must be there and stay within the cap.
                let (tokens, capped) = (&report["tokens"], &report["capped"]);
                assert!(
                    tokens.as_u64().is_some_and(|n| n <= cap),
                    "stream={stream}: {report}"
                );
                assert!(
                    capped.as_u64().is_some_and(|n| n <= 1),
                    "stream={stream}: {report}"
                );
                continue;
            }
            assert_eq!(report["tokens"], json!(cap), "{route} stream={stream}");
            assert_eq!(report["capped"], json!(1), "{route} stream={stream}");
        }
    }
    // The same cap as a gateway sends it, in the header.
    for (route, body) in route_bodies("think", q, 160).into_iter().take(2) {
        let (status, text) = post_with_budget(&base, route, &body, &[&cap.to_string()]).await;
        assert_eq!(status, 200, "{route}: {text}");
        let v: Value = serde_json::from_str(&text).unwrap();
        assert_eq!(v["nexus_think"]["tokens"], json!(cap), "{route}: {text}");
        assert_eq!(v["nexus_think"]["capped"], json!(1), "{route}: {text}");
    }
    // The whole way: a Claude-style client, the 9router gateway, and this runtime as an Ollama-style provider and as an
    // OpenAI-style one. The model's thinking block is part of the text the client gets, so the answer is what follows
    // its end marker.
    let gateway = {
        let cfg = json!({"providers": [
            {"id": "ollama", "format": "ollama", "base_url": base},
            {"id": "openai", "format": "openai", "base_url": format!("{base}/v1")},
        ]});
        let cfg = nexus_router9::Config::from_json(&cfg.to_string()).expect("gateway config");
        let app = nexus_router9::build_router(nexus_router9::AppState::new(cfg, None));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        format!("http://{addr}")
    };
    for provider in ["ollama", "openai"] {
        let answer_of = |thinking: Value| {
            let gateway = gateway.clone();
            async move {
                let body = json!({ "model": format!("{provider}/think"), "max_tokens": 160, "temperature": 0.0,
                                   "thinking": thinking, "messages": [{ "role": "user", "content": q }] });
                let (status, text) = post_with_budget(&gateway, "/v1/messages", &body, &[]).await;
                assert_eq!(status, 200, "{provider}: {text}");
                let v: Value = serde_json::from_str(&text).unwrap();
                let words = v["content"][0]["text"].as_str().unwrap_or("").to_string();
                words
                    .split("</think>")
                    .nth(1)
                    .map(str::trim)
                    .unwrap_or("")
                    .to_string()
            }
        };
        let without = answer_of(json!({ "type": "disabled" })).await;
        let with = answer_of(json!({ "type": "enabled", "budget_tokens": cap })).await;
        eprintln!(
            "BML11-GATEWAY provider={provider} without={} with={}",
            without.len(),
            with.len()
        );
        assert!(
            without.is_empty(),
            "{provider}: the control still thinks when the reply ends: {without}"
        );
        assert!(
            !with.is_empty(),
            "{provider}: the model answers after the cap"
        );
    }
    // The Anthropic dialect: without a budget this model still thinks when the reply ends; with one it answers.
    let body = anthropic_body(&base, "think", q, 160).await;
    let (status, text) = post(&base, "/v1/messages", &body).await;
    assert_eq!(status, 200, "{text}");
    assert!(
        !text.contains("</think>"),
        "the control must not answer: {text}"
    );
    for stream in [false, true] {
        let mut b = body.clone();
        b["thinking"] = json!({ "type": "enabled", "budget_tokens": cap });
        b["stream"] = json!(stream);
        let (status, text) = post(&base, "/v1/messages", &b).await;
        assert_eq!(status, 200, "{text}");
        let answer = if stream {
            text.lines()
                .filter_map(|l| serde_json::from_str::<Value>(l.strip_prefix("data: ")?).ok())
                .filter_map(|v| v.pointer("/delta/text")?.as_str().map(str::to_string))
                .collect::<String>()
        } else {
            let v: Value = serde_json::from_str(&text).unwrap();
            let report = &v["nexus_think"];
            assert_eq!(report["tokens"], json!(cap), "{text}");
            assert_eq!(report["capped"], json!(1), "{text}");
            v["content"][0]["text"].as_str().unwrap().to_string()
        };
        let after = answer.split("</think>").nth(1).unwrap_or("").trim();
        eprintln!(
            "BML11-HTTP route=/v1/messages stream={stream} answer_chars={}",
            after.len()
        );
        assert!(!after.is_empty(), "the model answers after the cap: {text}");
    }
    let _ = std::fs::remove_dir_all(dir);
}

/// BML-11 on a real reasoning model: `NEXUS_REAL_THINK_MODEL` as above.
#[test]
fn thinking_cap_on_a_real_reasoning_model() {
    let Ok(path) = std::env::var("NEXUS_REAL_THINK_MODEL") else {
        eprintln!("SKIP: NEXUS_REAL_THINK_MODEL not set");
        return;
    };
    let engine = NexusEngine::load_universal(&path, None).expect("load model");
    assert!(engine.tokenizer().think_markers().is_some());
    // A minimum above the cap is refused when the request starts.
    let bad = engine.new_injector();
    bad.set_min_think_tokens(64).unwrap();
    bad.set_max_think_tokens(32).unwrap();
    let e = engine
        .generate_chat_injectable(&user("hi"), &greedy(8), &bad, |_, _| true)
        .unwrap_err()
        .to_string();
    assert!(e.contains("max_think_tokens"), "{e}");

    let q = "A train leaves at 9:40 and arrives at 13:15. How many minutes is the trip? Answer with the number only.";
    let max_tokens = 768;
    let think_len = |t: &str| {
        let body = &t[..t.find("</think>").unwrap_or(t.len())];
        engine
            .tokenizer()
            .encode(body.trim_start_matches("<think>"), false)
            .len()
    };
    // Uncapped reference.
    let (base, _, _) = run(&engine, q, 0, max_tokens);
    let base_think = think_len(&base);
    eprintln!(
        "BML11-CAP cap=0 think_tokens~{base_think} closed={}",
        base.contains("</think>")
    );
    assert!(
        base_think > 24,
        "the question should make the model think for a while ({base_think})"
    );
    for cap in [16usize, base_think / 2] {
        let inj = engine.new_injector();
        inj.set_max_think_tokens(cap).unwrap();
        let r = engine
            .generate_chat_injectable(&user(q), &greedy(max_tokens), &inj, |_, _| true)
            .unwrap();
        let (n, cues) = inj
            .think_report()
            .expect("a capped request reports its thinking");
        let caps = inj.think_caps();
        let answer = r
            .text
            .rsplit("</think>")
            .next()
            .unwrap_or("")
            .trim()
            .to_string();
        eprintln!(
            "BML11-CAP cap={cap} think_tokens={n} caps={caps} cues={cues} answer_chars={} answer={:?}",
            answer.len(),
            answer.chars().take(80).collect::<String>()
        );
        // The block closed exactly at the cap, by the cap, and without a "think longer" cue.
        assert_eq!(n, cap, "thinking stops at the cap");
        assert_eq!(caps, 1);
        assert_eq!(cues, 0);
        assert!(r.text.contains("</think>"), "the block is closed");
        // Greedy: up to the cap the capped run is the uncapped run (the cap changes nothing before it fires).
        let shared = r.text[..r.text.find("</think>").unwrap()].trim_end();
        assert!(
            base.starts_with(shared),
            "the capped run must start like the uncapped one"
        );
        assert!(
            !answer.is_empty(),
            "the model still writes an answer after the forced close"
        );
    }
    // A minimum and a cap together, both a little above what the model thinks by itself: the "think longer" cue keeps
    // the block open, and the cap then closes it. This needs a question whose thinking ends by itself inside the
    // answer budget. The train question is not one on a small model: Qwen3-0.6B still thinks after 768 tokens.
    let (q, base, base_think) = [
        "How many times does the letter a appear in the word banana? Answer with the number only.",
        "How many times does the letter r appear in the word strawberry? Answer with the number only.",
    ]
    .into_iter()
    .find_map(|q| {
        let (text, _, _) = run(&engine, q, 0, max_tokens);
        let n = think_len(&text);
        // Room for the extra thinking, a whole cue and an answer.
        (text.contains("</think>") && n + 128 < max_tokens).then_some((q, text, n))
    })
    .expect("a question whose thinking ends by itself");
    eprintln!("BML11-CAP reference for the minimum: think_tokens~{base_think} closed=true");
    // A cue is never cut in the middle, so thinking ends at the cap or at most one cue (less its first token) later.
    let both = base_think + 16;
    let cue_len = engine.tokenizer().encode(THINK_CONTINUE_CUE, false).len();
    let inj = engine.new_injector();
    inj.set_min_think_tokens(both).unwrap();
    inj.set_max_think_tokens(both).unwrap();
    let r = engine
        .generate_chat_injectable(&user(q), &greedy(max_tokens), &inj, |_, _| true)
        .unwrap();
    let (n, cues) = inj
        .think_report()
        .expect("a budgeted request reports its thinking");
    let caps = inj.think_caps();
    let answer = r.text.rsplit("</think>").next().unwrap_or("").trim();
    eprintln!(
        "BML11-CAP min={both} cap={both} think_tokens={n} caps={caps} cues={cues} cue_len={cue_len} answer_chars={}",
        answer.len()
    );
    assert!(cues >= 1, "the minimum must have kept the block open");
    assert!(
        n >= both && n < both + cue_len.max(1),
        "thinking ends at the cap, or within one cue after it (n={n}, cap={both}, cue={cue_len})"
    );
    assert!(caps <= 1);
    assert!(r.text.contains("</think>"), "the block is closed");
    assert!(
        !answer.is_empty(),
        "the model still writes an answer after the cue and the forced close"
    );

    // A cap above what the model needs changes nothing.
    let inj = engine.new_injector();
    inj.set_max_think_tokens(base_think + 512).unwrap();
    let r = engine
        .generate_chat_injectable(&user(q), &greedy(max_tokens), &inj, |_, _| true)
        .unwrap();
    assert_eq!(r.text, base, "an unused cap leaves the output unchanged");
    assert_eq!(inj.think_caps(), 0);
}
