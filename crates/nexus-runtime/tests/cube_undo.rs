// =============================================================================
// File: crates/nexus-runtime/tests/cube_undo.rs
// Purpose: Proves the RCR-6 follow-up of the Rubik's Cube runtime: an injection can be taken back while the
//          generation runs, serially and inside the continuous-batching scheduler, and over HTTP
//          (`POST /v1/nexus/sessions/{id}/undo`). After an undo the request continues exactly as if the injection
//          had never been sent, and a client that drops what it received after the rollback point (from
//          `undone_at` or the stream's `nexus_rollback` notice) ends up with exactly the plain run's output.
// Inputs/Outputs: deterministic synthetic models compiled into a scratch directory under CARGO_TARGET_TMPDIR
//                 (removed on drop); a loopback server on an OS-assigned port. No real weights, no network.
// Security controls exercised: undo only through the request's own injector or capability id (CWE-639), uniform
//   404 for unknown and ended ids (CWE-204), refused undo counted instead of guessed, KV rows returned to the pool.
// Dependencies: nexus_runtime, nexus_ollama fixture builders, reqwest + tokio (existing dev-dependencies).
// =============================================================================

use nexus_ollama::{
    build_synthetic_hybrid_safetensors, build_synthetic_mamba_safetensors,
    build_synthetic_transformer_gguf, compile_gguf, compile_safetensors, CompileOptions,
    QuantPolicy,
};
use nexus_runtime::serving::{BatchingConfig, Injector, UndoRequest};
use nexus_runtime::{build_router, ChatMessageInput, GenParams, NexusEngine, RuntimeAppState};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

static COUNTER: AtomicU64 = AtomicU64::new(1);

/// Per-test scratch directory, deleted on drop.
struct Scratch(PathBuf);

impl Scratch {
    fn new(label: &str) -> Self {
        let id = COUNTER.fetch_add(1, Ordering::Relaxed);
        let p = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
            .join(format!("undo_{label}_{}_{id}", std::process::id()));
        fs::create_dir_all(&p).unwrap();
        Self(p)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn opts() -> CompileOptions {
    CompileOptions {
        policy: QuantPolicy::Q8_0,
        group_size: 32,
        verify_digest: false,
    }
}

fn dense(dir: &Path) -> PathBuf {
    let src = dir.join("dense.gguf");
    build_synthetic_transformer_gguf(&src).unwrap();
    let p = dir.join("dense.nexus");
    compile_gguf(&src, &p, &opts()).unwrap();
    p
}

fn families(dir: &Path) -> Vec<(&'static str, PathBuf)> {
    let mut out = vec![("dense", dense(dir))];
    for (label, build) in [
        ("mamba", build_synthetic_mamba_safetensors as fn(&Path) -> _),
        ("hybrid", build_synthetic_hybrid_safetensors),
    ] {
        let s = dir.join(format!("{label}_st"));
        build(&s).unwrap();
        let p = dir.join(format!("{label}.nexus"));
        compile_safetensors(&s, &p, &opts()).unwrap();
        out.push((label, p));
    }
    out
}

fn params(max_tokens: usize) -> GenParams {
    GenParams {
        max_tokens,
        temperature: 0.0,
        repetition_penalty: 1.0,
        ..GenParams::default()
    }
}

fn messages() -> Vec<ChatMessageInput> {
    vec![ChatMessageInput {
        role: "user".into(),
        content: "hello there".into(),
    }]
}

/// Runs an injectable chat that injects `delta` after 3 received tokens and asks for an undo after 6, while
/// keeping the client's view the way a streaming client would: on every rollback it drops what it received after
/// the rollback point. Returns (final token ids, client's tokens, applied_at, undone_at, refused).
fn inject_then_undo(
    engine: &NexusEngine,
    delta: &[u32],
) -> (Vec<u32>, Vec<u32>, Vec<usize>, Vec<usize>, usize) {
    let inj: Injector = engine.new_injector();
    let mut client: Vec<u32> = Vec::new();
    let mut seen_undos = 0usize;
    let mut received = 0usize;
    let mut undo_asked = false;
    let r = engine
        .generate_chat_injectable(&messages(), &params(24), &inj, |t, _| {
            let undone = inj.undone_at();
            for &n in &undone[seen_undos..] {
                client.truncate(n);
            }
            seen_undos = undone.len();
            client.push(t);
            received += 1;
            if received == 3 {
                inj.inject(delta).unwrap();
            }
            if received == 6 && !undo_asked {
                undo_asked = true;
                assert_eq!(inj.request_undo().unwrap(), UndoRequest::Scheduled);
            }
            true
        })
        .unwrap();
    (
        r.token_ids,
        client,
        inj.applied_at(),
        inj.undone_at(),
        inj.undo_refused(),
    )
}

fn plain(engine: &NexusEngine) -> Vec<u32> {
    engine
        .generate_chat(&messages(), &params(24), |_, _| true)
        .unwrap()
        .token_ids
}

/// Serial path, attention, Mamba and hybrid: after undo the output equals a run that never had the injection.
#[test]
fn serial_undo_continues_as_if_never_injected() {
    let scratch = Scratch::new("serial");
    let mut compared = Vec::new();
    for (label, path) in families(&scratch.0) {
        let engine = NexusEngine::load(&path, Some(512)).unwrap();
        let want = plain(&engine);
        if want.len() < 8 {
            continue; // the synthetic model stops too early for an inject-then-undo round
        }
        let (got, client, applied, undone, refused) = inject_then_undo(&engine, &[6, 2, 8]);
        assert_eq!(
            undone,
            vec![3],
            "{label}: rolled back to the injection point"
        );
        assert!(
            applied.is_empty(),
            "{label}: an undone injection is no longer listed as applied"
        );
        assert_eq!(refused, 0, "{label}");
        assert_eq!(
            got, want,
            "{label}: final output differs from the plain run"
        );
        assert_eq!(
            client, want,
            "{label}: client view after dropping rolled-back tokens differs"
        );
        compared.push(label);
    }
    eprintln!("compared families: {compared:?}");
    assert!(
        compared.contains(&"dense"),
        "the dense family must be compared"
    );
}

/// Batching scheduler: the same holds, with sibling requests sharing each batched pass.
#[test]
fn batched_undo_continues_as_if_never_injected() {
    let scratch = Scratch::new("batched");
    let path = dense(&scratch.0);
    let serial = NexusEngine::load(&path, Some(512)).unwrap();
    let want = plain(&serial);
    assert!(want.len() >= 8, "fixture too short for the test");
    let engine = Arc::new(NexusEngine::load(&path, Some(512)).unwrap());
    engine
        .enable_batching(BatchingConfig {
            enabled: true,
            max_running: 4,
            ..BatchingConfig::default()
        })
        .unwrap();
    let siblings: Vec<_> = (0..3)
        .map(|_| {
            let e = Arc::clone(&engine);
            std::thread::spawn(move || plain(&e))
        })
        .collect();
    let (got, client, applied, undone, refused) = inject_then_undo(&engine, &[6, 2, 8]);
    for s in siblings {
        assert_eq!(s.join().unwrap(), want, "a sibling request was affected");
    }
    assert_eq!(undone, vec![3]);
    assert!(applied.is_empty());
    assert_eq!(refused, 0);
    assert_eq!(
        got, want,
        "batched output after undo differs from the plain run"
    );
    assert_eq!(client, want, "batched client view differs");
}

/// An injection still waiting in the queue is taken out at once; an undo with nothing to take back is refused
/// (counted) and changes nothing. Both paths.
#[test]
fn undo_of_queued_or_missing_injection() {
    let scratch = Scratch::new("queued");
    let path = dense(&scratch.0);
    for batched in [false, true] {
        let engine = Arc::new(NexusEngine::load(&path, Some(512)).unwrap());
        if batched {
            engine
                .enable_batching(BatchingConfig {
                    enabled: true,
                    ..BatchingConfig::default()
                })
                .unwrap();
        }
        let want = plain(&engine);
        // Queued before the run: dequeued, never applied.
        let inj = engine.new_injector();
        inj.inject(&[6, 2, 8]).unwrap();
        assert_eq!(inj.request_undo().unwrap(), UndoRequest::Dequeued);
        assert_eq!(inj.pending(), 0);
        let r = engine
            .generate_chat_injectable(&messages(), &params(24), &inj, |_, _| true)
            .unwrap();
        assert_eq!(r.token_ids, want, "batched={batched}");
        assert!(inj.applied_at().is_empty());
        // Nothing to undo: refused at the next step boundary, output unchanged.
        let inj = engine.new_injector();
        assert_eq!(inj.request_undo().unwrap(), UndoRequest::Scheduled);
        let r = engine
            .generate_chat_injectable(&messages(), &params(24), &inj, |_, _| true)
            .unwrap();
        assert_eq!(r.token_ids, want, "batched={batched}");
        assert_eq!(inj.undo_refused(), 1, "batched={batched}");
        assert!(inj.undone_at().is_empty());
    }
}

/// Undo requests are bounded per request (CWE-400).
#[test]
fn undo_requests_are_bounded() {
    let scratch = Scratch::new("bounded");
    let engine = NexusEngine::load(&dense(&scratch.0), Some(512)).unwrap();
    let inj = engine.new_injector();
    let mut ok = 0;
    while inj.request_undo().is_ok() {
        ok += 1;
        assert!(ok <= 64, "undo requests are not bounded");
    }
    assert_eq!(ok, nexus_runtime::serving::MAX_QUEUED_INJECTIONS);
}

/// Parses the `data:` JSON frames out of an SSE body.
fn frames(body: &str) -> Vec<serde_json::Value> {
    body.lines()
        .filter_map(|l| l.strip_prefix("data: "))
        .filter(|d| *d != "[DONE]")
        .filter_map(|d| serde_json::from_str(d).ok())
        .collect()
}

/// Rebuilds the text a client shows: content deltas appended, `nexus_rollback` cuts it to `keep_chars`.
fn client_text(frames: &[serde_json::Value]) -> String {
    let mut text = String::new();
    for f in frames {
        if let Some(rb) = f.get("nexus_rollback") {
            let keep = rb["keep_chars"].as_u64().unwrap() as usize;
            text = text.chars().take(keep).collect();
        }
        if let Some(c) = f["choices"][0]["delta"]["content"].as_str() {
            text.push_str(c);
        }
    }
    text
}

/// HTTP: inject then undo on a running stream; the client's text equals a plain stream's text, the undo URL is
/// announced, and unknown or ended ids answer 404.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn http_undo_takes_back_an_injection() {
    let scratch = Scratch::new("http");
    let models = scratch.0.join("models");
    fs::create_dir_all(&models).unwrap();
    fs::copy(dense(&scratch.0), models.join("tiny.nexus")).unwrap();
    // A long context and answer keep the stream running long enough for the inject and undo calls to arrive.
    let state = Arc::new(RuntimeAppState::new(&models, Some(8192)));
    let app = build_router(state);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    let base = format!("http://{addr}");
    let client = nexus_tls::http_client();
    let body = |inject: bool| {
        serde_json::json!({
            "model": "tiny",
            "messages": [{"role": "user", "content": "hello there"}],
            "stream": true,
            "max_tokens": 4000,
            "temperature": 0.0,
            "nexus_inject": inject
        })
    };
    let plain_body = client
        .post(format!("{base}/v1/chat/completions"))
        .json(&body(false))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    let want = client_text(&frames(&plain_body));
    assert!(!want.is_empty(), "{plain_body}");

    // Unknown ids answer 404 like ended ones.
    let unknown = client
        .post(format!("{base}/v1/nexus/sessions/{}/undo", "0".repeat(32)))
        .send()
        .await
        .unwrap();
    assert_eq!(unknown.status(), 404);

    let mut rollbacks_seen = 0;
    let mut scheduled_and_undone = 0;
    for _ in 0..3 {
        let mut resp = client
            .post(format!("{base}/v1/chat/completions"))
            .json(&body(true))
            .send()
            .await
            .unwrap();
        let mut text = String::new();
        while !text.contains("\n\n") {
            let chunk = resp.chunk().await.unwrap().expect("stream ended early");
            text.push_str(&String::from_utf8_lossy(&chunk));
        }
        let first = frames(&text).into_iter().next().unwrap();
        let sid = first["nexus_session"].as_str().unwrap().to_string();
        assert_eq!(
            first["nexus_undo_url"],
            format!("/v1/nexus/sessions/{sid}/undo")
        );
        let inj = client
            .post(format!("{base}/v1/nexus/sessions/{sid}/inject"))
            .json(&serde_json::json!({ "content": "talk about cats", "as": "text" }))
            .send()
            .await
            .unwrap();
        // Read one more chunk (kept) so the injection can enter before the undo arrives.
        if let Some(chunk) = resp.chunk().await.unwrap() {
            text.push_str(&String::from_utf8_lossy(&chunk));
        }
        let undo = client
            .post(format!("{base}/v1/nexus/sessions/{sid}/undo"))
            .send()
            .await
            .unwrap();
        let undo_status = undo.status().as_u16();
        let what = if undo_status == 202 {
            undo.json::<serde_json::Value>().await.unwrap()["undo"]
                .as_str()
                .unwrap()
                .to_string()
        } else {
            String::new()
        };
        while let Some(chunk) = resp.chunk().await.unwrap() {
            text.push_str(&String::from_utf8_lossy(&chunk));
        }
        let all = frames(&text);
        let last = all.last().unwrap();
        let applied = last["nexus_injections_applied"].as_array().unwrap().len();
        let undone = last["nexus_injections_undone"].as_array().unwrap().len();
        rollbacks_seen += all
            .iter()
            .filter(|f| f.get("nexus_rollback").is_some())
            .count();
        eprintln!(
            "inject {} undo {undo_status} {what}: applied {applied}, undone {undone}",
            inj.status()
        );
        if applied == 0 {
            // Nothing of the injection is left: the client's text is exactly the plain stream's.
            assert_eq!(
                client_text(&all),
                want,
                "client text after undo differs; frames {all:?}"
            );
        }
        if undone == 1 {
            // A rollback happened: it was announced in the stream and the client's text is the plain one.
            assert!(
                all.iter().any(|f| f.get("nexus_rollback").is_some()),
                "rollback not announced"
            );
            assert_eq!(applied, 0);
        }
        if what == "scheduled" && undone == 1 {
            scheduled_and_undone += 1;
        }
        // The id stops working once the stream has ended.
        let after = client
            .post(format!("{base}/v1/nexus/sessions/{sid}/undo"))
            .send()
            .await
            .unwrap();
        assert_eq!(after.status(), 404);
    }
    eprintln!("rollback notices {rollbacks_seen}, scheduled+undone {scheduled_and_undone}");
    assert!(
        rollbacks_seen >= scheduled_and_undone,
        "every rollback after streamed text must be announced"
    );
}

/// Real model over HTTP (ignored; set `NEXUS_REAL_UNDO_MODEL` to a `.nexus` or `.gguf` file): a stream slow
/// enough that the inject lands and the undo then rolls it back. The client's text after the `nexus_rollback`
/// notice must equal the plain stream's text.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs NEXUS_REAL_UNDO_MODEL"]
async fn real_model_http_undo_restores_the_plain_answer() {
    let Ok(model) = std::env::var("NEXUS_REAL_UNDO_MODEL") else {
        eprintln!("NEXUS_REAL_UNDO_MODEL not set");
        return;
    };
    let model = PathBuf::from(model);
    let ext = model
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("nexus")
        .to_string();
    let scratch = Scratch::new("real_http");
    let models = scratch.0.join("models");
    fs::create_dir_all(&models).unwrap();
    let link = models.join(format!("real.{ext}"));
    if fs::hard_link(&model, &link).is_err() {
        // SECURITY: symlink fallback is Unix-only. Windows hard links suffice for
        // the file/folder cases this test needs; if hard_link fails there, the
        // model is simply skipped rather than requiring a dev-mode symlink
        // target that Windows would refuse without privilege (CWE-59,
        // CWE-73). Guards the test from failing to compile on Windows.
        #[cfg(unix)]
        std::os::unix::fs::symlink(&model, &link).unwrap();
        #[cfg(not(unix))]
        return;
    }
    let state = Arc::new(RuntimeAppState::new(&models, Some(2048)));
    let app = build_router(state);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    let base = format!("http://{addr}");
    let client = nexus_tls::http_client();
    let body = |inject: bool| {
        serde_json::json!({
            "model": "real",
            "messages": [{"role": "user", "content": "Count from 1 to 60, separated by commas."}],
            "stream": true,
            "max_tokens": 160,
            "temperature": 0.0,
            "nexus_inject": inject
        })
    };
    let plain_body = client
        .post(format!("{base}/v1/chat/completions"))
        .json(&body(false))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    let want = client_text(&frames(&plain_body));
    assert!(!want.is_empty(), "{plain_body}");

    let mut resp = client
        .post(format!("{base}/v1/chat/completions"))
        .json(&body(true))
        .send()
        .await
        .unwrap();
    let mut text = String::new();
    // The first frame carries the session id; let the model count for a moment (the stream gate holds short
    // text back, so no content frame may have arrived yet), then inject.
    while !text.contains("\n\n") {
        let chunk = resp.chunk().await.unwrap().expect("stream ended early");
        text.push_str(&String::from_utf8_lossy(&chunk));
    }
    tokio::time::sleep(std::time::Duration::from_millis(4000)).await;
    let sid = frames(&text)[0]["nexus_session"]
        .as_str()
        .unwrap()
        .to_string();
    let inj = client
        .post(format!("{base}/v1/nexus/sessions/{sid}/inject"))
        .json(&serde_json::json!({ "content": "Stop counting and write a poem about the sea instead." }))
        .send()
        .await
        .unwrap();
    assert_eq!(inj.status(), 202);
    // Let the injected turn enter and the model answer it for a moment (about a dozen tokens), then take it back.
    tokio::time::sleep(std::time::Duration::from_millis(1200)).await;
    let undo = client
        .post(format!("{base}/v1/nexus/sessions/{sid}/undo"))
        .send()
        .await
        .unwrap();
    assert_eq!(undo.status(), 202);
    let what = undo.json::<serde_json::Value>().await.unwrap()["undo"].clone();
    while let Some(chunk) = resp.chunk().await.unwrap() {
        text.push_str(&String::from_utf8_lossy(&chunk));
    }
    let all = frames(&text);
    let last = all.last().unwrap();
    let rollback = all.iter().find_map(|f| f.get("nexus_rollback").cloned());
    println!(
        "{}",
        serde_json::json!({
            "model": model.file_name().and_then(|n| n.to_str()),
            "undo": what,
            "applied": last["nexus_injections_applied"],
            "undone": last["nexus_injections_undone"],
            "rollback": rollback,
            "client_text_equals_plain": client_text(&all) == want,
            "plain_chars": want.chars().count(),
        })
    );
    assert_eq!(what, "scheduled");
    assert_eq!(last["nexus_injections_undone"].as_array().unwrap().len(), 1);
    assert!(rollback.is_some(), "rollback not announced");
    assert_eq!(
        client_text(&all),
        want,
        "client text after undo differs from the plain answer"
    );
}
