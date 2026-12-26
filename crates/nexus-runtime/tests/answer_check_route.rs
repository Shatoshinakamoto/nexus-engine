// =============================================================================
// File: crates/nexus-runtime/tests/answer_check_route.rs
// @security CWE-306 (token needed), CWE-20 (unknown check refused), CWE-400 (size caps)
// Purpose: goes through the real route POST /v1/nexus/answer/check of a running loopback server, as a
//          person or the desktop app would, and checks one passing and one failing case for every
//          check (fourth mode Domains IX, X, XI answer path). Synthetic in-memory data only.
// =============================================================================

use nexus_runtime::server::{build_router, RuntimeAppState};
use serde_json::{json, Value};
use std::sync::Arc;

/// Every check of the route answers `ok: true` for good input and `ok: false` for bad input; the
/// route needs the management token, refuses unknown check names and refuses an oversized answer.
#[tokio::test]
async fn answer_check_route_runs_each_named_check() {
    let dir = std::env::temp_dir().join(format!("nexus_answer_check_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let mut st = RuntimeAppState::new(&dir, Some(512));
    st.management_token = Some("answer-check-token".into());
    let app = build_router(Arc::new(st));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let client = nexus_tls::http_client();
    let post = |body: Value, auth: bool| {
        let mut r = client
            .post(format!("{base}/v1/nexus/answer/check"))
            .json(&body);
        if auth {
            r = r.bearer_auth("answer-check-token");
        }
        async move {
            let r = r.send().await.unwrap();
            let s = r.status().as_u16();
            (s, r.json::<Value>().await.unwrap_or(Value::Null))
        }
    };

    // Token needed; unknown names and empty check sets are refused before anything runs.
    assert_eq!(
        post(
            json!({"answer": "x", "checks": {"numeric_consistency": {}}}),
            false
        )
        .await
        .0,
        401
    );
    assert_eq!(
        post(json!({"answer": "x", "checks": {"nope": {}}}), true)
            .await
            .0,
        400
    );
    assert_eq!(
        post(json!({"answer": "x", "checks": {}}), true).await.0,
        400
    );
    let big = "a".repeat(256 * 1024 + 1);
    assert_eq!(
        post(json!({"answer": big, "checks": {"diagrams": {}}}), true)
            .await
            .0,
        400
    );

    // (answer, check name, inputs, expected ok)
    let art = "art_aaaaaaaaaaaa";
    let cases: Vec<(&str, &str, Value, bool)> = vec![
        (
            "```mermaid\ngraph TD\n A[start] --> B\n```",
            "diagrams",
            json!({}),
            true,
        ),
        (
            "```mermaid\ngraph TD\n A[start --> B\n```",
            "diagrams",
            json!({}),
            false,
        ),
        (
            "\"exact words\" [art_aaaaaaaaaaaa]",
            "citations",
            json!({"artifacts": {art: "some exact words here"}}),
            true,
        ),
        (
            "\"exact word\" [art_aaaaaaaaaaaa]",
            "citations",
            json!({"artifacts": {art: "some exakt words"}}),
            false,
        ),
        (
            "see <COPY_SPAN artifact=\"art_aaaaaaaaaaaa\" start=0 len=4>",
            "copy_spans",
            json!({"artifacts": {art: "abcdef"}}),
            true,
        ),
        (
            "see <COPY_SPAN artifact=\"art_aaaaaaaaaaaa\" start=0 len=99>",
            "copy_spans",
            json!({"artifacts": {art: "abcdef"}}),
            false,
        ),
        (
            "one two three four five six seven",
            "quote_limit",
            json!({"references": {"doc": "alpha beta gamma"}, "max_words": 3}),
            true,
        ),
        (
            "one two three four five six seven",
            "quote_limit",
            json!({"references": {"doc": "xx one two three four five six yy"}, "max_words": 3}),
            false,
        ),
        (
            "The limit is 100 today.",
            "numeric_consistency",
            json!({"earlier_turns": ["The limit is 100 now."]}),
            true,
        ),
        (
            "The limit is 250 today.",
            "numeric_consistency",
            json!({"earlier_turns": ["The limit is 100 now."]}),
            false,
        ),
        (
            "x",
            "contradictions",
            json!({"claims": [{"subject": "a", "attribute": "b", "value": "1", "citation": "art_x#L1"}]}),
            true,
        ),
        (
            "x",
            "contradictions",
            json!({"claims": [
            {"subject": "a", "attribute": "b", "value": "1", "citation": "art_x#L1"},
            {"subject": "a", "attribute": "b", "value": "2", "citation": "art_y#L2"}]}),
            false,
        ),
        (
            "All done.",
            "requirements",
            json!({"requirements": ["r1"], "done": {"r1": "art_bbbbbbbbbbbb"}}),
            true,
        ),
        (
            "All done.",
            "requirements",
            json!({"requirements": ["r1", "r2"], "done": {"r1": "art_bbbbbbbbbbbb"}}),
            false,
        ),
        (
            "x",
            "chain_confidence",
            json!({"p_hops": [0.9, 0.9], "tau": 0.5}),
            true,
        ),
        (
            "x",
            "chain_confidence",
            json!({"p_hops": [0.6, 0.6, 0.6], "tau": 0.5}),
            false,
        ),
        (
            "x",
            "circular",
            json!({"edges": [["a", "b"], ["b", "c"]]}),
            true,
        ),
        (
            "x",
            "circular",
            json!({"edges": [["a", "b"], ["b", "a"]]}),
            false,
        ),
        (
            "x",
            "calibration",
            json!({"rows": [[0.9, true], [0.9, true], [0.9, true], [0.9, true], [0.9, true], [0.9, true], [0.9, true], [0.9, true], [0.9, true], [0.9, false]]}),
            true,
        ),
        (
            "x",
            "calibration",
            json!({"rows": [[0.95, false], [0.95, false], [0.95, false], [0.95, true]]}),
            false,
        ),
        (
            "x",
            "uncertainty",
            json!({"members": [[0.5, 0.5], [0.5, 0.5]]}),
            true,
        ),
        (
            "x",
            "uncertainty",
            json!({"members": [[1.0, 0.0], [0.0, 1.0]], "max_epistemic": 0.1}),
            false,
        ),
        (
            "x",
            "request_load",
            json!({"request": "Fix the typo in the readme."}),
            true,
        ),
        (
            "x",
            "request_load",
            json!({"request": "- add a login page\n- port the build to Windows\n- rewrite the docs\n- migrate the database\n- train a model\n- design a logo"}),
            false,
        ),
        ("clean text", "hidden_characters", json!({}), true),
        (
            "pay\u{202E}load \u{200B}here",
            "hidden_characters",
            json!({}),
            false,
        ),
        (
            "x",
            "deep_op",
            json!({"op": "cycles", "input": {"edges": [["a", "b"], ["b", "c"]]}}),
            true,
        ),
        (
            "x",
            "deep_op",
            json!({"op": "split", "input": {"members": [[0.5, 0.5], [0.5, 0.5]], "tau": 0.3}}),
            true,
        ),
    ];
    for (answer, name, input, want) in cases {
        let (s, b) = post(
            json!({"answer": answer, "checks": {name: input.clone()}}),
            true,
        )
        .await;
        assert_eq!(s, 200, "{name}: {b}");
        assert_eq!(b["results"][name]["ok"], json!(want), "{name} {input}: {b}");
        assert_eq!(b["ok"], json!(want), "{name}: overall");
    }

    // Several checks in one call: overall ok only when all are ok.
    let (s, b) = post(
        json!({"answer": "The limit is 100.", "checks": {
            "numeric_consistency": {"earlier_turns": ["The limit is 100."]},
            "circular": {"edges": [["a", "a"]]}}}),
        true,
    )
    .await;
    assert_eq!(s, 200);
    assert_eq!(b["results"]["numeric_consistency"]["ok"], json!(true));
    assert_eq!(b["results"]["circular"]["ok"], json!(false));
    assert_eq!(b["ok"], json!(false));
    server.abort();
}
