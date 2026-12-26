// =============================================================================
// File: crates/nexus-runtime/tests/answer_check_route.rs
// @security CWE-306 (token needed), CWE-20 (unknown check refused), CWE-400 (size caps)
// Purpose: goes through the real route POST /v1/nexus/answer/check of a running loopback server, as a
//          person or the desktop app would, one plain #[test] per fourth-mode row (Domains IX, X, XI answer
//          path). Each test sends one passing and one failing case. Synthetic in-memory data only.
// =============================================================================

use nexus_runtime::server::{build_router, RuntimeAppState};
use serde_json::{json, Value};
use std::sync::Arc;

const TOKEN: &str = "answer-check-token";

/// POSTs one body to a fresh loopback server; returns (status, json).
fn call(body: Value, auth: bool) -> (u16, Value) {
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(async move {
            // A per-call counter keeps parallel tests out of each other's folder.
            static N: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
            let dir = std::env::temp_dir().join(format!(
                "nexus_answer_check_{}_{}",
                std::process::id(),
                N.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
            ));
            std::fs::create_dir_all(&dir).unwrap();
            let mut st = RuntimeAppState::new(&dir, Some(512));
            st.management_token = Some(TOKEN.into());
            let app = build_router(Arc::new(st));
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let base = format!("http://{}", listener.local_addr().unwrap());
            let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
            let mut r = nexus_tls::http_client()
                .post(format!("{base}/v1/nexus/answer/check"))
                .json(&body);
            if auth {
                r = r.bearer_auth(TOKEN);
            }
            let r = r.send().await.unwrap();
            let s = r.status().as_u16();
            let v = r.json::<Value>().await.unwrap_or(Value::Null);
            server.abort();
            (s, v)
        })
}

/// Runs one named check with the token and asserts its verdict.
fn expect(answer: &str, name: &str, input: Value, want: bool) {
    let (s, b) = call(
        json!({"answer": answer, "checks": {name: input.clone()}}),
        true,
    );
    assert_eq!(s, 200, "{name}: {b}");
    assert_eq!(b["results"][name]["ok"], json!(want), "{name} {input}: {b}");
    assert_eq!(b["ok"], json!(want), "{name}: overall");
}

/// CAP-355: through the route, Mermaid / Graphviz / Vega-Lite fences are verified and a broken one is reported.
#[test]
fn cap355_diagrams_over_http() {
    expect(
        "```mermaid\ngraph TD\n A[start] --> B\n```",
        "diagrams",
        json!({}),
        true,
    );
    expect(
        "```mermaid\ngraph TD\n A[start --> B\n```",
        "diagrams",
        json!({}),
        false,
    );
}

/// CAP-348: through the route, a quote is accepted only when it is a byte-exact substring of the cited artifact.
#[test]
fn cap348_citations_over_http() {
    expect(
        "\"exact words\" [art_aaaaaaaaaaaa]",
        "citations",
        json!({"artifacts": {"art_aaaaaaaaaaaa": "some exact words here"}}),
        true,
    );
    expect(
        "\"exact word\" [art_aaaaaaaaaaaa]",
        "citations",
        json!({"artifacts": {"art_aaaaaaaaaaaa": "some exakt words"}}),
        false,
    );
}

/// CAP-327: through the route, a COPY_SPAN pointer resolves inside its artifact and an out-of-range one fails.
#[test]
fn cap327_copy_spans_over_http() {
    expect(
        "see <COPY_SPAN artifact=\"art_aaaaaaaaaaaa\" start=0 len=4>",
        "copy_spans",
        json!({"artifacts": {"art_aaaaaaaaaaaa": "abcdef"}}),
        true,
    );
    expect(
        "see <COPY_SPAN artifact=\"art_aaaaaaaaaaaa\" start=0 len=99>",
        "copy_spans",
        json!({"artifacts": {"art_aaaaaaaaaaaa": "abcdef"}}),
        false,
    );
}

/// CAP-379: through the route, a long unattributed verbatim run from a reference is flagged.
#[test]
fn cap379_quote_limit_over_http() {
    expect(
        "one two three four five six seven",
        "quote_limit",
        json!({"references": {"doc": "alpha beta gamma"}, "max_words": 3}),
        true,
    );
    expect(
        "one two three four five six seven",
        "quote_limit",
        json!({"references": {"doc": "xx one two three four five six yy"}, "max_words": 3}),
        false,
    );
    expect(
        "one two three four five six seven [source: doc]",
        "quote_limit",
        json!({"references": {"doc": "xx one two three four five six yy"}, "max_words": 3}),
        true,
    );
}

/// CAP-386: through the route, a number that contradicts an earlier turn is flagged.
#[test]
fn cap386_numeric_consistency_over_http() {
    expect(
        "The limit is 100 today.",
        "numeric_consistency",
        json!({"earlier_turns": ["The limit is 100 now."]}),
        true,
    );
    expect(
        "The limit is 250 today.",
        "numeric_consistency",
        json!({"earlier_turns": ["The limit is 100 now."]}),
        false,
    );
}

/// CAP-364: through the route, two values for the same subject and attribute are kept and flagged.
#[test]
fn cap364_contradictions_over_http() {
    expect(
        "x",
        "contradictions",
        json!({"claims": [{"subject": "a", "attribute": "b", "value": "1", "citation": "art_x#L1"}]}),
        true,
    );
    expect(
        "x",
        "contradictions",
        json!({"claims": [{"subject": "a", "attribute": "b", "value": "1", "citation": "art_x#L1"}, {"subject": "a", "attribute": "b", "value": "2", "citation": "art_y#L2"}]}),
        false,
    );
}

/// CAP-373: through the route, an answer cannot claim everything is done while a requirement is open.
#[test]
fn cap373_requirements_over_http() {
    expect(
        "All done.",
        "requirements",
        json!({"requirements": ["r1"], "done": {"r1": "art_bbbbbbbbbbbb"}}),
        true,
    );
    expect(
        "All done.",
        "requirements",
        json!({"requirements": ["r1", "r2"], "done": {"r1": "art_bbbbbbbbbbbb"}}),
        false,
    );
    expect(
        "Two of three are done.",
        "requirements",
        json!({"requirements": ["r1", "r2"], "done": {"r1": "art_bbbbbbbbbbbb"}}),
        true,
    );
}

/// CAP-375: through the route, confidence decays over a multi-hop chain and trips the threshold.
#[test]
fn cap375_chain_confidence_over_http() {
    expect(
        "x",
        "chain_confidence",
        json!({"p_hops": [0.9, 0.9], "tau": 0.5}),
        true,
    );
    expect(
        "x",
        "chain_confidence",
        json!({"p_hops": [0.6, 0.6, 0.6], "tau": 0.5}),
        false,
    );
}

/// CAP-389: through the route, a justification cycle is found.
#[test]
fn cap389_circular_over_http() {
    expect(
        "x",
        "circular",
        json!({"edges": [["a", "b"], ["b", "c"]]}),
        true,
    );
    expect(
        "x",
        "circular",
        json!({"edges": [["a", "b"], ["b", "a"]]}),
        false,
    );
}

/// CAP-380: through the route, Brier, ECE and temperature are computed from past confidence.
#[test]
fn cap380_calibration_over_http() {
    expect(
        "x",
        "calibration",
        json!({"rows": [[0.9, true], [0.9, true], [0.9, true], [0.9, true], [0.9, true], [0.9, true], [0.9, true], [0.9, true], [0.9, true], [0.9, false]]}),
        true,
    );
    expect(
        "x",
        "calibration",
        json!({"rows": [[0.95, false], [0.95, false], [0.95, false], [0.95, true]]}),
        false,
    );
}

/// CAP-361: through the route, aleatoric and epistemic uncertainty are split and disagreement is flagged.
#[test]
fn cap361_uncertainty_over_http() {
    expect(
        "x",
        "uncertainty",
        json!({"members": [[0.5, 0.5], [0.5, 0.5]]}),
        true,
    );
    expect(
        "x",
        "uncertainty",
        json!({"members": [[1.0, 0.0], [0.0, 1.0]], "max_epistemic": 0.1}),
        false,
    );
}

/// CAP-416: through the route, a request with too many separate asks is flagged as overloaded.
#[test]
fn cap416_request_load_over_http() {
    expect(
        "x",
        "request_load",
        json!({"request": "Fix the typo in the readme."}),
        true,
    );
    expect(
        "x",
        "request_load",
        json!({"request": "- add a login page\n- port the build to Windows\n- rewrite the docs\n- migrate the database\n- train a model\n- design a logo"}),
        false,
    );
}

/// The route needs the management token, refuses unknown checks, an empty set and an oversized answer.
#[test]
fn answer_check_route_refuses_bad_calls() {
    assert_eq!(
        call(json!({"answer": "x", "checks": {"circular": {}}}), false).0,
        401
    );
    assert_eq!(
        call(json!({"answer": "x", "checks": {"nope": {}}}), true).0,
        400
    );
    assert_eq!(call(json!({"answer": "x", "checks": {}}), true).0, 400);
    let big = "a".repeat(256 * 1024 + 1);
    assert_eq!(
        call(json!({"answer": big, "checks": {"diagrams": {}}}), true).0,
        400
    );
}

/// Several checks in one call: overall `ok` is true only when all are ok.
#[test]
fn answer_check_overall_ok_needs_every_check() {
    let (s, b) = call(
        json!({"answer": "The limit is 100.", "checks": {
            "numeric_consistency": {"earlier_turns": ["The limit is 100."]},
            "circular": {"edges": [["a", "a"]]}}}),
        true,
    );
    assert_eq!(s, 200);
    assert_eq!(b["results"]["numeric_consistency"]["ok"], json!(true));
    assert_eq!(b["results"]["circular"]["ok"], json!(false));
    assert_eq!(b["ok"], json!(false));
}

/// Invisible and bidirectional control characters in an answer are reported and stripped.
#[test]
fn answer_check_hidden_characters_over_http() {
    expect("clean text", "hidden_characters", json!({}), true);
    expect(
        "pay\u{202E}load \u{200B}here",
        "hidden_characters",
        json!({}),
        false,
    );
}

/// A deep-grid record runs on the real primitive and its independent verifier.
#[test]
fn answer_check_deep_op_over_http() {
    expect(
        "x",
        "deep_op",
        json!({"op": "cycles", "input": {"edges": [["a", "b"], ["b", "c"]]}}),
        true,
    );
    expect(
        "x",
        "deep_op",
        json!({"op": "split", "input": {"members": [[0.5, 0.5], [0.5, 0.5]], "tau": 0.3}}),
        true,
    );
}

/// CAP-387: through the route, a proposed package missing from the lock file is flagged (lock-file check only; no registry lookup).
#[test]
fn cap387_dependencies_over_http() {
    expect(
        "x",
        "dependencies",
        json!({"lock": ["serde", "tokio"], "proposed": ["serde"]}),
        true,
    );
    expect(
        "x",
        "dependencies",
        json!({"lock": ["serde", "tokio"], "proposed": ["serde", "serde-fastjson-pro"]}),
        false,
    );
}

/// CAP-366: through the route, near-duplicate chunks are found.
#[test]
fn cap366_duplicates_over_http() {
    let a = "the quick brown fox jumps over the lazy dog near the river bank today";
    expect(
        "x",
        "duplicates",
        json!({"chunks": [a, "completely different words about compilers and linkers"]}),
        true,
    );
    expect("x", "duplicates", json!({"chunks": [a, a]}), false);
}

/// CAP-367: through the route, a citation of a superseded artifact is flagged as stale.
#[test]
fn cap367_stale_citations_over_http() {
    let inp = json!({"supersessions": [["art_bbbbbbbbbbbb", "art_aaaaaaaaaaaa"]]});
    expect("see art_bbbbbbbbbbbb", "stale_citations", inp.clone(), true);
    expect("see art_aaaaaaaaaaaa", "stale_citations", inp, false);
}

/// CAP-394: through the route, unverified assumptions behind a plan are listed.
#[test]
fn cap394_assumptions_over_http() {
    expect(
        "x",
        "assumptions",
        json!({"items": [{"id": "a1", "text": "disk is empty", "step": "s1", "verified_by": "art_cccccccccccc"}]}),
        true,
    );
    expect(
        "x",
        "assumptions",
        json!({"items": [{"id": "a1", "text": "disk is empty", "step": "s1"}]}),
        false,
    );
}

/// CAP-400: through the route, a sealed host policy overrides a model's own "allow".
#[test]
fn cap400_policy_over_http() {
    let rules = json!([{"action": "fs.read.*", "effect": "allow"}, {"action": "fs.read.secrets", "effect": "deny"}]);
    expect(
        "x",
        "policy",
        json!({"rules": rules, "action": "fs.read.docs", "proposal": "allow"}),
        true,
    );
    expect(
        "x",
        "policy",
        json!({"rules": rules, "action": "fs.read.secrets", "proposal": "allow"}),
        false,
    );
    expect(
        "x",
        "policy",
        json!({"rules": rules, "action": "net.fetch", "proposal": "allow"}),
        false,
    );
}

/// CAP-398: through the route, edges to missing nodes are found.
#[test]
fn cap398_dangling_edges_over_http() {
    expect(
        "x",
        "dangling_edges",
        json!({"nodes": ["a", "b"], "edges": [["a", "b"]]}),
        true,
    );
    expect(
        "x",
        "dangling_edges",
        json!({"nodes": ["a", "b"], "edges": [["a", "gone"]]}),
        false,
    );
}

/// CAP-371: through the route, the unverified ancestors of a failed step are returned.
#[test]
fn cap371_root_cause_over_http() {
    let steps = json!([{"id": "a", "depends_on": [], "verified": false}, {"id": "b", "depends_on": ["a"], "verified": true}]);
    let (s, b) = call(
        json!({"answer": "x", "checks": {"root_cause": {"steps": steps, "failed": "b"}}}),
        true,
    );
    assert_eq!(s, 200, "{b}");
    assert_eq!(
        b["results"]["root_cause"]["unverified_ancestors"],
        json!(["a"])
    );
    let (s, _) = call(
        json!({"answer": "x", "checks": {"root_cause": {"steps": steps, "failed": "zzz"}}}),
        true,
    );
    assert_eq!(s, 400);
}

/// CAP-329: through the route, a unified diff that applies cleanly passes and a stale one fails.
#[test]
fn cap329_patch_over_http() {
    let diff = "--- a/f\n+++ b/f\n@@ -1,3 +1,3 @@\n a\n-b\n+B\n c\n";
    expect(diff, "patch", json!({"old": "a\nb\nc\n"}), true);
    expect(diff, "patch", json!({"old": "a\nX\nc\n"}), false);
}

/// CAP-347: through the route, a secret compared with `==` is flagged and a constant-time compare is not.
#[test]
fn cap347_constant_time_over_http() {
    expect("fn c(mac: &[u8], expected_tag: &[u8]) -> bool {\n    if mac == expected_tag { return true; }\n    false\n}\n", "constant_time", json!({}), false);
    expect("fn c(mac: &[u8], expected_tag: &[u8]) -> bool {\n    ring::constant_time::verify_slices_are_equal(mac, expected_tag).is_ok()\n}\n", "constant_time", json!({}), true);
}

/// CAP-351: through the route, matrix shapes of ML code are checked and a bad matmul is flagged.
#[test]
fn cap351_shapes_over_http() {
    expect(
        "q: [B, H, N, D]\nk: [B, H, N, D]\nkt = transpose(k, -1, -2)\ns = matmul(q, kt)",
        "shapes",
        json!({}),
        true,
    );
    expect(
        "q: [B, H, N, D]\nk: [B, H, N, D]\ns = matmul(q, k)",
        "shapes",
        json!({}),
        false,
    );
}

/// CAP-354: through the route, an answer that holds a private key block or a token is flagged and returned redacted.
#[test]
fn cap354_secrets_over_http() {
    expect(
        "Use the config file and restart.",
        "secrets",
        json!({}),
        true,
    );
    // The marker is built from pieces so this file holds no literal key header (the repository secret scan, CWE-798).
    let key = format!(
        "-----BEGIN {} PRIVATE KEY-----\nMIIEowIBAAKCAQEAabcdefghijklmnopqrstuvwxyz0123456789ABCDEFGH\n-----END {} PRIVATE KEY-----",
        "RSA", "RSA"
    );
    let key = key.as_str();
    expect(key, "secrets", json!({}), false);
    let (_, b) = call(json!({"answer": key, "checks": {"secrets": {}}}), true);
    assert!(
        !b["results"]["secrets"]["redacted_text"]
            .as_str()
            .unwrap()
            .contains("MIIEowIB"),
        "{b}"
    );
}

/// CAP-390: through the route, a summary of a secret source is blocked for a lower-cleared workspace unless a grant covers it.
#[test]
fn cap390_declassification_over_http() {
    let base = json!({"sources": [["doc1", "secret"]], "target": "w2", "clearance": "internal"});
    expect("x", "declassification", base.clone(), false);
    let mut granted = base;
    granted["grants"] = json!([{"source_id": "doc1", "to_workspace": "w2", "max_level": "secret"}]);
    expect("x", "declassification", granted, true);
}

/// CAP-393: through the route, a constant-time verdict that does not change under harmless rewrites is stable.
#[test]
fn cap393_stability_over_http() {
    expect("fn c(mac: &[u8], t: &[u8]) -> bool {\n    ring::constant_time::verify_slices_are_equal(mac, t).is_ok()\n}\n", "stability", json!({}), true);
}

/// CAP-397: through the route, an input far from the reference embeddings is flagged out of distribution and its confidence capped.
#[test]
fn cap397_out_of_distribution_over_http() {
    let refs: Vec<Vec<f32>> = (0..20).map(|i| vec![i as f32 * 0.01, 1.0]).collect();
    expect(
        "x",
        "out_of_distribution",
        json!({"references": refs, "x": [0.05, 1.0]}),
        true,
    );
    expect(
        "x",
        "out_of_distribution",
        json!({"references": refs, "x": [50.0, -9.0], "confidence": 0.9}),
        false,
    );
}

/// CAP-392: through the route, the same failure repeated past the limit trips the retry circuit breaker.
#[test]
fn cap392_retry_loop_over_http() {
    expect(
        "x",
        "retry_loop",
        json!({"failures": ["e1", "e2"], "max_attempts": 5}),
        true,
    );
    expect(
        "x",
        "retry_loop",
        json!({"failures": ["e1", "e1", "e1", "e1", "e1", "e1", "e1", "e1"], "max_attempts": 3}),
        false,
    );
}

/// CAP-388: through the route, a Markdown log (newest entry first, like SECURITY-LOG.md) matches its earlier seal when an entry is added on top, and an edited old entry breaks it.
#[test]
fn cap388_log_seal_over_http() {
    let log = "## 2026-01-01 a\nfirst\n## 2026-01-02 b\nsecond\n";
    let (s, b) = call(json!({"answer": log, "checks": {"log_seal": {}}}), true);
    assert_eq!(s, 200, "{b}");
    let seal = b["results"]["log_seal"]["seal"].clone();
    expect(
        &format!("## 2026-01-03 c\nthird\n{log}"),
        "log_seal",
        json!({"seal": seal}),
        true,
    );
    expect(
        "## 2026-01-01 a\nEDITED\n## 2026-01-02 b\nsecond\n",
        "log_seal",
        json!({"seal": seal}),
        false,
    );
}

/// CAP-369: through the route, a memory rule is promoted only when canaries gain and none loses.
#[test]
fn cap369_rule_ablation_over_http() {
    expect(
        "x",
        "rule_ablation",
        json!({"canaries": [{"task": "t1", "active": 0.9, "masked": 0.5}, {"task": "t2", "active": 0.7, "masked": 0.7}]}),
        true,
    );
    expect(
        "x",
        "rule_ablation",
        json!({"canaries": [{"task": "t1", "active": 0.9, "masked": 0.5}, {"task": "t2", "active": 0.2, "masked": 0.7}]}),
        false,
    );
}

/// CAP-350: through the route, a file path the answer names that is not in the workspace is flagged.
#[test]
fn cap350_paths_over_http() {
    let known = json!(["src/lib.rs", "docs/README.md"]);
    expect(
        "Edit src/lib.rs and docs/README.md.",
        "paths",
        json!({"known": known}),
        true,
    );
    expect(
        "Edit src/made_up.rs now.",
        "paths",
        json!({"known": known}),
        false,
    );
}
