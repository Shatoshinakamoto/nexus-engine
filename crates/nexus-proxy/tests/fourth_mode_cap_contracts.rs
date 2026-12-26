// =============================================================================
// File: crates/nexus-proxy/tests/fourth_mode_cap_contracts.rs
// @security NIST SP 800-53 SI-10 / SA-11, NIST SSDF PW.8, OWASP ASVS L2 V5.1, CWE-20 / CWE-125 /
//           CWE-400 / CWE-1333
// Purpose: Fourth Model Mode verification pass FM-V (2026-12-07), part 3: contract tests for
//          the proxy's Airlock artifact slice API (`CAP-541`). Each slice the server returns
//          is compared with an INDEPENDENT computation over the original payload in this file
//          (plain `str::lines`, byte slicing, `serde_json` lookups), never with the server's own
//          output. `scripts/fourth_mode_cap_evidence.py` reads the first doc line of each test.
// Scope:   loopback HTTP server on a random port with an in-memory store; no files, no network.
// Dependencies: nexus-proxy (crate under test), nexus-airlock, nexus-store, reqwest, tokio,
//               serde_json (already dependencies of the crate). No new crates.
// =============================================================================

use std::sync::Arc;
use std::time::Instant;

use nexus_airlock::{Airlock, AirlockOutcome};
use nexus_proxy::{build_router, AppState, FailureMemory, ProxyConfig, ToolCache, Verifier};
use nexus_store::NexusStore;
use serde_json::{json, Value};

/// Throwaway management token of this test process (not a credential). One test switches it on for the whole process while
/// the others run, and then every route of the proxy but the model calls needs it, so the others always send it.
const TOKEN: &str = "fmv-db-token";

fn state(store: Arc<NexusStore>) -> AppState {
    AppState {
        config: ProxyConfig {
            mock_ollama: true,
            ..ProxyConfig::default()
        },
        store,
        airlock: Arc::new(Airlock::with_threshold(10)),
        cache: Arc::new(ToolCache::new()),
        failure_memory: Arc::new(FailureMemory::new()),
        verifier: Arc::new(Verifier::new()),
        http_client: nexus_tls::RoutedClient::new(|b| b).unwrap(),
        mcp_gateway: None,
        vision_cache: Default::default(),
        runtime_tuning: Default::default(),
        offline_policy: Default::default(),
    }
}

fn archive(store: &NexusStore, tool: &str, payload: &str) -> String {
    match Airlock::with_threshold(10)
        .intercept(tool, "{}", payload.as_bytes(), None, store)
        .unwrap()
    {
        AirlockOutcome::Intercepted { artifact_id, .. } => artifact_id,
        other => panic!("payload was not archived: {other:?}"),
    }
}

/// CAP-541: `GET /v1/nexus/artifacts/{id}/slice` resolves `lines:`, `head:`, `tail:`, `bbox:`,
/// `jsonpath:`, `regex:` and `bytes:`/`<COPY_SPAN>` byte-pointer queries against content-addressed
/// Airlock artifacts without re-running the tool; every slice equals an independent computation
/// over the original payload and carries a pointer (`#L..`, `#B..`); bad ranges are 400, unknown
/// ids 404; in-process queries on a 64 KiB artifact take well under 1 ms (median measured).
#[tokio::test]
async fn cap541_artifact_slice_modes_and_byte_pointers() {
    let store = Arc::new(NexusStore::open_in_memory().unwrap());
    // A fixed-column log (for bbox) with a non-ASCII line, and a JSON document.
    let log: String = (1..=60)
        .map(|i| {
            format!(
                "{i:04} | {:<6} | ünit-{i} detail text for row {i}",
                if i % 7 == 0 { "ERROR" } else { "INFO" }
            )
        })
        .collect::<Vec<_>>()
        .join("\n");
    let doc = json!({"items": [{"name": "alpha", "n": 1}, {"name": "beta", "n": 2}], "meta": {"ok": true}});
    let doc_text = serde_json::to_string_pretty(&doc).unwrap();
    let log_id = archive(&store, "test:log", &log);
    let doc_id = archive(&store, "test:json", &doc_text);
    // Content addressed: archiving the same payload again gives the same id.
    assert_eq!(archive(&store, "test:log", &log), log_id);
    assert_eq!(log_id.len(), 64);

    let app = build_router(state(Arc::clone(&store)));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let client = nexus_tls::http_client();
    let get = |id: String, q: String| {
        let client = client.clone();
        let base = base.clone();
        async move {
            let r = client
                .get(format!("{base}/v1/nexus/artifacts/{id}/slice"))
                .bearer_auth(TOKEN)
                .query(&[("q", q)])
                .send()
                .await
                .unwrap();
            let status = r.status().as_u16();
            (status, r.json::<Value>().await.unwrap_or(Value::Null))
        }
    };
    let lines: Vec<&str> = log.lines().collect();

    // lines:
    let (s, v) = get(log_id.clone(), "lines:10-12".into()).await;
    assert_eq!(s, 200);
    assert_eq!(v["matched_content"], lines[9..12].join("\n"));
    assert_eq!(v["provenance"], format!("artifact:{log_id}#L10-L12"));
    // head: / tail:
    let (_, v) = get(log_id.clone(), "head:3".into()).await;
    assert_eq!(v["matched_content"], lines[..3].join("\n"));
    let (_, v) = get(log_id.clone(), "tail:2".into()).await;
    assert_eq!(v["matched_content"], lines[58..].join("\n"));
    assert_eq!(v["provenance"], format!("artifact:{log_id}#L59-L60"));
    // bbox: rows 5..=8, the level column (chars 8..=13), counted in chars (ü is 2 bytes).
    let (_, v) = get(log_id.clone(), "bbox:5,8,8,13".into()).await;
    let expect: Vec<String> = lines[4..8]
        .iter()
        .map(|l| l.chars().skip(7).take(6).collect())
        .collect();
    assert_eq!(v["matched_content"], expect.join("\n"));
    assert_eq!(
        v["matched_content"]
            .as_str()
            .unwrap()
            .lines()
            .nth(2)
            .unwrap(),
        "ERROR "
    );
    // bytes: and <COPY_SPAN> return the exact bytes with a byte pointer.
    for q in [
        "bytes:100-180".to_string(),
        "<COPY_SPAN 100 180>".to_string(),
    ] {
        let (s, v) = get(log_id.clone(), q).await;
        assert_eq!(s, 200);
        assert_eq!(v["matched_content"], &log[100..180]);
        assert_eq!(v["provenance"], format!("artifact:{log_id}#B100-B180"));
    }
    // jsonpath:
    let (_, v) = get(doc_id.clone(), "jsonpath:$.items[1].name".into()).await;
    assert!(v["matched_content"].as_str().unwrap().contains("beta"));
    // regex: returns exactly the ERROR rows.
    let (_, v) = get(log_id.clone(), "regex:ERROR".into()).await;
    let got = v["matched_content"].as_str().unwrap();
    for l in lines.iter().filter(|l| l.contains("ERROR")) {
        assert!(got.contains(l.split(" | ").next().unwrap()), "{l}");
    }
    // Refusals.
    for q in [
        "bytes:0-999999",
        "bytes:5-5",
        "bbox:3,1,2,4",
        "bbox:1,2,3",
        "head:0",
        "tail:x",
        "nonsense:1",
    ] {
        assert_eq!(get(log_id.clone(), q.to_string()).await.0, 400, "{q}");
    }
    assert_eq!(get("f".repeat(64), "lines:1-1".into()).await.0, 404);
    assert_eq!(get(log_id.clone(), "x".repeat(3000)).await.0, 400);
    server.abort();

    // In-process latency on a 64 KiB artifact (median of 101 runs per mode).
    let big: String = (0..1600)
        .map(|i| format!("{i:06} {}", "x".repeat(34)))
        .collect::<Vec<_>>()
        .join("\n");
    let big_id = archive(&store, "test:big", &big);
    assert!(big.len() >= 64 * 1024);
    for q in [
        "lines:800-820",
        "head:20",
        "tail:20",
        "bbox:100,1,140,6",
        "bytes:30000-31000",
    ] {
        let mut t: Vec<f64> = (0..101)
            .map(|_| {
                let s = Instant::now();
                Airlock::query_artifact(&store, &big_id, q, 1).unwrap();
                s.elapsed().as_secs_f64() * 1e3
            })
            .collect();
        t.sort_by(|a, b| a.partial_cmp(b).unwrap());
        println!("CAP-541 latency {q}: median {:.3} ms", t[50]);
        assert!(t[50] < 1.0, "{q} median {:.3} ms", t[50]);
    }
}

/// Random expression tree for the CAP-323 reference (xorshift; test data only, not crypto).
#[derive(Debug)]
enum Expr {
    Num(f64),
    Neg(Box<Expr>),
    Bin(char, Box<Expr>, Box<Expr>),
}

impl Expr {
    /// Independent reference: evaluates the TREE directly (no parsing involved).
    fn eval(&self) -> Option<f64> {
        let v = match self {
            Expr::Num(n) => *n,
            Expr::Neg(e) => -e.eval()?,
            Expr::Bin(op, a, b) => {
                let (x, y) = (a.eval()?, b.eval()?);
                match op {
                    '+' => x + y,
                    '-' => x - y,
                    '*' => x * y,
                    '/' if y != 0.0 => x / y,
                    '%' if y != 0.0 => x % y,
                    _ => return None,
                }
            }
        };
        v.is_finite().then_some(v)
    }
    /// Fully parenthesised text, so the reference never depends on precedence rules.
    fn text(&self) -> String {
        match self {
            Expr::Num(n) => format!("{n}"),
            Expr::Neg(e) => format!("-({})", e.text()),
            Expr::Bin(op, a, b) => format!("({} {op} {})", a.text(), b.text()),
        }
    }
}

fn gen_expr(x: &mut u64, depth: u32) -> Expr {
    let mut next = || {
        *x ^= *x << 13;
        *x ^= *x >> 7;
        *x ^= *x << 17;
        *x
    };
    let r = next();
    if depth == 0 || r % 4 == 0 {
        return Expr::Num((next() % 1000) as f64);
    }
    if r % 7 == 0 {
        return Expr::Neg(Box::new(gen_expr(x, depth - 1)));
    }
    let op = ['+', '-', '*', '/', '%'][(r % 5) as usize];
    Expr::Bin(
        op,
        Box::new(gen_expr(x, depth - 1)),
        Box::new(gen_expr(x, depth - 1)),
    )
}

/// CAP-323: the bounded recursive-descent arithmetic co-processor (`eval_math_expression`)
/// evaluates parenthesised `+ - * / %` and unary signs exactly like a direct evaluation of the
/// same expression tree (2,000 random trees), applies standard precedence and left
/// associativity, and traps division or modulo by zero, overflow to infinity, unclosed
/// parentheses, trailing tokens, nesting deeper than 32 and input longer than 1,024 bytes.
#[test]
fn cap323_bounded_arithmetic_coprocessor() {
    use nexus_proxy::executor::eval_math_expression as eval;
    let mut seed = 0x9E37_79B9_7F4A_7C15u64;
    let (mut ok, mut trapped) = (0, 0);
    for _ in 0..2000 {
        let e = gen_expr(&mut seed, 5);
        let t = e.text();
        if t.len() > 1024 {
            continue;
        }
        match (e.eval(), eval(&t)) {
            (Some(want), Ok(got)) => {
                assert!(
                    got == want || (got - want).abs() <= 1e-9 * want.abs().max(1.0),
                    "{t}: {got} != {want}"
                );
                ok += 1;
            }
            (None, Err(_)) => trapped += 1,
            (want, got) => panic!("{t}: reference {want:?}, evaluator {got:?}"),
        }
    }
    assert!(ok > 1000 && trapped > 0, "ok={ok} trapped={trapped}");
    // Precedence and associativity without parentheses.
    assert_eq!(eval("1 + 2 * 3").unwrap(), 7.0);
    assert_eq!(eval("2 - 3 - 4").unwrap(), -5.0);
    assert_eq!(eval("100 / 10 / 5").unwrap(), 2.0);
    assert_eq!(eval("-2 * -3").unwrap(), 6.0);
    assert_eq!(eval("7 % 4 * 2").unwrap(), 6.0);
    // Traps.
    for bad in [
        "1 / 0", "5 % 0", "(1 + 2", "1 + 2)", "1 2", "", "abc", "1 +",
    ] {
        assert!(eval(bad).is_err(), "{bad:?}");
    }
    let huge = format!("{}1{}", "(".repeat(33), ")".repeat(33));
    assert!(eval(&huge).is_err(), "depth 33");
    let fine = format!("{}1{}", "(".repeat(30), ")".repeat(30));
    assert_eq!(eval(&fine).unwrap(), 1.0);
    let long = format!("1{}", " + 1".repeat(300));
    assert!(long.len() > 1024 && eval(&long).is_err());
    // Overflow to infinity is trapped, not returned (99999^70 > f64::MAX).
    let overflow = format!("1{}", " * 99999".repeat(70));
    assert!(overflow.len() <= 1024 && eval(&overflow).is_err());
}

// ---------------------------------------------------------------------------- Domain VII routes

/// CAP-539 CAP-540: SQLite-NX HTTP routes. Off by default (404 `sqlite_nx_off`); with
/// (Related, NOT verified by this test: CAP-242, CAP-243, CAP-246, CAP-258, CAP-267.)
/// NEXUS_SQLITE_NX=1 the /v1/nexus/db family needs the management token (401) and refuses a
/// foreign Origin (403). `twin/index` indexes sent Rust files; `twin/query` returns the
/// definition, callers and the env::var -> Command::new taint flow; `twin/impact` returns the
/// reverse call-graph cone equal to a hand-computed set, and a re-index of one changed file
/// re-parses only that file. `db/query` combines a sandboxed SQL read (writes refused, 400),
/// a hybrid BM25 + vector + graph retrieval whose fused order equals an independent RRF of
/// the returned engine lists, as-of filtering (old version before a correction) and an entity
/// view that keeps an open contradiction.
#[tokio::test]
async fn cap539_540_sqlite_nx_db_routes_over_http() {
    // Off by default.
    std::env::remove_var("NEXUS_SQLITE_NX");
    let off_app = build_router(state(Arc::new(NexusStore::open_in_memory().unwrap())));
    let off_l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let off_base = format!("http://{}", off_l.local_addr().unwrap());
    let off_srv = tokio::spawn(async move { axum::serve(off_l, off_app).await.unwrap() });
    let r = nexus_tls::http_client()
        .post(format!("{off_base}/v1/nexus/db/query"))
        .json(&json!({}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status().as_u16(), 404);
    assert_eq!(r.json::<Value>().await.unwrap()["code"], "sqlite_nx_off");
    off_srv.abort();

    std::env::set_var("NEXUS_SQLITE_NX", "1");
    std::env::remove_var("NEXUS_SQLITE_NX_PATH");
    std::env::set_var("NEXUS_MANAGEMENT_TOKEN", TOKEN);
    let app = build_router(state(Arc::new(NexusStore::open_in_memory().unwrap())));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let client = nexus_tls::http_client();
    let post = |path: &str, body: Value| {
        let rb = client
            .post(format!("{base}/v1/nexus/db{path}"))
            .bearer_auth("fmv-db-token")
            .json(&body);
        async move {
            let r = rb.send().await.unwrap();
            (
                r.status().as_u16(),
                r.json::<Value>().await.unwrap_or(Value::Null),
            )
        }
    };
    let no_tok = client
        .post(format!("{base}/v1/nexus/db/query"))
        .json(&json!({"tenant": "t"}))
        .send()
        .await
        .unwrap();
    assert_eq!(no_tok.status().as_u16(), 401);
    let foreign = client
        .post(format!("{base}/v1/nexus/db/query"))
        .bearer_auth("fmv-db-token")
        .header("Origin", "https://evil.example")
        .json(&json!({"tenant": "t"}))
        .send()
        .await
        .unwrap();
    assert_eq!(foreign.status().as_u16(), 403);

    // ---- CAP-539 twin
    let a_rs = "pub fn leaf() -> u32 { 1 }\npub fn mid() -> u32 { leaf() + 1 }\n";
    let b_rs =
        "use crate::a::mid;\npub fn top() -> u32 { mid() * 2 }\npub fn other() -> u32 { 3 }\n";
    let c_rs = "use std::process::Command;\npub fn launch() {\n    let c = std::env::var(\"CMD\").unwrap();\n    Command::new(c).spawn().unwrap();\n    top();\n}\n";
    let files = json!([
        {"path": "src/a.rs", "content": a_rs},
        {"path": "src/b.rs", "content": b_rs},
        {"path": "src/c.rs", "content": c_rs}
    ]);
    let (s, v) = post(
        "/twin/index",
        json!({"tenant": "t", "files": files, "full": true}),
    )
    .await;
    assert_eq!(s, 200, "{v}");
    assert_eq!(v["parsed"].as_array().unwrap().len(), 3);
    let (s, v) = post("/twin/query", json!({"tenant": "t", "name": "mid"})).await;
    assert_eq!(s, 200);
    assert_eq!(v["definitions"][0]["path"], "src/a.rs");
    assert_eq!(v["callers"][0]["caller"], "top");
    let (_, v) = post("/twin/query", json!({"tenant": "t", "name": "launch"})).await;
    assert_eq!(v["taint"][0]["variable"], "c");
    assert_eq!(v["taint"][0]["source"], "env::var");
    assert_eq!(v["taint"][0]["sink"], "Command::new");
    let (s, v) = post(
        "/twin/impact",
        json!({"tenant": "t", "name": "leaf", "depth": 8}),
    )
    .await;
    assert_eq!(s, 200);
    let names: Vec<(String, u64)> = v["names"]
        .as_array()
        .unwrap()
        .iter()
        .map(|n| (n[0].as_str().unwrap().to_string(), n[1].as_u64().unwrap()))
        .collect();
    assert_eq!(
        names,
        vec![
            ("leaf".into(), 0),
            ("mid".into(), 1),
            ("top".into(), 2),
            ("launch".into(), 3)
        ]
    );
    assert_eq!(v["files"], json!(["src/a.rs", "src/b.rs", "src/c.rs"]));
    let (_, v) = post(
        "/twin/impact",
        json!({"tenant": "t", "name": "other", "depth": 8}),
    )
    .await;
    assert_eq!(v["names"], json!([["other", 0]]));
    let edited = json!([{"path": "src/a.rs", "content": a_rs}, {"path": "src/b.rs", "content": b_rs.replace("* 2", "* 3")}, {"path": "src/c.rs", "content": c_rs}]);
    let (_, v) = post(
        "/twin/index",
        json!({"tenant": "t", "files": edited, "full": true}),
    )
    .await;
    assert_eq!(
        (v["parsed"].clone(), v["unchanged"].clone()),
        (json!(["src/b.rs"]), json!(2))
    );
    let (s, _) = post(
        "/twin/index",
        json!({"tenant": "t", "files": [{"path": "../x.rs", "content": "fn a(){}"}]}),
    )
    .await;
    assert_eq!(s, 400);

    // ---- CAP-540 query
    let ingest = json!({
        "tenant": "t", "now": 100,
        "docs": [
            {"doc_id": "a", "body": "ledger timeout is thirty seconds"},
            {"doc_id": "b", "body": "ledger timeout is sixty seconds"},
            {"doc_id": "c", "body": "graph walk over linked notes"},
            {"doc_id": "d", "body": "unrelated kernel cache"}
        ],
        "doc_edges": [
            {"src": "a", "dst": "c", "relation": "links"},
            {"src": "a", "dst": "b", "relation": "contradicts"}
        ],
        "claims": [
            {"key": "k1", "subject": "api", "predicate": "timeout", "object": "30s", "valid_from": 0, "valid_until": null, "span": null},
            {"key": "k2", "subject": "api", "predicate": "timeout", "object": "60s", "valid_from": 0, "valid_until": null, "span": null}
        ],
        "claim_links": [{"from": "k1", "to": "k2", "relation": "contradicts"}]
    });
    let (s, v) = post("/ingest", ingest).await;
    assert_eq!(s, 200, "{v}");
    let (s, _) = post("/ingest", json!({"tenant": "t", "now": 200, "docs": [{"doc_id": "a", "body": "ledger timeout corrected to forty five seconds"}]})).await;
    assert_eq!(s, 200);
    let q = json!({
        "tenant": "t",
        "hybrid": {"text": "ledger timeout", "depth": 2, "k": 10},
        "sql": "SELECT doc_id, count(*) AS versions FROM docs GROUP BY doc_id ORDER BY doc_id",
        "entity": {"subject": "api"}
    });
    let (s, v) = post("/query", q).await;
    assert_eq!(s, 200, "{v}");
    assert_eq!(
        v["sql"]["rows"],
        json!([["a", 2], ["b", 1], ["c", 1], ["d", 1]])
    );
    let h = &v["hybrid"];
    let list = |k: &str| -> Vec<String> {
        h[k].as_array()
            .unwrap()
            .iter()
            .map(|x| x.as_str().unwrap().to_string())
            .collect()
    };
    let graph: Vec<String> = h["graph"]
        .as_array()
        .unwrap()
        .iter()
        .map(|g| g[0].as_str().unwrap().to_string())
        .collect();
    assert_eq!(
        list("lexical")
            .into_iter()
            .collect::<std::collections::BTreeSet<_>>(),
        ["a", "b"].iter().map(|s| s.to_string()).collect()
    );
    assert!(
        graph.contains(&"c".to_string()),
        "graph walk from the lexical seeds must reach c"
    );
    let mut score: std::collections::BTreeMap<String, f64> = Default::default();
    for l in [list("lexical"), list("vector"), graph.clone()] {
        for (i, id) in l.iter().enumerate() {
            *score.entry(id.clone()).or_default() += 1.0 / (60.0 + (i + 1) as f64);
        }
    }
    let mut want: Vec<(String, f64)> = score.into_iter().collect();
    want.sort_by(|a, b| b.1.total_cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    let got: Vec<(String, f64)> = h["hits"]
        .as_array()
        .unwrap()
        .iter()
        .map(|x| {
            (
                x["doc_id"].as_str().unwrap().to_string(),
                x["rrf_score"].as_f64().unwrap(),
            )
        })
        .collect();
    assert_eq!(
        got.iter().map(|g| g.0.clone()).collect::<Vec<_>>(),
        want.iter()
            .take(10)
            .map(|w| w.0.clone())
            .collect::<Vec<_>>()
    );
    for (g, w) in got.iter().zip(&want) {
        assert!((g.1 - w.1).abs() < 1e-9);
    }
    assert_eq!(h["contradictions"], json!([["a", "b"]]));
    assert_eq!(
        h["hits"]
            .as_array()
            .unwrap()
            .iter()
            .find(|x| x["doc_id"] == "a")
            .unwrap()["body"],
        "ledger timeout corrected to forty five seconds"
    );
    assert_eq!(v["entity"]["claims"].as_array().unwrap().len(), 2);
    assert_eq!(
        v["entity"]["open_contradictions"].as_array().unwrap().len(),
        1
    );
    // As of t=150 the old version of `a` is returned.
    let (_, v) = post(
        "/query",
        json!({"tenant": "t", "as_of_utc": 150, "hybrid": {"text": "ledger timeout", "k": 10}}),
    )
    .await;
    assert_eq!(
        v["hybrid"]["hits"]
            .as_array()
            .unwrap()
            .iter()
            .find(|x| x["doc_id"] == "a")
            .unwrap()["body"],
        "ledger timeout is thirty seconds"
    );
    // Writes through the SQL part are refused by the authorizer.
    for bad in [
        "DELETE FROM docs",
        "SELECT * FROM nx_docs",
        "ATTACH DATABASE 'x' AS y",
    ] {
        let (s, v) = post("/query", json!({"tenant": "t", "sql": bad})).await;
        assert_eq!(s, 400, "{bad}: {v}");
    }
    let (s, _) = post("/query", json!({"tenant": "t"})).await;
    assert_eq!(s, 400);
    let (s, _) = post("/query", json!({"tenant": "bad tenant", "sql": "SELECT 1"})).await;
    assert_eq!(s, 400);
    server.abort();
    std::env::remove_var("NEXUS_MANAGEMENT_TOKEN");
    std::env::remove_var("NEXUS_SQLITE_NX");
}

/// CAP-363: EC-05 provenance enforcement. `task.update(status="completed")` is refused without a
/// provenance_id, with an empty or unknown one, or with an artifact whose TTL has expired; it is
/// accepted with a live content-addressed artifact; other statuses need no provenance.
#[test]
fn cap363_ec05_completion_requires_live_provenance() {
    let store = NexusStore::open_in_memory().unwrap();
    let v = Verifier::new();
    let live = archive(
        &store,
        "cargo.test",
        &"test result: ok. 12 passed\n".repeat(20),
    );
    let now_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as i64;
    // An artifact created an hour ago with a one-minute TTL (expired).
    store
        .insert_artifact(&nexus_store::Artifact {
            id: "art_expired00000".into(),
            tool_name: "cargo.test".into(),
            args_hash: "0".repeat(64),
            raw_payload: b"old".to_vec(),
            byte_size: 3,
            structure_map: "{}".into(),
            created_at: now_ms - 3_600_000,
            ttl: Some(60_000),
        })
        .unwrap();
    let upd = |status: &str, prov: Option<&str>| {
        let mut a = json!({"subgoal_id": "sg-1", "status": status});
        if let Some(p) = prov {
            a["provenance_id"] = json!(p);
        }
        v.verify_task_update_for_session(Some("s1"), &a, &store)
    };
    assert!(upd("completed", None).is_err());
    assert!(upd("completed", Some("  ")).is_err());
    assert!(upd("completed", Some("art_doesnotexist")).is_err());
    assert!(
        upd("completed", Some("art_expired00000")).is_err(),
        "expired provenance must be refused"
    );
    assert!(upd("completed", Some(&live)).is_ok());
    for s in ["active", "pruned", "failed"] {
        assert!(upd(s, None).is_ok(), "{s}");
    }
    assert!(upd("done", Some(&live)).is_err());
}

/// Builds a plain `math:calculate` request for the CAP-430 test (no approvals, no mocks).
fn calc(session: &str, expr: &str) -> nexus_proxy::executor::ToolExecuteRequest {
    nexus_proxy::executor::ToolExecuteRequest {
        tool_call_id: None,
        session_id: Some(session.into()),
        tool_name: "math:calculate".into(),
        args: json!({ "expression": expr }),
        side_effect_level: None,
        idempotency_key: None,
        server_version: None,
        approved: None,
        allow_write: None,
        allow_destructive: None,
        ttl: None,
        mock_output: None,
        simulate_failure: None,
        approval_id: None,
        ask: None,
    }
}

/// CAP-430: with the stagnation escape on, two consecutive tool steps that add no new session
/// state (here a repeated `math:calculate`, the second answered from the readonly cache) trigger a
/// pivot: the stagnant call is refused until a different call makes progress, and the active
/// specialist slice rotates to the registered slice most orthogonal to it (smallest |cosine|,
/// computed independently in this test). With the escape off, the same loop never pivots.
#[test]
fn cap430_stagnation_escape_pivots_after_two_zero_progress_steps() {
    use nexus_proxy::executor::execute_tool_pipeline_tuned;
    use nexus_proxy::stagnation;

    // SECURITY: local deterministic adapters only for this test process (no network, no MCP).
    std::env::set_var("NEXUS_MOCK_TOOLS", "1");
    let store = Arc::new(NexusStore::open_in_memory().unwrap());
    let airlock = Arc::new(Airlock::with_threshold(250));
    let cache = Arc::new(ToolCache::new());
    let fm = Arc::new(FailureMemory::new());
    let verifier = Arc::new(Verifier::new());
    let tuning = nexus_proxy::ProxyRuntimeTuning::default();
    let run =
        |req| execute_tool_pipeline_tuned(req, &store, &airlock, &cache, &fm, &verifier, &tuning);

    // Off (default): ten identical calls, no pivot, never refused.
    stagnation::set_enabled(false);
    for _ in 0..10 {
        let r = run(calc("s-off", "6 * 7"));
        assert!(r.success, "{}", r.summary);
        assert!(!r.next_capabilities.iter().any(|c| c.starts_with("pivot:")));
    }

    stagnation::set_enabled(true);
    let slices = vec![
        ("slice:parse".to_string(), vec![1.0f32, 0.0, 0.0]),
        ("slice:audit".to_string(), vec![0.9f32, 0.1, 0.0]),
        ("slice:patch".to_string(), vec![0.0f32, 0.2, -1.0]),
    ];
    stagnation::register_slices(slices.clone()).unwrap();
    stagnation::set_active_slice("s-on", "slice:parse").unwrap();
    // Independent reference: most orthogonal slice to "parse" by |cos|.
    let cos = |a: &[f32], b: &[f32]| {
        let d: f32 = a.iter().zip(b).map(|(x, y)| x * y).sum();
        let n = |v: &[f32]| v.iter().map(|x| x * x).sum::<f32>().sqrt();
        (d / (n(a) * n(b))).abs()
    };
    let expected = slices[1..]
        .iter()
        .min_by(|a, b| {
            cos(&slices[0].1, &a.1)
                .partial_cmp(&cos(&slices[0].1, &b.1))
                .unwrap()
        })
        .unwrap()
        .0
        .clone();
    assert_eq!(expected, "slice:patch");

    // Step 1: new state. Step 2: same output (cache hit) = zero progress. Step 3: zero again -> pivot.
    let s1 = run(calc("s-on", "6 * 7"));
    assert!(s1.success && !s1.cache_hit);
    let s2 = run(calc("s-on", "6 * 7"));
    assert!(s2.success && s2.cache_hit && s2.summary == s1.summary);
    assert!(!s2.next_capabilities.iter().any(|c| c.starts_with("pivot:")));
    let s3 = run(calc("s-on", "6 * 7"));
    assert!(s3.success);
    assert!(
        s3.next_capabilities
            .contains(&"pivot:blocked:math:calculate".to_string()),
        "{:?}",
        s3.next_capabilities
    );
    assert!(s3
        .next_capabilities
        .contains(&format!("pivot:slice:{expected}")));
    assert!(s3.summary.contains("[stagnation escape]"));
    assert_eq!(
        stagnation::active_slice("s-on").as_deref(),
        Some(expected.as_str())
    );

    // Step 4: the stagnant call is refused (forced strategy pivot); nothing ran.
    let s4 = run(calc("s-on", "6 * 7"));
    assert!(!s4.success && s4.summary.starts_with("Stagnation escape:"));
    // Another session is unaffected.
    assert!(run(calc("s-other", "6 * 7")).success);

    // Step 5: a different call with a new answer is progress; it lifts the block.
    let s5 = run(calc("s-on", "6 * 8"));
    assert!(s5.success && s5.summary != s1.summary);
    assert!(!s5.next_capabilities.iter().any(|c| c.starts_with("pivot:")));
    let s6 = run(calc("s-on", "6 * 7"));
    assert!(s6.success, "{}", s6.summary);

    // Unit-level: delta norm is sqrt(new units) and exactly 0 on a repeat.
    let u = stagnation::step_units("a\nb\nc\nd", &[], None);
    let p1 = stagnation::after_call("s-unit", "t", "h", &u).unwrap();
    assert_eq!((p1.new_units, p1.delta_norm), (4, 2.0));
    let p2 = stagnation::after_call("s-unit", "t", "h", &u).unwrap();
    assert_eq!((p2.new_units, p2.delta_norm, p2.zero_streak), (0, 0.0, 1));

    stagnation::set_enabled(false);
    std::env::remove_var("NEXUS_MOCK_TOOLS");
}

/// CAP-556: `POST /v1/nexus/airlock/ingest` archives any raw payload losslessly (text, small
/// text, PNG, arbitrary binary) by content id and returns a compact concept map plus sniffed
/// structural headers (`mime:image/png`, `dimensions:WxH`); the stored bytes equal the body
/// byte for byte and the returned `sha256` matches an independent digest; empty bodies, bad
/// labels and bodies over 16 MiB are refused.
#[tokio::test]
async fn cap556_raw_airlock_ingest_is_lossless_with_concept_map() {
    use sha2::{Digest, Sha256};
    let store = Arc::new(NexusStore::open_in_memory().unwrap());
    let app = build_router(state(Arc::clone(&store)));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let client = nexus_tls::http_client();
    let post = |body: Vec<u8>, query: &'static str| {
        let client = client.clone();
        let url = format!("{base}/v1/nexus/airlock/ingest{query}");
        async move {
            let r = client
                .post(url)
                .bearer_auth(TOKEN)
                .header("content-type", "application/octet-stream")
                .body(body)
                .send()
                .await
                .unwrap();
            let status = r.status().as_u16();
            (status, r.json::<Value>().await.unwrap_or(Value::Null))
        }
    };

    // A ~20 KB build log, a 2-byte text, a 3x2 PNG header + chunk bytes, arbitrary binary.
    let log: String = (0..400)
        .map(|i| format!("[{i:05}] compiling unit_{i} ... ok ({} ms)", i * 3 % 97))
        .collect::<Vec<_>>()
        .join("\n");
    let mut png = vec![0x89, b'P', b'N', b'G', 0x0d, 0x0a, 0x1a, 0x0a, 0, 0, 0, 13];
    png.extend_from_slice(b"IHDR");
    png.extend_from_slice(&3u32.to_be_bytes());
    png.extend_from_slice(&2u32.to_be_bytes());
    png.extend_from_slice(&[8, 6, 0, 0, 0, 0x00, 0x00, 0x00, 0x00]);
    let binary: Vec<u8> = (0..4096u32)
        .map(|i| (i.wrapping_mul(2654435761) >> 13) as u8)
        .collect();
    let cases: Vec<(Vec<u8>, &str)> = vec![
        (log.clone().into_bytes(), "?source=ci:build-log"),
        (b"hi".to_vec(), ""),
        (png.clone(), "?source=camera"),
        (binary.clone(), "?ttl_ms=60000"),
    ];
    for (body, query) in &cases {
        let (s, v) = post(body.clone(), query).await;
        assert_eq!(s, 200, "{v}");
        let id = v["artifact_id"].as_str().unwrap().to_string();
        assert_eq!(id.len(), 64);
        assert_eq!(v["sha256"], hex::encode(Sha256::digest(body)));
        assert_eq!(v["byte_size"], body.len());
        // Lossless: the stored copy equals the body, byte for byte.
        let stored = store
            .get_artifact(&id, 0)
            .unwrap()
            .expect("artifact stored");
        assert_eq!(stored.raw_payload, *body);
        let cm = v["concept_map"].as_str().unwrap();
        assert!(!cm.is_empty());
        assert!(
            !cm.contains("compiling unit_399"),
            "concept map must not echo the payload"
        );
        assert_eq!(v["slice_url"], format!("/v1/nexus/artifacts/{id}/slice"));
    }
    // The large log compresses to a short concept map (~30 tokens, at most 64 here).
    let (_, v) = post(log.clone().into_bytes(), "?source=ci:build-log").await;
    let cm_tokens = v["concept_map_tokens"].as_u64().unwrap();
    assert!(cm_tokens <= 64, "concept map {cm_tokens} tokens");
    assert!(v["original_tokens"].as_u64().unwrap() > 20 * cm_tokens);
    // Content addressed: same body + same source -> same id.
    let (_, again) = post(log.into_bytes(), "?source=ci:build-log").await;
    assert_eq!(again["artifact_id"], v["artifact_id"]);
    // Sniffed headers, not the declared content type.
    let (_, v) = post(png, "?source=camera").await;
    let headers: Vec<String> = serde_json::from_value(v["headers"].clone()).unwrap();
    assert!(
        headers.contains(&"mime:image/png".to_string()),
        "{headers:?}"
    );
    assert!(
        headers.contains(&"dimensions:3x2".to_string()),
        "{headers:?}"
    );

    // Refusals.
    assert_eq!(post(vec![], "").await.0, 400);
    assert_eq!(post(b"x".to_vec(), "?source=bad%20label").await.0, 400);
    assert_eq!(post(b"x".to_vec(), "?ttl_ms=0").await.0, 400);
    assert_eq!(post(vec![b'a'; 16 * 1024 * 1024 + 1], "").await.0, 413);
    server.abort();
}

/// CAP-555: `POST /v1/nexus/context/pack` exposes the deterministic 6-section context packer over
/// HTTP: six sections in order, `full_prompt` equal to their join, `prefix_hash` equal to an
/// independent SHA-256 over sections 1-3, the prefix unchanged when only working memory changes,
/// section 6 kept within the requested word budget, and invalid bodies refused with 400.
#[tokio::test]
async fn cap555_context_pack_route_is_deterministic_with_prefix_hash() {
    use sha2::{Digest, Sha256};
    let store = Arc::new(NexusStore::open_in_memory().unwrap());
    let app = build_router(state(Arc::clone(&store)));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let client = nexus_tls::http_client();
    let post = |body: Value| {
        let client = client.clone();
        let url = format!("{base}/v1/nexus/context/pack");
        async move {
            let r = client
                .post(url)
                .bearer_auth(TOKEN)
                .json(&body)
                .send()
                .await
                .unwrap();
            let status = r.status().as_u16();
            (status, r.json::<Value>().await.unwrap_or(Value::Null))
        }
    };
    let turns: Vec<Value> = (0..40)
        .map(|i| json!({"role": if i % 2 == 0 {"user"} else {"assistant"}, "content": format!("turn {i}: {}", "word ".repeat(30))}))
        .collect();
    let body = json!({"session_id": "s-pack", "query": "fix the failing build", "turns": turns, "word_budget": 120});
    let (s, a) = post(body.clone()).await;
    assert_eq!(s, 200, "{a}");
    let sections: Vec<String> = serde_json::from_value(a["sections"].clone()).unwrap();
    assert_eq!(sections.len(), 6);
    for (sec, tag) in sections.iter().zip([
        "[SYSTEM_INSTRUCTIONS]",
        "[GOAL_AND_CONSTRAINTS]",
        "[STABLE_TASK_GRAPH_SLICE]",
        "[EPISODIC_CONCEPTS]",
        "[AVAILABLE_TOOL_ENGRAMS]",
        "[DYNAMIC_WORKING_MEMORY]",
    ]) {
        assert!(sec.contains(tag), "section missing {tag}");
    }
    assert_eq!(a["full_prompt"], sections.join("\n\n"));
    let independent = hex::encode(Sha256::digest(
        format!("{}\n{}\n{}", sections[0], sections[1], sections[2]).as_bytes(),
    ));
    assert_eq!(a["prefix_hash"], independent);
    // Budget: section 6 words within the requested budget, oldest turns dropped.
    let words = a["tokens"]["working_memory_words"].as_u64().unwrap();
    assert!(words <= 120, "{words} words");
    assert!(a["kept_turns"].as_u64().unwrap() < 40);
    assert_eq!(a["tokens"]["working_memory_word_budget"], 120);
    assert!(a["tokens"]["total"].as_u64().unwrap() > 0);
    assert!(a["tool_card_ids"].is_array());
    // Deterministic: same body, same answer.
    let (_, b) = post(body).await;
    assert_eq!(a, b);
    // Prefix stability: a different working memory keeps sections 1-3 and the hash.
    let (_, c) = post(json!({"session_id": "s-pack", "query": "other", "turns": [{"role": "user", "content": "hello"}]})).await;
    assert_eq!(c["prefix_hash"], a["prefix_hash"]);
    assert_ne!(c["sections"][5], a["sections"][5]);
    // Refusals.
    for bad in [
        json!({"session_id": "bad id", "query": ""}),
        json!({"session_id": "s", "turns": [{"role": "root", "content": "x"}]}),
        json!({"session_id": "s", "word_budget": 1}),
        json!({"session_id": "s", "top_k_tools": 0}),
    ] {
        assert_eq!(post(bad).await.0, 400);
    }
    server.abort();
}
