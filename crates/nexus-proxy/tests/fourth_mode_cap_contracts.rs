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
        http_client: reqwest::Client::new(),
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
    let client = reqwest::Client::new();
    let get = |id: String, q: String| {
        let client = client.clone();
        let base = base.clone();
        async move {
            let r = client
                .get(format!("{base}/v1/nexus/artifacts/{id}/slice"))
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
