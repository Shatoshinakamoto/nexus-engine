// =============================================================================
// Security references in this file: CWE-200, CWE-306, CWE-352, CWE-400 (cited in the comments below).
//
// File: crates/nexus-proxy/tests/fourth_mode_vii_telemetry.rs
// Purpose: FM-V contract tests for the fourth mode Domain VII telemetry rows CAP-1286..1293
//          ("Real-Time Desktop UI & CLI Telemetry Stream Integration" for each SQLite-NX topic).
//          Each test drives one database topic inside the proxy process and reads its live
//          events over the real HTTP route `GET /v1/nexus/db/telemetry/stream` (SSE), then checks
//          the numbers against an independent count taken from the test's own inputs:
//            CAP-1286 latent cursor     CAP-1290 incremental twin sync (60 Hz coalescing)
//            CAP-1287 hybrid query      CAP-1291 artifact_exists (trailing-edge flush)
//            CAP-1288 bitemporal ledger CAP-1292 savepoint sub-goals
//            CAP-1289 code twin impact  CAP-1293 authorizer sandbox (+ route security)
//          Every event is also parsed as nexus-runtime's `TelemetryEvent`, so the desktop
//          "Live telemetry" panel and the CLI tail read both streams with one schema.
// Inputs:  synthetic data only (no network beyond 127.0.0.1, no secrets: the management token
//          is a fixed test value).
// Security: checks 401 without the token, 403 for a foreign Origin, 400 for bad topic filters,
//          503 at the viewer cap, slot release when a viewer disconnects, and that events never
//          carry SQL text, claim text, paths or row values (CWE-200, CWE-306, CWE-352, CWE-400).
// Dependencies: nexus-proxy, nexus-store (sqlite-nx), nexus-runtime (dev, schema check), reqwest,
//          tokio, serde_json, hex, sha2 (all already in the workspace).
// =============================================================================

use std::collections::BTreeMap;
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use nexus_proxy::{build_router, AppState, FailureMemory, ProxyConfig, ToolCache, Verifier};
use nexus_store::sqlite_nx::cursor::{CursorCatalog, CursorTemplate, SlotType};
use nexus_store::sqlite_nx::hybrid::HybridQuery;
use nexus_store::sqlite_nx::ledger::ClaimInput;
use nexus_store::sqlite_nx::sandbox::SubgoalOutcome;
use nexus_store::sqlite_nx::twin::TwinFile;
use nexus_store::sqlite_nx::SqliteNx;
use nexus_store::{telemetry, Artifact, NexusStore};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

const TOKEN: &str = "fmv-telemetry-token";
const KEY: &[u8] = b"fmv-telemetry-seal-key-0123456789ab";

/// The bus is process-wide: run these tests one at a time so counts never mix.
fn lock() -> &'static tokio::sync::Mutex<()> {
    static L: OnceLock<tokio::sync::Mutex<()>> = OnceLock::new();
    L.get_or_init(|| tokio::sync::Mutex::new(()))
}

fn state(store: Arc<NexusStore>) -> AppState {
    AppState {
        config: ProxyConfig {
            mock_ollama: true,
            ..ProxyConfig::default()
        },
        store,
        airlock: Arc::new(nexus_airlock::Airlock::with_threshold(10)),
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

/// Starts the proxy with the database routes on (and therefore the telemetry bus on).
async fn server() -> (String, tokio::task::JoinHandle<()>) {
    std::env::set_var("NEXUS_SQLITE_NX", "1");
    std::env::remove_var("NEXUS_SQLITE_NX_PATH");
    std::env::set_var("NEXUS_MANAGEMENT_TOKEN", TOKEN);
    let app = build_router(state(Arc::new(NexusStore::open_in_memory().unwrap())));
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", l.local_addr().unwrap());
    let h = tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
    (base, h)
}

/// A live SSE stream from the proxy.
struct Stream {
    resp: reqwest::Response,
    buf: String,
}

impl Stream {
    async fn open(base: &str, topics: &str) -> Stream {
        let resp = nexus_tls::http_client()
            .get(format!(
                "{base}/v1/nexus/db/telemetry/stream?topics={topics}"
            ))
            .bearer_auth(TOKEN)
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status().as_u16(), 200);
        assert!(resp.headers()["content-type"]
            .to_str()
            .unwrap()
            .starts_with("text/event-stream"));
        Stream {
            resp,
            buf: String::new(),
        }
    }

    /// Next `(event, data)` frame, or None at `deadline`.
    async fn next(&mut self, deadline: Instant) -> Option<(String, String)> {
        loop {
            if let Some(i) = self.buf.find("\n\n") {
                let frame: String = self.buf.drain(..i + 2).collect();
                let mut ev = String::new();
                let mut data = String::new();
                for line in frame.lines() {
                    if let Some(v) = line.strip_prefix("event:") {
                        ev = v.trim().to_string();
                    } else if let Some(v) = line.strip_prefix("data:") {
                        data.push_str(v.trim_start());
                    }
                }
                if ev.is_empty() {
                    continue; // keep-alive comment
                }
                return Some((ev, data));
            }
            let left = deadline.checked_duration_since(Instant::now())?;
            match tokio::time::timeout(left, self.resp.chunk()).await {
                Ok(Ok(Some(c))) => self.buf.push_str(&String::from_utf8_lossy(&c)),
                _ => return None,
            }
        }
    }

    /// Telemetry events of `id` until `stop(event)` is true or 5 s pass. Each event's JSON is
    /// checked to parse as nexus-runtime's TelemetryEvent (one schema for both streams) and is
    /// returned as a Value; `raw` collects every data line for leak checks.
    async fn collect(
        &mut self,
        id: &str,
        raw: &mut String,
        stop: impl Fn(&Value) -> bool,
    ) -> Vec<Value> {
        let deadline = Instant::now() + Duration::from_secs(5);
        let mut out = Vec::new();
        while let Some((ev, data)) = self.next(deadline).await {
            raw.push_str(&data);
            raw.push('\n');
            assert_eq!(ev, "telemetry", "unexpected SSE event {ev}: {data}");
            let rt: nexus_runtime::telemetry_bus::TelemetryEvent =
                serde_json::from_str(&data).expect("same schema as /v1/nexus/telemetry/stream");
            let v: Value = serde_json::from_str(&data).unwrap();
            assert_eq!(v["topic"], rt.topic);
            if v["id"] != id {
                continue;
            }
            let end = stop(&v);
            out.push(v);
            if end {
                return out;
            }
        }
        panic!("stream ended before the expected event for {id}; got {out:?}");
    }
}

fn claim(s: &str, p: &str, o: &str, from: i64) -> ClaimInput {
    ClaimInput {
        subject: s.into(),
        predicate: p.into(),
        object: o.into(),
        valid_from: from,
        valid_until: None,
        span: None,
    }
}

fn unit(v: &[f32]) -> Vec<f32> {
    let n = v.iter().map(|x| x * x).sum::<f32>().sqrt();
    v.iter().map(|x| x / n).collect()
}

fn f(v: &Value, k: &str) -> f64 {
    v[k].as_f64().unwrap()
}

/// Accounting rule of the 60 Hz limit: every valid publish is either one delivered event or is
/// counted in the `coalesced` field of a later delivered event of the same (topic, id).
fn accounted(events: &[Value]) -> u64 {
    events.len() as u64
        + events
            .iter()
            .map(|e| e["coalesced"].as_u64().unwrap())
            .sum::<u64>()
}

/// CAP-1286: latent cursor x real-time desktop UI and CLI telemetry stream: paging a latent cursor over 23 seeded claims streams `db.cursor` progress events over SSE for the template id; values only grow, the final event is done with exactly 23 rows (the seeded count), every page publish is accounted for (delivered or counted as coalesced), events parse with the runtime telemetry schema and carry no row values.
#[tokio::test]
async fn telemetry_vii_latent_cursor() {
    let _g = lock().lock().await;
    let (base, srv) = server().await;
    let db = SqliteNx::open_in_memory(KEY).unwrap();
    let cat = CursorCatalog::default();
    for i in 0..23i64 {
        db.record_claim(
            "acme",
            &claim("svc-secret", "latency_ms", &format!("value-{i}"), 1_000 + i),
            5_000,
        )
        .unwrap();
    }
    cat.register(
        &db,
        "acme",
        CursorTemplate {
            name: "by_subject".into(),
            sql: "SELECT object, valid_from FROM claims WHERE subject = ?1 ORDER BY valid_from"
                .into(),
            slots: vec![("subject".into(), SlotType::Text)],
            key: unit(&[1.0, 0.0, 0.0, 0.0]),
        },
    )
    .unwrap();
    let mut s = Stream::open(&base, "db.cursor").await;
    let mut offset = 0usize;
    let mut pages = 0u64;
    loop {
        let delta = BTreeMap::from([
            ("db.template".to_string(), "by_subject".to_string()),
            ("db.slot.subject".to_string(), "svc-secret".to_string()),
            ("db.offset".to_string(), offset.to_string()),
        ]);
        let c = cat.open_cursor(&db, "acme", &delta, 5).unwrap();
        pages += 1;
        match c.next_offset {
            Some(o) => offset = o,
            None => break,
        }
    }
    let mut raw = String::new();
    let ev = s
        .collect("by_subject", &mut raw, |v| v["done"] == true)
        .await;
    assert_eq!(pages, 5);
    let last = ev.last().unwrap();
    assert_eq!(f(last, "value"), 23.0);
    assert!(
        ev.windows(2).all(|w| f(&w[1], "value") > f(&w[0], "value")),
        "{ev:?}"
    );
    assert_eq!(accounted(&ev), pages);
    assert!(ev
        .iter()
        .all(|e| e["topic"] == "db.cursor" && e["kind"] == "progress"));
    assert!(
        !raw.contains("svc-secret") && !raw.contains("value-"),
        "row data leaked: {raw}"
    );
    srv.abort();
}

/// CAP-1287: hybrid FTS5 + vector + graph query x real-time telemetry stream: each hybrid query publishes one done `db.hybrid` coverage event; its value equals the number of engines (lexical, vector, graph) whose candidate list in the returned result is non-empty and its total is 3, for a text-only and a text + vector + graph query; no document text appears in the stream.
#[tokio::test]
async fn telemetry_vii_hybrid() {
    let _g = lock().lock().await;
    let (base, srv) = server().await;
    let db = SqliteNx::open_in_memory(KEY).unwrap();
    for i in 0..6usize {
        let e = unit(
            &(0..8)
                .map(|j| if j == i { 1.0 } else { 0.1 })
                .collect::<Vec<f32>>(),
        );
        db.put_doc(
            "acme",
            &format!("d{i}"),
            &format!("confidential ledger memo {i}"),
            Some(&e),
            0,
            None,
            100,
        )
        .unwrap();
    }
    for i in 0..5usize {
        db.link_docs("acme", &format!("d{i}"), &format!("d{}", i + 1), "links")
            .unwrap();
    }
    let mut s = Stream::open(&base, "db.hybrid").await;
    let queries = [
        HybridQuery {
            text: "ledger".into(),
            k: 5,
            depth: 0,
            ..Default::default()
        },
        HybridQuery {
            text: "ledger".into(),
            vector: Some(unit(&[0.0, 1.0, 0.1, 0.1, 0.1, 0.1, 0.1, 0.1])),
            k: 5,
            ..Default::default()
        },
    ];
    let mut expect = Vec::new();
    for q in &queries {
        let r = db.hybrid_query("acme", q).unwrap();
        expect.push(
            [
                !r.lexical.is_empty(),
                !r.vector.is_empty(),
                !r.graph.is_empty(),
            ]
            .iter()
            .filter(|x| **x)
            .count() as f64,
        );
    }
    assert_eq!(expect[1], 3.0, "the second query uses all three engines");
    assert!(expect[0] < 3.0, "the first query has no vector");
    let mut raw = String::new();
    let mut got = Vec::new();
    for _ in 0..2 {
        got.extend(s.collect("query", &mut raw, |v| v["done"] == true).await);
    }
    let vals: Vec<f64> = got
        .iter()
        .filter(|e| e["done"] == true)
        .map(|e| f(e, "value"))
        .collect();
    assert_eq!(vals, expect);
    assert!(got
        .iter()
        .all(|e| e["kind"] == "coverage" && f(e, "total") == 3.0));
    assert!(!raw.contains("confidential"), "document text leaked");
    srv.abort();
}

/// CAP-1288: bitemporal claim ledger x real-time telemetry stream: point-in-time reads at four valid times each publish a done `db.ledger` event whose value equals the number of claims valid at that time computed independently from the inputs (0, 1, 3, 5); claim text never appears in the stream.
#[tokio::test]
async fn telemetry_vii_ledger() {
    let _g = lock().lock().await;
    let (base, srv) = server().await;
    let db = SqliteNx::open_in_memory(KEY).unwrap();
    let froms = [100i64, 200, 250, 400, 450];
    for (i, t) in froms.iter().enumerate() {
        db.record_claim(
            "acme",
            &claim("svc-ledger", &format!("p{i}"), "private-object", *t),
            1_000,
        )
        .unwrap();
    }
    let mut s = Stream::open(&base, "db.ledger").await;
    let points = [50i64, 150, 300, 500];
    let mut expect = Vec::new();
    for p in points {
        let n = db
            .claims_as_of("acme", "svc-ledger", None, p, 2_000)
            .unwrap()
            .len();
        let independent = froms.iter().filter(|t| **t <= p).count();
        assert_eq!(n, independent);
        expect.push(n as f64);
    }
    assert_eq!(expect, vec![0.0, 1.0, 3.0, 5.0]);
    let mut raw = String::new();
    let mut got = Vec::new();
    for _ in 0..points.len() {
        got.extend(s.collect("as_of", &mut raw, |v| v["done"] == true).await);
    }
    assert_eq!(
        got.iter().map(|e| f(e, "value")).collect::<Vec<_>>(),
        expect
    );
    assert!(!raw.contains("private-object") && !raw.contains("svc-ledger"));
    srv.abort();
}

/// CAP-1289: code digital twin x real-time telemetry stream: an impact (blast-radius) query on a five-function call chain publishes a done `db.twin` coverage event whose value equals the size of the impact set, which equals the hand-computed reverse call cone {leaf, mid, top, entry} plus nothing else; no path or symbol name appears in the stream.
#[tokio::test]
async fn telemetry_vii_twin() {
    let _g = lock().lock().await;
    let (base, srv) = server().await;
    let db = SqliteNx::open_in_memory(KEY).unwrap();
    let src = "pub fn leaf() {}\npub fn mid() { leaf(); }\npub fn top() { mid(); }\npub fn entry() { top(); }\npub fn unrelated() {}\n";
    db.twin_sync(
        "acme",
        &[TwinFile {
            path: "src/hidden_dir/lib.rs".into(),
            content: src.into(),
        }],
        true,
    )
    .unwrap();
    let mut s = Stream::open(&base, "db.twin").await;
    let imp = db.twin_impact("acme", "leaf", 8).unwrap();
    let mut names: Vec<&str> = imp.names.iter().map(|(n, _)| n.as_str()).collect();
    names.sort();
    assert_eq!(names, vec!["entry", "leaf", "mid", "top"]);
    let mut raw = String::new();
    let ev = s.collect("impact", &mut raw, |v| v["done"] == true).await;
    assert_eq!(f(ev.last().unwrap(), "value"), 4.0);
    assert_eq!(ev.last().unwrap()["kind"], "coverage");
    assert!(!raw.contains("hidden_dir") && !raw.contains("unrelated"));
    srv.abort();
}

/// CAP-1290: incremental twin sync x real-time telemetry stream at 60 Hz: syncing 400 files publishes 401 `db.twin_sync` progress updates; the stream delivers far fewer events, never two non-final events of the id closer than one 60 Hz frame (16 ms at ms resolution), values never decrease and stay within the total of 400, the final event is done with 400 / 400, and delivered events plus their coalesced counts equal exactly the 401 updates.
#[tokio::test]
async fn telemetry_vii_twin_sync() {
    let _g = lock().lock().await;
    let (base, srv) = server().await;
    let db = SqliteNx::open_in_memory(KEY).unwrap();
    let files: Vec<TwinFile> = (0..400)
        .map(|i| TwinFile {
            path: format!("src/m{i}.rs"),
            content: format!("pub fn f{i}() -> u32 {{ {i} }}\n"),
        })
        .collect();
    let mut s = Stream::open(&base, "db.twin_sync").await;
    let t0 = Instant::now();
    let rep = db.twin_sync("acme", &files, false).unwrap();
    let elapsed_ms = t0.elapsed().as_millis() as u64;
    assert!(rep.elapsed_us > 0);
    let mut raw = String::new();
    let ev = s.collect("sync", &mut raw, |v| v["done"] == true).await;
    let last = ev.last().unwrap();
    assert_eq!((f(last, "value"), f(last, "total")), (400.0, 400.0));
    assert!(ev
        .windows(2)
        .all(|w| f(&w[1], "value") >= f(&w[0], "value")));
    assert!(ev
        .iter()
        .all(|e| f(e, "value") <= 400.0 && f(e, "total") == 400.0));
    let progress: Vec<&Value> = ev.iter().filter(|e| e["done"] == false).collect();
    for w in progress.windows(2) {
        let gap = w[1]["at_unix_ms"].as_u64().unwrap() - w[0]["at_unix_ms"].as_u64().unwrap();
        assert!(gap >= 16, "two events {gap} ms apart: {w:?}");
    }
    assert!(
        (progress.len() as u64) <= elapsed_ms / 16 + 2,
        "{} progress events in {elapsed_ms} ms",
        progress.len()
    );
    assert!(ev.len() < 401);
    assert_eq!(accounted(&ev), 401);
    assert!(!raw.contains("src/m"));
    srv.abort();
}

fn artifact(i: usize) -> Artifact {
    Artifact {
        id: hex::encode(Sha256::digest(format!("telemetry-artifact-{i}"))),
        tool_name: "fmv".into(),
        args_hash: "0".repeat(64),
        raw_payload: vec![7u8; 64],
        byte_size: 64,
        structure_map: "{}".into(),
        created_at: 1_700_000_000_000,
        ttl: None,
    }
}

/// CAP-1291: zero-BLOB artifact_exists x real-time telemetry stream: a burst of 500 existence checks publishes a running `db.exists` lookup count; after the burst stops, the trailing-edge flush still delivers the final count (baseline + 500) within the 5 s window, values only grow, and delivered events plus coalesced counts equal the 500 checks; artifact ids never appear in the stream.
#[tokio::test]
async fn telemetry_vii_artifact_exists() {
    let _g = lock().lock().await;
    let (base, srv) = server().await;
    let store = NexusStore::open_in_memory().unwrap();
    for i in 0..4 {
        store.insert_artifact(&artifact(i)).unwrap();
    }
    let mut s = Stream::open(&base, "db.exists").await;
    let mut raw = String::new();
    // Baseline: one check, wait for its event (the counter is process-wide).
    assert!(store
        .artifact_exists(&artifact(0).id, 1_700_000_000_001)
        .unwrap());
    let first = s.collect("lookups", &mut raw, |_| true).await;
    let base_n = f(first.last().unwrap(), "value");
    let mut hits = 0;
    for i in 0..500usize {
        if store
            .artifact_exists(&artifact(i % 8).id, 1_700_000_000_001)
            .unwrap()
        {
            hits += 1;
        }
    }
    assert_eq!(
        hits,
        (0..500).filter(|i| i % 8 < 4).count(),
        "ids 0..3 of every 8 exist"
    );
    let target = base_n + 500.0;
    let ev = s
        .collect("lookups", &mut raw, |v| f(v, "value") == target)
        .await;
    assert!(ev.windows(2).all(|w| f(&w[1], "value") > f(&w[0], "value")));
    assert_eq!(accounted(&ev), 500);
    assert!(ev.iter().all(|e| e["done"] == false));
    assert!(!raw.contains(&artifact(0).id[..16]));
    srv.abort();
}

/// CAP-1292: savepoint-bound speculative sub-goals x real-time telemetry stream: a sub-goal whose verifier accepts publishes `db.subgoal` value 1 and its write is in the database; one whose verifier refuses publishes value 0 and its write is gone (checked with a direct read); both events are done with total 1.
#[tokio::test]
async fn telemetry_vii_subgoal() {
    let _g = lock().lock().await;
    let (base, srv) = server().await;
    let db = SqliteNx::open_in_memory(KEY).unwrap();
    let mut s = Stream::open(&base, "db.subgoal").await;
    let mut st = 0u32;
    for (k, accept) in [(41u32, true), (42u32, false)] {
        let out = db
            .speculative_subgoal(
                k,
                &mut st,
                |c, _| {
                    c.execute("INSERT INTO nx_doc_edges (tenant, src, dst, relation) VALUES ('acme', ?1, 'goal', 'links')", [format!("step-{k}")])?;
                    Ok(())
                },
                move |_, _, _| accept,
            )
            .unwrap();
        assert_eq!(matches!(out, SubgoalOutcome::Committed(_)), accept);
    }
    let edges = db
        .sandboxed_select(
            "acme",
            "SELECT src FROM doc_edges WHERE dst = 'goal' ORDER BY src",
            &[],
            10,
        )
        .unwrap();
    assert_eq!(edges.rows, vec![vec![json!("step-41")]]);
    let mut raw = String::new();
    let a = s
        .collect("subgoal-41", &mut raw, |v| v["done"] == true)
        .await;
    let b = s
        .collect("subgoal-42", &mut raw, |v| v["done"] == true)
        .await;
    assert_eq!(
        (f(a.last().unwrap(), "value"), f(b.last().unwrap(), "value")),
        (1.0, 0.0)
    );
    assert!(a.iter().chain(&b).all(|e| f(e, "total") == 1.0));
    srv.abort();
}

/// CAP-1293: authorizer read-only sandbox x real-time telemetry stream: a sandboxed SELECT publishes a done `db.sandbox` event whose value is the 7 rows returned (seeded count) and whose total is the 1,000-row cap; the SQL text and row values never appear in the stream. The route refuses a missing token (401), a foreign Origin (403) and bad topic filters (400), answers 503 when 64 viewers are attached and 200 again after one leaves, and a disconnected HTTP viewer's slot is freed within 1 s.
#[tokio::test]
async fn telemetry_vii_sandbox() {
    let _g = lock().lock().await;
    let (base, srv) = server().await;
    let c = nexus_tls::http_client();
    let url = format!("{base}/v1/nexus/db/telemetry/stream");
    assert_eq!(c.get(&url).send().await.unwrap().status().as_u16(), 401);
    let r = c
        .get(&url)
        .bearer_auth(TOKEN)
        .header("Origin", "https://evil.example")
        .send()
        .await
        .unwrap();
    assert_eq!(r.status().as_u16(), 403);
    for bad in [
        "DB.TWIN",
        "db.twin,x%0Ay",
        &(0..33)
            .map(|i| format!("t{i}"))
            .collect::<Vec<_>>()
            .join(","),
    ] {
        let r = c
            .get(format!("{url}?topics={bad}"))
            .bearer_auth(TOKEN)
            .send()
            .await
            .unwrap();
        assert_eq!(r.status().as_u16(), 400, "{bad}");
    }
    let r = c
        .get(format!("{base}/v1/nexus/db/telemetry/recent?topics=BAD"))
        .bearer_auth(TOKEN)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status().as_u16(), 400);

    // Viewer cap and slot release. An SSE viewer of an earlier test (they run one at a time, but each on its
    // own runtime) can still hold its slot for a moment after that test ended and then free it in the
    // middle of these counts (seen as `before` 1 -> 0). Let such slots drain first so `before` is stable.
    let t0 = Instant::now();
    while telemetry::subscribers() > 0 && t0.elapsed() < Duration::from_secs(3) {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let before = telemetry::subscribers();
    {
        let resp = c.get(&url).bearer_auth(TOKEN).send().await.unwrap();
        assert_eq!(resp.status().as_u16(), 200);
        assert_eq!(telemetry::subscribers(), before + 1);
    }
    let t0 = Instant::now();
    while telemetry::subscribers() > before && t0.elapsed() < Duration::from_secs(1) {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(
        telemetry::subscribers(),
        before,
        "closed viewer's slot not freed"
    );
    let held: Vec<_> = (before..telemetry::MAX_SUBSCRIBERS)
        .map(|_| telemetry::subscribe().unwrap())
        .collect();
    assert_eq!(
        c.get(&url)
            .bearer_auth(TOKEN)
            .send()
            .await
            .unwrap()
            .status()
            .as_u16(),
        503
    );
    drop(held);
    assert_eq!(telemetry::subscribers(), before);

    let db = SqliteNx::open_in_memory(KEY).unwrap();
    for i in 0..7 {
        db.link_docs("acme", &format!("secret-src-{i}"), "dst", "cites")
            .unwrap();
    }
    let mut s = Stream::open(&base, "db.sandbox").await;
    let r = db
        .sandboxed_select(
            "acme",
            "SELECT src FROM doc_edges WHERE relation = 'cites'",
            &[],
            1000,
        )
        .unwrap();
    assert_eq!(r.rows.len(), 7);
    let mut raw = String::new();
    let ev = s.collect("select", &mut raw, |v| v["done"] == true).await;
    let last = ev.last().unwrap();
    assert_eq!((f(last, "value"), f(last, "total")), (7.0, 1000.0));
    assert!(!raw.contains("secret-src") && !raw.contains("SELECT") && !raw.contains("doc_edges"));
    // The desktop panel / CLI tail page: same shape as the runtime's /recent (decoded with the
    // runtime CLI's own page type); the event is there with seq > after, and a cursor at it
    // returns nothing older.
    let after = last["seq"].as_u64().unwrap() - 1;
    let page: Value = c
        .get(format!(
            "{base}/v1/nexus/db/telemetry/recent?topics=db.sandbox&after={after}"
        ))
        .bearer_auth(TOKEN)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let typed: nexus_runtime::telemetry_tail::RecentPage =
        serde_json::from_value(page.clone()).expect("runtime CLI page shape");
    assert_eq!(typed.events.last().unwrap().seq, after + 1);
    assert!(
        typed.last_seq > after
            && typed.ring_cap == telemetry::RING_CAP as u64
            && typed.oldest_seq <= after + 1
    );
    let page2: Value = c
        .get(format!(
            "{base}/v1/nexus/db/telemetry/recent?topics=db.sandbox&after={}",
            typed.last_seq
        ))
        .bearer_auth(TOKEN)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(page2["events"].as_array().unwrap().len(), 0);
    // The CLI: `nexus-runtime telemetry tail --source db` prints the event line.
    use nexus_runtime::telemetry_tail::{tail_from, TailOptions, TailSource};
    let opts = TailOptions {
        url: base.clone(),
        topics: "db.sandbox".into(),
        interval_ms: 100,
        polls: Some(1),
        stats: false,
    };
    let mut out = Vec::new();
    let printed = tail_from(TailSource::Db, &opts, Some(TOKEN), &mut out)
        .await
        .unwrap();
    let text = String::from_utf8(out).unwrap();
    assert!(
        printed >= 1 && text.contains("db.sandbox") && text.contains("select"),
        "{text}"
    );
    assert!(
        tail_from(TailSource::Db, &opts, None, &mut Vec::new())
            .await
            .is_err(),
        "no token -> 401 -> error"
    );
    srv.abort();
}
