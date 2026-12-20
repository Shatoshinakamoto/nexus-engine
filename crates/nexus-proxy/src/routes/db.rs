// =============================================================================
// Security references in this file: CWE-306, CWE-352, NIST AC-3, CWE-89, CWE-20, CWE-400, CWE-209, NIST SC-28 (cited in the comments below).
//
// File: crates/nexus-proxy/src/routes/db.rs
// Purpose: HTTP surface for SQLite-NX, the fourth-mode embedded database engine
//          (crates/nexus-store/src/sqlite_nx, Domain VII):
//            POST /v1/nexus/db/ingest        documents, document edges, claims, claim links
//            POST /v1/nexus/db/query         hybrid SQL + FTS5 BM25 + vector + graph query
//                                            with as-of filtering and preserved
//                                            contradictions (CAP-540)
//            POST /v1/nexus/db/twin/index    code digital twin sync (CAP-539)
//            POST /v1/nexus/db/twin/query    symbol definitions, callers, callees, taint
//            POST /v1/nexus/db/twin/impact   refactor blast radius
//            GET  /v1/nexus/db/telemetry/stream  live SSE telemetry of the database topics
//                                            (CAP-1286..1293), same event schema as
//                                            /v1/nexus/telemetry/stream
//            GET  /v1/nexus/db/telemetry/recent  events after a cursor as JSON (desktop
//                                            panel, `nexus-runtime telemetry tail --source db`)
//          Opt-in: mounted by `server::db_service` under /v1/nexus/db only when
//          NEXUS_SQLITE_NX=1; otherwise every path there answers 404 `sqlite_nx_off`.
//          Lives in the proxy (Track 1) because nexus-runtime must not depend on Track 1
//          crates such as nexus-store.
//          Storage: NEXUS_SQLITE_NX_PATH (a file) or, when unset, a private in-memory
//          database for the life of the process.
// Inputs:  JSON bodies from management clients (untrusted).
// Outputs: JSON results; errors are short fixed messages, never SQL or stack traces.
// Security controls:
//   - CWE-306 / CWE-352 / NIST AC-3: `db_guard` refuses a foreign Origin and, when
//     NEXUS_MANAGEMENT_TOKEN is set, requires it (Bearer or X-Nexus-Management-Token),
//     compared in constant time; the proxy itself binds to loopback.
//   - CWE-89 / CWE-20 / CWE-400: all validation and bounds live in nexus-store's sqlite_nx
//     (allow-lists, authorizer sandbox, caps); bodies are capped at 8 MiB here.
//   - CWE-209: database errors map to a generic 500 body.
//   - NIST SC-28: the row-seal key comes from NEXUS_SQLITE_NX_SEAL_KEY (hex, >= 32 bytes);
//     without it a random per-process key is used (seals then verify only in this process).
//   - Blocking SQLite work runs on tokio's blocking pool (no stalled async workers).
//   - Telemetry SSE: behind the same `db_guard`; at most 64 viewers (503 after that); events
//     carry counts only, never SQL, claim text or paths (CWE-200); a slow viewer gets `lagged`
//     instead of slowing the database (CWE-400); a closed viewer's bridge thread exits within
//     one poll interval and frees its slot.
// Dependencies: nexus-store (feature sqlite-nx), axum, serde_json, getrandom.
// =============================================================================

use axum::extract::{DefaultBodyLimit, Request, State};
use axum::http::{header, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use nexus_store::sqlite_nx::hybrid::HybridQuery;
use nexus_store::sqlite_nx::ledger::ClaimInput;
use nexus_store::sqlite_nx::twin::TwinFile;
use nexus_store::sqlite_nx::SqliteNx;
use nexus_store::StoreError;
use serde::Deserialize;
use serde_json::{json, Value};
use std::sync::Arc;

/// Most items in one ingest call (CWE-400).
pub const MAX_INGEST_ITEMS: usize = 1_000;

/// Largest request body for these routes (a twin index call carries source files).
pub const DB_MAX_BODY_BYTES: usize = 8 * 1024 * 1024;

pub(crate) type Db = Arc<SqliteNx>;

/// True when the operator switched the engine on (`NEXUS_SQLITE_NX=1`).
pub fn sqlite_nx_enabled() -> bool {
    matches!(
        std::env::var("NEXUS_SQLITE_NX").as_deref(),
        Ok("1") | Ok("on") | Ok("true")
    )
}

fn seal_key() -> Vec<u8> {
    if let Ok(h) = std::env::var("NEXUS_SQLITE_NX_SEAL_KEY") {
        if let Ok(k) = hex::decode(h.trim()) {
            if k.len() >= 32 {
                return k;
            }
        }
        // SECURITY: a bad key is not used and not logged (CWE-532); fall back to random.
        eprintln!("nexus-proxy: NEXUS_SQLITE_NX_SEAL_KEY is not >= 32 bytes of hex; using a per-process key");
    }
    let mut k = vec![0u8; 32];
    // SECURITY: OS CSPRNG (CWE-330). On failure the engine stays off (fail closed).
    if getrandom::getrandom(&mut k).is_err() {
        return Vec::new();
    }
    k
}

/// Opens the engine from the environment: NEXUS_SQLITE_NX_PATH (file) or in-memory.
pub fn open_engine() -> Result<Db, String> {
    let key = seal_key();
    if key.is_empty() {
        return Err("no CSPRNG for the seal key".into());
    }
    let db = match std::env::var("NEXUS_SQLITE_NX_PATH") {
        Ok(p) if !p.trim().is_empty() => SqliteNx::open(p.trim(), &key),
        _ => SqliteNx::open_in_memory(&key),
    };
    db.map(Arc::new)
        .map_err(|_| "SQLite-NX database could not be opened".to_string())
}

/// Router for /v1/nexus/db when the engine is on (mounted with `nest_service`).
pub fn router(db: Db) -> Router {
    // The engine is on, so its telemetry topics publish (off by default in nexus-store).
    nexus_store::telemetry::enable(true);
    Router::new()
        .route("/ingest", post(handle_ingest))
        .route("/query", post(handle_query))
        .route("/twin/index", post(handle_twin_index))
        .route("/twin/query", post(handle_twin_query))
        .route("/twin/impact", post(handle_twin_impact))
        .route("/bitemporal", post(handle_bitemporal))
        .route("/migrate-dryrun", post(handle_migrate_dryrun))
        .route("/telemetry/stream", get(handle_telemetry_stream))
        .route("/telemetry/recent", get(handle_telemetry_recent))
        .layer(DefaultBodyLimit::max(DB_MAX_BODY_BYTES))
        .layer(middleware::from_fn(db_guard))
        .with_state(db)
}

/// Router for /v1/nexus/db when the engine is off: 404 with the reason.
pub fn off_router(why: String) -> Router {
    Router::new().fallback(move || {
        let why = why.clone();
        async move {
            (
                StatusCode::NOT_FOUND,
                Json(json!({"error": why, "code": "sqlite_nx_off"})),
            )
        }
    })
}

/// Constant-time token comparison (CWE-208).
fn token_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |d, (x, y)| d | (x ^ y)) == 0
}

/// Management gate for every /v1/nexus/db route.
///
/// # Security
/// Foreign Origin -> 403 (CWE-352). With NEXUS_MANAGEMENT_TOKEN set, a missing or wrong
/// token -> 401 (CWE-306, NIST AC-3/IA-2). Without the token the loopback bind is the gate.
pub async fn db_guard(req: Request, next: Next) -> Response {
    if let Some(origin) = req
        .headers()
        .get(header::ORIGIN)
        .and_then(|v| v.to_str().ok())
    {
        if !crate::server::is_allowed_localhost_origin(origin) {
            return (StatusCode::FORBIDDEN, Json(json!({"error": "cross-origin management call refused", "code": "cross_origin_refused"})))
                .into_response();
        }
    }
    let expected = std::env::var("NEXUS_MANAGEMENT_TOKEN")
        .ok()
        .map(|t| t.trim().to_string())
        .filter(|t| !t.is_empty());
    if let Some(expected) = expected {
        let provided = req
            .headers()
            .get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.strip_prefix("Bearer "))
            .or_else(|| {
                req.headers()
                    .get("x-nexus-management-token")
                    .and_then(|v| v.to_str().ok())
            });
        if !provided
            .map(|t| token_eq(t.as_bytes(), expected.as_bytes()))
            .unwrap_or(false)
        {
            return (
                StatusCode::UNAUTHORIZED,
                Json(
                    json!({"error": "management token missing or invalid", "code": "unauthorized"}),
                ),
            )
                .into_response();
        }
    }
    next.run(req).await
}

fn store_error(e: StoreError) -> Response {
    match e {
        StoreError::Validation(m) => (
            StatusCode::BAD_REQUEST,
            Json(json!({"error": m, "code": "invalid"})),
        )
            .into_response(),
        StoreError::NotFound(m) => (
            StatusCode::NOT_FOUND,
            Json(json!({"error": format!("{m} not found"), "code": "not_found"})),
        )
            .into_response(),
        // SECURITY: no SQLite text in the response (CWE-209).
        _ => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({"error": "database error", "code": "db_error"})),
        )
            .into_response(),
    }
}

/// Runs blocking engine work off the async workers and maps errors.
async fn run<F>(db: Db, f: F) -> Response
where
    F: FnOnce(&SqliteNx) -> Result<Value, StoreError> + Send + 'static,
{
    match tokio::task::spawn_blocking(move || f(&db)).await {
        Ok(Ok(v)) => Json(v).into_response(),
        Ok(Err(e)) => store_error(e),
        Err(_) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({"error": "worker failed", "code": "db_error"})),
        )
            .into_response(),
    }
}

#[derive(Deserialize)]
pub struct DocIn {
    pub doc_id: String,
    pub body: String,
    #[serde(default)]
    pub embedding: Option<Vec<f32>>,
    #[serde(default)]
    pub valid_from: i64,
    #[serde(default)]
    pub valid_until: Option<i64>,
}

#[derive(Deserialize)]
pub struct EdgeIn {
    pub src: String,
    pub dst: String,
    pub relation: String,
}

#[derive(Deserialize)]
pub struct ClaimIn {
    /// Caller's label for this claim inside the request, used by `claim_links`.
    pub key: String,
    #[serde(flatten)]
    pub claim: ClaimInput,
}

#[derive(Deserialize)]
pub struct ClaimLinkIn {
    pub from: String,
    pub to: String,
    pub relation: String,
}

#[derive(Deserialize)]
pub struct IngestBody {
    pub tenant: String,
    /// Transaction time for every write in this call (ms since epoch).
    pub now: i64,
    #[serde(default)]
    pub docs: Vec<DocIn>,
    #[serde(default)]
    pub doc_edges: Vec<EdgeIn>,
    #[serde(default)]
    pub claims: Vec<ClaimIn>,
    #[serde(default)]
    pub claim_links: Vec<ClaimLinkIn>,
}

/// `POST /v1/nexus/db/ingest`: writes documents, document edges, claims and claim links.
/// Returns the new claim ids by the caller's keys.
pub async fn handle_ingest(State(db): State<Db>, Json(b): Json<IngestBody>) -> Response {
    if b.docs.len() + b.doc_edges.len() + b.claims.len() + b.claim_links.len() > MAX_INGEST_ITEMS {
        return store_error(StoreError::Validation(format!(
            "at most {MAX_INGEST_ITEMS} items per call"
        )));
    }
    run(db, move |db| {
        for d in &b.docs {
            db.put_doc(
                &b.tenant,
                &d.doc_id,
                &d.body,
                d.embedding.as_deref(),
                d.valid_from,
                d.valid_until,
                b.now,
            )?;
        }
        for e in &b.doc_edges {
            db.link_docs(&b.tenant, &e.src, &e.dst, &e.relation)?;
        }
        let mut ids = serde_json::Map::new();
        for c in &b.claims {
            let id = db.record_claim(&b.tenant, &c.claim, b.now)?;
            ids.insert(c.key.clone(), json!(id));
        }
        for l in &b.claim_links {
            let (Some(f), Some(t)) = (
                ids.get(&l.from).and_then(Value::as_i64),
                ids.get(&l.to).and_then(Value::as_i64),
            ) else {
                return Err(StoreError::Validation(
                    "claim_links must name keys from this call".into(),
                ));
            };
            db.link_claims(&b.tenant, f, t, &l.relation, b.now)?;
        }
        Ok(json!({"claim_ids": ids}))
    })
    .await
}

#[derive(Deserialize)]
pub struct EntityIn {
    pub subject: String,
}

#[derive(Deserialize)]
pub struct QueryBody {
    pub tenant: String,
    /// Hybrid retrieval request (text / vector / seeds / depth / k / valid_at / known_at).
    #[serde(default)]
    pub hybrid: Option<HybridQuery>,
    /// Shorthand: sets both valid_at and known_at where the hybrid part leaves them unset.
    #[serde(default)]
    pub as_of_utc: Option<i64>,
    /// Optional read-only SQL over the tenant views (authorizer sandbox).
    #[serde(default)]
    pub sql: Option<String>,
    #[serde(default)]
    pub params: Vec<Value>,
    #[serde(default)]
    pub max_rows: Option<usize>,
    /// Optional entity view: claims about a subject plus open contradictions.
    #[serde(default)]
    pub entity: Option<EntityIn>,
}

/// `POST /v1/nexus/db/query` (CAP-540): one call can combine a sandboxed SQL read, a hybrid
/// BM25 + vector + graph retrieval and a bitemporal entity view with contradictions.
pub async fn handle_query(State(db): State<Db>, Json(b): Json<QueryBody>) -> Response {
    run(db, move |db| {
        let mut out = serde_json::Map::new();
        if let Some(mut h) = b.hybrid {
            if b.as_of_utc.is_some() {
                h.valid_at = h.valid_at.or(b.as_of_utc);
                h.known_at = h.known_at.or(b.as_of_utc);
            }
            out.insert(
                "hybrid".into(),
                serde_json::to_value(db.hybrid_query(&b.tenant, &h)?)?,
            );
        }
        if let Some(sql) = &b.sql {
            let t = db.sandboxed_select(&b.tenant, sql, &b.params, b.max_rows.unwrap_or(1000))?;
            out.insert("sql".into(), serde_json::to_value(t)?);
        }
        if let Some(e) = &b.entity {
            let at = b.as_of_utc.unwrap_or(i64::MAX - 1);
            out.insert(
                "entity".into(),
                serde_json::to_value(db.entity_view(&b.tenant, &e.subject, at, at)?)?,
            );
        }
        if out.is_empty() {
            return Err(StoreError::Validation("give hybrid, sql or entity".into()));
        }
        Ok(Value::Object(out))
    })
    .await
}

#[derive(Deserialize)]
pub struct TwinIndexBody {
    pub tenant: String,
    pub files: Vec<TwinFile>,
    /// true = full re-index (files not sent are removed).
    #[serde(default)]
    pub full: bool,
}

/// `POST /v1/nexus/db/twin/index` (CAP-539): sync files into the code twin.
pub async fn handle_twin_index(State(db): State<Db>, Json(b): Json<TwinIndexBody>) -> Response {
    run(db, move |db| {
        Ok(serde_json::to_value(
            db.twin_sync(&b.tenant, &b.files, b.full)?,
        )?)
    })
    .await
}

#[derive(Deserialize)]
pub struct TwinNameBody {
    pub tenant: String,
    pub name: String,
    #[serde(default = "default_depth")]
    pub depth: usize,
}

fn default_depth() -> usize {
    3
}

/// `POST /v1/nexus/db/twin/query` (CAP-539): definitions, callers, callees, taint flows.
pub async fn handle_twin_query(State(db): State<Db>, Json(b): Json<TwinNameBody>) -> Response {
    run(db, move |db| {
        Ok(serde_json::to_value(db.twin_query(&b.tenant, &b.name)?)?)
    })
    .await
}

/// `POST /v1/nexus/db/twin/impact` (CAP-539): reverse call-graph blast radius.
pub async fn handle_twin_impact(State(db): State<Db>, Json(b): Json<TwinNameBody>) -> Response {
    run(db, move |db| {
        Ok(serde_json::to_value(
            db.twin_impact(&b.tenant, &b.name, b.depth)?,
        )?)
    })
    .await
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BitemporalBody {
    pub tenant: String,
    pub subject: String,
    #[serde(default)]
    pub predicate: Option<String>,
    /// When the fact was true in the world (ms since epoch).
    pub valid_at: i64,
    /// What the ledger believed at this transaction time (default: the latest state).
    #[serde(default)]
    pub known_at: Option<i64>,
}

/// `POST /v1/nexus/db/bitemporal` (Domain XIV grid): the claims about a subject that were true at `valid_at`
/// according to what the ledger believed at `known_at`; read-only, tenant-scoped, bounded by the engine's validation.
pub async fn handle_bitemporal(State(db): State<Db>, Json(b): Json<BitemporalBody>) -> Response {
    run(db, move |db| {
        let known = b.known_at.unwrap_or(i64::MAX - 1);
        let claims = db.claims_as_of(&b.tenant, &b.subject, b.predicate.as_deref(), b.valid_at, known)?;
        Ok(json!({"valid_at": b.valid_at, "known_at": known, "count": claims.len(), "claims": claims}))
    })
    .await
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MigrateDryrunBody {
    /// Migration SQL; run only against an in-memory copy of the database.
    pub sql: String,
}

/// `POST /v1/nexus/db/migrate-dryrun` (Domain XIV grid): simulates a migration on a throw-away copy and reports errors,
/// foreign-key violations and integrity. The real database is never touched; the report token names the exact image
/// and SQL for a later human sign-off.
pub async fn handle_migrate_dryrun(
    State(db): State<Db>,
    Json(b): Json<MigrateDryrunBody>,
) -> Response {
    if b.sql.len() > 64 * 1024 {
        return store_error(StoreError::Validation("sql above 64 KiB".into()));
    }
    run(db, move |db| {
        Ok(serde_json::to_value(db.simulate_migration(&b.sql)?)?)
    })
    .await
}

/// Query for the telemetry routes: `topics=db.twin,db.hybrid` (empty = all); `after` for recent.
#[derive(Debug, Default, Deserialize)]
struct TelemetryQuery {
    topics: Option<String>,
    after: Option<u64>,
}

/// How often a bridge thread wakes to flush trailing (coalesced) values and to see whether its
/// viewer is still connected: about one 60 Hz frame.
const BRIDGE_POLL: std::time::Duration = std::time::Duration::from_millis(20);

/// `GET /v1/nexus/db/telemetry/stream?topics=db.twin_sync`: one SSE `telemetry` event per
/// delivered database metric (JSON, same fields as `/v1/nexus/telemetry/stream`); `lagged`
/// with `{"skipped": n}` when this viewer fell behind.
///
/// # Security
/// Topic names are allow-listed by `parse_filter` (400 on a bad one, CWE-20); viewers are capped
/// (503, CWE-400); the bus never blocks on this viewer; no request data reaches the stream.
async fn handle_telemetry_stream(
    axum::extract::Query(q): axum::extract::Query<TelemetryQuery>,
) -> Response {
    use axum::response::sse::{Event, KeepAlive, Sse};
    use nexus_store::telemetry;
    let filter = match telemetry::parse_filter(q.topics.as_deref()) {
        Ok(f) => f,
        Err(m) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({"error": m, "code": "bad_topics"})),
            )
                .into_response()
        }
    };
    let Some(sub) = telemetry::subscribe() else {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({"error": "too many telemetry viewers", "code": "telemetry_busy"})),
        )
            .into_response();
    };
    // Bridge the store's std channel to the async response: a blocking-pool thread forwards
    // matching events into a small bounded tokio channel.
    let (tx, rx) = tokio::sync::mpsc::channel::<Event>(256);
    tokio::task::spawn_blocking(move || {
        loop {
            // SECURITY: leave as soon as the viewer is gone so its slot is freed (CWE-400).
            if tx.is_closed() {
                return;
            }
            // Deliver the latest value of any burst whose 60 Hz frame has passed.
            telemetry::flush_due();
            match sub.recv_timeout(BRIDGE_POLL) {
                Ok(ev) if !filter.is_empty() && !filter.contains(&ev.topic) => {}
                Ok(ev) => {
                    let data = serde_json::to_string(&ev).unwrap_or_default();
                    if tx
                        .blocking_send(Event::default().event("telemetry").data(data))
                        .is_err()
                    {
                        return;
                    }
                }
                Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {}
                Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => return,
            }
            // Tell this viewer how many events it missed while its channel was full (counts only).
            let skipped = sub.take_lagged();
            if skipped > 0
                && tx
                    .blocking_send(
                        Event::default()
                            .event("lagged")
                            .data(format!("{{\"skipped\":{skipped}}}")),
                    )
                    .is_err()
            {
                return;
            }
        }
    });
    let events = futures_util::stream::unfold(rx, |mut rx| async move {
        rx.recv()
            .await
            .map(|e| (Ok::<Event, std::convert::Infallible>(e), rx))
    });
    Sse::new(events)
        .keep_alive(KeepAlive::default())
        .into_response()
}

/// Most events in one `/telemetry/recent` page (same as the runtime's RECENT_MAX).
const RECENT_MAX: usize = 500;

/// `GET /v1/nexus/db/telemetry/recent?topics=db.twin&after=N`: events with `seq > after`, oldest
/// first, at most 500 (the newest win), as `{events, stats, last_seq, ring_cap, oldest_seq}`:
/// the same page shape as the runtime's `/v1/nexus/telemetry/recent`, so the desktop Live
/// telemetry tab and `nexus-runtime telemetry tail --source db` read it unchanged. A client that
/// fell more than `ring_cap` events behind sees `oldest_seq > after + 1`.
///
/// # Security
/// Behind `db_guard` (token, Origin); topics allow-listed (400, CWE-20); bounded page (CWE-400).
async fn handle_telemetry_recent(
    axum::extract::Query(q): axum::extract::Query<TelemetryQuery>,
) -> Response {
    use nexus_store::telemetry;
    let filter = match telemetry::parse_filter(q.topics.as_deref()) {
        Ok(f) => f,
        Err(m) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({"error": m, "code": "bad_topics"})),
            )
                .into_response()
        }
    };
    // Deliver trailing coalesced values first so a poller sees the final value of a burst.
    telemetry::flush_due();
    let (events, last_seq, oldest_seq) =
        telemetry::since(q.after.unwrap_or(0), &filter, RECENT_MAX);
    Json(json!({
        "events": events,
        "stats": telemetry::stats(),
        "last_seq": last_seq,
        "ring_cap": telemetry::RING_CAP,
        "oldest_seq": oldest_seq,
        "topics": telemetry::TOPICS,
    }))
    .into_response()
}
