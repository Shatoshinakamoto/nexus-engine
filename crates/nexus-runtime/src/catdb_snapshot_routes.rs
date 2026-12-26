// =============================================================================
// File: crates/nexus-runtime/src/catdb_snapshot_routes.rs
// Purpose: DBA-11 (docs/roadmap/DBRT-ARCHITECTURE-PLAN.md §6): opt-in read-only public
//          database-model snapshot endpoint + remote verified partition fetcher:
//          - GET  /v1/nexus/public/catdb/:db/manifest
//          - GET  /v1/nexus/public/catdb/:db/extent/:id
//          - POST /v1/nexus/public/catdb/:db/query  (`query` / `context` only)
//          Publishing a signed snapshot (`publish_snapshot`) happens only through the
//          management-authenticated POST /v1/nexus/catdb/op route.
// Inputs:  untrusted public HTTP queries and manifest/extent requests.
// Outputs: Ed25519-signed snapshot manifest JSON, raw verified extent bytes (supporting bounded
//          HTTP Range requests), read-only routed context answers.
// Security controls:
//   - Deny by default: disabled unless `catdb.json` sets `enabled: true` AND
//     `public_snapshots: true` AND `:db` is in `public_dbs` (CWE-284, NIST AC-3).
//   - Read-only enforcement: teach / forget / research / bind refused with 403 `read_only_endpoint`
//     (CWE-20, OWASP LLM03).
//   - Privacy (CWE-359): `lessons/*` and `research` raw notes are excluded from snapshots; private
//     partitions are refused by `seal_archive(..., for_sharing = true)`.
//   - Integrity (CWE-345, CWE-347): snapshot archives are sealed with Ed25519 + SHA-256; remote
//     fetcher verifies Ed25519 signature against `trusted_keys` and extent SHA-256 before use.
//   - NTI-106 hybrid post-quantum: the manifest (and the sealed archive) also carry an ML-DSA-65
//     (FIPS 204) signature over `nexus_pq_sign::hybrid::message("nexus-catdb-snapshot", ...)`;
//     both must verify. Old (Ed25519-only) manifests still verify unless `NEXUS_REQUIRE_PQ=1`.
//   - Rate limit & DoS bounds (CWE-400): per-IP minute window capped at `public_rate_limit_rpm`
//     (429 Too Many Requests), max tracker entries capped at 10,000, HTTP Range requests capped at
//     MAX_EXTENT_BYTES. Uses peer SocketAddr if available else single shared bucket (anti-spoof).
//   - Path safety (CWE-22): `validate_db_name` enforced on both `:db` and `:id`.
// Dependencies: axum, serde, serde_json, ring, sha2, hex, nexus_catdb, reqwest, nexus-pq-sign.
// =============================================================================

use std::collections::HashMap;
use std::fs;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::{Arc, LazyLock, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use axum::body::Body;
use axum::extract::{ConnectInfo, Path as AxumPath, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use nexus_catdb::archive::{read_verified_extent, seal_archive, ArchiveInputExtent};
use nexus_catdb::lesson_bundle::load_or_create_key;
use nexus_catdb::routing::RoutingMode;
use nexus_catdb::{validate_db_name, CatDb, CatDbError};

use crate::catdb_routes::{catdb_dir, load_config};
use crate::server::RuntimeAppState;

/// Maximum raw extent response allowed on the public endpoint (64 MiB, CWE-400).
pub const MAX_PUBLIC_EXTENT_BYTES: u64 = 64 * 1024 * 1024;
const MAX_RATE_KEYS: usize = 10_000;
const MANIFEST_FORMAT: &str = "nexus-catdb-snapshot-v1";

#[derive(Default)]
struct RateState {
    window_minute: u64,
    counts: HashMap<String, u32>,
}

static RATE_LIMITER: LazyLock<Mutex<RateState>> =
    LazyLock::new(|| Mutex::new(RateState::default()));

/// Snapshot publication manifest served at `GET /v1/nexus/public/catdb/:db/manifest`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedSnapshotManifest {
    pub body: String,
    pub public_key: String,
    /// Ed25519: over `body` (v1) or over the hybrid message (v2, NTI-106).
    pub signature: String,
    /// v2 only (NTI-106): `ml-dsa-65`; the three pq fields are present together or not at all.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pq_alg: Option<String>,
    /// v2 only: ML-DSA-65 public key, 3,904 lowercase hex characters.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pq_public_key: Option<String>,
    /// v2 only: ML-DSA-65 signature over the hybrid message, 6,618 lowercase hex characters.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pq_signature: Option<String>,
}

/// Hybrid signature domain label of public snapshot manifests (inside the signed message; NTI-106).
pub const SNAPSHOT_SIG_DOMAIN: &str = "nexus-catdb-snapshot";

/// Checks a manifest's signatures (v1 Ed25519 over `body`, or v2 hybrid) under `policy` (NTI-106).
///
/// Errors: `bad_archive` (malformed or bad signature), `pq_required` (v1 while the policy asks for v2).
/// Trust in the returned publisher key stays with the caller.
pub fn verify_manifest_signatures(
    env: &SignedSnapshotManifest,
    policy: nexus_pq_sign::Policy,
) -> Result<nexus_pq_sign::Checked, CatDbError> {
    nexus_pq_sign::hybrid::verify(
        SNAPSHOT_SIG_DOMAIN,
        nexus_pq_sign::Presented {
            public_key: &env.public_key,
            signature: &env.signature,
            pq_alg: env.pq_alg.as_deref(),
            pq_public_key: env.pq_public_key.as_deref(),
            pq_signature: env.pq_signature.as_deref(),
        },
        env.body.as_bytes(),
        policy,
    )
    .map_err(|r| match r {
        nexus_pq_sign::Refusal::PqRequired => CatDbError("pq_required"),
        _ => CatDbError("bad_archive"),
    })
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SnapshotManifestBody {
    pub format: String,
    pub db: String,
    pub created_at: i64,
    pub seal_sha256: String,
    pub passages: usize,
    pub extents: Vec<SnapshotExtentMeta>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SnapshotExtentMeta {
    pub id: String,
    pub nbytes: u64,
    pub sha256: String,
}

/// Read-only query payload for `POST /v1/nexus/public/catdb/:db/query`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PublicQueryRequest {
    #[serde(default = "default_op")]
    pub op: String,
    pub prompt: String,
    #[serde(default)]
    pub k: Option<usize>,
    #[serde(default)]
    pub max_chars: Option<usize>,
    #[serde(default)]
    pub routing_mode: Option<String>,
    #[serde(default)]
    pub confidence_margin: Option<f64>,
}

fn default_op() -> String {
    "query".to_string()
}

fn now_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn snapshot_dir(models_dir: &Path, db: &str) -> Result<PathBuf, CatDbError> {
    let clean = validate_db_name(db)?;
    Ok(catdb_dir(models_dir).join("public").join(clean))
}

fn check_rate_limit(key: &str, rpm: u32) -> Result<(), Response> {
    let rpm = rpm.clamp(1, 6000);
    let now_min = (now_secs().max(0) as u64) / 60;
    let mut g = RATE_LIMITER.lock().map_err(|_| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({"error": "internal"})),
        )
            .into_response()
    })?;
    if g.window_minute != now_min {
        g.window_minute = now_min;
        g.counts.clear();
    }
    if g.counts.len() >= MAX_RATE_KEYS && !g.counts.contains_key(key) {
        return Err((
            StatusCode::TOO_MANY_REQUESTS,
            Json(json!({"error": "rate_limited"})),
        )
            .into_response());
    }
    let cnt = g.counts.entry(key.to_string()).or_insert(0);
    if *cnt >= rpm {
        return Err((
            StatusCode::TOO_MANY_REQUESTS,
            Json(json!({"error": "rate_limited"})),
        )
            .into_response());
    }
    *cnt += 1;
    Ok(())
}

fn client_rate_key(connect_info: Option<&ConnectInfo<SocketAddr>>) -> String {
    match connect_info {
        Some(ConnectInfo(addr)) => match addr.ip() {
            IpAddr::V4(v4) => format!("ip:{v4}"),
            IpAddr::V6(v6) => format!("ip:{v6}"),
        },
        None => "peer:default".to_string(),
    }
}

fn require_public_allowed(
    models_dir: &Path,
    db: &str,
    connect_info: Option<&ConnectInfo<SocketAddr>>,
) -> Result<(), Response> {
    validate_db_name(db)
        .map_err(|e| (StatusCode::BAD_REQUEST, Json(json!({"error": e.0}))).into_response())?;
    let cfg = load_config(models_dir)
        .map_err(|e| (StatusCode::BAD_REQUEST, Json(json!({"error": e.0}))).into_response())?;
    if !cfg.enabled || !cfg.public_snapshots {
        return Err((
            StatusCode::CONFLICT,
            Json(json!({"error": "public_disabled"})),
        )
            .into_response());
    }
    if !cfg.public_dbs.iter().any(|allowed| allowed == db) {
        return Err((
            StatusCode::NOT_FOUND,
            Json(json!({"error": "not_published"})),
        )
            .into_response());
    }
    check_rate_limit(&client_rate_key(connect_info), cfg.public_rate_limit_rpm)?;
    Ok(())
}

/// Publishes a scrubbed read-only, Ed25519-signed snapshot of `db` (excluding `lessons/*` and private data).
/// Invoked strictly from management-token `POST /v1/nexus/catdb/op` with `op: "publish_snapshot"`.
pub fn publish_snapshot(models_dir: &Path, db: &str) -> Result<Value, CatDbError> {
    let clean = validate_db_name(db)?;
    let src_path = catdb_dir(models_dir).join(format!("{clean}.catdb"));
    if !src_path.is_file() {
        return Err(CatDbError("not_found"));
    }
    let src = CatDb::open(&src_path)?;
    let out_dir = snapshot_dir(models_dir, clean)?;
    fs::create_dir_all(&out_dir).map_err(|_| CatDbError("io"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&out_dir, fs::Permissions::from_mode(0o700));
    }

    let snap_db_path = out_dir.join("snapshot.catdb");
    let snap_tmp = out_dir.join(format!(".snapshot.{}.catdb.tmp", std::process::id()));
    let _ = fs::remove_file(&snap_tmp);

    // Export only non-lesson passages (privacy boundary: lessons & research table stay local, CWE-359).
    let mut passages_copied = 0usize;
    {
        let mut snap = CatDb::open(&snap_tmp)?;
        let cats = src.categories()?;
        for cat in cats {
            if cat.path == "lessons" || cat.path.starts_with("lessons/") {
                continue;
            }
            let mut offset = 0usize;
            loop {
                let batch = src.passages(Some(&cat.path), 100, offset)?;
                if batch.is_empty() {
                    break;
                }
                let batch_len = batch.len();
                for p in batch {
                    if p.category != cat.path {
                        continue;
                    }
                    // Read full passage text cleanly via nexus-catdb API and teach into snapshot
                    let (_cat, _source, full_text) = src.passage_text(p.id)?;
                    snap.teach(&p.category, &full_text, &p.source)?;
                    passages_copied += 1;
                }
                offset += batch_len;
                if batch_len < 100 {
                    break;
                }
            }
        }
    }
    fs::rename(&snap_tmp, &snap_db_path).map_err(|_| {
        let _ = fs::remove_file(&snap_tmp);
        CatDbError("io")
    })?;

    let snap_bytes = fs::read(&snap_db_path).map_err(|_| CatDbError("io"))?;
    let snap_sha = hex::encode(Sha256::digest(&snap_bytes));
    let dbar_path = out_dir.join("main.dbar");
    let key_dir = catdb_dir(models_dir);
    let seal = seal_archive(
        &dbar_path,
        clean,
        "main",
        now_secs(),
        false,
        true,
        None,
        &[ArchiveInputExtent {
            name: "main",
            data: &snap_bytes,
        }],
        Some(&key_dir),
    )?;

    let body = SnapshotManifestBody {
        format: MANIFEST_FORMAT.to_string(),
        db: clean.to_string(),
        created_at: now_secs(),
        seal_sha256: seal.seal_sha256.clone(),
        passages: passages_copied,
        extents: vec![SnapshotExtentMeta {
            id: "main".to_string(),
            nbytes: snap_bytes.len() as u64,
            sha256: snap_sha,
        }],
    };
    let body_json = serde_json::to_string(&body).map_err(|_| CatDbError("encode"))?;
    let kp = load_or_create_key(&key_dir)?;
    // NTI-106: hybrid v2, Ed25519 + ML-DSA-65 over the same domain-separated bytes.
    let pq = nexus_catdb::lesson_bundle::load_or_create_pq_key(&key_dir)?;
    let s = nexus_pq_sign::hybrid::sign(SNAPSHOT_SIG_DOMAIN, &kp, Some(&pq), body_json.as_bytes())
        .map_err(|_| CatDbError("bad_key"))?;
    let env = SignedSnapshotManifest {
        body: body_json,
        public_key: s.public_key,
        signature: s.signature,
        pq_alg: s.pq_alg,
        pq_public_key: s.pq_public_key,
        pq_signature: s.pq_signature,
    };
    let env_bytes = serde_json::to_vec_pretty(&env).map_err(|_| CatDbError("encode"))?;
    let mpath = out_dir.join("manifest.json");
    let mtmp = out_dir.join(format!(".manifest.{}.json.tmp", std::process::id()));
    fs::write(&mtmp, &env_bytes).map_err(|_| CatDbError("io"))?;
    fs::rename(&mtmp, &mpath).map_err(|_| {
        let _ = fs::remove_file(&mtmp);
        CatDbError("io")
    })?;

    Ok(json!({
        "published": clean,
        "passages": passages_copied,
        "seal_sha256": seal.seal_sha256,
        "public_key": env.public_key,
    }))
}

/// `GET /v1/nexus/public/catdb/:db/manifest`.
pub async fn handle_public_manifest(
    State(state): State<Arc<RuntimeAppState>>,
    connect_info: Option<ConnectInfo<SocketAddr>>,
    AxumPath(db): AxumPath<String>,
) -> Response {
    if let Err(r) = require_public_allowed(&state.models_dir, &db, connect_info.as_ref()) {
        return r;
    }
    let Ok(dir) = snapshot_dir(&state.models_dir, &db) else {
        return (StatusCode::BAD_REQUEST, Json(json!({"error": "bad_name"}))).into_response();
    };
    let mpath = dir.join("manifest.json");
    let Ok(bytes) = fs::read(&mpath) else {
        return (
            StatusCode::NOT_FOUND,
            Json(json!({"error": "not_published"})),
        )
            .into_response();
    };
    let Ok(env) = serde_json::from_slice::<SignedSnapshotManifest>(&bytes) else {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({"error": "bad_archive"})),
        )
            .into_response();
    };
    Json(env).into_response()
}

/// `GET /v1/nexus/public/catdb/:db/extent/:id` (supports bounded HTTP `Range: bytes=s-e`).
pub async fn handle_public_extent(
    State(state): State<Arc<RuntimeAppState>>,
    connect_info: Option<ConnectInfo<SocketAddr>>,
    headers: HeaderMap,
    AxumPath((db, id)): AxumPath<(String, String)>,
) -> Response {
    if let Err(r) = require_public_allowed(&state.models_dir, &db, connect_info.as_ref()) {
        return r;
    }
    if validate_db_name(&id).is_err() {
        return (StatusCode::BAD_REQUEST, Json(json!({"error": "bad_name"}))).into_response();
    }
    let Ok(dir) = snapshot_dir(&state.models_dir, &db) else {
        return (StatusCode::BAD_REQUEST, Json(json!({"error": "bad_name"}))).into_response();
    };
    let dbar = dir.join("main.dbar");
    let Ok((_verified, bytes)) = read_verified_extent(&dbar, &id, None, &[]) else {
        return (StatusCode::NOT_FOUND, Json(json!({"error": "not_found"}))).into_response();
    };
    if bytes.len() as u64 > MAX_PUBLIC_EXTENT_BYTES {
        return (
            StatusCode::PAYLOAD_TOO_LARGE,
            Json(json!({"error": "too_large"})),
        )
            .into_response();
    }
    let sha = hex::encode(Sha256::digest(&bytes));
    let total = bytes.len();

    if let Some(range_hdr) = headers.get(header::RANGE).and_then(|v| v.to_str().ok()) {
        if let Some(spec) = range_hdr.strip_prefix("bytes=") {
            if let Some((a, b)) = spec.split_once('-') {
                if let (Ok(start), Ok(end)) = (a.parse::<usize>(), b.parse::<usize>()) {
                    if start <= end && end < total {
                        let slice = bytes[start..=end].to_vec();
                        let mut resp = Response::new(Body::from(slice));
                        *resp.status_mut() = StatusCode::PARTIAL_CONTENT;
                        if let Ok(hv) = HeaderValue::from_str(&sha) {
                            resp.headers_mut().insert("x-nexus-extent-sha256", hv);
                        }
                        if let Ok(cr) =
                            HeaderValue::from_str(&format!("bytes {start}-{end}/{total}"))
                        {
                            resp.headers_mut().insert(header::CONTENT_RANGE, cr);
                        }
                        return resp;
                    }
                }
            }
            return (
                StatusCode::RANGE_NOT_SATISFIABLE,
                Json(json!({"error": "bad_range"})),
            )
                .into_response();
        }
    }

    let mut resp = Response::new(Body::from(bytes));
    *resp.status_mut() = StatusCode::OK;
    if let Ok(hv) = HeaderValue::from_str(&sha) {
        resp.headers_mut().insert("x-nexus-extent-sha256", hv);
    }
    resp
}

/// `POST /v1/nexus/public/catdb/:db/query`: read-only `query` / `context`. Refuses mutations.
pub async fn handle_public_query(
    State(state): State<Arc<RuntimeAppState>>,
    connect_info: Option<ConnectInfo<SocketAddr>>,
    AxumPath(db): AxumPath<String>,
    Json(req): Json<PublicQueryRequest>,
) -> Response {
    if let Err(r) = require_public_allowed(&state.models_dir, &db, connect_info.as_ref()) {
        return r;
    }
    if req.op != "query" && req.op != "context" {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({"error": "read_only_endpoint"})),
        )
            .into_response();
    }
    let Ok(dir) = snapshot_dir(&state.models_dir, &db) else {
        return (StatusCode::BAD_REQUEST, Json(json!({"error": "bad_name"}))).into_response();
    };
    let snap_path = dir.join("snapshot.catdb");
    let res = tokio::task::spawn_blocking(move || -> Result<Value, CatDbError> {
        let store = CatDb::open(&snap_path)?;
        let blended = RoutingMode::Blended {
            weight: nexus_catdb::db::DEFAULT_ROUTE_WEIGHT,
        };
        let mode = match req.routing_mode.as_deref() {
            Some("blended") => blended,
            None if req.confidence_margin.is_none() => blended,
            Some("full") => RoutingMode::Full,
            Some("top1") => RoutingMode::Top1,
            Some("top2") => RoutingMode::Top2,
            _ => RoutingMode::Gated {
                margin_threshold: req.confidence_margin.unwrap_or(0.35),
                top_k: 2,
            },
        };
        let out = store.context_with_routing(
            &req.prompt,
            req.k.unwrap_or(4),
            req.max_chars.unwrap_or(4000),
            mode,
        )?;
        serde_json::to_value(out).map_err(|_| CatDbError("encode"))
    })
    .await;

    match res {
        Ok(Ok(v)) => Json(v).into_response(),
        Ok(Err(e)) => (StatusCode::BAD_REQUEST, Json(json!({"error": e.0}))).into_response(),
        Err(_) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({"error": "internal"})),
        )
            .into_response(),
    }
}

/// Client helper that downloads and verifies a published snapshot manifest and extent from a peer/public endpoint.
pub async fn fetch_and_verify_remote_extent(
    client: &reqwest::Client,
    base_url: &str,
    db: &str,
    extent_id: &str,
    trusted_keys: &[String],
    dest_file: &Path,
) -> Result<(SnapshotManifestBody, Vec<u8>), CatDbError> {
    let clean_db = validate_db_name(db)?;
    let clean_ext = validate_db_name(extent_id)?;
    let manifest_url = format!(
        "{}/v1/nexus/public/catdb/{clean_db}/manifest",
        base_url.trim_end_matches('/')
    );
    let env: SignedSnapshotManifest = client
        .get(&manifest_url)
        .send()
        .await
        .map_err(|_| CatDbError("io"))?
        .error_for_status()
        .map_err(|_| CatDbError("not_found"))?
        .json()
        .await
        .map_err(|_| CatDbError("bad_archive"))?;

    // SECURITY: verify the signature(s) over raw `body` BEFORE parsing JSON (CWE-347); in v2 the
    // Ed25519 AND the ML-DSA-65 signature must both verify (NTI-106).
    let checked = verify_manifest_signatures(&env, nexus_pq_sign::Policy::from_env())?;
    let pk_lc = checked.public_key;
    if !trusted_keys.iter().any(|k| k.eq_ignore_ascii_case(&pk_lc)) {
        return Err(CatDbError("untrusted_publisher"));
    }

    let body: SnapshotManifestBody =
        serde_json::from_str(&env.body).map_err(|_| CatDbError("bad_archive"))?;
    if body.format != MANIFEST_FORMAT || body.db != clean_db {
        return Err(CatDbError("bad_archive"));
    }
    let ext_meta = body
        .extents
        .iter()
        .find(|e| e.id == clean_ext)
        .ok_or(CatDbError("not_found"))?;
    if ext_meta.nbytes > MAX_PUBLIC_EXTENT_BYTES {
        return Err(CatDbError("too_large"));
    }

    let extent_url = format!(
        "{}/v1/nexus/public/catdb/{clean_db}/extent/{clean_ext}",
        base_url.trim_end_matches('/')
    );
    let resp = client
        .get(&extent_url)
        .send()
        .await
        .map_err(|_| CatDbError("io"))?
        .error_for_status()
        .map_err(|_| CatDbError("not_found"))?;
    let bytes = resp.bytes().await.map_err(|_| CatDbError("io"))?.to_vec();
    if bytes.len() as u64 != ext_meta.nbytes {
        return Err(CatDbError("corrupt_extent"));
    }
    if hex::encode(Sha256::digest(&bytes)) != ext_meta.sha256 {
        return Err(CatDbError("corrupt_extent"));
    }

    if let Some(p) = dest_file.parent() {
        fs::create_dir_all(p).map_err(|_| CatDbError("io"))?;
    }
    let tmp = dest_file.with_extension("tmp");
    fs::write(&tmp, &bytes).map_err(|_| CatDbError("io"))?;
    fs::rename(&tmp, dest_file).map_err(|_| {
        let _ = fs::remove_file(&tmp);
        CatDbError("io")
    })?;

    Ok((body, bytes))
}
