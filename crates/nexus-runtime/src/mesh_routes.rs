//! File: crates/nexus-runtime/src/mesh_routes.rs
//!
//! Purpose: HTTP control API of the opt-in fourth mode private knowledge mesh (crate
//! `nexus-mesh`): `CAP-537` `GET/POST /v1/nexus/mesh/{config,peers,sync,audit}` and `CAP-538`
//! `POST /v1/nexus/skills/{export,import,inspect}`. The mesh folder is
//! `<models_dir>/.nexus-mesh/`; nothing happens until its `nexus-mesh.toml` says `enabled = true`.
//!
//! Inputs: JSON bodies from the owner's desktop app or CLI (management token required for every
//! route, GET included: the views describe peers, namespaces and audit history).
//! Outputs: JSON; binary artefacts (bundles, capsules) as standard base64.
//!
//! Trust boundary: callers hold the management token (owner), but bundles, capsules and wire
//! items inside the bodies come from peers and are untrusted; the `nexus-mesh` crate verifies
//! them (signatures, namespace ACL, AEAD, scrubber, quarantine).
//!
//! Security controls:
//! - CWE-306 / NIST AC-3: every route is in the management prefix lists in server.rs.
//! - Deny by default: no config or `enabled = false` answers `mesh_disabled` (409); no secrets in
//!   any answer (the master key and private keys are never returned, CWE-200).
//! - Bodies capped by the router (4 MiB default, CWE-400); mesh work runs on the blocking pool
//!   under one lock so two requests never interleave writes to the store.
//! - Errors are fixed codes (CWE-209). Imported capsules are mounted only with a measured local
//!   bench; without one they stay in quarantine (`not_measured`, fail closed).
//!
//! Dependencies: axum, base64 (pinned =0.22.1), nexus-mesh.

use std::path::PathBuf;
use std::sync::Arc;

use axum::extract::{Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use base64::Engine;
use serde::Deserialize;
use serde_json::{json, Value};

use nexus_mesh::config::MeshConfig;
use nexus_mesh::node::{MeshNode, CONFIG_FILE};
use nexus_mesh::scrubber::GeneralizedRecord;
use nexus_mesh::skill::{Builder, Capsule, HeldOutTest};
use nexus_mesh::store::{Bench, Claim, Tombstone, WireItem};
use nexus_mesh::{bundle, MeshError};

use crate::server::RuntimeAppState;

/// Forwards one nexus-mesh telemetry event to the shared runtime telemetry bus (CAP-1209..1216).
fn forward_mesh_telemetry(
    topic: &str,
    id: &str,
    kind: nexus_mesh::telemetry::Kind,
    value: f64,
    total: Option<f64>,
    done: bool,
) {
    use crate::telemetry_bus::{publish, TelemetryKind};
    let k = match kind {
        nexus_mesh::telemetry::Kind::Progress => TelemetryKind::Progress,
        nexus_mesh::telemetry::Kind::Coverage => TelemetryKind::Coverage,
        nexus_mesh::telemetry::Kind::Epistemic => TelemetryKind::Epistemic,
    };
    // SECURITY: the bus re-validates topic and id names and rate-limits per (topic, id).
    let _ = publish(topic, id, k, value, total, done);
}

/// Installs the mesh -> runtime telemetry sink once per process (first install wins). Mesh events
/// carry counts and short public ids only, and reach subscribers through the
/// management-protected SSE route `/v1/nexus/telemetry/stream`.
pub fn install_mesh_telemetry() {
    let _ = nexus_mesh::telemetry::set_sink(forward_mesh_telemetry);
}

/// Serialises mesh operations (one writer at a time on the SQLite store).
static MESH_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// The mesh folder of this runtime.
pub fn mesh_dir(state: &RuntimeAppState) -> PathBuf {
    state.models_dir.join(".nexus-mesh")
}

fn err(e: MeshError) -> Response {
    let status = match e.0 {
        "mesh_disabled" => StatusCode::CONFLICT,
        "config_missing" | "not_in_registry" => StatusCode::NOT_FOUND,
        "peer_not_allowed" | "revoked" | "peer_low_trust" | "export_not_allowed"
        | "peer_quarantined" => StatusCode::FORBIDDEN,
        "store" | "io" | "rng" | "kdf" | "seal" | "encode" => StatusCode::INTERNAL_SERVER_ERROR,
        _ => StatusCode::BAD_REQUEST,
    };
    (status, Json(json!({"error": e.0}))).into_response()
}

fn b64d(s: &str) -> Result<Vec<u8>, MeshError> {
    base64::engine::general_purpose::STANDARD
        .decode(s.as_bytes())
        .map_err(|_| MeshError("bad_base64"))
}

fn b64e(b: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(b)
}

/// Runs `f` with the opened mesh node on the blocking pool, under the mesh lock.
async fn with_node<F>(state: Arc<RuntimeAppState>, f: F) -> Response
where
    F: FnOnce(&mut MeshNode) -> Result<Value, MeshError> + Send + 'static,
{
    let _g = MESH_LOCK.lock().await;
    let dir = mesh_dir(&state);
    let r = tokio::task::spawn_blocking(move || {
        let mut n = MeshNode::open(&dir)?;
        f(&mut n)
    })
    .await
    .unwrap_or(Err(MeshError("internal")));
    match r {
        Ok(v) => Json(v).into_response(),
        Err(e) => err(e),
    }
}

fn config_summary(cfg: &MeshConfig) -> Value {
    let ns: Vec<Value> = cfg
        .namespaces
        .iter()
        .map(|(k, v)| {
            json!({"name": k, "peers": v.peers.len(), "subscribe_tags": v.subscribe_tags,
                   "allow_export": v.allow_export, "cross_tenant": v.cross_tenant})
        })
        .collect();
    json!({
        "enabled": cfg.enabled,
        "digest": cfg.digest_hex(),
        "node_label": cfg.node.label,
        "trusted_cluster_ca_pubkey": cfg.node.trusted_cluster_ca_pubkey,
        "transport": cfg.transport,
        "peers": cfg.peers.len(),
        "namespaces": ns,
        "airlock": cfg.airlock,
        "quarantine": cfg.quarantine,
        "sync": cfg.sync,
        "privacy": cfg.privacy,
    })
}

/// `GET /v1/nexus/mesh/config`: the parsed config (no secrets), or `configured: false`.
pub async fn handle_config_get(State(state): State<Arc<RuntimeAppState>>) -> Response {
    let path = mesh_dir(&state).join(CONFIG_FILE);
    if !path.exists() {
        return Json(json!({"configured": false, "enabled": false})).into_response();
    }
    match MeshConfig::load(&path) {
        Ok(c) => {
            let mut v = config_summary(&c);
            v["configured"] = json!(true);
            Json(v).into_response()
        }
        Err(e) => err(e),
    }
}

/// Body of `POST /v1/nexus/mesh/config`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConfigPost {
    /// Full `nexus-mesh.toml` text.
    pub toml: String,
    /// Validate only.
    #[serde(default)]
    pub dry_run: bool,
}

/// `POST /v1/nexus/mesh/config`: validates and (unless `dry_run`) writes the config atomically.
pub async fn handle_config_post(
    State(state): State<Arc<RuntimeAppState>>,
    Json(b): Json<ConfigPost>,
) -> Response {
    let cfg = match MeshConfig::parse(&b.toml) {
        Ok(c) => c,
        Err(e) => return err(e),
    };
    if !b.dry_run {
        let _g = MESH_LOCK.lock().await;
        if let Err(e) =
            nexus_mesh::write_atomic(&mesh_dir(&state).join(CONFIG_FILE), b.toml.as_bytes())
        {
            return err(e);
        }
    }
    Json(json!({"valid": true, "written": !b.dry_run, "digest": cfg.digest_hex(), "enabled": cfg.enabled})).into_response()
}

/// `GET /v1/nexus/mesh/peers`: configured peers with reputation and revocation state.
pub async fn handle_peers_get(State(state): State<Arc<RuntimeAppState>>) -> Response {
    with_node(state, |n| {
        let s = &n.store;
        let mut peers = Vec::new();
        for p in &s.config().peers {
            let r = s.reputation(&p.node_pubkey)?;
            let ns: Vec<&String> = s.config().namespaces.iter().filter(|(_, v)| v.peers.contains(&p.node_pubkey)).map(|(k, _)| k).collect();
            peers.push(json!({"node_pubkey": p.node_pubkey, "label": p.label, "namespaces": ns,
                "revoked": s.revoked(&p.node_pubkey)?, "trust": r.trust, "quarantined": r.quarantined,
                "passes": r.passes, "fails": r.fails}));
        }
        Ok(json!({"node": s.identity().public_hex(), "peers": peers, "mesh_tombstones": s.mesh_tombstones()?}))
    })
    .await
}

/// Body of `POST /v1/nexus/mesh/peers`.
#[derive(Debug, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
pub enum PeersPost {
    /// Revoke locally (`CAP-210`).
    Revoke {
        /// Peer public key (hex).
        peer: String,
        /// Reason code.
        #[serde(default)]
        reason: Option<String>,
    },
    /// Apply a CA-signed tombstone received out of band.
    ApplyTombstone {
        /// The tombstone.
        tombstone: Tombstone,
    },
}

/// `POST /v1/nexus/mesh/peers`.
pub async fn handle_peers_post(
    State(state): State<Arc<RuntimeAppState>>,
    Json(b): Json<PeersPost>,
) -> Response {
    with_node(state, move |n| {
        let t = match b {
            PeersPost::Revoke { peer, reason } => {
                let pk: [u8; 32] = nexus_mesh::parse_hex(&peer)?;
                Tombstone::issue(
                    n.store.identity(),
                    &pk,
                    reason.as_deref().unwrap_or("revoked"),
                    nexus_mesh::now_ms(),
                )
            }
            PeersPost::ApplyTombstone { tombstone } => tombstone,
        };
        let items = n.store.apply_tombstone(&t)?;
        Ok(json!({"items_tombstoned": items, "peer": t.peer}))
    })
    .await
}

/// Body of `POST /v1/nexus/mesh/sync`.
#[derive(Debug, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub enum SyncPost {
    /// Bucket hashes + root of a namespace.
    Digest {
        /// Namespace.
        namespace: String,
    },
    /// Items a peer lacks (bucket diff), for that peer.
    Delta {
        /// Namespace.
        namespace: String,
        /// Receiving peer (hex).
        peer: String,
        /// The peer's 256 bucket hashes.
        buckets: Vec<String>,
    },
    /// Import items received from `sender`.
    Import {
        /// Sender (hex).
        sender: String,
        /// Items.
        items: Vec<WireItem>,
    },
    /// Export a signed `.nxbundle`.
    ExportBundle {
        /// Namespace.
        namespace: String,
        /// Incremental start root.
        #[serde(default)]
        since_root: Option<String>,
    },
    /// Import a `.nxbundle`.
    ImportBundle {
        /// Base64 bundle.
        bundle_b64: String,
    },
}

/// `POST /v1/nexus/mesh/sync`: on-demand Merkle delta sync and bundles.
///
/// Rows received here pass when the scrubber finds nothing and the receipt is well-formed; the
/// runtime has no per-row test runner yet (documented limit; capsules use the measured bench).
pub async fn handle_sync_post(
    State(state): State<Arc<RuntimeAppState>>,
    Json(b): Json<SyncPost>,
) -> Response {
    with_node(state, move |n| {
        let s = &mut n.store;
        Ok(match b {
            SyncPost::Digest { namespace } => {
                json!({"namespace": namespace, "root": s.root(&namespace)?, "buckets": s.bucket_hashes(&namespace)?})
            }
            SyncPost::Delta { namespace, peer, buckets } => {
                let items = s.export_items(&namespace, Some(&buckets), None, Some(&peer))?;
                json!({"items": items})
            }
            SyncPost::Import { sender, items } => {
                let batch = hex::encode(nexus_mesh::sha256(&[serde_json::to_string(&items).unwrap_or_default().as_bytes()]));
                json!({"report": s.import_items(&sender, &batch, &items, &|_| true)?})
            }
            SyncPost::ExportBundle { namespace, since_root } => {
                let bytes = bundle::export(s, &namespace, since_root.as_deref(), None)?;
                let h = bundle::inspect(&bytes)?;
                json!({"bundle_b64": b64e(&bytes), "bundle_id": h.id, "items": h.header.items, "root": h.header.root})
            }
            SyncPost::ImportBundle { bundle_b64 } => {
                let (rep, t) = bundle::import(s, &b64d(&bundle_b64)?, &|_| true)?;
                json!({"report": rep, "tombstones_applied": t})
            }
        })
    })
    .await
}

/// Query of `GET /v1/nexus/mesh/audit`.
#[derive(Debug, Deserialize)]
pub struct AuditQuery {
    /// Records to return (default 50, max 1000).
    #[serde(default)]
    pub limit: Option<usize>,
}

/// `GET /v1/nexus/mesh/audit`: audit tail plus chain verification.
pub async fn handle_audit_get(
    State(state): State<Arc<RuntimeAppState>>,
    Query(q): Query<AuditQuery>,
) -> Response {
    let limit = q.limit.unwrap_or(50).min(1000);
    with_node(state, move |n| {
        let records = n.store.verify_audit_chain()?;
        Ok(json!({"chain_ok": true, "records": records, "tail": n.store.audit_tail(limit)?, "status": n.store.status()?}))
    })
    .await
}

/// `POST /v1/nexus/mesh/audit`: verify the chain only.
pub async fn handle_audit_post(State(state): State<Arc<RuntimeAppState>>) -> Response {
    with_node(state, |n| {
        Ok(json!({"chain_ok": true, "records": n.store.verify_audit_chain()?}))
    })
    .await
}

/// Body of `POST /v1/nexus/skills/export`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SkillExport {
    /// Namespace.
    pub namespace: String,
    /// Skill name.
    pub name: String,
    /// Version.
    pub version: String,
    /// Domain tags.
    #[serde(default)]
    pub tags: Vec<String>,
    /// Use the namespace's active rows (default true).
    #[serde(default = "yes")]
    pub include_rows: bool,
    /// Use the namespace's active claims (default true).
    #[serde(default = "yes")]
    pub include_claims: bool,
    /// Extra rows.
    #[serde(default)]
    pub rows: Vec<GeneralizedRecord>,
    /// Extra claims.
    #[serde(default)]
    pub claims: Vec<Claim>,
    /// Held-out tests.
    #[serde(default)]
    pub heldout: Vec<HeldOutTest>,
    /// 4 KiB micro-cells, base64 each, with their 64-D centroids.
    #[serde(default)]
    pub cells_b64: Vec<String>,
    /// Centroids (one per cell).
    #[serde(default)]
    pub centroids: Vec<Vec<f32>>,
}

fn yes() -> bool {
    true
}

/// `POST /v1/nexus/skills/export`: builds a signed capsule after mandatory scrubbing.
pub async fn handle_skills_export(
    State(state): State<Arc<RuntimeAppState>>,
    Json(b): Json<SkillExport>,
) -> Response {
    with_node(state, move |n| {
        if b.cells_b64.len() != b.centroids.len() || b.cells_b64.len() > 2048 {
            return Err(MeshError("bad_cells"));
        }
        let tags: Vec<&str> = b.tags.iter().map(String::as_str).collect();
        let mut bld = Builder::new(&b.name, &b.version, &b.namespace, &tags);
        if b.include_rows {
            for (_, r) in n.store.rows(&b.namespace)? {
                bld = bld.row(r);
            }
        }
        if b.include_claims {
            for (_, c) in n.store.claims(&b.namespace)? {
                bld = bld.claim(c);
            }
        }
        for r in b.rows {
            bld = bld.row(r);
        }
        for c in b.claims {
            bld = bld.claim(c);
        }
        for t in b.heldout {
            bld = bld.heldout(t);
        }
        for (c, m) in b.cells_b64.iter().zip(&b.centroids) {
            let m: [f32; 64] = m.as_slice().try_into().map_err(|_| MeshError("bad_centroid"))?;
            bld = bld.cell(b64d(c)?, m);
        }
        let (bytes, rep) = bld.build(n.store.identity(), n.store.config(), nexus_mesh::now_ms())?;
        let cap = Capsule::parse(&bytes)?;
        n.store.audit("export_skill", "", &b.namespace, json!({"capsule": cap.capsule_id, "redactions": rep.total()}))?;
        Ok(json!({"capsule_b64": b64e(&bytes), "capsule_id": cap.capsule_id, "bytes": bytes.len(),
                  "redactions": rep.redactions, "rows": cap.rows.len(), "claims": cap.claims.len(), "cells": cap.cells.len()}))
    })
    .await
}

/// Body of `POST /v1/nexus/skills/inspect`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SkillBytes {
    /// Base64 capsule.
    pub capsule_b64: String,
    /// Locally measured bench (import only). Without it the capsule stays in quarantine.
    #[serde(default)]
    pub bench: Option<BenchIn>,
}

/// Measured bench from the owner's own run of the capsule's held-out tests.
#[derive(Debug, Deserialize, Clone, Copy)]
#[serde(deny_unknown_fields)]
pub struct BenchIn {
    /// Held-out delta.
    pub heldout_delta: f64,
    /// Perplexity regression.
    pub perplexity_regression: f64,
}

/// `POST /v1/nexus/skills/inspect`: verifies and describes a capsule (no mesh folder needed).
pub async fn handle_skills_inspect(Json(b): Json<SkillBytes>) -> Response {
    let r = (|| -> Result<Value, MeshError> {
        let c = Capsule::parse(&b64d(&b.capsule_b64)?)?;
        Ok(
            json!({"capsule_id": c.capsule_id, "manifest": c.manifest, "rows": c.rows, "claims": c.claims,
                  "heldout": c.heldout, "cells": c.cells.len()}),
        )
    })();
    match r {
        Ok(v) => Json(v).into_response(),
        Err(e) => err(e),
    }
}

/// Body of `POST /v1/nexus/skills/preview`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PreviewBody {
    /// Base64 capsule.
    pub capsule_b64: String,
}

/// `POST /v1/nexus/skills/preview` (CAP-215): the exact list of everything a capsule would export (every claim, row,
/// tag, micro-cell id and the scrubber counts) and the digest an approval must sign. Read only; no mesh folder needed.
///
/// Security: the capsule is parsed and signature-checked first (`Capsule::parse`, CWE-345); management route.
pub async fn handle_skills_preview(Json(b): Json<PreviewBody>) -> Response {
    match b64d(&b.capsule_b64).and_then(|bytes| nexus_mesh::preview::build(&bytes)) {
        Ok(p) => Json(json!(p)).into_response(),
        Err(e) => err(e),
    }
}

/// Body of `POST /v1/nexus/skills/approve`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApproveBody {
    /// Base64 capsule.
    pub capsule_b64: String,
    /// Digest of the preview the person saw.
    pub digest: String,
    /// Must be true: the person confirmed the preview.
    #[serde(default)]
    pub confirmed: bool,
}

/// `POST /v1/nexus/skills/approve` (CAP-215): signs an Ed25519 approval over the capsule id and the preview digest with
/// this node's mesh key, after the person confirmed the preview on screen.
///
/// Security: default deny: `confirmed` must be true and `digest` must equal the digest this runtime rebuilds from the
/// same bytes, so an approval can only cover the exact lines shown (CWE-345, CISA Secure by Design); the desktop sends
/// this as a SENSITIVE action (native confirmation); the signing is audited in the mesh store (NIST AU-2).
pub async fn handle_skills_approve(
    State(state): State<Arc<RuntimeAppState>>,
    Json(b): Json<ApproveBody>,
) -> Response {
    with_node(state, move |n| {
        if !b.confirmed {
            return Err(MeshError("approval_not_confirmed"));
        }
        let p = nexus_mesh::preview::build(&b64d(&b.capsule_b64)?)?;
        if b.digest != p.digest {
            return Err(MeshError("preview_digest_mismatch"));
        }
        let a = nexus_mesh::preview::approve(n.store.identity(), &p);
        n.store.audit(
            "approve_publish",
            "",
            "",
            json!({"capsule": p.capsule_id, "digest": p.digest}),
        )?;
        Ok(json!({"approval": a}))
    })
    .await
}

/// `POST /v1/nexus/skills/import`: imports through the quarantine gate (`CAP-209`).
pub async fn handle_skills_import(
    State(state): State<Arc<RuntimeAppState>>,
    Json(b): Json<SkillBytes>,
) -> Response {
    with_node(state, move |n| {
        let bytes = b64d(&b.capsule_b64)?;
        let bench = b.bench;
        let v = n.store.import_skill(&bytes, &move |_| match bench {
            Some(x) => Bench {
                heldout_delta: x.heldout_delta,
                perplexity_regression: x.perplexity_regression,
            },
            // SECURITY: no measurement, no mount (fail closed).
            None => Bench {
                heldout_delta: f64::NAN,
                perplexity_regression: f64::NAN,
            },
        })?;
        Ok(json!({"verdict": v}))
    })
    .await
}

/// Body of `POST /v1/nexus/mesh/consult`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConsultPost {
    /// The asking peer's public key (hex); the query signature must verify under it.
    pub asker: String,
    /// The signed query.
    pub query: nexus_mesh::consult::ConsultQuery,
}

/// `POST /v1/nexus/mesh/consult` (Domain XIV grid): answers a signed, scoped, zero-retention consultation from a
/// peer with cited claims and a signature, on the same ACL path as sync. Management token required (CWE-306).
pub async fn handle_consult_post(
    State(state): State<Arc<RuntimeAppState>>,
    Json(b): Json<ConsultPost>,
) -> Response {
    with_node(state, move |n| {
        // SECURITY: the asker key is parsed strictly; the engine checks signature, freshness, ACL, revocation.
        let asker: [u8; 32] = nexus_mesh::parse_hex(&b.asker)?;
        let a = nexus_mesh::consult::answer(&mut n.store, &asker, &b.query)?;
        Ok(serde_json::to_value(a).map_err(|_| MeshError("encode"))?)
    })
    .await
}

/// Body of `POST /v1/nexus/mesh/tombstone`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TombstonePost {
    /// Peer to revoke (hex); signs a new local tombstone. Ignored when `tombstone` is given.
    #[serde(default)]
    pub peer: Option<String>,
    /// Reason code for a new tombstone.
    #[serde(default)]
    pub reason: Option<String>,
    /// A CA-signed tombstone to apply instead.
    #[serde(default)]
    pub tombstone: Option<Tombstone>,
}

/// `POST /v1/nexus/mesh/tombstone` (Domain XIV grid): revokes a peer and returns the signed tombstone so it can be
/// handed to other nodes; applying one received out of band uses the `tombstone` field.
pub async fn handle_tombstone_post(
    State(state): State<Arc<RuntimeAppState>>,
    Json(b): Json<TombstonePost>,
) -> Response {
    with_node(state, move |n| {
        let t = match (b.tombstone, b.peer) {
            (Some(t), _) => t,
            (None, Some(peer)) => {
                let pk: [u8; 32] = nexus_mesh::parse_hex(&peer)?;
                Tombstone::issue(
                    n.store.identity(),
                    &pk,
                    b.reason.as_deref().unwrap_or("revoked"),
                    nexus_mesh::now_ms(),
                )
            }
            (None, None) => return Err(MeshError("bad_request")),
        };
        let items = n.store.apply_tombstone(&t)?;
        Ok(json!({"items_tombstoned": items, "peer": t.peer, "tombstone": t}))
    })
    .await
}
