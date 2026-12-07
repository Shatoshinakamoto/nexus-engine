//! observe -- read-only views for the desktop app's R2 pages (docs/restructure/desktop-visibility-and-redesign.md,
//! section 5.4): this setup's containers, and a gateway's overview, live jobs and audit log.
//!
//! Purpose: the operator and the volunteer see what runs in the background without a terminal. Everything here only
//! reads; nothing starts, stops or changes anything.
//!
//! | Call | Source |
//! |---|---|
//! | [`parse_ps`] | `docker compose -p p2p-volunteer ps --all --format json` (run by the Tauri shell) |
//! | [`overview`] | `GET /v1/status` and `GET /v1/admin/usage/history?hours=24` |
//! | [`jobs`] | `GET /v1/admin/jobs` |
//! | [`audit`] | `GET /v1/admin/audit` |
//! | [`tool_stats`] | `GET /v1/toolkits/stats` (counts and timings of tool calls, no arguments) |
//! | [`model_catalog`] | `GET /v1/admin/models/catalog` |
//!
//! Inputs and trust boundaries: Docker's output and the gateway's answers. Node names, models and paths in them are
//! other people's claims or requests, so every string is cut to a bounded length with control characters removed
//! and every list is capped before it reaches the webview, which shows them as React text only (CWE-79, CWE-117,
//! CWE-400). A container name typed or clicked in the webview must pass [`service_ok`] before it reaches an argument
//! (CWE-20, CWE-88).
//! Security: the admin calls go through [`Admin`], so the key stays in Rust and the TLS rules of `admin.rs` apply
//! (CWE-522, NIST SC-8). Answers that are not the expected JSON fail closed with one plain message (CWE-209).
//! Dependencies: serde and serde_json only (already in the crate).

use crate::admin::{Admin, AdminError};
use serde::Serialize;
use serde_json::Value;

/// Most containers, nodes, jobs or audit events passed on. SECURITY: bounds memory and the UI (CWE-400).
pub(crate) const MAX_ROWS: usize = 1000;

/// Keeps at most `n` characters of `s`, without control characters (CWE-117, CWE-400).
pub fn clean(s: &str, n: usize) -> String {
    s.chars().filter(|c| !c.is_control()).take(n).collect()
}

pub(crate) fn s(v: &Value, k: &str, n: usize) -> String {
    v.get(k)
        .and_then(Value::as_str)
        .map(|x| clean(x, n))
        .unwrap_or_default()
}

pub(crate) fn f(v: &Value, k: &str) -> f64 {
    v.get(k)
        .and_then(Value::as_f64)
        .filter(|x| x.is_finite())
        .unwrap_or(0.0)
}

pub(crate) fn b(v: &Value, k: &str) -> bool {
    v.get(k).and_then(Value::as_bool).unwrap_or(false)
}

pub(crate) fn list<'a>(v: &'a Value, k: &str) -> impl Iterator<Item = &'a Value> {
    v.get(k)
        .and_then(Value::as_array)
        .map(|a| a.iter().take(MAX_ROWS))
        .into_iter()
        .flatten()
}

/// True for a Compose service name the app may ask Docker about: 1 to 63 of `a-z 0-9 _ . -`, starting with a letter
/// or digit. SECURITY: it can never start with `-`, so it cannot become an option (CWE-88, CWE-20).
pub fn service_ok(s: &str) -> bool {
    let b = s.as_bytes();
    !b.is_empty()
        && b.len() <= 63
        && b[0].is_ascii_alphanumeric()
        && b.iter().all(|c| {
            c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, b'_' | b'.' | b'-')
        })
}

/// One container of this setup.
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct ContainerRow {
    /// Compose service name, checked with [`service_ok`]; rows with another shape are dropped.
    pub service: String,
    /// running, exited, restarting, created, paused or dead (Docker's words).
    pub state: String,
    /// Docker's human text, for example "Up 3 minutes (healthy)".
    pub status: String,
    /// healthy, unhealthy, starting or empty.
    pub health: String,
    pub image: String,
}

/// Parses `docker compose ps --format json`: one JSON object per line (Compose 2.21 and later) or one JSON array
/// (older Compose). Lines that are not JSON (warnings) are skipped.
pub fn parse_ps(out: &str) -> Vec<ContainerRow> {
    let mut items: Vec<Value> = Vec::new();
    for line in out.lines().map(str::trim).filter(|l| !l.is_empty()) {
        match serde_json::from_str::<Value>(line) {
            Ok(Value::Array(a)) => items.extend(a),
            Ok(v @ Value::Object(_)) => items.push(v),
            _ => {}
        }
        if items.len() >= MAX_ROWS {
            break;
        }
    }
    let mut rows: Vec<ContainerRow> = items
        .iter()
        .take(MAX_ROWS)
        .map(|v| ContainerRow {
            service: s(v, "Service", 64),
            state: s(v, "State", 32),
            status: s(v, "Status", 120),
            health: s(v, "Health", 32),
            image: s(v, "Image", 200),
        })
        .filter(|r| service_ok(&r.service))
        .collect();
    rows.sort_by(|a, b| a.service.cmp(&b.service));
    rows
}

/// One node as the gateway's overview shows it (from `/v1/status`; claims and routing state).
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct StatusNode {
    pub name: String,
    pub kind: String,
    pub trust: String,
    pub online: bool,
    pub inflight: f64,
    pub models: Vec<String>,
    pub last_seen_s: f64,
    /// The scheduler's state: ready, draining, quarantined, cooling and so on (empty on an older gateway).
    pub state: String,
    /// The cluster the node is in (by its VRAM; Rebalance re-evaluates it).
    pub cluster: String,
}

/// One hour of token use.
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct UsageHour {
    /// Start of the hour, Unix seconds.
    pub start: i64,
    pub tokens: f64,
    pub requests: f64,
}

/// A key's tokens in the window (the gateway's ten heaviest).
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct KeyUse {
    pub key_id: String,
    pub tokens: f64,
}

/// A model's tokens in the window (the gateway's ten heaviest; Go gateway from 2026-11-17, empty before).
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct ModelUse {
    pub model: String,
    pub tokens: f64,
}

/// The gateway at a glance.
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct Overview {
    pub version: String,
    pub routing_mode: String,
    pub uptime_s: f64,
    pub nodes: Vec<StatusNode>,
    /// The last 24 hours, oldest first.
    pub hours: Vec<UsageHour>,
    pub top_keys: Vec<KeyUse>,
    pub top_models: Vec<ModelUse>,
    /// True when the numbers are this gateway replica's only (no shared state).
    pub replica_only: bool,
}

/// Builds the overview from the two answers. Fails closed when either is not the expected JSON.
pub fn parse_overview(status: &str, usage: &str) -> Result<Overview, AdminError> {
    let st: Value = serde_json::from_str(status).map_err(|_| AdminError::Answer)?;
    let us: Value = serde_json::from_str(usage).map_err(|_| AdminError::Answer)?;
    let gw = st.get("gateway").ok_or(AdminError::Answer)?;
    let nodes = list(&st, "nodes")
        .map(|n| StatusNode {
            name: s(n, "name", 80),
            kind: s(n, "kind", 16),
            trust: s(n, "trust", 16),
            online: b(n, "online"),
            inflight: f(n, "inflight"),
            models: n
                .get("models")
                .and_then(Value::as_array)
                .map(|m| {
                    m.iter()
                        .take(32)
                        .filter_map(Value::as_str)
                        .map(|x| clean(x, 120))
                        .collect()
                })
                .unwrap_or_default(),
            last_seen_s: f(n, "last_seen_s"),
            state: s(n, "state", 24),
            cluster: s(n, "cluster", 64),
        })
        .collect();
    let hours = list(&us, "buckets")
        .map(|h| UsageHour {
            start: h.get("start").and_then(Value::as_i64).unwrap_or(0),
            tokens: f(h, "tokens"),
            requests: f(h, "requests"),
        })
        .collect();
    let top_keys = list(&us, "top_keys")
        .take(10)
        .map(|k| KeyUse {
            key_id: s(k, "key_id", 64),
            tokens: f(k, "tokens"),
        })
        .collect();
    let top_models = list(&us, "top_models")
        .take(10)
        .map(|m| ModelUse {
            model: s(m, "model", 120),
            tokens: f(m, "tokens"),
        })
        .collect();
    Ok(Overview {
        version: s(gw, "version", 40),
        routing_mode: s(gw, "routing_mode", 40),
        uptime_s: f(gw, "uptime_s"),
        nodes,
        hours,
        top_keys,
        top_models,
        replica_only: b(&us, "replica_only"),
    })
}

/// One job, newest first (the gateway keeps the last 100).
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct JobRow {
    pub id: String,
    pub state: String,
    pub stage: String,
    /// 0 to 1.
    pub progress: f64,
    pub eta_s: f64,
    pub tier: String,
    pub model: String,
    pub trust: String,
    /// The key that sent it (an id, never the secret).
    pub owner_key_id: String,
    pub age_s: f64,
}

/// The live jobs list.
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct Jobs {
    pub jobs: Vec<JobRow>,
    pub running: f64,
    pub replica_only: bool,
}

/// Parses `GET /v1/admin/jobs`.
pub fn parse_jobs(body: &str) -> Result<Jobs, AdminError> {
    let v: Value = serde_json::from_str(body).map_err(|_| AdminError::Answer)?;
    if !v.get("jobs").is_some_and(Value::is_array) {
        return Err(AdminError::Answer);
    }
    let jobs = list(&v, "jobs")
        .map(|j| JobRow {
            id: s(j, "id", 64),
            state: s(j, "state", 24),
            stage: s(j, "stage", 40),
            progress: f(j, "progress").clamp(0.0, 1.0),
            eta_s: f(j, "eta_s"),
            tier: s(j, "tier", 24),
            model: s(j, "model", 120),
            trust: s(j, "trust", 16),
            owner_key_id: s(j, "owner_key_id", 64),
            age_s: f(j, "age_s"),
        })
        .collect();
    Ok(Jobs {
        jobs,
        running: f(&v, "running"),
        replica_only: b(&v, "replica_only"),
    })
}

/// One admin change, refused admin request or federation event.
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct AuditRow {
    /// Unix seconds.
    pub at: i64,
    /// change, denied or federation.
    pub kind: String,
    pub method: String,
    pub path: String,
    pub key_id: String,
    pub ip: String,
    pub status: f64,
    pub subject: String,
    pub replica: String,
}

/// The audit log, newest first as the gateway sends it.
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct Audit {
    pub events: Vec<AuditRow>,
    pub replica_only: bool,
}

/// Parses `GET /v1/admin/audit`.
///
/// SECURITY: a refused request's path is whatever a caller sent; it is cut to 200 characters without control
/// characters and shown as text only (CWE-79, CWE-117).
pub fn parse_audit(body: &str) -> Result<Audit, AdminError> {
    let v: Value = serde_json::from_str(body).map_err(|_| AdminError::Answer)?;
    if !v.get("events").is_some_and(Value::is_array) {
        return Err(AdminError::Answer);
    }
    let events = list(&v, "events")
        .map(|e| AuditRow {
            at: e.get("at").and_then(Value::as_i64).unwrap_or(0),
            kind: s(e, "kind", 16),
            method: s(e, "method", 10),
            path: s(e, "path", 200),
            key_id: s(e, "key_id", 64),
            ip: s(e, "ip", 64),
            status: f(e, "status"),
            subject: s(e, "subject", 64),
            replica: s(e, "replica", 64),
        })
        .collect();
    Ok(Audit {
        events,
        replica_only: b(&v, "replica_only"),
    })
}

/// One tool's counters since the gateway started.
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct ToolRow {
    pub tool: String,
    pub toolkit: String,
    /// read, write, exec and so on (the registry's access class).
    pub kind: String,
    pub calls: f64,
    pub ok: f64,
    pub tool_errors: f64,
    pub refused: f64,
    pub approved: f64,
    pub rejected: f64,
    pub expired: f64,
    pub avg_ms: f64,
    pub max_ms: f64,
    /// Unix seconds of the last call, 0 for none.
    pub last_at: i64,
}

/// One recent tool call: what, when, how it ended. The gateway keeps no arguments here.
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct ToolCall {
    pub at: i64,
    pub tool: String,
    pub outcome: String,
    pub ms: f64,
    pub source: String,
}

/// Toolkit calls: totals, per tool, and the newest calls (newest first).
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct ToolStats {
    pub since: i64,
    pub calls: f64,
    pub tool_errors: f64,
    pub refused: f64,
    pub tools: Vec<ToolRow>,
    pub recent: Vec<ToolCall>,
}

/// Parses `GET /v1/toolkits/stats`. The gateway sends the recent calls oldest first; they are turned newest first.
pub fn parse_tool_stats(body: &str) -> Result<ToolStats, AdminError> {
    let v: Value = serde_json::from_str(body).map_err(|_| AdminError::Answer)?;
    if !v.get("tools").is_some_and(Value::is_array) {
        return Err(AdminError::Answer);
    }
    let null = Value::Null;
    let totals = v.get("totals").unwrap_or(&null);
    let tools = list(&v, "tools")
        .map(|t| {
            let ap = t.get("approvals").unwrap_or(&null);
            ToolRow {
                tool: s(t, "tool", 80),
                toolkit: s(t, "toolkit", 40),
                kind: s(t, "kind", 24),
                calls: f(t, "calls"),
                ok: f(t, "ok"),
                tool_errors: f(t, "tool_errors"),
                refused: f(t, "refused"),
                approved: f(ap, "approved"),
                rejected: f(ap, "rejected"),
                expired: f(ap, "expired"),
                avg_ms: f(t, "avg_ms"),
                max_ms: f(t, "max_ms"),
                last_at: t.get("last_at").and_then(Value::as_i64).unwrap_or(0),
            }
        })
        .collect();
    let mut recent: Vec<ToolCall> = list(&v, "recent")
        .map(|r| ToolCall {
            at: r.get("at").and_then(Value::as_i64).unwrap_or(0),
            tool: s(r, "tool", 80),
            outcome: s(r, "outcome", 24),
            ms: f(r, "ms"),
            source: s(r, "source", 40),
        })
        .filter(|r| r.at > 0)
        .collect();
    recent.reverse();
    Ok(ToolStats {
        since: v.get("since").and_then(Value::as_i64).unwrap_or(0),
        calls: f(totals, "calls"),
        tool_errors: f(totals, "tool_errors"),
        refused: f(totals, "refused"),
        tools,
        recent,
    })
}

/// The gateway's licence detection record for one catalog model (ADR-046, page 12 §6).
///
/// Purpose: show the operator what the gateway resolved (or could not resolve) for a model,
/// and which evidence source it came from, so the checkbox licence panel can display
/// "detected: X (source Y)" without re-reading untrusted node metadata.
/// Inputs / trust boundaries: every field is copied from the gateway's admin catalog JSON
/// (operator-local admin endpoint, bearer admin key held only in Rust). The values are
/// bounded and cleaned here before they reach the webview (CWE-200, CWE-116).
/// Security controls:
///   - CWE-20: unknown/missing fields fall back to empty / "unknown" rather than panicking.
///   - CWE-200: only the bounded detection record is kept (no raw /api/show license text).
///   - NIST AU-12: source/id/declared are preserved for operator review.
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct LicenceDetection {
    /// One of the 17 registry ids, or "unknown" when unresolved.
    pub id: String,
    /// Resolved registry ids for a known SPDX expression (may be empty).
    pub ids: Vec<String>,
    /// Evidence source: "umd" | "nexus-component" | "weight-metadata" | "none".
    pub source: String,
    /// True when no known registry licence could be resolved (fail-closed signal).
    pub unknown: bool,
    /// Whole declared SPDX expression kept as evidence (bounded).
    pub declared: String,
    /// Human-readable reason for an unknown outcome (bounded, no secrets).
    pub reason: String,
}

/// One model the operator allows, with its pinned digest.
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct CatalogModel {
    pub name: String,
    /// `sha256:` and 64 hex, as the gateway pins it.
    pub digest: String,
    pub source: String,
    pub auto_provision: bool,
    /// The operator's size in GB, 0 when the catalog gives none.
    pub vram_gb: f64,
    /// Operator-declared licence id / SPDX expression (empty = undeclared).
    pub licence: String,
    /// Additive detection record from the gateway (ADR-046); present when the gateway
    /// exposes it. SECURITY: bounded/cleaned; never a raw /api/show license string.
    pub licence_detection: Option<LicenceDetection>,
}

/// A model being pulled onto a node.
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct Provisioning {
    pub peer_id: String,
    pub model: String,
}

/// The gateway's model catalog (allow-list) and pulls in progress.
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct ModelCatalog {
    /// False when the gateway runs without a catalog (any model a node offers is used).
    pub enabled: bool,
    pub auto_provision: bool,
    pub models: Vec<CatalogModel>,
    pub allowed_sources: Vec<String>,
    pub provisioning: Vec<Provisioning>,
}

/// Parse the additive licence_detection record (ADR-046). Returns None when absent
/// or malformed so an older gateway (or a stripped field) degrades safely (CWE-20).
fn parse_licence_detection(m: &Value) -> Option<LicenceDetection> {
    let d = m.get("licence_detection")?;
    if !d.is_object() {
        return None;
    }
    // SECURITY: every string is bounded and control-chars are stripped by clean() via s().
    // The ids list is capped to avoid a hostile oversized record (CWE-770).
    let ids = list(d, "ids")
        .take(32)
        .filter_map(Value::as_str)
        .map(|x| clean(x, 80))
        .filter(|x| !x.is_empty())
        .collect::<Vec<_>>();
    let id = s(d, "id", 80);
    let unknown = d
        .get("unknown")
        .and_then(Value::as_bool)
        .unwrap_or_else(|| id.is_empty() || id == "unknown");
    Some(LicenceDetection {
        id,
        ids,
        source: s(d, "source", 40),
        unknown,
        declared: s(d, "declared", 200),
        reason: s(d, "reason", 200),
    })
}

/// Parses `GET /v1/admin/models/catalog`.
pub fn parse_model_catalog(body: &str) -> Result<ModelCatalog, AdminError> {
    let v: Value = serde_json::from_str(body).map_err(|_| AdminError::Answer)?;
    if !v.get("models").is_some_and(Value::is_array) {
        return Err(AdminError::Answer);
    }
    Ok(ModelCatalog {
        enabled: b(&v, "enabled"),
        auto_provision: b(&v, "auto_provision"),
        models: list(&v, "models")
            .map(|m| CatalogModel {
                name: s(m, "name", 120),
                digest: s(m, "digest", 80),
                source: s(m, "source", 200),
                auto_provision: b(m, "auto_provision"),
                vram_gb: f(m, "vram_gb"),
                // SECURITY: both fields are additive and bounded; a gateway that omits
                // them (older version) yields "" / None and the page shows "not reported".
                licence: s(m, "licence", 120),
                licence_detection: parse_licence_detection(m),
            })
            .collect(),
        allowed_sources: list(&v, "allowed_sources")
            .take(64)
            .filter_map(Value::as_str)
            .map(|x| clean(x, 200))
            .collect(),
        provisioning: list(&v, "provisioning")
            .map(|p| Provisioning {
                peer_id: s(p, "peer_id", 64),
                model: s(p, "model", 120),
            })
            .collect(),
    })
}

/// A 404 from these read-only routes means a gateway older than the page; say so instead of the node-approval text.
pub(crate) fn older(e: AdminError) -> AdminError {
    match e {
        AdminError::Status(404) => AdminError::Setup(
            "this gateway does not offer this page yet; update the gateway and try again",
        ),
        other => other,
    }
}

/// Reads the gateway's overview: version, nodes, and the last 24 hours of token use.
pub fn overview(a: &Admin) -> Result<Overview, AdminError> {
    let st = a.send("GET", "/v1/status", None).map_err(older)?;
    let us = a
        .send("GET", "/v1/admin/usage/history?hours=24", None)
        .map_err(older)?;
    parse_overview(&st, &us)
}

/// Reads the gateway's live jobs.
pub fn jobs(a: &Admin) -> Result<Jobs, AdminError> {
    parse_jobs(&a.send("GET", "/v1/admin/jobs", None).map_err(older)?)
}

/// Reads the gateway's audit log.
pub fn audit(a: &Admin) -> Result<Audit, AdminError> {
    parse_audit(&a.send("GET", "/v1/admin/audit", None).map_err(older)?)
}

/// Reads the gateway's toolkit call counters.
pub fn tool_stats(a: &Admin) -> Result<ToolStats, AdminError> {
    parse_tool_stats(&a.send("GET", "/v1/toolkits/stats", None).map_err(older)?)
}

/// Reads the gateway's model catalog.
pub fn model_catalog(a: &Admin) -> Result<ModelCatalog, AdminError> {
    parse_model_catalog(
        &a.send("GET", "/v1/admin/models/catalog", None)
            .map_err(older)?,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn service_names_are_allow_listed() {
        for ok in ["gateway", "node-go", "ollama_proxy", "a", "web.1"] {
            assert!(service_ok(ok), "{ok}");
        }
        for bad in [
            "",
            "-v",
            "--follow",
            "Gateway",
            "a b",
            "a;rm",
            "../x",
            &"a".repeat(64),
        ] {
            assert!(!service_ok(bad), "{bad}");
        }
    }

    #[test]
    fn ps_reads_lines_and_arrays_and_drops_bad_names() {
        let ndjson = "WARN something\n{\"Service\":\"node\",\"State\":\"running\",\"Status\":\"Up 2 minutes (healthy)\",\"Health\":\"healthy\",\"Image\":\"p2p/node:1\"}\n{\"Service\":\"--evil\",\"State\":\"running\"}\n{\"Service\":\"gateway\",\"State\":\"exited\",\"Status\":\"Exited (0)\"}";
        let rows = parse_ps(ndjson);
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].service, "gateway");
        assert_eq!(rows[1].health, "healthy");
        let arr = "[{\"Service\":\"web\",\"State\":\"running\",\"Status\":\"Up\\u0007\"}]";
        let rows = parse_ps(arr);
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].status, "Up", "control characters are removed");
        assert!(parse_ps("").is_empty());
    }

    #[test]
    fn overview_is_bounded_and_fails_closed() {
        let long = "x".repeat(500);
        let st = format!(
            "{{\"gateway\":{{\"version\":\"1.2.3\",\"routing_mode\":\"auto\",\"uptime_s\":90}},\"nodes\":[{{\"name\":\"{long}\",\"kind\":\"gpu\",\"trust\":\"public\",\"online\":true,\"inflight\":2,\"models\":[\"qwen2.5:3b\"],\"last_seen_s\":1.5}}]}}"
        );
        let us = "{\"buckets\":[{\"start\":3600,\"tokens\":10,\"requests\":2}],\"top_keys\":[{\"key_id\":\"k0123456789\",\"tokens\":10}],\"replica_only\":true}";
        let o = parse_overview(&st, us).unwrap();
        assert_eq!(o.version, "1.2.3");
        assert_eq!(o.nodes[0].name.len(), 80);
        assert!(o.nodes[0].online);
        assert_eq!(o.hours[0].tokens, 10.0);
        assert_eq!(o.top_keys[0].key_id, "k0123456789");
        assert!(o.replica_only);
        // An older gateway sends no top_models: an empty list, not an error.
        assert!(o.top_models.is_empty());
        let us2 = "{\"buckets\":[],\"top_keys\":[],\"top_models\":[{\"model\":\"qwen2.5:7b\\u001b[2J\",\"tokens\":150}],\"replica_only\":false}";
        let o2 = parse_overview(&st, us2).unwrap();
        assert_eq!(o2.top_models[0].tokens, 150.0);
        assert!(!o2.top_models[0].model.contains('\u{1b}'));
        assert_eq!(parse_overview("{}", us), Err(AdminError::Answer));
        assert_eq!(parse_overview(&st, "<html>"), Err(AdminError::Answer));
    }

    #[test]
    fn jobs_and_audit_parse_and_clamp() {
        let j = parse_jobs("{\"jobs\":[{\"id\":\"j1\",\"state\":\"running\",\"progress\":7,\"model\":\"m\",\"owner_key_id\":\"k1\",\"age_s\":3}],\"running\":1,\"replica_only\":true}").unwrap();
        assert_eq!(j.jobs[0].progress, 1.0, "progress is clamped to 0..1");
        assert_eq!(j.running, 1.0);
        assert_eq!(parse_jobs("{\"nope\":1}"), Err(AdminError::Answer));
        let a = parse_audit("{\"events\":[{\"at\":1700000000,\"kind\":\"denied\",\"method\":\"GET\",\"path\":\"/v1/admin/keys\\n<script>\",\"key_id\":\"\",\"ip\":\"203.0.113.9\",\"status\":401}],\"replica_only\":true}").unwrap();
        assert_eq!(
            a.events[0].path, "/v1/admin/keys<script>",
            "newlines removed, text kept as text"
        );
        assert_eq!(a.events[0].status, 401.0);
        assert_eq!(parse_audit("[]"), Err(AdminError::Answer));
    }

    #[test]
    fn a_404_names_an_older_gateway() {
        assert!(older(AdminError::Status(404))
            .to_string()
            .contains("update the gateway"));
        assert_eq!(older(AdminError::Status(500)), AdminError::Status(500));
    }

    #[test]
    fn tool_stats_newest_first_and_bounded() {
        let body = "{\"since\":100,\"totals\":{\"calls\":3,\"tool_errors\":1,\"refused\":1},\"tools\":[{\"tool\":\"fs_write\",\"toolkit\":\"workspace\",\"kind\":\"write\",\"calls\":3,\"ok\":1,\"tool_errors\":1,\"refused\":1,\"approvals\":{\"approved\":2},\"avg_ms\":12,\"max_ms\":30,\"last_at\":200}],\"recent\":[{\"at\":150,\"tool\":\"fs_read\",\"outcome\":\"ok\",\"ms\":3},{\"at\":0},{\"at\":200,\"tool\":\"fs_write\",\"outcome\":\"refused\",\"ms\":1,\"source\":\"agent\"}]}";
        let t = parse_tool_stats(body).unwrap();
        assert_eq!(t.calls, 3.0);
        assert_eq!(t.tools[0].approved, 2.0);
        assert_eq!(t.recent.len(), 2, "empty ring slots are dropped");
        assert_eq!(t.recent[0].tool, "fs_write", "newest first");
        assert_eq!(parse_tool_stats("{}"), Err(AdminError::Answer));
    }

    #[test]
    fn model_catalog_parses_licence_detection() {
        // The additive detection record is read as well as the declared licence.
        let body = r#"{"enabled":true,"auto_provision":false,"models":[{"name":"qwen2.5:7b","digest":"sha256:ab","source":"ollama","auto_provision":true,"vram_gb":6,"licence":"apache-2.0","licence_detection":{"id":"apache-2.0","ids":["apache-2.0"],"source":"weight-metadata","unknown":false,"declared":"Apache-2.0","reason":""}}],"allowed_sources":["ollama"],"provisioning":[{"peer_id":"p1","model":"qwen2.5:7b"}]}"#;
        let c = parse_model_catalog(body).unwrap();
        let m = &c.models[0];
        assert_eq!(m.licence, "apache-2.0");
        let d = m.licence_detection.as_ref().expect("detection record");
        assert_eq!(d.id, "apache-2.0");
        assert!(!d.unknown);
        assert_eq!(d.ids, vec!["apache-2.0".to_string()]);
        assert_eq!(d.source, "weight-metadata");
        // Unknown/missing detection must not fail the parse (older gateway).
        let old = parse_model_catalog(
            "{\"enabled\":true,\"models\":[{\"name\":\"m\",\"digest\":\"sha256:ab\"}]}",
        )
        .unwrap();
        assert!(old.models[0].licence.is_empty());
        assert!(old.models[0].licence_detection.is_none());
        // A malformed detection record degrades to None, never a panic.
        let bad = parse_model_catalog("{\"enabled\":true,\"models\":[{\"name\":\"m\",\"digest\":\"sha256:ab\",\"licence_detection\":7}]}").unwrap();
        assert!(bad.models[0].licence_detection.is_none());
    }

    #[test]
    fn model_catalog_parses_and_fails_closed() {
        let body = "{\"enabled\":true,\"auto_provision\":false,\"models\":[{\"name\":\"qwen2.5:7b\",\"digest\":\"sha256:ab\",\"source\":\"ollama\",\"auto_provision\":true,\"vram_gb\":6}],\"allowed_sources\":[\"ollama\"],\"provisioning\":[{\"peer_id\":\"p1\",\"model\":\"qwen2.5:7b\"}]}";
        let c = parse_model_catalog(body).unwrap();
        assert!(c.enabled);
        assert_eq!(c.models[0].vram_gb, 6.0);
        assert_eq!(c.allowed_sources, vec!["ollama"]);
        assert_eq!(c.provisioning[0].peer_id, "p1");
        assert_eq!(
            parse_model_catalog("{\"enabled\":true}"),
            Err(AdminError::Answer)
        );
    }
}
