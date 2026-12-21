// =============================================================================
// Security references in this file: NIST AC-3, CWE-400, CWE-78, CWE-88, CWE-532, CWE-200, NIST SI-7, CWE-209 (cited in the comments below).
//
// File: crates/nexus-runtime/src/p2p_control.rs
// Purpose: Owner-local P2P-AI control routes (p2p porting plan, Phase A step 3): NEXUS Desktop and the CLI read
//          the P2P-AI volunteer options list, turn the person's choices into the setup argument array, and check
//          a `.p2pjoin` file, all with the exact code the P2P-AI desktop app uses (`nexus-p2p-core`).
//          Routes (all JSON, all 404 unless the switch below is on):
//            GET  /v1/nexus/p2p/control           status: enabled, options-list SHA-256, option count
//            GET  /v1/nexus/p2p/control/options   the checked options list (ids, kinds, labels, roles, defaults)
//            POST /v1/nexus/p2p/control/args      {role, values, confirmed, force} -> {args: [...]} for setup.sh
//            POST /v1/nexus/p2p/control/join      {text} -> the checked join file's public fields (never the token)
// Switch: off by default. `nexus-runtime serve --enable-p2p-control` (or NEXUS_P2P_CONTROL=1) turns it on, and it
//          stays off whenever the P2P-AI volunteer profile is active (the plan: "never exposed on the p2p-ai
//          volunteer profile").
// Inputs / trust boundaries: request bodies from local callers (the desktop through the management guard).
//          Join files are untrusted documents from another person. The options list is compiled in.
// Outputs: JSON values; errors carry a fixed code and the option id or field name only, never a value or a token.
// Security controls:
//   - Deny by default (NIST AC-3, CM-7): disabled unless switched on; refused on the volunteer profile.
//   - Management routes: every route is in the management prefixes, so the token / Origin / Host guard applies
//     (UNX-API-06, AUD-NEX-01); bodies are capped at 64 KiB here (CWE-400).
//   - No shell (CWE-78/CWE-88): the result is an argument array built from the allow-listed options list; this
//     module never runs it.
//   - Secrets (CWE-532, CWE-200): the join token is never read out; `JoinFile` keeps it private.
//   - Integrity (NIST SI-7): the options list's SHA-256 is computed at load and reported, and a test pins it to
//     the hash recorded by scripts/sync-p2p-core.py (crates/nexus-p2p-core/UPSTREAM.json).
// Dependencies: nexus-p2p-core (the shared P2P-AI desktop core), sha2, serde_json, axum (all already in use).
// =============================================================================

//! Owner-local P2P-AI control routes backed by `nexus-p2p-core`.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::OnceLock;

use axum::body::Bytes;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use nexus_p2p_core::{build_args, Catalog, JoinFile, Request};
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

/// The P2P-AI volunteer options list, compiled in (copied by scripts/sync-p2p-core.py).
const OPTIONS_JSON: &str = include_str!("../../../deploy/volunteer/options.json");
/// Largest accepted body for these routes (a join file is a few KiB; choices are smaller).
pub const MAX_BODY_BYTES: usize = 64 * 1024;

static ENABLED: AtomicBool = AtomicBool::new(false);

/// Turns the routes on for this process (`--enable-p2p-control`).
pub fn enable() {
    ENABLED.store(true, Ordering::SeqCst);
}

/// True when the routes answer: switched on (flag or `NEXUS_P2P_CONTROL=1`) and the volunteer profile is off.
///
/// # Security
/// The volunteer profile serves other people's requests; owner controls must never be reachable there.
pub fn enabled() -> bool {
    let on = ENABLED.load(Ordering::SeqCst)
        || std::env::var("NEXUS_P2P_CONTROL")
            .map(|v| v == "1")
            .unwrap_or(false);
    on && nexus_p2p_profile::active().is_none()
}

/// The checked catalog and the SHA-256 of the text it came from, built once.
fn catalog() -> &'static Result<(Catalog, String), String> {
    static CAT: OnceLock<Result<(Catalog, String), String>> = OnceLock::new();
    CAT.get_or_init(|| {
        let sha = hex(&Sha256::digest(OPTIONS_JSON.as_bytes()));
        // SECURITY: the list is checked like any input (unknown keys, bad patterns, duplicate ids refuse it).
        Catalog::from_json(OPTIONS_JSON)
            .map(|c| (c, sha))
            .map_err(|e| format!("{e:?}"))
    })
}

/// SHA-256 of the compiled-in options list (lowercase hex).
pub fn options_sha256() -> String {
    hex(&Sha256::digest(OPTIONS_JSON.as_bytes()))
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn refuse(status: StatusCode, code: &str, msg: &str) -> Response {
    (status, Json(json!({ "error": msg, "code": code }))).into_response()
}

fn not_found() -> Response {
    refuse(
        StatusCode::NOT_FOUND,
        "p2p_control_off",
        "P2P control is off; start the runtime with --enable-p2p-control",
    )
}

fn catalog_or_error() -> Result<&'static Catalog, Box<Response>> {
    match catalog() {
        Ok((c, _)) => Ok(c),
        // SECURITY: fail closed with a fixed message; the detail stays out of the response (CWE-209).
        Err(_) => Err(Box::new(refuse(
            StatusCode::INTERNAL_SERVER_ERROR,
            "options_list_invalid",
            "the compiled-in P2P-AI options list did not pass its checks",
        ))),
    }
}

/// Parses a capped JSON body.
fn parse_body<T: for<'de> Deserialize<'de>>(body: &Bytes) -> Result<T, Box<Response>> {
    if body.len() > MAX_BODY_BYTES {
        return Err(Box::new(refuse(
            StatusCode::PAYLOAD_TOO_LARGE,
            "body_too_large",
            "the request body is over 64 KiB",
        )));
    }
    serde_json::from_slice(body).map_err(|_| {
        Box::new(refuse(
            StatusCode::BAD_REQUEST,
            "bad_json",
            "the body is not the expected JSON",
        ))
    })
}

/// `GET /v1/nexus/p2p/control`: whether the routes are on, and the options list's identity.
pub async fn handle_status() -> Response {
    if !enabled() {
        return not_found();
    }
    match catalog() {
        Ok((c, sha)) => Json(json!({
            "enabled": true,
            "options_sha256": sha,
            "options": c.options.len(),
            "groups": c.groups.len(),
            "source": "P2P-AI deploy/volunteer/options.json (crates/nexus-p2p-core/UPSTREAM.json)",
        }))
        .into_response(),
        Err(_) => catalog_or_error()
            .err()
            .map(|r| *r)
            .unwrap_or_else(not_found),
    }
}

/// `GET /v1/nexus/p2p/control/options`: the options a person can choose, for the desktop form.
pub async fn handle_options() -> Response {
    if !enabled() {
        return not_found();
    }
    let cat = match catalog_or_error() {
        Ok(c) => c,
        Err(r) => return *r,
    };
    let options: Vec<Value> = cat
        .options
        .iter()
        .map(|o| {
            json!({
                "id": o.id,
                "kind": format!("{:?}", o.kind).to_ascii_lowercase(),
                "group": o.group,
                "label": o.label,
                "hint": o.hint,
                "roles": o.roles,
                "default": o.default,
                "recommended": o.recommended,
                "choices": o.choices.iter().map(|c| c.value.clone()).collect::<Vec<_>>(),
                "experimental": o.experimental,
                // SECURITY: an option that opens something to other people is marked so the UI asks twice.
                "opens": o.opens,
            })
        })
        .collect();
    Json(json!({ "options": options, "options_sha256": options_sha256() })).into_response()
}

/// Body of `POST /v1/nexus/p2p/control/args`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ArgsBody {
    /// `both`, `node` or `gateway`.
    pub role: String,
    /// Option id to value; options left out keep their default.
    #[serde(default)]
    pub values: BTreeMap<String, Value>,
    /// Ids of options with `opens` that the person confirmed a second time.
    #[serde(default)]
    pub confirmed: BTreeSet<String>,
    /// Replace existing setup files (`--force`).
    #[serde(default)]
    pub force: bool,
}

/// `POST /v1/nexus/p2p/control/args`: the setup argument array for the person's choices.
///
/// # Security
/// Every value is checked against the allow-listed options list by `build_args` (type, choices, range, pattern,
/// role, `requires`, confirmation of `opens`); the answer names the option id only (CWE-20, CWE-209).
pub async fn handle_args(body: Bytes) -> Response {
    if !enabled() {
        return not_found();
    }
    let cat = match catalog_or_error() {
        Ok(c) => c,
        Err(r) => return *r,
    };
    let b: ArgsBody = match parse_body(&body) {
        Ok(b) => b,
        Err(r) => return *r,
    };
    if !matches!(b.role.as_str(), "both" | "node" | "gateway") {
        return refuse(
            StatusCode::BAD_REQUEST,
            "bad_role",
            "role must be both, node or gateway",
        );
    }
    let req = Request {
        role: b.role,
        values: b.values,
        confirmed: b.confirmed,
        force: b.force,
    };
    match build_args(cat, &req) {
        Ok(args) => {
            Json(json!({ "args": args, "program": "deploy/volunteer/setup.sh" })).into_response()
        }
        Err(e) => refuse(StatusCode::BAD_REQUEST, "choice_refused", &e.to_string()),
    }
}

/// Body of `POST /v1/nexus/p2p/control/join`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct JoinBody {
    /// The text of a `.p2pjoin` file.
    pub text: String,
}

/// `POST /v1/nexus/p2p/control/join`: checks a join file and returns what the person needs to decide.
///
/// # Security
/// The file is untrusted. `JoinFile::parse` checks size, format, expiry, the gateway URL, TLS pins and the CA;
/// the token never leaves the parsed value (CWE-532). Nothing is written to disk here.
pub async fn handle_join(body: Bytes) -> Response {
    if !enabled() {
        return not_found();
    }
    let b: JoinBody = match parse_body(&body) {
        Ok(b) => b,
        Err(r) => return *r,
    };
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    match JoinFile::parse(&b.text, now) {
        Ok(j) => Json(json!({
            "gateway_id": j.gateway_id,
            "gateway_url": j.gateway_url,
            "gateway_pubkey_hex": j.gateway_pubkey_hex,
            "tls_pins": j.tls_pins,
            "has_ca": j.ca_pem.is_some(),
            "reach_relays": j.reach_relays,
            "reach_rendezvous": j.reach_rendezvous,
            "expires_unix": j.expires_unix,
            "role": j.role,
        }))
        .into_response(),
        Err(e) => refuse(StatusCode::BAD_REQUEST, "join_refused", &e.to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compiled_options_list_passes_its_checks_and_matches_the_recorded_copy() {
        let (cat, sha) = catalog().as_ref().expect("options list");
        assert!(!cat.options.is_empty());
        let rec: Value =
            serde_json::from_str(include_str!("../../nexus-p2p-core/UPSTREAM.json")).unwrap();
        // SECURITY (NIST SI-7): the list compiled in here is the one the sync script recorded from P2P-AI.
        assert_eq!(
            rec["upstream_sha256"]["deploy/volunteer/options.json"],
            Value::String(sha.clone())
        );
    }

    #[test]
    fn args_body_refuses_unknown_fields() {
        assert!(serde_json::from_str::<ArgsBody>(r#"{"role":"node","shell":"rm -rf /"}"#).is_err());
    }
}
