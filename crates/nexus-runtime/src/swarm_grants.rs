//! File: crates/nexus-runtime/src/swarm_grants.rs
//!
//! Purpose: the runtime half of swarm grants (ADR-038 E10 / E9d in P2P-AI; `docs/features/swarm-grants.md`). The
//! P2P-AI node beside this runtime relays grants its gateway signed; the runtime verifies them against the issuer
//! keys the user pinned in `swarm.json` and holds them in one process-wide [`GrantStore`] that the swarm's stage and
//! topic servers check on every request. Routes (p2p-ai profile only, bearer token checked by the profile gate):
//! - `GET  /nexus/p2p/swarm`: this node's swarm key, switches, joined models (with layer counts) and live grants;
//! - `POST /nexus/p2p/swarm/grant`: `{"grant": "<canonical JSON>", "sig": "<hex>"}`;
//! - `POST /nexus/p2p/swarm/revoke`: `{"grant_id": "<32 hex>"}`;
//! - `POST /nexus/p2p/swarm/generate`: a staged generation that must be covered by a live grant naming this node as
//!   head (body as `POST /v1/nexus/swarm/generate`).
//!
//! Inputs/outputs and trust boundaries: request bodies from the loopback node (untrusted bytes), the user's swarm
//! settings file (pinned issuers, accept switch) and the running swarm manager (own key, joined models).
//!
//! Security controls:
//! - NIST AC-3 / CM-7: deny by default. Every route answers 404 while the p2p-ai profile is off; grants are refused
//!   while `grants.accept` is off or no issuer is pinned; the swarm, consent and kill switch still decide everything
//!   else.
//! - CWE-347 / CWE-294 / CWE-613: `nexus_swarm::grant::verify_with_policy` (pinned issuer, Ed25519, canonical form,
//!   window) and the store's replay list; this node must be a member, and must hold the granted model (CWE-863).
//! - CWE-295: with the post-quantum requirement on, the ML-DSA-65 key of a grant must be pinned too; while none is
//!   pinned, every grant is refused. `GET /nexus/p2p/swarm` shows both facts (`grants_require_pq`,
//!   `grants_pq_pinned`), so the reason can be found.
//! - CWE-400: 24 KiB body cap for grants (`grant::MAX_ENVELOPE_BYTES`); the profile gate caps every body and concurrent request.
//! - CWE-200 / CWE-209: status shows member counts, never other members' keys; errors are fixed codes.
//! - NIST AU-2 / CWE-117: accepted, refused and revoked grants are fixed-text security events.
//!
//! Dependencies: nexus-swarm (grant, manager), axum, serde_json.

use std::sync::{Arc, OnceLock};

use axum::body::Bytes;
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use nexus_swarm::grant::{self, GrantError, GrantKind, GrantStore};
use nexus_swarm::manager::JoinedModel;
use nexus_swarm::settings as ss;
use serde::Deserialize;
use serde_json::json;

use crate::server::RuntimeAppState;

/// The process-wide grant store (shared with the swarm manager, which survives restarts of the manager).
pub fn store() -> Arc<GrantStore> {
    static STORE: OnceLock<Arc<GrantStore>> = OnceLock::new();
    Arc::clone(STORE.get_or_init(|| Arc::new(GrantStore::new())))
}

fn record(kind: crate::security_events::EventKind, cause: &str) {
    crate::security_events::record(kind, "swarm-grant", cause, "");
}

fn now() -> i64 {
    nexus_swarm::discovery::unix_now() as i64
}

fn refuse(code: StatusCode, error: &str) -> Response {
    (code, Json(json!({"ok": false, "error": error}))).into_response()
}

/// 404 unless the p2p-ai profile is on (these routes exist only for the local P2P-AI node).
fn profile_off() -> Option<Response> {
    nexus_p2p_profile::active()
        .is_none()
        .then(|| refuse(StatusCode::NOT_FOUND, "not found"))
}

/// The user's swarm settings, or the safe defaults (everything off) when missing or invalid (fail closed).
pub(crate) fn settings() -> ss::SwarmSettings {
    crate::swarm_api::default_settings_path()
        .and_then(|p| ss::load(&p).ok())
        .unwrap_or_default()
}

/// `GET /nexus/p2p/swarm`: what the local node reports to its gateway as `nexus_native.swarm`.
///
/// # Security
/// Profile token required (profile gate). Lists this node's own key and models only; grants as id, kind, member
/// count and expiry (CWE-200).
pub async fn handle_status() -> Response {
    if let Some(r) = profile_off() {
        return r;
    }
    let s = settings();
    let sw = s.switches(false);
    let live = crate::swarm_node::with_manager(|m| (m.node_key(), m.joined_models()));
    let Some((key, models)) = live else {
        return Json(json!({"ok": true, "running": false})).into_response();
    };
    let models: Vec<_> = models.iter().take(16).map(|m| json!({"swarm_id": hex::encode(m.swarm), "base_sha256": hex::encode(m.base), "name": m.name, "layers": m.layers})).collect();
    Json(json!({
        "ok": true,
        "running": true,
        "key": hex::encode(key),
        "inference": sw.inference.is_some(),
        "training": sw.training.is_some() && sw.share_nxu,
        "grants_accept": !s.grant_issuers().is_empty(),
        "grants_require_pq": s.grant_require_pq(),
        "grants_pq_pinned": s.grant_pq_issuers().len(),
        // P2P-AI ADR-039 M6 option B: grantless head-only runs allowed (owner opt-in, needs grants on).
        "own_peering": s.own_peering_head(),
        "models": models,
        "grants": store().summary(now()),
    }))
    .into_response()
}

/// Largest grant request body.
const MAX_GRANT_BODY: usize = grant::MAX_ENVELOPE_BYTES;

fn grant_status(e: GrantError) -> StatusCode {
    match e {
        GrantError::NotAccepted | GrantError::IssuerNotPinned | GrantError::NotMember => {
            StatusCode::FORBIDDEN
        }
        GrantError::Replayed => StatusCode::CONFLICT,
        GrantError::Full => StatusCode::TOO_MANY_REQUESTS,
        GrantError::TooLarge => StatusCode::PAYLOAD_TOO_LARGE,
        GrantError::ModelNotHere => StatusCode::NOT_FOUND,
        _ => StatusCode::UNPROCESSABLE_ENTITY,
    }
}

/// Verify `body` and hold the grant. Split out for tests.
///
/// # Errors
/// A fixed [`GrantError`].
pub fn accept_grant(
    body: &[u8],
    issuers: &[[u8; 32]],
    own: &[u8; 32],
    models: &[JoinedModel],
    store: &GrantStore,
    now: i64,
) -> Result<grant::Grant, GrantError> {
    accept_grant_with_pq(
        body,
        issuers,
        &[],
        nexus_pq_sign::Policy::from_env(),
        own,
        models,
        store,
        now,
    )
}

/// Verify `body` (v1 or v2 hybrid Ed25519 + ML-DSA-65, `NTI-106` part 2) and hold the grant.
#[allow(clippy::too_many_arguments)]
pub fn accept_grant_with_pq(
    body: &[u8],
    issuers: &[[u8; 32]],
    pq_issuers: &[String],
    policy: nexus_pq_sign::Policy,
    own: &[u8; 32],
    models: &[JoinedModel],
    store: &GrantStore,
    now: i64,
) -> Result<grant::Grant, GrantError> {
    if issuers.is_empty() {
        return Err(GrantError::NotAccepted);
    }
    if body.len() > MAX_GRANT_BODY {
        return Err(GrantError::TooLarge);
    }
    let g = grant::verify_with_policy(body, issuers, pq_issuers, own, now, policy)?;
    // SECURITY: the grant must be about a model this node actually serves in the swarm (CWE-863): for inference the
    // swarm id and its base digest, for training a joined model with that base.
    let held = match (g.kind, g.swarm_id) {
        (GrantKind::Inference, Some(sid)) => models
            .iter()
            .any(|m| m.swarm == sid && m.base == g.model_sha256),
        (GrantKind::Training, None) => models.iter().any(|m| m.base == g.model_sha256),
        _ => false,
    };
    if !held {
        return Err(GrantError::ModelNotHere);
    }
    store.accept(g.clone(), now)?;
    Ok(g)
}

/// `POST /nexus/p2p/swarm/grant`.
///
/// # Security
/// See the module header; the decision is recorded either way (NIST AU-2).
pub async fn handle_grant(body: Bytes) -> Response {
    if let Some(r) = profile_off() {
        return r;
    }
    let s = settings();
    let issuers = s.grant_issuers();
    let pq_issuers = s.grant_pq_issuers();
    let policy = nexus_pq_sign::Policy {
        require_pq: s.grant_require_pq(),
    };
    let live = crate::swarm_node::with_manager(|m| (m.node_key(), m.joined_models()));
    let Some((own, models)) = live else {
        return refuse(StatusCode::CONFLICT, "swarm is not running");
    };
    match accept_grant_with_pq(
        &body,
        &issuers,
        &pq_issuers,
        policy,
        &own,
        &models,
        &store(),
        now(),
    ) {
        Ok(g) => {
            record(
                crate::security_events::EventKind::ExposureChange,
                "swarm-grant-accepted",
            );
            Json(json!({"ok": true, "grant_id": hex::encode(g.grant_id), "kind": g.kind.as_str(), "expires": g.expires, "members": g.members.len()})).into_response()
        }
        Err(e) => {
            let kind = if matches!(e, GrantError::BadSignature | GrantError::NotCanonical) {
                crate::security_events::EventKind::IntegrityFailure
            } else {
                crate::security_events::EventKind::Refusal
            };
            record(kind, "swarm-grant-refused");
            refuse(grant_status(e), &e.to_string())
        }
    }
}

/// Body of `POST /nexus/p2p/swarm/revoke`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RevokeRequest {
    pub grant_id: String,
}

/// `POST /nexus/p2p/swarm/revoke`: end a grant early (its id stays on the replay list).
pub async fn handle_revoke(Json(req): Json<RevokeRequest>) -> Response {
    if let Some(r) = profile_off() {
        return r;
    }
    let Some(id) = grant::parse_grant_id(&req.grant_id) else {
        return refuse(
            StatusCode::UNPROCESSABLE_ENTITY,
            "grant_id must be 32 lowercase hex characters",
        );
    };
    let held = store().revoke(&id);
    if held {
        record(
            crate::security_events::EventKind::ExposureChange,
            "swarm-grant-revoked",
        );
    }
    Json(json!({"ok": true, "revoked": held})).into_response()
}

/// `POST /nexus/p2p/swarm/generate`: staged generation for the local node, only under a live grant naming this node
/// as head, or as a grantless "head only" run when the owner turned on `grants.own_peering` (both checked in
/// `swarm_node::stage_generate`). The p2p profile and its token gate apply either way.
pub async fn handle_generate(
    State(state): State<Arc<RuntimeAppState>>,
    Json(req): Json<crate::swarm_node::StageGenerateRequest>,
) -> Response {
    if let Some(r) = profile_off() {
        return r;
    }
    crate::swarm_node::run_stage_generate(&state, req, true).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use ring::signature::{Ed25519KeyPair, KeyPair};

    fn kp(seed: u8) -> Ed25519KeyPair {
        Ed25519KeyPair::from_seed_unchecked(&[seed; 32]).unwrap()
    }

    fn pk(k: &Ed25519KeyPair) -> [u8; 32] {
        k.public_key().as_ref().try_into().unwrap()
    }

    fn signed(iss: &Ed25519KeyPair, g: &grant::Grant) -> Vec<u8> {
        let text = grant::canonical(g);
        let mut msg = grant::GRANT_DOMAIN.to_vec();
        msg.extend_from_slice(text.as_bytes());
        serde_json::to_vec(&json!({"grant": text, "sig": hex::encode(iss.sign(&msg).as_ref())}))
            .unwrap()
    }

    #[test]
    fn grants_need_pinned_issuer_membership_and_the_model() {
        let (iss, head, me) = (kp(1), kp(2), kp(3));
        let g = grant::Grant {
            kind: GrantKind::Inference,
            grant_id: [1; 16],
            gateway_id: "gw".into(),
            issuer: pk(&iss),
            model_sha256: [5; 32],
            swarm_id: Some([6; 32]),
            members: vec![
                grant::Member {
                    key: pk(&head),
                    role: grant::Role::Head,
                    layers: Some((0, 12)),
                },
                grant::Member {
                    key: pk(&me),
                    role: grant::Role::Stage,
                    layers: Some((12, 24)),
                },
            ],
            trust: "public".into(),
            not_before: 1_000,
            expires: 1_600,
            nonce: [7; 16],
            single_use: true,
        };
        let body = signed(&iss, &g);
        let store = GrantStore::new();
        let jm = |swarm: [u8; 32], base: [u8; 32]| JoinedModel {
            swarm,
            base,
            name: "m.gguf".into(),
            layers: 24,
        };
        let models = vec![jm([6; 32], [5; 32])];
        assert_eq!(
            accept_grant(&body, &[], &pk(&me), &models, &store, 1_100),
            Err(GrantError::NotAccepted)
        );
        assert_eq!(
            accept_grant(
                &body,
                &[pk(&iss)],
                &pk(&me),
                &[jm([6; 32], [9; 32])],
                &store,
                1_100
            ),
            Err(GrantError::ModelNotHere)
        );
        assert_eq!(
            accept_grant(&body, &[pk(&iss)], &pk(&head), &[], &store, 1_100),
            Err(GrantError::ModelNotHere)
        );
        assert!(accept_grant(&body, &[pk(&iss)], &pk(&me), &models, &store, 1_100).is_ok());
        assert_eq!(
            accept_grant(&body, &[pk(&iss)], &pk(&me), &models, &store, 1_100),
            Err(GrantError::Replayed)
        );
        assert_eq!(grant_status(GrantError::Replayed), StatusCode::CONFLICT);

        // The post-quantum requirement without a pinned ML-DSA key refuses a hybrid grant whose two signatures are
        // both good: the envelope brings its ML-DSA key itself, so an unpinned key proves nothing (CWE-295).
        let pq = nexus_pq_sign::PqSigningKey::generate().unwrap();
        let v2 = grant::sign_envelope_v2(&iss, &pq, &grant::canonical(&g)).unwrap();
        let require = nexus_pq_sign::Policy { require_pq: true };
        let store = GrantStore::new();
        let try_with = |pins: &[String]| {
            accept_grant_with_pq(
                &v2,
                &[pk(&iss)],
                pins,
                require,
                &pk(&me),
                &models,
                &store,
                1_100,
            )
        };
        assert_eq!(try_with(&[]), Err(GrantError::PqIssuerNotPinned));
        assert!(
            store.summary(1_100).is_empty(),
            "a refused grant is not held"
        );
        assert!(try_with(&[pq.key_id()]).is_ok());
        assert_eq!(
            grant_status(GrantError::PqIssuerNotPinned),
            StatusCode::UNPROCESSABLE_ENTITY
        );
    }
}
