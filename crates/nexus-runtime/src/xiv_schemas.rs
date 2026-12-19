//! Runtime route table for the Domain XIV API-shape columns (`xiv_api_shape.rs`, column 1 schema validation).
//!
//! # Purpose
//! Lists every Domain XIV grid route this runtime serves together with the request type its handler deserialises,
//! so the strict-validation middleware and `GET /v1/nexus/layer/openapi.json` use the handler's own type as the schema
//! (no hand-written copy that could drift). Routes whose handler reads an untyped `serde_json::Value` get a small
//! typed mirror here (`*Body`), written from what that handler actually reads.
//!
//! # Trust boundaries
//! None of its own: these are type descriptions. Validation happens in `xiv_api_shape::api_shape_middleware`.
//!
//! # Security controls
//! Allow-list input validation for every grid route (OWASP ASVS V5.1.3, CWE-20). Mirrors use
//! `deny_unknown_fields`, so a strict caller cannot smuggle extra fields past them either.
//!
//! # Dependencies
//! `serde` only.

use serde::Deserialize;

use serde_json::{json, Value};

use crate::xiv_api_shape::{
    check_json, get, get_q, optional_body_of, post, tagged_union, trace_schema, BodySpec, RouteSpec,
};

/// A route that takes no JSON fields: `{}` or an empty body.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Empty {}

/// `POST /v1/nexus/sweeps/{id}/steer` body (the handler reads `slices`).
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
#[allow(dead_code)]
pub struct SteerBody {
    slices: Vec<usize>,
}

/// `POST /v1/nexus/sweeps/{id}/import-checkpoint` body in its wrapped form (`{"bundle": ...}`), the one strict
/// callers must use; the handler also accepts a bare bundle for older clients.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
#[allow(dead_code)]
pub struct ImportCheckpointBody {
    bundle: crate::fourth_mode_sweep_engine::SweepMigrationBundle,
}

/// Query of `GET /v1/nexus/models/manifest` (the handler reads `carve_id`).
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
#[allow(dead_code)]
pub struct ManifestQuery {
    carve_id: Option<String>,
}

/// Query of `GET /v1/nexus/sweeps/{id}/certificate` (the handler reads `codebase_merkle_root`).
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
#[allow(dead_code)]
pub struct CertificateQuery {
    codebase_merkle_root: Option<String>,
}

/// Strict check of the binary `NXLP` v2 latent packet: the bus's own decoder (magic, checksum, lengths, no trailing bytes).
fn latent_check(b: &[u8]) -> Result<(), String> {
    crate::latent_bus::LatentPacket::decode(b)
        .map(|_| ())
        .map_err(|e| e.to_string())
}

/// `POST /v1/nexus/slices/configure`: the handler flattens `SliceSwarmConfig` and adds `custom_quorum_id`; serde reads a
/// flattened struct as an open map, so the closed schema is built from the flattened type plus that one field.
fn slices_configure_schema() -> Value {
    let mut s = trace_schema::<crate::fourth_mode::SliceSwarmConfig>();
    if let Some(p) = s.get_mut("properties").and_then(Value::as_object_mut) {
        p.insert(
            "custom_quorum_id".into(),
            json!({"anyOf": [{"type": "string"}, {"type": "null"}]}),
        );
    }
    s
}

// Mirrors of the internally tagged mesh enums' variants (schema only; the real enums still do the final check).
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
#[allow(dead_code)]
struct PeersRevoke {
    peer: String,
    #[serde(default)]
    reason: Option<String>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
#[allow(dead_code)]
struct PeersApplyTombstone {
    tombstone: nexus_mesh::store::Tombstone,
}
fn peers_schema() -> Value {
    tagged_union(
        "action",
        &[
            ("revoke", trace_schema::<PeersRevoke>),
            ("apply_tombstone", trace_schema::<PeersApplyTombstone>),
        ],
    )
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
#[allow(dead_code)]
struct SyncDigest {
    namespace: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
#[allow(dead_code)]
struct SyncDelta {
    namespace: String,
    peer: String,
    buckets: Vec<String>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
#[allow(dead_code)]
struct SyncImport {
    sender: String,
    items: Vec<nexus_mesh::store::WireItem>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
#[allow(dead_code)]
struct SyncExportBundle {
    namespace: String,
    #[serde(default)]
    since_root: Option<String>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
#[allow(dead_code)]
struct SyncImportBundle {
    bundle_b64: String,
}
fn sync_schema() -> Value {
    tagged_union(
        "op",
        &[
            ("digest", trace_schema::<SyncDigest>),
            ("delta", trace_schema::<SyncDelta>),
            ("import", trace_schema::<SyncImport>),
            ("export_bundle", trace_schema::<SyncExportBundle>),
            ("import_bundle", trace_schema::<SyncImportBundle>),
        ],
    )
}

// `POST /v1/nexus/verify/proof`: the handler flattens oracle-specific fields into an untyped map and reads them per oracle
// (`fourth_mode_routes::run_oracle`). These mirrors list exactly the fields each oracle reads.
macro_rules! oracle {
    ($name:ident { $($f:ident : $t:ty),* $(,)? }) => {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        #[allow(dead_code)]
        struct $name {
            oracle: String,
            $(#[serde(default)] $f: $t,)*
        }
    };
}
oracle!(MathTrap { expr: String, expect: Option<f64> });
oracle!(RegexVerify { pattern: String, positives: Option<Vec<String>>, negatives: Option<Vec<String>> });
oracle!(JsonPatchOracle { doc: Value, patch: Value, expect: Option<Value> });
oracle!(SqliteExplain {
    schema: String,
    query: String
});
oracle!(HashTrap { op: Value, input: String, expect: Option<String> });
oracle!(TemporalTrap {
    cron: String,
    after: String
});
oracle!(DiagramVerify {
    kind: Value,
    source: String
});
oracle!(CitationVerify { text: String, artifacts: Option<std::collections::BTreeMap<String, String>> });
oracle!(SatSolver { num_vars: u64, clauses: Vec<Vec<i32>> });
oracle!(AstParse { code: String });

fn proof_schema() -> Value {
    tagged_union(
        "oracle",
        &[
            ("math_trap", trace_schema::<MathTrap>),
            ("regex_verify", trace_schema::<RegexVerify>),
            ("json_patch", trace_schema::<JsonPatchOracle>),
            ("sqlite_explain", trace_schema::<SqliteExplain>),
            ("hash_trap", trace_schema::<HashTrap>),
            ("temporal_trap", trace_schema::<TemporalTrap>),
            ("diagram_verify", trace_schema::<DiagramVerify>),
            ("citation_verify", trace_schema::<CitationVerify>),
            ("sat_solver", trace_schema::<SatSolver>),
            ("ast_parse", trace_schema::<AstParse>),
        ],
    )
}

/// Strict check for `verify/proof`: the handler's own type, then the mirror of the named oracle (unknown oracle refused).
fn proof_check(b: &[u8]) -> Result<(), String> {
    check_json::<crate::fourth_mode_routes::ProofBody>(b)?;
    let v: Value = serde_json::from_slice(b).map_err(|e| e.to_string())?;
    match v.get("oracle").and_then(Value::as_str).unwrap_or("") {
        "math_trap" => check_json::<MathTrap>(b),
        "regex_verify" => check_json::<RegexVerify>(b),
        "json_patch" => check_json::<JsonPatchOracle>(b),
        "sqlite_explain" => check_json::<SqliteExplain>(b),
        "hash_trap" => check_json::<HashTrap>(b),
        "temporal_trap" => check_json::<TemporalTrap>(b),
        "diagram_verify" => check_json::<DiagramVerify>(b),
        "citation_verify" => check_json::<CitationVerify>(b),
        "sat_solver" => check_json::<SatSolver>(b),
        "ast_parse" => check_json::<AstParse>(b),
        _ => Err("unknown variant `oracle`".into()),
    }
}

/// A POST route whose schema is built by `schema` and checked by `check`.
fn post_custom(
    pattern: &'static str,
    summary: &'static str,
    check: fn(&[u8]) -> Result<(), String>,
    schema: fn() -> Value,
) -> RouteSpec {
    RouteSpec {
        method: "POST",
        pattern,
        body: Some(BodySpec {
            check,
            schema,
            optional: false,
        }),
        query: None,
        raw_check: None,
        summary,
    }
}

/// Every runtime-served grid route (Domain XIV deep grid index in the comment) with its request type.
pub fn runtime_routes() -> Vec<RouteSpec> {
    use crate::{
        fourth_mode_api as fma, fourth_mode_xiv_api as fxa, mesh_routes as mesh, server as srv,
        xiv_growth as gro, xiv_models as mdl,
    };
    use crate::{xiv_routes as r1, xiv_routes2 as r2, xiv_routes3 as r3, xiv_routes4 as r4};
    let sweep_action = |pattern: &'static str, summary: &'static str| RouteSpec {
        body: Some(optional_body_of::<Empty>()),
        ..post::<Empty>(pattern, summary)
    };
    vec![
        post_custom(
            "/v1/nexus/slices/configure",
            "configure M x B active slices and the quorum topology",
            check_json::<srv::SlicesConfigureInput>,
            slices_configure_schema,
        ), // 0
        get(
            "/v1/nexus/slices/telemetry",
            "live per-slice RAM / page-fault / token velocity",
        ), // 1
        post::<r4::ResizeRequest>(
            "/v1/nexus/slices/resize-inflight",
            "resize a running sweep's concurrency between steps",
        ), // 2
        post::<crate::xiv_pin::PinRequest>(
            "/v1/nexus/slices/pin",
            "pin, unpin or list DRAM-locked Micro-Cell clusters",
        ), // 3
        post::<fma::CarveRequest>("/v1/nexus/models/carve", "carve a sub-model"), // 4
        post::<fma::MergeDeltaRequest>("/v1/nexus/models/merge-delta", "merge a weight delta"), // 5
        get_q::<ManifestQuery>(
            "/v1/nexus/models/manifest",
            "cell manifest of a carved model",
        ), // 6
        post::<fma::VerifyMerkleRequest>(
            "/v1/nexus/models/verify-merkle",
            "verify a model's Merkle tree",
        ), // 7
        post::<srv::StartSweepRequest>("/v1/nexus/sweeps/start", "start a sweep"), // 8
        sweep_action("/v1/nexus/sweeps/:id/pause", "pause a sweep"),              // 9
        sweep_action("/v1/nexus/sweeps/:id/resume", "resume a sweep"),            // 10
        get_q::<fma::HeatmapQuery>("/v1/nexus/sweeps/:id/heatmap", "SSE heatmap of a sweep"), // 11
        sweep_action(
            "/v1/nexus/sweeps/:id/export-checkpoint",
            "export a sweep migration bundle",
        ), // 12
        post::<ImportCheckpointBody>(
            "/v1/nexus/sweeps/:id/import-checkpoint",
            "import a sweep migration bundle",
        ), // 13
        post::<SteerBody>(
            "/v1/nexus/sweeps/:id/steer",
            "re-rank the next slices of a sweep",
        ), // 14
        get_q::<CertificateQuery>(
            "/v1/nexus/sweeps/:id/certificate",
            "audit certificate of a sweep",
        ), // 15
        post::<srv::StateForkRequest>("/v1/nexus/state/fork", "fork cognitive state"), // 16
        post::<srv::StateRevertRequest>("/v1/nexus/state/revert", "revert cognitive state"), // 17
        post::<srv::StateCheckoutRequest>("/v1/nexus/state/checkout", "check out a state commit"), // 18
        post::<srv::StateDiffRequest>("/v1/nexus/state/diff", "diff two state commits"), // 19
        post::<srv::StateMergeRequest>("/v1/nexus/state/merge", "merge two state commits"), // 20
        get("/v1/nexus/state/commits", "list state commits"),                            // 21
        post::<r3::RegistersRequest>("/v1/nexus/state/registers", "read / write state registers"), // 22
        RouteSpec {
            body: Some(optional_body_of::<Empty>()),
            ..post::<Empty>("/v1/nexus/state/suspend-idle", "suspend idle state now")
        }, // 23
        get_q::<srv::LedgerQuery>("/v1/nexus/datasets/ledger", "dataset ledger"), // 24
        post::<srv::DatasetAppendRequest>("/v1/nexus/datasets/append", "append dataset rows"), // 25
        post::<r3::ExportEvalRequest>("/v1/nexus/datasets/export-eval", "export an eval set"), // 26
        post::<r3::CompactRequest>("/v1/nexus/datasets/compact", "compact a dataset"), // 27
        post::<gro::ConsolidateRequest>("/v1/nexus/growth/consolidate", "consolidate growth"), // 28
        post::<gro::MitosisRequest>("/v1/nexus/growth/mitosis", "split a cell"),  // 29
        post::<gro::ApoptosisRequest>("/v1/nexus/growth/apoptosis", "retire a cell"), // 30
        post::<gro::UnlearnRequest>("/v1/nexus/growth/unlearn", "unlearn by lineage or peer"), // 31
        get(
            "/v1/nexus/growth/stacktrace/:response_id",
            "cell stack trace of a response",
        ), // 32
        post::<gro::BisectRequest>("/v1/nexus/growth/bisect", "bisect a regression"), // 33
        post::<r4::CompileRulesRequest>(
            "/v1/nexus/growth/compile-rules",
            "compile rules into cells",
        ), // 34
        get("/v1/nexus/growth/certificate", "growth certificate"),                // 35
        post::<mdl::ConvertStream>("/v1/nexus/convert/stream", "SSE model conversion"), // 36
        get(
            "/v1/nexus/convert/:job_id/scorecard",
            "conversion scorecard",
        ), // 37
        post::<mdl::ExportLegacyRequest>(
            "/v1/nexus/convert/export-legacy",
            "export to a legacy format",
        ), // 38
        post::<crate::xiv_linearize::LinearizeRequest>(
            "/v1/nexus/convert/linearize-ssm",
            "distil attention layers into O(1)-state SSM blocks",
        ), // 39
        post::<gro::HarvestRequest>("/v1/nexus/harvest/teacher", "harvest from a teacher"), // 40
        post::<r4::MultiTeacherRequest>(
            "/v1/nexus/harvest/multi-teacher",
            "multi-teacher consensus harvest",
        ), // 41
        post::<mdl::GraftRequest>("/v1/nexus/chimera/graft", "graft layers"),     // 42
        post::<r3::AlignVocabRequest>("/v1/nexus/chimera/align-vocab", "align two vocabularies"), // 43
        get("/v1/nexus/mesh/config", "mesh configuration"), // 44
        post_custom(
            "/v1/nexus/mesh/peers",
            "revoke a peer / apply a tombstone",
            check_json::<mesh::PeersPost>,
            peers_schema,
        ), // 45
        post_custom(
            "/v1/nexus/mesh/sync",
            "mesh sync step",
            check_json::<mesh::SyncPost>,
            sync_schema,
        ), // 46
        post::<mesh::ConsultPost>("/v1/nexus/mesh/consult", "consult the mesh"), // 47
        post::<mesh::TombstonePost>("/v1/nexus/mesh/tombstone", "issue a tombstone"), // 48
        get_q::<mesh::AuditQuery>("/v1/nexus/mesh/audit", "mesh audit log"), // 49
        post::<mesh::SkillExport>("/v1/nexus/skills/export", "export a skill pack"), // 50
        post::<mesh::SkillBytes>("/v1/nexus/skills/import", "import a skill pack"), // 51
        post::<r3::ComposeRequest>("/v1/nexus/skills/compose", "compose skills"), // 52
        post::<crate::fourth_mode_routes::CustomTrap>(
            "/v1/nexus/contracts/trap",
            "register a declarative trap",
        ), // 65
        post::<r4::GrammarRequest>(
            "/v1/nexus/contracts/grammar",
            "compile a JSON-Schema grammar mask",
        ), // 66
        post_custom(
            "/v1/nexus/verify/proof",
            "run a verification oracle",
            proof_check,
            proof_schema,
        ), // 67
        RouteSpec {
            method: "POST",
            pattern: "/v1/nexus/latent/exchange",
            body: None,
            query: None,
            raw_check: Some(latent_check),
            summary: "exchange a binary latent packet",
        }, // 68
        post::<r2::PipeExecute>("/v1/nexus/pipe/execute", "execute a slice pipe"), // 69
        post::<fxa::StatePatchRequest>(
            "/v1/nexus/stream/state-patch",
            "SSE RFC 6902 state patches",
        ), // 70
        post::<r2::WorkspaceCreate>("/v1/nexus/workspaces/create", "create a workspace"), // 71
        post::<r2::DaemonSubscribe>("/v1/nexus/daemon/subscribe", "subscribe to daemon events"), // 72
        get_q::<r1::CalibrationQuery>(
            "/v1/nexus/epistemic/calibration",
            "epistemic calibration report",
        ), // 73
        post::<fxa::DebugRequest>("/v1/nexus/debug/breakpoint", "set a debug breakpoint"), // 74
        post::<r1::CanaryRequest>("/v1/nexus/eval/canary", "run the canary suite"),        // 75
        post::<fxa::TunerRequest>("/v1/nexus/tuner/profile", "profile the tuner"),         // 76
        post::<crate::repro_route::ReproPackRequest>(
            "/v1/nexus/repro/pack",
            "pack a repro capsule",
        ), // 77
        get_q::<fxa::AtlasQuery>("/v1/nexus/atlas/map", "atlas map"),                      // 78
        post::<gro::PackName>("/v1/nexus/engrams/mount", "mount an engram pack"),          // 79
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every JSON route's schema is a closed object traced from its handler type, and its generated example is accepted
    /// by that same type (so strict mode never refuses a well-formed request).
    #[test]
    fn every_runtime_route_has_a_closed_traced_schema() {
        let st = crate::xiv_api_shape::ApiShapeState::from_env();
        st.register(runtime_routes());
        let mut report = Vec::new();
        for r in runtime_routes() {
            let Some(b) = r.body else { continue };
            let s = st.schema_for(&r).unwrap();
            let closed = s.get("additionalProperties") == Some(&serde_json::json!(false))
                || s["anyOf"].as_array().map_or(false, |a| {
                    a.iter()
                        .all(|b| b.get("additionalProperties") == Some(&serde_json::json!(false)))
                });
            let valid = s.get("x-nexus-example-valid") == Some(&serde_json::json!(true));
            let _ = b;
            if !closed || !valid {
                report.push(format!(
                    "{} {} closed={closed} valid={valid} schema={}",
                    r.method,
                    r.pattern,
                    s.to_string().chars().take(300).collect::<String>()
                ));
            }
        }
        assert!(report.is_empty(), "{}", report.join("\n"));
    }
}
