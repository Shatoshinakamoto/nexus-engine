// =============================================================================
// File: crates/nexus-runtime/src/unx_routes.rs
// Purpose: HTTP route handlers for Universal Multi-Modal `.nxm` (`UNX-P1`..`P9`),
//          NEXUS Desktop Redesign (`DR-03`, `DR-05`..`08`, `DR-28`), and `NX-P9`
//          P2P Flow DAG validation & trace inspection on `nexus-runtime`:
//          - `POST /api/show` (`UNX-API-02` Ollama dialect + derived `capabilities`)
//          - `GET  /nexus/models/fit` (`DR-06` / `UNX-DET-13` Will-it-fit calculator)
//          - `POST /nexus/models/label` (`DR-03` / `UNX-SR-09` machine-local "You said" label)
//          - `GET  /nexus/models/stores` (`DR-05` / `UNX-FMT-06..08` / `UNX-DET-15` store/shard/variant scan)
//          - `GET|POST /v1/nexus/offline` (`DR-28` / `UNX-SEC-13` Offline Mode policy)
//          - `GET  /v1/nexus/backends` (`UNX-P3..P8` Backend catalog + MemoryArbiter)
//          - `POST /v1/nexus/composites/{create,verify,add-component,remove-component,relink,compact,rollback}` (`UNX-P2`)
//          - `POST /v1/nexus/production/datasets/import`, `GET|POST /v1/nexus/production/records`,
//            `POST /v1/nexus/production/eu-ai-act-export` (`UNX-P9`)
//          - `POST /v1/nexus/p2p/flows/validate`, `GET /v1/nexus/p2p/flows/traces` (`NX-P9`)
// Security controls:
//   - UNX-SEC-02 / CWE-22: All file operations are strictly confined to
//     `state.models_dir` (via `ApprovedRoot` + `validate_model_name`) with zero
//     arbitrary host filesystem reads.
//   - UNX-SR-09: User labels are stored in machine-local `UserModelLabel` state
//     and never marked `verified`.
//   - UNX-SEC-13: Offline Mode defaults on and blocks network-enabled flags.
// Dependencies: `axum`, `nexus_detect`, `nexus_ollama`, `nexus_p2p_profile`,
//               `crate::{backend_protocol, production, server, tags}`.
// =============================================================================

use axum::extract::{Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use nexus_detect::acquire::{scan_root, ApprovedRoot, Limits};
use nexus_detect::grouping::{group_variant_sets, pair_directory_sidecars};
use nexus_detect::ollama_store::scan_ollama_store;
use nexus_ollama::composite_v21::{
    add_component, compact_composite, create_composite, open_composite, relink_composite,
    remove_component, rollback_composite, verify_composite, ComponentAddInput, ComponentLicense,
    ComponentSource, ComponentStore, CompositeBinding, CompositePipeline, VerifyOptions,
    DEFAULT_CHUNK_SIZE_BYTES,
};
use nexus_p2p_profile::{toposort_flow_dag, FlowExecutionTrace, FlowSpec, FlowStageTraceEvent};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;

use crate::backend_protocol::{builtin_backend_catalog, OfflinePolicyState};
use crate::dataset_formats::format_import_report_json;
use crate::error::RuntimeError;
use crate::production::{
    build_validated_production_record, export_eu_ai_act_modification_record, import_jsonl_dataset,
    import_paired_media_dataset, EvaluationSummary, ProductionDatasetRef, ProductionParentRef,
    ProductionRecordV1, ProductionToolRef,
};
use crate::server::{resolve_model_path, validate_model_name, RuntimeAppState};

fn err_resp(status: StatusCode, msg: impl Into<String>) -> Response {
    (status, Json(json!({ "error": msg.into() }))).into_response()
}

#[allow(clippy::result_large_err)] // RRB-071: style lint accepted, rewriting this code is out of scope for a formatting pass
pub(crate) fn resolve_confined_child(base: &Path, rel: &str) -> Result<PathBuf, Response> {
    let trimmed = rel.trim();
    if trimmed.is_empty() || trimmed.len() > 256 {
        return Err(err_resp(
            StatusCode::BAD_REQUEST,
            "path must be 1..=256 characters",
        ));
    }
    let p = Path::new(trimmed);
    if p.is_absolute() {
        return Err(err_resp(
            StatusCode::FORBIDDEN,
            "absolute paths are forbidden",
        ));
    }
    for c in p.components() {
        if !matches!(c, Component::Normal(_)) {
            return Err(err_resp(
                StatusCode::FORBIDDEN,
                "parent '..' or root path components are forbidden",
            ));
        }
    }
    let canon_base = std::fs::canonicalize(base)
        .map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    let candidate = canon_base.join(p);
    // SECURITY: `exists()` follows links and says no for a link whose target is missing, and a write to that name
    // would then make the target outside the folder. Asking for the entry itself refuses such a link (CWE-59).
    if std::fs::symlink_metadata(&candidate).is_ok() {
        let canon_cand = std::fs::canonicalize(&candidate)
            .map_err(|e| err_resp(StatusCode::BAD_REQUEST, e.to_string()))?;
        if !canon_cand.starts_with(&canon_base) {
            return Err(err_resp(StatusCode::FORBIDDEN, "symlink escape refused"));
        }
        Ok(canon_cand)
    } else {
        Ok(candidate)
    }
}

// =============================================================================
// 1. `POST /api/show` (`UNX-API-02` Ollama-compatible + derived `capabilities`)
// =============================================================================

#[derive(Debug, Deserialize)]
pub struct ApiShowRequest {
    #[serde(default)]
    pub model: Option<String>,
    #[serde(default)]
    pub name: Option<String>,
}

/// Ollama `/api/show` body for a direct-load model, read from its GGUF header (architecture, context length,
/// chat template) or its safetensors `config.json`. `capabilities` lists `completion`, plus `tools` when the chat
/// template mentions tools (Ollama's own rule). A header that cannot be read still gives a minimal body.
///
/// # Security
/// The GGUF reader bounds every count and length (CWE-400, CWE-125); `config.json` is read only up to 1 MiB; only
/// the label and metadata values leave the machine, never paths (CWE-200).
fn direct_show(
    m: &crate::direct_load::DirectModel,
    models_dir: Option<&std::path::Path>,
) -> serde_json::Value {
    use crate::direct_load::DirectSource;
    let (mut family, mut ctx, mut template) = (String::new(), None::<u64>, String::new());
    let mut quant = "source".to_string();
    match m.source {
        DirectSource::Safetensors => {
            let cfg = m.path.join("config.json");
            if let Some(v) = std::fs::metadata(&cfg)
                .ok()
                .filter(|md| md.is_file() && md.len() <= 1 << 20)
                .and_then(|_| std::fs::read(&cfg).ok())
                .and_then(|b| serde_json::from_slice::<serde_json::Value>(&b).ok())
            {
                family = v["model_type"].as_str().unwrap_or_default().to_string();
                ctx = v["max_position_embeddings"].as_u64();
            }
            if let Some(t) = std::fs::read(m.path.join("tokenizer_config.json"))
                .ok()
                .filter(|b| b.len() <= 8 << 20)
                .and_then(|b| serde_json::from_slice::<serde_json::Value>(&b).ok())
            {
                template = t["chat_template"].as_str().unwrap_or_default().to_string();
            }
        }
        DirectSource::Nxdb => {
            // NXDB-50/60: the schema names the family and records the source SHA-256/format; reading it is
            // bounded and verified (CWE-345). Context/template live in the rebuilt GGUF, so we do not rebuild here.
            if let Ok(model) = nexus_nxdb::model::Model::open(&m.path) {
                family = model.schema.family.clone().unwrap_or_default();
                quant = model.schema.source.format.clone();
                let _ = model;
            }
        }
        _ => {
            if let Ok(g) = nexus_ollama::gguf::GgufFile::open(&m.path) {
                family = g.architecture().unwrap_or_default().to_string();
                ctx = g
                    .get_meta(&format!("{family}.context_length"))
                    .and_then(|v| v.as_usize())
                    .map(|v| v as u64);
                template = g
                    .get_meta("tokenizer.chat_template")
                    .and_then(|v| v.as_str())
                    .unwrap_or_default()
                    .to_string();
                if let Some(ft) = g.get_meta("general.file_type").and_then(|v| v.as_usize()) {
                    quant = format!("gguf-file-type-{ft}");
                }
            }
        }
    }
    let mut capabilities = vec!["completion"];
    if template.contains("tools") || template.contains("tool_call") {
        capabilities.push("tools");
    }
    let mut model_info = json!({ "general.architecture": family, "nexus.direct_label": m.label });
    // NFL-6 provenance: where the model comes from and its content digest when one is known without reading the
    // model (Ollama's manifest digest, or the identity cache for GGUF / safetensors). Never a full path (CWE-200).
    model_info["nexus.source"] = serde_json::to_value(&m.source).unwrap_or_default();
    let digest = match m.source {
        DirectSource::Ollama => m
            .path
            .file_name()
            .and_then(|n| n.to_str())
            .and_then(|n| n.strip_prefix("sha256-"))
            .map(str::to_string),
        // NXDB-50/60: the import records the source GGUF SHA-256 in the schema (CWE-345); it is the verified
        // content digest and needs no re-read.
        DirectSource::Nxdb => nexus_nxdb::model::Model::open(&m.path)
            .ok()
            .map(|mo| mo.schema.source.sha256),
        _ => models_dir.and_then(|d| crate::direct_identity::cached_identity(d, &m.path)),
    };
    if let Some(d) = digest {
        model_info["nexus.source_digest"] = json!(format!("sha256:{d}"));
    }
    if let Some(c) = ctx {
        model_info[format!("{family}.context_length")] = json!(c);
    }
    json!({
        "modelfile": format!("# NEXUS direct-load model {}\nFROM {}", m.name, m.name),
        "parameters": "",
        "template": template,
        "capabilities": capabilities,
        "details": {
            "parent_model": "",
            "format": format!("{}-direct", serde_json::to_value(&m.source).ok().and_then(|v| v.as_str().map(str::to_string)).unwrap_or_default()),
            "family": family,
            "families": [family],
            "quantization_level": quant,
        },
        "model_info": model_info,
    })
}

pub async fn handle_api_show(
    State(state): State<Arc<RuntimeAppState>>,
    Json(req): Json<ApiShowRequest>,
) -> Response {
    let Some(raw_name) = req
        .model
        .as_deref()
        .or(req.name.as_deref())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        return err_resp(StatusCode::BAD_REQUEST, "missing 'model' or 'name'");
    };
    let clean = match validate_model_name(raw_name) {
        Ok(c) => c,
        Err(e) => return err_resp(StatusCode::BAD_REQUEST, e.to_string()),
    };
    let path = match resolve_model_path(&state.models_dir, raw_name) {
        Ok(p) => p,
        Err(RuntimeError::ModelNotFound(m)) => {
            // NFL-1: a model listed for direct loading (GGUF, safetensors, Ollama, LM Studio) is described from its
            // own header, so Ollama clients see it as installed. SECURITY: the name is matched against that
            // listing only, never joined into a path (CWE-22); no absolute path is returned (CWE-200).
            let dir = state.models_dir.clone();
            let name = clean.clone();
            let found = tokio::task::spawn_blocking(move || {
                crate::direct_load::resolve_direct_name(&dir, &name)
                    .map(|m| direct_show(&m, Some(&dir)))
            })
            .await
            .ok()
            .flatten();
            return match found {
                Some(body) => Json(body).into_response(),
                None => err_resp(StatusCode::NOT_FOUND, m),
            };
        }
        Err(e) => return err_resp(StatusCode::BAD_REQUEST, e.to_string()),
    };

    let rel_name = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or(&clean)
        .to_string();
    let vram_bytes: Option<u64> = None;
    let ram_bytes = state.hardware.available_ram_bytes;

    let explained = match crate::tags::explain_with_budget(
        &state.tag_cache,
        &state.models_dir,
        &rel_name,
        ram_bytes,
        vram_bytes,
    ) {
        Ok(ex) => ex,
        Err(e) => return err_resp(StatusCode::BAD_REQUEST, e.message()),
    };

    let primary_fmt = explained.record.format.container.clone();
    let family = explained
        .record
        .architecture
        .arch
        .strip_prefix("arch:")
        .unwrap_or(&explained.record.architecture.arch)
        .to_string();
    let quant = if explained.record.format.encoding.is_empty() {
        "unknown".to_string()
    } else {
        explained.record.format.encoding.clone()
    };
    let parent_model = explained
        .record
        .architecture
        .derived_from
        .first()
        .map(|p| p.target.clone())
        .unwrap_or_default();

    Json(json!({
        "modelfile": format!("# NEXUS Universal Model Card for {rel_name}\nFROM {rel_name}"),
        "parameters": "temperature 0.7",
        "template": "{{ .Prompt }}",
        "capabilities": explained.ollama_capabilities,
        "details": {
            "parent_model": parent_model,
            "format": primary_fmt,
            "family": family,
            "families": [family],
            "quantization_level": quant,
        },
        "model_info": {
            "general.architecture": family,
            "nexus.safety_class": explained.record.format.safety_class,
            "nexus.fit_level": explained.fit.verdict,
            "nexus.fit_headline": explained.fit.badge_label,
            "nexus.local_support": explained.local_status,
            "nexus.store_layout": explained.store.kind,
        },
        "nexus_tag_record": explained.record,
        // LIC-7: this node's licence report for the model (registry ids only, no paths). P2P-AI shows it as
        // advisory; it never routes on it unless the operator trusts this node for licence attestations.
        "nexus_licence": crate::licence_gate::describe(nexus_detect::record::Vocabulary::builtin(), &path),
    }))
    .into_response()
}

// =============================================================================
// 2. `GET /nexus/models/fit` (`DR-06` / `UNX-DET-13`) & `POST /nexus/models/label` (`DR-03`)
// =============================================================================

/// `GET /v1/nexus/backends/catalog` (`UNX-RUN-23`): the package
/// catalogue with the one platform support table the gates and tests
/// cite - one row per published package (digest + signature recorded)
/// and one honest `descriptor-pending` row per declared backend without
/// a package (`UNX-D6`).
pub async fn handle_v1_nexus_backend_catalog(
    State(state): State<Arc<RuntimeAppState>>,
) -> Response {
    Json(serde_json::json!({
        "packages": state.backend_packages.packages,
        "declared_without_package": state.backend_packages.declared_without_package,
        "platform_support_table": state.backend_packages.platform_support_table(),
        // `UNX-RUN-28`: a hardware row per text production tool in the
        // `UNX-RUN-23` platform table, plus the backend manifests.
        "text_production_hardware_rows": crate::text_production_backend::text_hardware_rows(),
        "text_production_manifests": crate::text_production_backend::text_backend_manifests(),
        // `UNX-RUN-29`: a hardware row per image/video production tool.
        "media_production_hardware_rows": crate::image_video_production_backend::media_hardware_rows(),
        "media_production_manifests": crate::image_video_production_backend::media_backend_manifests(),
        // `UNX-RUN-30`: the speech production tool's hardware row.
        "speech_production_hardware_rows": crate::speech_production_backend::speech_hardware_rows(),
        "speech_production_manifests": crate::speech_production_backend::speech_backend_manifests(),
        // `UNX-RUN-31`: the merge tool's hardware row.
        "merge_production_hardware_rows": crate::merge_backend::merge_hardware_rows(),
        "merge_production_manifests": crate::merge_backend::merge_backend_manifests(),
        // `UNX-RUN-32`: the quantise/convert tools' hardware rows.
        "quant_convert_hardware_rows": crate::quant_convert_backend::quant_convert_hardware_rows(),
        "quant_convert_manifests": crate::quant_convert_backend::quant_convert_backend_manifests(),
    }))
    .into_response()
}

#[derive(Debug, Deserialize)]
pub struct BackendInstallPlanRequest {
    #[serde(flatten)]
    pub request: crate::backend_distribution::InstallRequest,
}

/// `POST /v1/nexus/backends/install-plan` (`UNX-RUN-23`): the pure,
/// digest-pinned plan for an approved install - no download, no
/// execution. A refusal is `refused: {field, reason}`.
pub async fn handle_v1_nexus_backend_install_plan(
    State(state): State<Arc<RuntimeAppState>>,
    Json(req): Json<crate::backend_distribution::InstallRequest>,
) -> Response {
    let runtime_version = env!("CARGO_PKG_VERSION").to_string();
    match crate::backend_distribution::plan_install(&state.backend_packages, &req, &runtime_version)
    {
        Ok(plan) => Json(serde_json::json!({
            "ok": true,
            "slot": plan.slot,
            "pinned_sha256": plan.pinned_sha256,
            "package": plan.package,
        }))
        .into_response(),
        Err(refused) => Json(serde_json::json!({
            "ok": false,
            "refused": { "field": refused.field, "reason": refused.reason }
        }))
        .into_response(),
    }
}

/// `GET /v1/nexus/backends/installed` (`UNX-RUN-23`): the pinned install
/// records - id, version, platform, accelerator, digest, state and the
/// rollback pin.
/// `UNX-API-14`: the declared API surface - placement per modality,
/// per-route body limits, streaming and output kind - one source of
/// truth for the desktop and the proxy. Pure: reads the static table.
pub async fn handle_v1_nexus_api_surface() -> Response {
    let routes: Vec<serde_json::Value> = crate::api_surface::route_table()
        .iter()
        .map(|row| {
            json!({
                "method": row.method,
                "path": row.path,
                "placement": match row.placement {
                    crate::api_surface::RoutePlacement::Runtime => "runtime",
                    crate::api_surface::RoutePlacement::Proxy => "proxy",
                    crate::api_surface::RoutePlacement::Both => "both",
                },
                "modality": match row.modality {
                    crate::api_surface::RouteModality::Control => "control",
                    crate::api_surface::RouteModality::Text => "text",
                    crate::api_surface::RouteModality::Media => "media",
                },
                "body_limit_bytes": row.body_limit_bytes,
                "streamed_upload": row.streamed_upload,
                "output": match row.output {
                    crate::api_surface::RouteOutput::Json => "json",
                    crate::api_surface::RouteOutput::FileHandle => "file-handle",
                },
                "media_passthrough": row.media_passthrough,
            })
        })
        .collect();
    Json(json!({
        "rule": "media runs on the runtime only; text on both surfaces; control wherever its surface lives",
        "placement_rule": {
            "media": crate::api_surface::placement_rule(crate::api_surface::RouteModality::Media),
            "text": crate::api_surface::placement_rule(crate::api_surface::RouteModality::Text),
            "control": crate::api_surface::placement_rule(crate::api_surface::RouteModality::Control),
        },
        "limits": {
            "control_bytes": crate::api_surface::LIMIT_CONTROL_BYTES,
            "text_bytes": crate::api_surface::LIMIT_TEXT_BYTES,
            "media_bytes": crate::api_surface::LIMIT_MEDIA_BYTES,
        },
        "media_passthrough": "text-only stages carry media parts as digest handles, never bytes",
        "routes": routes,
    }))
    .into_response()
}

/// `UNX-API-14`: streamed media upload. The body is consumed chunk by
/// chunk - the 64 MiB cap is enforced at the first over-cap chunk, the
/// digest is computed while reading, the part file is renamed into the
/// digest-keyed name only after completion (0600, idempotent) - and the
/// answer is a file handle, never bytes.
pub async fn handle_v1_nexus_media_upload(
    State(state): State<Arc<RuntimeAppState>>,
    request: axum::extract::Request,
) -> Response {
    use futures_util::StreamExt;
    let mime = request
        .headers()
        .get(axum::http::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();
    let _ext = match crate::api_surface::ext_for_mime(&mime) {
        Ok(ext) => ext,
        Err(r) => return err_resp(StatusCode::BAD_REQUEST, r.reason),
    };
    let media_root = state.models_dir.join(crate::api_surface::MEDIA_ROOT_DIR);
    let uploads = media_root.join(crate::api_surface::UPLOADS_DIR);
    if let Err(e) = std::fs::create_dir_all(&uploads) {
        return err_resp(
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("the media root could not be created: {e}"),
        );
    }
    let part_name = format!(
        ".part-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    );
    let part_path = uploads.join(part_name);
    #[cfg(unix)]
    let file = {
        use std::os::unix::fs::PermissionsExt;
        let f = std::fs::File::create(&part_path);
        match f {
            Ok(f) => {
                let _ = f.set_permissions(std::fs::Permissions::from_mode(0o600));
                f
            }
            Err(e) => {
                return err_resp(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    format!("the part file could not be created: {e}"),
                )
            }
        }
    };
    #[cfg(not(unix))]
    let file = match std::fs::File::create(&part_path) {
        Ok(f) => f,
        Err(e) => {
            return err_resp(
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("the part file could not be created: {e}"),
            )
        }
    };
    let mut writer = std::io::BufWriter::new(file);
    use std::io::Write;
    let mut stream = request.into_body().into_data_stream();
    let mut acc = crate::api_surface::UploadStream::new(crate::api_surface::LIMIT_MEDIA_BYTES);
    loop {
        let chunk = match stream.next().await {
            Some(Ok(bytes)) => bytes,
            Some(Err(e)) => {
                drop(writer);
                let _ = std::fs::remove_file(&part_path);
                return err_resp(
                    StatusCode::BAD_REQUEST,
                    format!("the upload stream failed: {e}"),
                );
            }
            None => break,
        };
        if let Err(r) = acc.push(&chunk) {
            drop(writer);
            let _ = std::fs::remove_file(&part_path);
            return err_resp(StatusCode::PAYLOAD_TOO_LARGE, r.reason);
        }
        if let Err(e) = writer.write_all(&chunk) {
            drop(writer);
            let _ = std::fs::remove_file(&part_path);
            return err_resp(
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("the upload could not be staged: {e}"),
            );
        }
    }
    drop(writer);
    let digest = match acc.finish() {
        Ok(d) => d,
        Err(r) => {
            let _ = std::fs::remove_file(&part_path);
            return err_resp(StatusCode::BAD_REQUEST, r.reason);
        }
    };
    match crate::api_surface::finish_upload(&media_root, &part_path, &digest, &mime) {
        Ok(handle) => Json(json!({
            "path": handle.path,
            "sha256": handle.sha256,
            "bytes": handle.bytes,
            "mime": handle.mime,
            "streamed": true,
        }))
        .into_response(),
        Err(r) => {
            let _ = std::fs::remove_file(&part_path);
            err_resp(StatusCode::BAD_REQUEST, r.reason)
        }
    }
}

/// `UNX-API-14`: file-handle fetch. The handle is contained to the media
/// root (`CWE-22`), hashed fresh, and the bytes are streamed with the
/// declared content type - never a base64 blob.
#[derive(Debug, Deserialize)]
pub struct MediaFetchQuery {
    pub path: String,
}

pub async fn handle_v1_nexus_media_fetch(
    State(state): State<Arc<RuntimeAppState>>,
    Query(q): Query<MediaFetchQuery>,
) -> Response {
    let media_root = state.models_dir.join(crate::api_surface::MEDIA_ROOT_DIR);
    let handle = match crate::api_surface::file_handle_output(&media_root, q.path.trim()) {
        Ok(h) => h,
        Err(r) => {
            let status = if r.field == "notfound" {
                StatusCode::NOT_FOUND
            } else {
                StatusCode::FORBIDDEN
            };
            return err_resp(status, r.reason);
        }
    };
    let canonical = match crate::api_surface::contained_media_path(&media_root, q.path.trim()) {
        Ok(c) => c,
        Err(r) => return err_resp(StatusCode::FORBIDDEN, r.reason),
    };
    let file = match tokio::fs::File::open(&canonical).await {
        Ok(f) => f,
        Err(_) => return err_resp(StatusCode::NOT_FOUND, "no stored media under that handle"),
    };
    let sha_header = handle.sha256.clone();
    let mime = handle.mime.clone();
    // The response body streams the stored file in 64 KiB chunks - the
    // bytes are never buffered whole, never base64-wrapped.
    let chunk_stream = futures_util::stream::unfold(file, |mut file| async move {
        use tokio::io::AsyncReadExt;
        let mut chunk = vec![0u8; crate::api_surface::HASH_CHUNK_BYTES];
        match file.read(&mut chunk).await {
            Ok(0) => None,
            Ok(n) => {
                chunk.truncate(n);
                Some((
                    Ok::<axum::body::Bytes, std::io::Error>(axum::body::Bytes::from(chunk)),
                    file,
                ))
            }
            Err(e) => Some((Err(e), file)),
        }
    });
    (
        StatusCode::OK,
        [
            (axum::http::header::CONTENT_TYPE, mime),
            (
                axum::http::HeaderName::from_static("x-nexus-media-sha256"),
                sha_header,
            ),
        ],
        axum::body::Body::from_stream(chunk_stream),
    )
        .into_response()
}

/// `UNX-RUN-03`: the isolation profiles - declared for Windows, Linux
/// and macOS, enforced where this build enforces them. Display-safe:
/// layer names and notes only, never paths (`CWE-200`). `helpers` says
/// for each helper program whether it is confined, not confined or
/// refused on this computer; `targets` are the two generic profiles.
pub async fn handle_v1_nexus_isolation() -> Response {
    let rlimit_name = |r: i32| match r {
        0 => "cpu",
        1 => "fsize",
        7 => "nofile",
        9 => "as",
        _ => "unknown",
    };
    let target_json = |target: crate::isolation::IsolationTarget| {
        json!({
            "target": target.as_str(),
            "denied_syscalls": crate::isolation::denied_syscalls(target),
            // null for a profile that refuses a list and allows the rest
            "allowed_syscalls": target.sandbox().allowed_only(),
            "rlimits": crate::isolation::rlimits(target)
                .iter()
                .map(|&(r, cur, max)| json!({
                    "resource": rlimit_name(r),
                    "current": cur,
                    "max": max,
                }))
                .collect::<Vec<_>>(),
            "layers": crate::isolation::profile(target),
        })
    };
    Json(json!({
        "platform": crate::isolation::PlatformId::current().as_str(),
        "linux_enforced": crate::isolation::linux_enforced(),
        "helpers": crate::isolation::helper_isolation(
            crate::isolation::PlatformId::current(),
            crate::isolation::linux_enforced(),
            crate::isolation::landlock_abi() > 0,
        ),
        // PRC-75: false on a kernel before Linux 6.12, where a helper that was taken over could stop other programs.
        "signals_stay_inside": crate::isolation::signals_stay_inside(),
        // Every sandbox answers "no such call" from this number on: nobody has looked at those calls yet.
        "first_unreviewed_syscall": crate::syscall_policy::FIRST_UNREVIEWED,
        "targets": {
            "cpu-parser": target_json(crate::isolation::IsolationTarget::CpuParser),
            "gpu-helper": target_json(crate::isolation::IsolationTarget::GpuHelper),
        },
        "macos_sandbox_exec_profile": crate::isolation::sandbox_exec_profile(),
        "windows_job_object_limits": crate::isolation::job_object_limits()
            .iter()
            .map(|&(name, detail)| json!({ "limit": name, "detail": detail }))
            .collect::<Vec<_>>(),
        "self_imprisonment": "the cpu parser starts under a filter that lets it read files and change none, and installs its full filter itself at startup, an allow-list (a pre-exec install would block its own execve); every hardening failure aborts the child",
    }))
    .into_response()
}

pub async fn handle_v1_nexus_backend_installed(
    State(state): State<Arc<RuntimeAppState>>,
) -> Response {
    let records: Vec<crate::backend_distribution::InstalledRecord> =
        state.backend_installs.read().await.records().to_vec();
    Json(serde_json::json!({ "records": records })).into_response()
}

/// `GET /v1/nexus/helpers` (`UNX-RUN-24`): the helper lifetime
/// registry - every helper's state, idle counter and restart history -
/// plus the configured budget. `?sweep=true` triggers the orphan sweep.
pub async fn handle_v1_nexus_helpers(
    State(state): State<Arc<RuntimeAppState>>,
    Query(q): Query<std::collections::HashMap<String, String>>,
) -> Response {
    if q.get("sweep").map(String::as_str) == Some("true") {
        let swept = state.helper_lifetime.sweep_orphans();
        return Json(serde_json::json!({
            "swept": swept.iter()
                .map(|(id, pid, attempted)| serde_json::json!({
                    "helper_id": id, "pid": pid, "termination_attempted": attempted
                }))
                .collect::<Vec<_>>(),
            "records": state.helper_lifetime.records(),
        }))
        .into_response();
    }
    Json(serde_json::json!({
        "records": state.helper_lifetime.records(),
        "config": {
            "max_restarts": crate::helper_lifetime::HelperLifetimeConfig::default().max_restarts,
            "restart_window_secs": crate::helper_lifetime::HelperLifetimeConfig::default().restart_window_secs,
            "idle_unload_secs": crate::helper_lifetime::HelperLifetimeConfig::default().idle_unload_secs,
        },
    }))
    .into_response()
}

/// `GET /v1/nexus/handoff/plan` (`UNX-RUN-12`): the recorded hand-off
/// decision for a packed component on this host's platform - the mode,
/// the reason, the size and whether a cached copy would be reused. Pure
/// planning (no copy happens here); `prepare_handoff` does the copying
/// when a backend actually takes the component.
#[derive(Debug, Deserialize)]
pub struct HandoffPlanQuery {
    pub path: String,
    /// `true` when the backend's sandbox profile lets it read the store.
    #[serde(default)]
    pub backend_can_read_store: bool,
    /// `true` when the runtime's handoff cache is enabled.
    #[serde(default)]
    pub cache_enabled: bool,
    /// `true` when the component repeats across sessions.
    #[serde(default)]
    pub component_repeats_across_sessions: bool,
    /// Windows-only: allow a ranged handle instead of the private copy.
    #[serde(default)]
    pub allow_ranged_on_windows: bool,
}

pub async fn handle_v1_nexus_handoff_plan(
    State(state): State<Arc<RuntimeAppState>>,
    Query(q): Query<HandoffPlanQuery>,
) -> Response {
    // SECURITY: only a file inside the models folder is looked at; the answer tells its size, and `join` alone would
    // have taken a full path to any file on the computer (CWE-22, CWE-200).
    let component =
        match crate::models_folder_file::resolve_logged(&state.models_dir, &q.path, "handoff") {
            Ok(p) => p,
            Err(e) => return err_resp(StatusCode::BAD_REQUEST, e.to_string()),
        };
    let meta = match std::fs::metadata(&component) {
        Ok(m) => m,
        Err(_) => return err_resp(StatusCode::BAD_REQUEST, "the file could not be read"),
    };
    let platform = if cfg!(windows) {
        "windows"
    } else if cfg!(target_os = "macos") {
        "macos"
    } else {
        "linux"
    };
    match crate::handoff::choose_handoff(
        platform,
        meta.len(),
        q.backend_can_read_store,
        q.cache_enabled,
        q.component_repeats_across_sessions,
        q.allow_ranged_on_windows,
    ) {
        Ok(decision) => {
            // Cached-copy plans do not run a digest pass here; the reuse
            // fact is reported when `prepare_handoff` actually copies.
            Json(serde_json::json!({
                "path": q.path,
                "platform": decision.platform,
                "mode": decision.mode,
                "reason": decision.reason,
                "component_bytes": decision.component_bytes,
            }))
            .into_response()
        }
        Err(e) => err_resp(StatusCode::BAD_REQUEST, e),
    }
}

/// `POST /v1/nexus/adapters/validate` (`UNX-RUN-15`): validates an
/// adapter component against a base architecture without loading
/// anything. A refusal is a successful validation with `refused` set -
/// the named reason the row's acceptance demands; a fit returns `ok`.
#[derive(Debug, Deserialize)]
pub struct AdapterValidateRequest {
    pub name: String,
    pub rank: usize,
    #[serde(default)]
    pub alpha: Option<f32>,
    pub targets: Vec<crate::adapters::AdapterTarget>,
    #[serde(default)]
    pub vocab_size: Option<usize>,
    #[serde(default)]
    pub hidden_size: Option<usize>,
    pub base: crate::adapters::ArchFacts,
    pub engine_tensor_names: Vec<String>,
}

pub async fn handle_v1_nexus_adapters_validate(
    Json(req): Json<AdapterValidateRequest>,
) -> Response {
    let plan = crate::adapters::AdapterPlan {
        name: req.name,
        rank: req.rank,
        alpha: req.alpha.unwrap_or(req.rank as f32),
        targets: req.targets,
        vocab_size: req.vocab_size,
        hidden_size: req.hidden_size,
    };
    match crate::adapters::validate_adapter_fit(&plan, &req.base, &req.engine_tensor_names) {
        Ok(()) => Json(
            serde_json::json!({ "ok": true, "rank": plan.rank, "targets": plan.targets.len() }),
        )
        .into_response(),
        Err(refused) => Json(serde_json::json!({
            "ok": false,
            "refused": { "field": refused.field, "reason": refused.reason }
        }))
        .into_response(),
    }
}

fn draft_stats_json((rounds, proposed, accepted): (u64, u64, u64)) -> serde_json::Value {
    serde_json::json!({ "rounds": rounds, "proposed": proposed, "accepted": accepted })
}

/// `GET /v1/nexus/adapters/draft?model=NAME` (`UNX-RUN-15`): whether a draft model is attached to a loaded model
/// and the draft-model speculation counters since it loaded. A model that is not loaded answers 404 (this route
/// never loads one). Management-guarded like the POST.
pub async fn handle_v1_nexus_adapters_draft_get(
    State(state): State<Arc<RuntimeAppState>>,
    Query(q): Query<std::collections::HashMap<String, String>>,
) -> Response {
    let Some(name) = q.get("model") else {
        return err_resp(StatusCode::BAD_REQUEST, "model is required");
    };
    let Ok(clean) = crate::server::validate_model_name(name) else {
        return err_resp(StatusCode::BAD_REQUEST, "model name is invalid");
    };
    let engine = state.engines.read().await.get(&clean).cloned();
    match engine {
        None => err_resp(StatusCode::NOT_FOUND, "model is not loaded"),
        Some(e) => Json(serde_json::json!({
            "model": clean,
            "attached": e.draft_model().is_some(),
            "draft_stats": draft_stats_json(e.draft_stats()),
        }))
        .into_response(),
    }
}

/// `POST /v1/nexus/adapters/draft` body (`UNX-RUN-15` draft-model role, NXLLM `N3`).
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DraftAttachRequest {
    /// The target model (a validated model name).
    pub model: String,
    /// The draft model to attach; `null` (or absent) detaches.
    #[serde(default)]
    pub draft: Option<String>,
}

/// `POST /v1/nexus/adapters/draft` (`UNX-RUN-15`, NXLLM `N3`): attaches a `draft-model` component to a loaded
/// target, or detaches it, without reloading either model. Greedy serial requests to the target then draft with it
/// and the target verifies every draft (the output equals plain greedy decoding); `GET`-style state is in the
/// answer (`draft`, `vocab_size`).
///
/// # Security
/// Management-guarded (`/v1/nexus/adapters/` prefix, CWE-306). Both names go through `validate_model_name` and the
/// normal loader (CWE-22); the draft must pass `validate_draft_model` (same vocabulary, CWE-125/CWE-20) and be
/// attention-only, else the attach is refused with the reason and nothing changes (fail closed). Refusals carry no
/// paths (CWE-209).
pub async fn handle_v1_nexus_adapters_draft(
    State(state): State<Arc<RuntimeAppState>>,
    Json(req): Json<DraftAttachRequest>,
) -> Response {
    let target = match state.get_or_load_engine(&req.model).await {
        Ok(e) => e,
        Err(e) => return err_resp(StatusCode::UNPROCESSABLE_ENTITY, e.to_string()),
    };
    let draft = match req.draft.as_deref() {
        None => None,
        Some(name) => {
            if crate::server::validate_model_name(name).ok()
                == crate::server::validate_model_name(&req.model).ok()
            {
                return err_resp(
                    StatusCode::UNPROCESSABLE_ENTITY,
                    "a model cannot be its own draft".to_string(),
                );
            }
            match state.get_or_load_engine(name).await {
                Ok(e) => Some(e),
                Err(e) => return err_resp(StatusCode::UNPROCESSABLE_ENTITY, e.to_string()),
            }
        }
    };
    match target.set_draft_model(draft) {
        Ok(()) => Json(serde_json::json!({
            "ok": true,
            "model": req.model,
            "draft": req.draft,
            "vocab_size": target.manifest().architecture.vocab_size,
            "draft_stats_before": draft_stats_json(target.draft_stats()),
            "note": "greedy (temperature 0) requests outside the batching scheduler draft with this model; the target verifies every draft, so answers are unchanged",
        }))
        .into_response(),
        Err(e) => err_resp(StatusCode::UNPROCESSABLE_ENTITY, e.to_string()),
    }
}

/// `GET /nexus/generation/schema` (`UNX-API-13`): the neutral
/// generation-parameter schema per task, the sampler/scheduler registry
/// with aliases, per-backend support and the stated OpenAI dialect
/// subset. `?resolve=<name>` resolves one name against both registries.
pub async fn handle_nexus_generation_schema(
    Query(q): Query<std::collections::HashMap<String, String>>,
) -> Response {
    if let Some(name) = q.get("resolve").map(String::as_str) {
        let resolved = crate::generation_schema::resolve_sampler(name)
            .map(|id| serde_json::json!({ "resolved": id, "kind": "sampler" }))
            .or_else(|| {
                crate::generation_schema::resolve_scheduler(name)
                    .map(|id| serde_json::json!({ "resolved": id, "kind": "scheduler" }))
            });
        return Json(match resolved {
            Some(v) => v,
            None => serde_json::json!({ "resolved": serde_json::Value::Null }),
        })
        .into_response();
    }
    Json(crate::generation_schema::schema_json()).into_response()
}

#[derive(Debug, Deserialize)]
pub struct FitQuery {
    pub path: String,
    #[serde(default)]
    pub context_len: Option<u64>,
}

pub async fn handle_nexus_models_fit(
    State(state): State<Arc<RuntimeAppState>>,
    Query(q): Query<FitQuery>,
) -> Response {
    let vram_bytes: Option<u64> = None;
    let ram_bytes = state.hardware.available_ram_bytes;
    let mut found = crate::tags::explain_with_budget(
        &state.tag_cache,
        &state.models_dir,
        q.path.trim(),
        ram_bytes,
        vram_bytes,
    );
    // PC finding (a) 2026-12-13: a model listed by its direct name (a Discover download in the NEXUS library,
    // `hf--owner--name`) is not a path under the models folder; estimate it from the file the name resolves to.
    // SECURITY: resolve_direct_name keeps only entries inside the allowed roots (CWE-22, CWE-59), and the file is
    // read through the same explain code, rooted at its own folder with its bare file name.
    if matches!(found, Err(crate::tags::TagError::NotFound)) {
        if let Some(m) = crate::direct_load::resolve_direct_name(&state.models_dir, q.path.trim()) {
            if m.path.is_file() {
                if let (Some(dir), Some(file)) =
                    (m.path.parent(), m.path.file_name().and_then(|f| f.to_str()))
                {
                    // A fresh cache: the shared one is keyed by path under the models folder, and two library files
                    // could share a bare file name.
                    found = crate::tags::explain_with_budget(
                        &crate::tags::TagCache::new(),
                        dir,
                        file,
                        ram_bytes,
                        vram_bytes,
                    );
                }
            }
        }
    }
    let ex = match found {
        Ok(ex) => ex,
        Err(e) => return err_resp(StatusCode::BAD_REQUEST, e.message()),
    };
    let fit = if let Some(ctx) = q.context_len {
        nexus_detect::lineage_and_fit::estimate_model_fit(
            &ex.record,
            ram_bytes,
            vram_bytes,
            Some(ctx),
        )
    } else {
        ex.fit.clone()
    };
    Json(json!({
        "path": q.path,
        "hardware": {
            "gpu_vram_mb": Value::Null,
            "free_ram_mb": state.hardware.available_ram_bytes / (1024 * 1024),
            "total_ram_mb": state.hardware.total_ram_bytes / (1024 * 1024),
        },
        "fit": fit,
        "local_support": ex.local_status,
        "refusal": ex.refusal_guidance,
    }))
    .into_response()
}

#[derive(Debug, Deserialize)]
pub struct SetUserLabelRequest {
    /// The model's path relative to the models folder - the key
    /// `GET /nexus/models/explain?path=` reads the label back with. Mock
    /// audit MA-09: the desktop saved every note under `"0"*64`, and a
    /// sha-keyed note was never shown again because explain looks labels up
    /// by path. When `path` is given it is the key; `model_sha256` alone is
    /// still accepted for older callers.
    #[serde(default)]
    pub path: Option<String>,
    #[serde(default)]
    pub model_sha256: String,
    #[serde(default)]
    pub display_name: Option<String>,
    #[serde(default)]
    pub primary_kind: Option<String>,
    #[serde(default)]
    pub capabilities: Vec<String>,
    #[serde(default)]
    pub tasks: Vec<String>,
    #[serde(default)]
    pub roles: Vec<String>,
    #[serde(default)]
    pub notes: Option<String>,
    #[serde(default)]
    pub note: Option<String>,
}

pub async fn handle_nexus_models_label(
    State(state): State<Arc<RuntimeAppState>>,
    Json(req): Json<SetUserLabelRequest>,
) -> Response {
    let sha = req.model_sha256.trim().to_ascii_lowercase();
    // SECURITY: the path key is checked by `set_user_label` ->
    // `validate_relative` (normal components only, no "..", no NUL or
    // control characters; CWE-22) and is only a map key - no file is opened.
    let key = match req.path.as_deref().map(str::trim).filter(|p| !p.is_empty()) {
        Some(p) => p.to_string(),
        None => {
            if sha.len() != 64 || !sha.bytes().all(|b| b.is_ascii_hexdigit()) {
                return err_resp(
                    StatusCode::BAD_REQUEST,
                    "give the model path, or model_sha256 as a 64-character lowercase hex digest",
                );
            }
            // An all-zero digest is the old placeholder, not a model (MA-09).
            if sha.bytes().all(|b| b == b'0') {
                return err_resp(
                    StatusCode::BAD_REQUEST,
                    "model_sha256 is the all-zero placeholder; give the model path instead",
                );
            }
            sha.clone()
        }
    };
    let mut tasks = req.tasks;
    tasks.extend(req.capabilities);
    let mut roles = req.roles;
    if let Some(kind) = req.primary_kind {
        roles.push(kind);
    }
    let note = req.note.or(req.notes);
    let label = match state.tag_cache.set_user_label(&key, tasks, roles, note) {
        Ok(l) => l,
        Err(e) => return err_resp(StatusCode::BAD_REQUEST, e.message()),
    };
    Json(json!({
        "ok": true,
        "model_sha256": if req.path.is_some() { serde_json::Value::Null } else { json!(sha) },
        "path": req.path,
        "source_badge": "You said",
        "user_label": label,
    }))
    .into_response()
}

/// `POST /v1/nexus/hub/lookup` (`UNX-DET-10`, `UNX-D7`, `DR-28`): optional
/// Hub metadata lookup gated on Offline Mode, explicit per-repo consent,
/// owner allow-list and bounded local cache.
#[derive(Debug, Deserialize)]
pub struct HubLookupRequest {
    pub repo_id: String,
    #[serde(default)]
    pub revision: Option<String>,
    pub consent: crate::hub_lookup::HubConsent,
}

pub async fn handle_v1_nexus_hub_lookup(
    State(state): State<Arc<RuntimeAppState>>,
    Json(req): Json<HubLookupRequest>,
) -> Response {
    let cfg = match crate::hub_lookup::HubLookupConfig::load_allowlist(&state.models_dir) {
        Ok(c) => c,
        Err(e) => return err_resp(StatusCode::BAD_REQUEST, e),
    };
    let offline_mode = crate::remote_records::offline_mode(&state).await;
    // The transport on the state: fail-closed `NoTransport` unless the
    // operator opted in (`NEXUS_HUB_TRANSPORT=https`) or a connector swapped
    // it. An earlier build passed `NoTransport` here directly, so a swapped
    // transport was never used (`UNX-DET-10`).
    let fetcher = state.hub_fetcher.read().await.clone();
    // The lookup reads the cache from disk and may make one blocking HTTPS
    // call, so it runs off the async workers.
    let joined = tokio::task::spawn_blocking(move || {
        crate::hub_lookup::run_lookup(
            &cfg,
            offline_mode,
            fetcher.as_ref(),
            &req.repo_id,
            req.revision.as_deref(),
            &req.consent,
        )
    })
    .await;
    match joined {
        Ok(Ok(report)) => Json(report).into_response(),
        Ok(Err(e)) => err_resp(StatusCode::BAD_REQUEST, e),
        // SECURITY: a panicked lookup gives a fixed message (CWE-209).
        Err(_) => err_resp(StatusCode::INTERNAL_SERVER_ERROR, "the hub lookup failed"),
    }
}

// =============================================================================
// 3. `GET /nexus/models/stores` (`DR-05`, `UNX-FMT-06..08`, `UNX-DET-15`)
// =============================================================================

pub async fn handle_nexus_models_stores(State(state): State<Arc<RuntimeAppState>>) -> Response {
    let Ok(root) = ApprovedRoot::new(&state.models_dir) else {
        return err_resp(
            StatusCode::BAD_REQUEST,
            "models_dir could not be opened as ApprovedRoot",
        );
    };
    let limits = Limits::default();
    let scan = match scan_root(&root, &limits) {
        Ok(s) => s,
        Err(e) => return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    };

    let rel_paths: Vec<String> = scan
        .files
        .iter()
        .map(|f| f.relative.to_string_lossy().replace('\\', "/"))
        .collect();
    let shard_groups = pair_directory_sidecars(&rel_paths);

    // Check if `models_dir` (or `models_dir/ollama`) contains an Ollama manifest layout.
    let ollama_entries = scan_ollama_store(&root, &limits).unwrap_or_default();

    // Optuna study stores (`UNX-FMT-05`): bounded read-only SQLite readers over
    // the scan's `.db`/`.sqlite`/`.sqlite3` candidates; a plain SQLite database
    // without the Optuna tables is refused inside the reader and skipped.
    let optuna_store_entries: Vec<nexus_detect::optuna_store::OptunaStoreReport> = scan
        .files
        .iter()
        .filter(|f| nexus_detect::optuna_store::is_store_candidate(&f.relative))
        .take(nexus_detect::optuna_store::MAX_STORES_PER_SCAN)
        .filter_map(|f| {
            nexus_detect::optuna_store::read_optuna_store(&root, &f.relative, &limits).ok()
        })
        .collect();

    // Variant grouping across discovered models.
    let mut variant_inputs = Vec::new();
    let vram_bytes: Option<u64> = None;
    let ram_bytes = state.hardware.available_ram_bytes;
    for (name, path) in state.discover_models() {
        let fname = path
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or(&name)
            .to_string();
        if let Ok(ex) = crate::tags::explain_with_budget(
            &state.tag_cache,
            &state.models_dir,
            &fname,
            ram_bytes,
            vram_bytes,
        ) {
            variant_inputs.push(ex.record.clone());
        }
    }
    let variant_families = group_variant_sets(&variant_inputs);

    // Image-tool store layouts (`UNX-DET-14`): read-only folder-to-role
    // detection at trust `guessed`; no file is moved or opened.
    let image_tool_layouts =
        nexus_detect::image_stores::ImageStoreRegistry::builtin().detect(&scan);

    // Production artefacts (`UNX-FMT-18`): RVC `.pth`+`.index` pairs and
    // trainer checkpoint folders, recognised by name and folder shape only -
    // no file is opened, and pickle members stay S2.
    let production_artefacts = {
        let pairs: Vec<(std::path::PathBuf, u64)> = scan
            .files
            .iter()
            .map(|f| (f.relative.clone(), f.len))
            .collect();
        nexus_detect::production_artifacts::recognize_artefacts(&pairs)
    };

    // Provider-declared remote records (`UNX-DET-16`): listed while online,
    // hidden while Offline Mode is on. Local scan results are never filtered.
    let offline = crate::remote_records::offline_mode(&state).await;
    let remote_entries = state.remote_records.list();
    let remote_records: Vec<_> = if offline {
        Vec::new()
    } else {
        remote_entries
            .iter()
            .map(crate::remote_records::stores_item)
            .collect()
    };
    Json(json!({
        "models_dir": state.models_dir.display().to_string(),
        "scanned_files": rel_paths.len(),
        "shard_and_sidecar_groups": shard_groups,
        "ollama_store_entries": ollama_entries,
        "optuna_store_entries": optuna_store_entries,
        "variant_families": variant_families,
        "image_tool_layouts": image_tool_layouts,
        "production_artefacts": production_artefacts,
        "provider_declared_records": remote_records,
        "offline": offline,
        "provider_declared_hidden_offline": if offline { remote_entries.len() } else { 0 },
    }))
    .into_response()
}

// =============================================================================
// 4. `GET|POST /v1/nexus/offline` (`DR-28`, `UNX-SEC-13`) & `GET /v1/nexus/backends`
// =============================================================================

#[derive(Debug, Deserialize)]
pub struct UpdateOfflineRequest {
    pub offline_mode: bool,
    #[serde(default)]
    pub allow_lan_p2p: bool,
}

/// `GET /v1/nexus/offline`: the policy in force, so it reports Offline Mode as on while Strict Offline Mode is on.
pub async fn handle_v1_nexus_offline_get(
    State(state): State<Arc<RuntimeAppState>>,
) -> Json<OfflinePolicyState> {
    Json(crate::remote_records::offline_policy(&state).await)
}

/// `POST /v1/nexus/offline`: switches Offline Mode on or off and answers with the new policy.
///
/// Answers 409, and changes nothing, when the request would switch Offline Mode off while Strict Offline Mode is on.
/// SECURITY: fail closed; the refusal is logged as a policy block (CWE-693, NIST SC-7, AU-2).
pub async fn handle_v1_nexus_offline_post(
    State(state): State<Arc<RuntimeAppState>>,
    Json(req): Json<UpdateOfflineRequest>,
) -> Response {
    let next = OfflinePolicyState::new(req.offline_mode, req.allow_lan_p2p);
    // The write lock is taken before the strict switch is read, so switching strict on at the same moment cannot be
    // overwritten by an older request to go online (CWE-367).
    let mut policy = state.offline_policy.write().await;
    if !next.offline_mode && crate::remote_records::strict_offline(&state).await {
        drop(policy);
        crate::security_events::record(
            crate::security_events::EventKind::PolicyBlock,
            "offline",
            "strict-offline",
            "refused to switch Offline Mode off while Strict Offline Mode is on",
        );
        return err_resp(
            StatusCode::CONFLICT,
            "Strict Offline Mode is on, so Offline Mode stays on. Switch Strict Offline Mode off under Safeguards first.",
        );
    }
    *policy = next.clone();
    drop(policy);
    crate::security_events::record(
        crate::security_events::EventKind::ExposureChange,
        "offline",
        "policy-updated",
        &format!(
            "offline={}; allow_lan_p2p={}",
            next.offline_mode, next.allow_lan_p2p
        ),
    );
    Json(next).into_response()
}

pub async fn handle_v1_nexus_backends_get(
    State(state): State<Arc<RuntimeAppState>>,
) -> Json<Value> {
    let arbiter = state.backend_memory_arbiter.read().await.clone();
    // `UNX-API-04`: the report shows what each backend unlocks and which
    // policy or host checks stand between it and being usable.
    let offline = crate::remote_records::offline_policy(&state).await;
    // The runtime does not probe VRAM: a GPU-requiring backend with an
    // adapter present reports `unknown` for the VRAM figure, which fails
    // closed (the `UNX-RUN-22` preflight is the authoritative gate).
    let health = crate::backend_health::evaluate_backend_health(
        &builtin_backend_catalog(),
        &offline,
        state.hardware.wgpu_available,
        None,
        arbiter.ceiling_bytes,
    );
    Json(json!({
        "backends": builtin_backend_catalog(),
        "backend_health": health,
        "memory_arbiter": arbiter,
        "offline_policy": offline,
    }))
}

// -----------------------------------------------------------------------------
// `UNX-RUN-05`: the first external backend's contract (GGUF text with a
// projector, embeddings, reranking and schema-constrained output).
// -----------------------------------------------------------------------------

/// `GET /v1/nexus/backends/conformance` (`UNX-RUN-05`): the first backend's
/// declared features (`BR-36` handshake), the per-task conformance matrix
/// naming the `UNX-QA-03` suite that decides each row, the suite-kind table
/// shared with `scripts/conformance-suite.py`, and the schema-constraint
/// descriptor (`UNX-API-13`).
pub async fn handle_v1_nexus_backend_conformance_get(
    State(_state): State<Arc<RuntimeAppState>>,
) -> Response {
    use crate::backend_first;
    Json(serde_json::json!({
        "backend_id": backend_first::FIRST_BACKEND_ID,
        "declared_features": backend_first::declared_features(),
        "conformance_matrix": backend_first::conformance_matrix(),
        "suite_kinds": backend_first::suite_kinds(),
        "schema_constraint": backend_first::schema_constraint_descriptor(),
        "runner": "scripts/conformance-suite.py",
    }))
    .into_response()
}

#[derive(Debug, Deserialize)]
pub struct BackendLoadPlanRequest {
    /// Model file or folder name inside the models directory.
    pub model: String,
}

/// `POST /v1/nexus/backends/load-plan` (`UNX-RUN-05`): the bounded,
/// header-only load plan for a GGUF model or folder inside the models
/// directory. Refusals are findings (`refused: true`), not exceptions; the
/// route never starts an engine.
pub async fn handle_v1_nexus_backend_load_plan_post(
    State(state): State<Arc<RuntimeAppState>>,
    Json(req): Json<BackendLoadPlanRequest>,
) -> Response {
    use crate::backend_first;
    // Confine the reference to the models directory (`CWE-22`): plain
    // relative name or one folder below it, no traversal, no absolute path.
    let requested = req.model.trim().to_string();
    if requested.is_empty()
        || requested.starts_with('/')
        || requested.contains('\\')
        || requested == ".."
        || requested
            .split('/')
            .any(|part| part == ".." || part.is_empty())
    {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({
                "ok": false,
                "refused": { "field": "model", "reason": "the model must be a relative name inside the models directory" }
            })),
        )
            .into_response();
    }
    let base = state
        .models_dir
        .canonicalize()
        .unwrap_or(state.models_dir.clone());
    let target = base.join(&requested);
    let canonical = match target.canonicalize() {
        Ok(c) => c,
        Err(_) => {
            return (
                StatusCode::NOT_FOUND,
                Json(serde_json::json!({
                    "ok": false,
                    "refused": { "field": "model", "reason": "model not found" }
                })),
            )
                .into_response()
        }
    };
    if !canonical.starts_with(&base) {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({
                "ok": false,
                "refused": { "field": "model", "reason": "the model must stay inside the models directory" }
            })),
        )
            .into_response();
    }
    let (folder, primary): (std::path::PathBuf, Option<String>) = if canonical.is_file() {
        (
            canonical.parent().unwrap_or(&base).to_path_buf(),
            canonical
                .file_name()
                .map(|n| n.to_string_lossy().to_string()),
        )
    } else {
        (canonical.clone(), None)
    };
    let limits = nexus_detect::acquire::Limits::default();
    match backend_first::build_load_plan(&folder, primary.as_deref(), &limits) {
        Ok(plan) => Json(serde_json::json!({
            "ok": plan.loadable(),
            "requested": requested,
            "plan": plan,
        }))
        .into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "ok": false, "error": e.to_string() })),
        )
            .into_response(),
    }
}

// -----------------------------------------------------------------------------
// `UNX-RUN-14`: documents, chunking, the vector index beside full-text
// search, citations, memory recall and the `nx:ocr` gate. Bounded, in
// memory only; vectors arrive as data from the caller's embedding backend.
// -----------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
pub struct DocumentIngestRequest {
    /// File name (extension decides the extraction path).
    pub name: String,
    /// Extracted text for native formats; bytes-as-text for `.txt`/`.md`. May be empty when `document` is set.
    #[serde(default)]
    pub text: String,
    /// NTI-45: the original office/PDF/e-book file (base64 or `data:...;base64,`) for a name such as `report.docx`
    /// or `paper.pdf`. It is converted to Markdown in the isolated `nexus-docconv` helper (never in this process,
    /// `UNX-SR-07`) and the Markdown is indexed with citations. Without the helper the answer stays
    /// `helper-required:<ext>:docconv-unavailable`.
    #[serde(default)]
    pub document: Option<String>,
    /// `UNX-RUN-14`: when set, an embedding job embeds the new chunks with this model right after the ingest.
    #[serde(default)]
    pub embed_model: Option<String>,
    /// `UNX-RUN-14` `nx:ocr`: the page picture (base64 or `data:image/...;base64,`) of an image-only page named
    /// `*.png` / `*.jpg`; the native recogniser reads it and the text is indexed with citations.
    #[serde(default)]
    pub image: Option<String>,
    /// The OCR model folder (default: the first `trocr*` folder in the models directory).
    #[serde(default)]
    pub ocr_model: Option<String>,
}

/// `POST /v1/nexus/documents/ingest` (`UNX-RUN-14`): extract, chunk and
/// index one document. Binary formats answer the `helper-required` refusal
/// (`UNX-SR-07`); an image page is refused `image-page-unreadable` until an
/// `nx:ocr` backend exists (`BR-40`).
pub async fn handle_v1_nexus_documents_ingest(
    State(state): State<Arc<RuntimeAppState>>,
    Json(req): Json<DocumentIngestRequest>,
) -> Response {
    // UNX-RUN-14 `nx:ocr`: an image-only page that carries its picture is read by the native recogniser; the text
    // it reads is what gets indexed. Without a picture (or without an OCR model) the page stays unreadable.
    if let Some(image) = req.image {
        let models_dir = state.models_dir.clone();
        let ocr_model = req.ocr_model.clone();
        let read = tokio::task::spawn_blocking(
            move || -> Result<(Vec<u8>, crate::ocr::OcrPage, String), String> {
                let rgb = crate::vision_clip::decode_request_image(&image)?;
                let raw = image
                    .split_once(";base64,")
                    .map(|(_, b)| b)
                    .unwrap_or(&image)
                    .to_string();
                let page_bytes = crate::image_codec::base64_decode(
                    &raw,
                    crate::embed_rerank::MAX_IMAGE_PART_BYTES,
                )
                .map_err(|_| "image-invalid".to_string())?;
                let dir = crate::ocr::find_ocr_dir(&models_dir, ocr_model.as_deref())?;
                let b = crate::ocr::cached(&dir)?;
                let page = b.recognize_page(&rgb)?;
                Ok((page_bytes, page, b.name.clone()))
            },
        )
        .await
        .map_err(|_| "ocr-task-failed".to_string())
        .and_then(|r| r);
        let (page_bytes, page, engine) = match read {
            Ok(v) => v,
            Err(reason) => {
                return Json(serde_json::json!({ "ok": false, "refused": reason })).into_response()
            }
        };
        let result =
            match index_read_page(&state, &req.name, &page_bytes, &page.text, &engine).await {
                Ok(r) => r,
                Err(e) => return e.into_response(),
            };
        return match result {
            Ok(outcome) => embed_after(
                &state,
                req.embed_model.as_deref(),
                "documents",
                serde_json::json!({ "ok": true, "outcome": outcome, "ocr": { "model": engine, "lines": page.lines, "truncated": page.truncated } }),
            )
            .await,
            Err(reason) => Json(serde_json::json!({ "ok": false, "refused": reason })).into_response(),
        };
    }
    // NTI-45: an office/PDF/e-book file is converted in the isolated helper, then its Markdown is indexed.
    // NTI-1: HTML and JSON are converted natively in this process (every platform, no helper needed).
    if let Some(document) = req.document {
        let native = crate::doc_convert::native_label_for_name(&req.name);
        let Some(label) = native.or_else(|| crate::doc_convert::label_for_name(&req.name)) else {
            return Json(
                serde_json::json!({ "ok": false, "refused": "docconv-unsupported-format" }),
            )
            .into_response();
        };
        let helper = if native.is_some() {
            None
        } else {
            let Some(helper) = crate::doc_convert::locate_helper_from_env() else {
                return Json(serde_json::json!({ "ok": false, "refused": format!("helper-required:{label}:docconv-unavailable") }))
                    .into_response();
            };
            Some(helper)
        };
        let converted = tokio::task::spawn_blocking(
            move || -> Result<(Vec<u8>, crate::doc_convert::Converted), String> {
                let raw = document
                    .split_once(";base64,")
                    .map(|(_, b)| b)
                    .unwrap_or(&document);
                // SECURITY: decode with an output cap (CWE-400); the route body limit bounds it further.
                let bytes =
                    crate::image_codec::base64_decode(raw, crate::doc_convert::MAX_INPUT_BYTES)
                        .map_err(|_| "document-invalid-base64".to_string())?;
                let c = match helper {
                    // SECURITY: bounded std-only converter (doc_convert::convert_native; UNX-SR-07 reviewed there).
                    None => crate::doc_convert::convert_native(&bytes, label)?,
                    Some(helper) => crate::doc_convert::convert_isolated(
                        &helper,
                        &bytes,
                        label,
                        crate::doc_convert::DEFAULT_TIMEOUT,
                    )?,
                };
                Ok((bytes, c))
            },
        )
        .await
        .map_err(|_| "docconv-task-failed".to_string())
        .and_then(|r| r);
        let (bytes, c) = match converted {
            Ok(v) => v,
            Err(reason) => {
                return Json(serde_json::json!({ "ok": false, "refused": reason })).into_response()
            }
        };
        let result = state.documents.write().await.ingest_converted(
            &req.name,
            &bytes,
            &c.markdown,
            c.converter,
        );
        return match result {
            Ok(outcome) => embed_after(
                &state,
                req.embed_model.as_deref(),
                "documents",
                serde_json::json!({ "ok": true, "outcome": outcome, "converted": { "label": c.label, "converter": c.converter, "markdown_bytes": c.markdown.len() } }),
            )
            .await,
            Err(reason) => Json(serde_json::json!({ "ok": false, "refused": reason })).into_response(),
        };
    }
    let ocr_available = false;
    let result =
        state
            .documents
            .write()
            .await
            .ingest(&req.name, req.text.as_bytes(), ocr_available);
    match result {
        Ok(outcome) => {
            embed_after(
                &state,
                req.embed_model.as_deref(),
                "documents",
                serde_json::json!({ "ok": true, "outcome": outcome }),
            )
            .await
        }
        Err(reason) => Json(serde_json::json!({ "ok": false, "refused": reason })).into_response(),
    }
}

/// Checks the text that the OCR model read from a page and puts it into the document index.
///
/// Returns the answer of the index (its `Err` is a refusal code). The outer `Err` is the refusal of the content check;
/// nothing is stored then.
///
/// SECURITY: a model wrote this text, so it passes the same check as the answer of `POST /v1/nexus/ocr` (CWE-693).
/// Without it, the snippets of a search would return what that route refuses.
async fn index_read_page(
    state: &RuntimeAppState,
    name: &str,
    page_bytes: &[u8],
    text: &str,
    engine: &str,
) -> Result<Result<crate::documents::ExtractionOutcome, String>, crate::server::ApiError> {
    crate::server::gate_chat_text(state, text, crate::media_content_gate::Stage::Output).await?;
    Ok(state
        .documents
        .write()
        .await
        .ingest_recognized(name, page_bytes, text, engine))
}

/// `UNX-RUN-14` automatic attach: after an ingest or a remember, queue the embedding job when a model was named and
/// add its answer (or the named refusal) to the response. The stored text stays even when the job is refused.
async fn embed_after(
    state: &Arc<RuntimeAppState>,
    model: Option<&str>,
    scope: &str,
    mut body: serde_json::Value,
) -> Response {
    if let Some(model) = model {
        body["embedding"] = match crate::server::start_embed_job(state, model, scope).await {
            Ok(v) => v,
            Err(e) => serde_json::json!({ "refused": e.0.to_string() }),
        };
    }
    Json(body).into_response()
}

/// `GET /v1/nexus/documents/search?q=&k=&scope=` (`UNX-RUN-14`): bounded
/// full-text search with citations (chunk id, character range, snippet).
pub async fn handle_v1_nexus_documents_search(
    State(state): State<Arc<RuntimeAppState>>,
    Query(params): Query<std::collections::HashMap<String, String>>,
) -> Response {
    let q = params.get("q").cloned().unwrap_or_default();
    let k: usize = params
        .get("k")
        .and_then(|v| v.parse().ok())
        .unwrap_or(5)
        .min(crate::documents::MAX_SEARCH_RESULTS);
    let scope = params
        .get("scope")
        .cloned()
        .unwrap_or_else(|| "documents".to_string());
    let index = state.documents.read().await;
    let citations = index.search_text(&q, k, &scope);
    Json(serde_json::json!({ "query": q, "scope": scope, "citations": citations })).into_response()
}

#[derive(Debug, Deserialize)]
pub struct VectorSearchRequest {
    /// The query embedding, as supplied by the caller's embedding backend.
    #[serde(default)]
    pub vector: Vec<f32>,
    /// `UNX-RUN-14`: a text query the runtime embeds itself with `model` (instead of `vector`).
    #[serde(default)]
    pub query: Option<String>,
    /// The embedding model for `query`; it must be the index's embedder (`UNX-RUN-26`).
    #[serde(default)]
    pub model: Option<String>,
    /// `UNX-RUN-26`: the space id a caller-supplied `vector` was made in; required once the runtime's embedder owns
    /// the index.
    #[serde(default)]
    pub space_id: Option<String>,
    #[serde(default = "default_k")]
    pub k: usize,
    /// `documents` (default) or `memories`.
    #[serde(default)]
    pub scope: String,
}

fn default_k() -> usize {
    5
}

/// `POST /v1/nexus/documents/vector-search` (`UNX-RUN-14`): cosine top-k
/// over the attached vectors; the dimension gate and the zero-vector gate
/// refuse with named reasons.
pub async fn handle_v1_nexus_documents_vector_search(
    State(state): State<Arc<RuntimeAppState>>,
    Json(req): Json<VectorSearchRequest>,
) -> Response {
    let vector = match (&req.query, &req.model) {
        (Some(q), Some(model)) => match embed_query(&state, model, q).await {
            Ok(v) => v,
            Err(reason) => {
                return Json(serde_json::json!({ "ok": false, "refused": reason })).into_response()
            }
        },
        (Some(_), None) => {
            return Json(serde_json::json!({ "ok": false, "refused": "query-needs-model" }))
                .into_response()
        }
        _ => {
            if let Err(reason) = state
                .documents
                .read()
                .await
                .check_caller_space(req.space_id.as_deref())
            {
                return Json(serde_json::json!({ "ok": false, "refused": reason })).into_response();
            }
            req.vector
        }
    };
    let index = state.documents.read().await;
    match index.search_vector(vector, req.k, &req.scope) {
        Ok(citations) => {
            Json(serde_json::json!({ "ok": true, "scope": req.scope, "citations": citations }))
                .into_response()
        }
        Err(reason) => Json(serde_json::json!({ "ok": false, "refused": reason })).into_response(),
    }
}

/// Embeds a search query with the index's own embedder (`UNX-RUN-14`) and refuses a different model
/// (`UNX-RUN-26`: the query must come from the space the index was built in; the query prompt variant is the
/// model's search-query form of that same space).
async fn embed_query(
    state: &Arc<RuntimeAppState>,
    model: &str,
    query: &str,
) -> Result<Vec<f32>, String> {
    if query.trim().is_empty() || query.chars().count() > 8192 {
        return Err("query-empty-or-too-long".to_string());
    }
    let model =
        crate::server::validate_model_name(model).map_err(|_| "model-name-invalid".to_string())?;
    let engine = state
        .get_or_load_engine(&model)
        .await
        .map_err(|_| "model-not-loadable".to_string())?;
    let index_space = state.documents.read().await.space().cloned();
    let Some(index_space) = index_space else {
        return Err(
            "index-has-no-runtime-embeddings: run POST /v1/nexus/documents/embed first".to_string(),
        );
    };
    // The passage form of this model's space must be the index's space.
    let model_space = crate::embed_rerank::embedding_space(&engine, "passage");
    model_space
        .verify_compatible(&index_space)
        .map_err(|(code, _)| format!("embedding-space-mismatch:{code}"))?;
    let q = query.to_string();
    let out = tokio::task::spawn_blocking(move || {
        crate::embed_rerank::mean_pool_embed(&engine, &[q.as_str()], "query")
    })
    .await
    .map_err(|_| "embedding-failed".to_string())?
    .map_err(|_| "embedding-failed".to_string())?;
    out.into_iter()
        .next()
        .map(|e| e.vector)
        .ok_or_else(|| "embedding-failed".to_string())
}

#[derive(Debug, Deserialize)]
pub struct VectorAttachRequest {
    /// `UNX-RUN-26`: the space id the vector was made in; required once the runtime's embedder owns the index.
    #[serde(default)]
    pub space_id: Option<String>,
    /// The document id from the ingest outcome.
    pub doc_id: String,
    /// The chunk index within the document.
    pub chunk: usize,
    /// The chunk embedding from the caller's embedding backend.
    pub vector: Vec<f32>,
}

/// `POST /v1/nexus/documents/attach` (`UNX-RUN-14`): attach one chunk
/// embedding (index-time; the index never computes a vector itself).
pub async fn handle_v1_nexus_documents_attach(
    State(state): State<Arc<RuntimeAppState>>,
    Json(req): Json<VectorAttachRequest>,
) -> Response {
    let mut index = state.documents.write().await;
    // SECURITY: UNX-RUN-26 / UNX-SR-11 - a vector from an unnamed or other space never joins a runtime-owned index.
    if let Err(reason) = index.check_caller_space(req.space_id.as_deref()) {
        return Json(serde_json::json!({ "ok": false, "refused": reason })).into_response();
    }
    match index.attach_vector(&req.doc_id, req.chunk, req.vector) {
        Ok(()) => Json(serde_json::json!({ "ok": true })).into_response(),
        Err(reason) => Json(serde_json::json!({ "ok": false, "refused": reason })).into_response(),
    }
}

#[derive(Debug, Deserialize)]
pub struct RememberRequest {
    pub text: String,
    /// `UNX-RUN-14`: when set, an embedding job embeds the new memory with this model.
    #[serde(default)]
    pub embed_model: Option<String>,
}

/// `POST /v1/nexus/documents/remember` (`UNX-RUN-14`, `BR-41`): store one
/// memory item; recall runs through the same search surfaces with
/// `scope=memories`.
pub async fn handle_v1_nexus_documents_remember(
    State(state): State<Arc<RuntimeAppState>>,
    Json(req): Json<RememberRequest>,
) -> Response {
    let result = state.documents.write().await.remember(&req.text);
    match result {
        Ok(outcome) => {
            embed_after(
                &state,
                req.embed_model.as_deref(),
                "memories",
                serde_json::json!({ "ok": true, "outcome": outcome }),
            )
            .await
        }
        Err(reason) => Json(serde_json::json!({ "ok": false, "refused": reason })).into_response(),
    }
}

/// `GET /v1/nexus/documents/stats` (`UNX-RUN-14`): the bounded registry's
/// counters and caps.
pub async fn handle_v1_nexus_documents_stats(
    State(state): State<Arc<RuntimeAppState>>,
) -> Response {
    let index = state.documents.read().await;
    Json(index.stats()).into_response()
}

// -----------------------------------------------------------------------------
// `UNX-API-10`: optional dialect adapters (page 07 `BR-32`). Each adapter is
// off by default and must be enabled by name; a disabled dialect answers a
// refusal, never a silent translation. Translation is pure
// (`nexus_runtime::dialects`); decode rides the neutral chat surface, and
// the txt2img adapter reports the declared image backend honestly.
// -----------------------------------------------------------------------------

/// `GET /v1/nexus/dialects` (`UNX-API-10`): the declared adapters, the
/// parity rows they satisfy and the enabled set.
pub async fn handle_v1_nexus_dialects_get(State(state): State<Arc<RuntimeAppState>>) -> Response {
    let enabled = state.dialect_adapters.read().await;
    Json(serde_json::json!({
        "adapters": crate::dialects::adapters(),
        "enabled": enabled.iter().collect::<Vec<_>>(),
        "default": "all off - a dialect must be enabled by name",
    }))
    .into_response()
}

#[derive(Debug, Deserialize)]
pub struct DialectToggleRequest {
    pub adapter: String,
    pub enable: bool,
}

/// `POST /v1/nexus/dialects` (`UNX-API-10`): enable or disable one adapter
/// by its declared id; an unknown id is refused.
pub async fn handle_v1_nexus_dialects_post(
    State(state): State<Arc<RuntimeAppState>>,
    Json(req): Json<DialectToggleRequest>,
) -> Response {
    if !crate::dialects::is_declared(&req.adapter) {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({
                "ok": false,
                "refused": { "field": "adapter", "reason": format!("unknown dialect adapter: {}", req.adapter) }
            })),
        )
            .into_response();
    }
    let mut enabled = state.dialect_adapters.write().await;
    if req.enable {
        enabled.insert(req.adapter.clone());
    } else {
        enabled.remove(&req.adapter);
    }
    Json(serde_json::json!({
        "ok": true,
        "adapter": req.adapter,
        "enabled": req.enable,
        "enabled_set": enabled.iter().collect::<Vec<_>>(),
    }))
    .into_response()
}

/// The enabled-gate shared by the dialect routes: a disabled adapter
/// answers 404 with the named refusal (optional by default).
async fn dialect_enabled(state: &RuntimeAppState, id: &str) -> bool {
    state.dialect_adapters.read().await.contains(id)
}

fn dialect_disabled_response(id: &str) -> Response {
    (
        StatusCode::NOT_FOUND,
        Json(serde_json::json!({
            "refused": format!("dialect-disabled:{id}"),
            "note": "the adapter is optional and off by default; enable it via POST /v1/nexus/dialects",
        })),
    )
        .into_response()
}

/// Maps the neutral handler's HTTP status into the Anthropic error kind.
fn anthropic_error_kind(status: StatusCode) -> &'static str {
    match status.as_u16() {
        404 => "not_found_error",
        400 | 413 | 422 => "invalid_request_error",
        401 | 403 => "permission_error",
        429 => "rate_limit_error",
        _ => "api_error",
    }
}

/// Calls the neutral OpenAI chat surface with a translated body. On success it returns the raw response (JSON, or
/// an SSE stream when the body asked for one); a refusal comes back as `(status, {"refused": message})` so each
/// dialect can wrap it in its own error envelope (`UNX-API-10`).
///
/// `think_budget` (BML-11) is the thinking budget a dialect client sent in its own field. It becomes a thinking cap
/// when the model has a thinking block, see [`crate::server::OpenAiChatRequest`].
async fn call_neutral_chat(
    state: Arc<RuntimeAppState>,
    neutral: serde_json::Value,
    think_budget: Option<usize>,
) -> Result<Response, (StatusCode, serde_json::Value)> {
    let mut req: crate::server::OpenAiChatRequest =
        serde_json::from_value(neutral).map_err(|e| {
            (
                StatusCode::BAD_REQUEST,
                serde_json::json!({ "refused": format!("translation-invalid:{e}") }),
            )
        })?;
    req.think_budget = think_budget;
    match crate::server::handle_v1_chat_completions(State(state), Json(req)).await {
        Ok(response) if response.status().is_success() => Ok(response),
        Ok(response) => {
            let status = response.status();
            let body_bytes = axum::body::to_bytes(
                response.into_body(),
                crate::api_surface::LIMIT_TEXT_BYTES as usize,
            )
            .await
            .unwrap_or_default();
            let parsed: serde_json::Value =
                serde_json::from_slice(&body_bytes).unwrap_or(serde_json::Value::Null);
            let message = parsed
                .get("error")
                .and_then(|e| e.get("message"))
                .and_then(serde_json::Value::as_str)
                .unwrap_or("the neutral surface refused the request")
                .to_string();
            Err((status, serde_json::json!({ "refused": message })))
        }
        Err(err) => {
            let (status, message) = match &err.0 {
                RuntimeError::ModelNotFound(m) => (StatusCode::NOT_FOUND, m.clone()),
                RuntimeError::InvalidInput(m) => (StatusCode::BAD_REQUEST, m.clone()),
                RuntimeError::Security(m) => (StatusCode::BAD_REQUEST, m.clone()),
                other => (StatusCode::INTERNAL_SERVER_ERROR, other.to_string()),
            };
            Err((status, serde_json::json!({ "refused": message })))
        }
    }
}

/// Runs the neutral chat surface without streaming and returns its JSON answer (`UNX-API-10`).
async fn run_chat_dialect(
    state: Arc<RuntimeAppState>,
    mut neutral: serde_json::Value,
    _id: &str,
    think_budget: Option<usize>,
) -> Result<serde_json::Value, (StatusCode, serde_json::Value)> {
    neutral["stream"] = Value::Bool(false);
    let response = call_neutral_chat(state, neutral, think_budget).await?;
    let body_bytes = axum::body::to_bytes(
        response.into_body(),
        crate::api_surface::LIMIT_TEXT_BYTES as usize,
    )
    .await
    .unwrap_or_default();
    Ok(serde_json::from_slice(&body_bytes).unwrap_or(serde_json::Value::Null))
}

/// The client wire a streamed dialect answer is written in (NTI-100).
#[derive(Clone, Copy)]
enum DialectWire {
    Anthropic,
    Responses,
}

/// One streamed dialect answer's encoder. The event encoders are shared with `nexus-router9`, where Claude Code
/// and Codex were checked end to end (NTI-28), so the runtime and the router speak the same SSE.
enum DialectEncoder {
    Anthropic(nexus_router9::translate::SseEncoder),
    Responses(nexus_router9::responses::ResponsesEncoder),
}

impl DialectEncoder {
    fn new(wire: DialectWire, model: &str) -> Self {
        match wire {
            DialectWire::Anthropic => {
                DialectEncoder::Anthropic(nexus_router9::translate::SseEncoder::new(
                    nexus_router9::translate::ClientApi::Anthropic,
                    model,
                ))
            }
            DialectWire::Responses => {
                DialectEncoder::Responses(nexus_router9::responses::ResponsesEncoder::new(model))
            }
        }
    }
    fn encode(&mut self, ev: &nexus_router9::translate::Ev) -> String {
        match self {
            DialectEncoder::Anthropic(e) => e.encode(ev),
            DialectEncoder::Responses(e) => e.encode(ev),
        }
    }
    fn error(&mut self, msg: &str) -> String {
        match self {
            DialectEncoder::Anthropic(e) => e.error(msg),
            DialectEncoder::Responses(e) => e.error(msg),
        }
    }
    fn finished(&self) -> bool {
        match self {
            DialectEncoder::Anthropic(e) => e.finished,
            DialectEncoder::Responses(e) => e.finished,
        }
    }
    /// Opening frames (`message_start` / `response.created`), sent before the model's first token.
    fn start(&mut self) -> String {
        match self {
            DialectEncoder::Anthropic(e) => e.start(),
            DialectEncoder::Responses(e) => e.start(),
        }
    }
    /// A keep-alive the client ignores (Anthropic `ping`, a Responses SSE comment). The status text is the
    /// runtime's own constant, never client data.
    fn heartbeat(&self) -> String {
        match self {
            DialectEncoder::Anthropic(e) => e.heartbeat("reading the prompt"),
            DialectEncoder::Responses(e) => e.heartbeat("reading the prompt"),
        }
    }
}

/// NTI-100: how long the dialect stream may stay silent towards the client before a keep-alive is sent. A 14k-token
/// coding-agent prompt takes many minutes to read on a 4-core CPU; without keep-alives clients and tunnels give up on
/// an idle stream.
const DIALECT_KEEPALIVE: std::time::Duration = std::time::Duration::from_secs(15);

/// Most bytes one SSE frame from the neutral surface may hold before the stream is ended as malformed (CWE-400).
const MAX_DIALECT_SSE_FRAME: usize = 4 * 1024 * 1024;

/// NTI-100: streams a dialect answer. The neutral chat runs with `stream: true`; each OpenAI SSE frame it sends is
/// parsed into wire-neutral events and re-encoded in the client's dialect as it arrives (Anthropic
/// `message_start` ... `message_stop`, or Responses `response.created` ... `response.completed`). A refusal before
/// the stream starts keeps the dialect's plain JSON error envelope; a failure after it starts ends the stream with
/// the dialect's SSE error frame.
///
/// Security: the upstream is the runtime itself (no network). Frames are size-capped and parsed as JSON only
/// (CWE-400, CWE-20); text is copied as data, never interpreted; status text in frames is the encoder's own,
/// single-line and capped (CWE-93).
async fn stream_chat_dialect(
    state: Arc<RuntimeAppState>,
    mut neutral: serde_json::Value,
    wire: DialectWire,
    model: String,
    think_budget: Option<usize>,
) -> Result<Response, (StatusCode, serde_json::Value)> {
    neutral["stream"] = Value::Bool(true);
    let response = call_neutral_chat(state, neutral, think_budget).await?;
    let body_stream = dialect_sse_body(
        response.into_body().into_data_stream(),
        wire,
        &model,
        DIALECT_KEEPALIVE,
    );
    let mut resp = Response::new(axum::body::Body::from_stream(body_stream));
    resp.headers_mut().insert(
        axum::http::header::CONTENT_TYPE,
        axum::http::HeaderValue::from_static("text/event-stream"),
    );
    resp.headers_mut().insert(
        axum::http::header::CACHE_CONTROL,
        axum::http::HeaderValue::from_static("no-cache"),
    );
    Ok(resp)
}

/// The body of a streamed dialect answer: reads the neutral SSE stream `upstream` and yields the client's SSE frames
/// (see [`stream_chat_dialect`]). A keep-alive goes out whenever the CLIENT has received nothing for `keepalive`.
///
/// BML-11: the time is counted from the last bytes sent to the client, not from the last bytes read from `upstream`.
/// The neutral stream sends SSE comments of its own every 15 seconds while the model reads a prompt or writes a tool
/// call. They are not passed on, but they used to restart the timer, a moment before it ran out each time, so a
/// dialect client never got a keep-alive (29 s of silence measured while a 1,200-token prompt was read on a busy
/// 4-core machine, 2026-12-22).
///
/// Security: availability of long answers behind proxies and tunnels that close idle connections (NIST SP 800-53
/// SC-5); a keep-alive is a constant of the encoder, never client or model text (CWE-93).
fn dialect_sse_body<S, E>(
    upstream: S,
    wire: DialectWire,
    model: &str,
    keepalive: std::time::Duration,
) -> impl futures_util::Stream<Item = Result<axum::body::Bytes, std::convert::Infallible>>
where
    S: futures_util::Stream<Item = Result<axum::body::Bytes, E>> + Unpin,
{
    use futures_util::StreamExt;
    struct St<S> {
        upstream: S,
        buf: Vec<u8>,
        enc: DialectEncoder,
        ids: std::collections::HashMap<usize, bool>,
        last_usage: (Option<u64>, Option<u64>),
        done: bool,
        /// When the next keep-alive is due, unless something else is sent before.
        ping_at: tokio::time::Instant,
    }
    let st = St {
        upstream,
        buf: Vec::new(),
        enc: DialectEncoder::new(wire, model),
        ids: Default::default(),
        last_usage: (None, None),
        done: false,
        ping_at: tokio::time::Instant::now() + keepalive,
    };
    futures_util::stream::unfold(st, move |mut st| async move {
        use nexus_router9::translate::Ev;
        if st.done {
            return None;
        }
        loop {
            // Complete frames already buffered are encoded first.
            if let Some(pos) = st.buf.windows(2).position(|w| w == b"\n\n") {
                let frame: Vec<u8> = st.buf.drain(..pos + 2).collect();
                let text = String::from_utf8_lossy(&frame);
                let mut out = String::new();
                for line in text.lines() {
                    let Some(data) = line.strip_prefix("data:") else {
                        continue;
                    };
                    // NTI-100: the runtime's own final chunk carries `nexus_usage` (not OpenAI `usage`); read it so
                    // the dialect's final event reports token counts (Codex shows "tokens used", NTI-112 budgets
                    // need them). Numbers only, parsed as JSON (CWE-20).
                    if data.contains("\"nexus_usage\"") {
                        if let Ok(v) = serde_json::from_str::<Value>(data.trim_start()) {
                            let u = &v["nexus_usage"];
                            if let (Some(p), Some(c)) =
                                (u["prompt_tokens"].as_u64(), u["completion_tokens"].as_u64())
                            {
                                st.last_usage = (Some(p), Some(c));
                            }
                        }
                    }
                    match nexus_router9::translate::openai_chunk(data.trim_start(), &mut st.ids) {
                        Ok(evs) => {
                            for ev in evs {
                                if let Ev::Done {
                                    finish,
                                    prompt_tokens,
                                    completion_tokens,
                                } = &ev
                                {
                                    if finish.is_empty() {
                                        // Usage-only frame: remembered for the final event.
                                        st.last_usage = (*prompt_tokens, *completion_tokens);
                                        continue;
                                    }
                                    let ev = Ev::Done {
                                        finish: finish.clone(),
                                        prompt_tokens: prompt_tokens.or(st.last_usage.0),
                                        completion_tokens: completion_tokens.or(st.last_usage.1),
                                    };
                                    out.push_str(&st.enc.encode(&ev));
                                } else {
                                    out.push_str(&st.enc.encode(&ev));
                                }
                            }
                        }
                        Err(msg) => {
                            out.push_str(&st.enc.error(&msg.chars().take(300).collect::<String>()));
                            st.done = true;
                        }
                    }
                }
                if st.enc.finished() {
                    st.done = true;
                }
                if !out.is_empty() {
                    st.ping_at = tokio::time::Instant::now() + keepalive;
                    return Some((
                        Ok::<_, std::convert::Infallible>(axum::body::Bytes::from(out)),
                        st,
                    ));
                }
                if st.done {
                    return None;
                }
                continue;
            }
            // Opening frames go out at once, so the client sees a live response while the prompt is read.
            let opening = st.enc.start();
            if !opening.is_empty() {
                st.ping_at = tokio::time::Instant::now() + keepalive;
                return Some((Ok(axum::body::Bytes::from(opening)), st));
            }
            // The deadline stays the same while frames without content arrive (see the function's comment). Data that is
            // ready is read first, so a late poll never puts a keep-alive in front of text.
            let next = match tokio::time::timeout_at(st.ping_at, st.upstream.next()).await {
                Ok(n) => n,
                Err(_) => {
                    let ka = st.enc.heartbeat();
                    st.ping_at = tokio::time::Instant::now() + keepalive;
                    return Some((Ok(axum::body::Bytes::from(ka)), st));
                }
            };
            match next {
                Some(Ok(bytes)) => {
                    st.buf.extend_from_slice(&bytes);
                    if st.buf.len() > MAX_DIALECT_SSE_FRAME {
                        st.done = true;
                        let out = st.enc.error("neutral stream frame too large");
                        return Some((Ok(axum::body::Bytes::from(out)), st));
                    }
                }
                Some(Err(_)) | None => {
                    // The neutral stream ended without a finish reason: close the dialect stream cleanly.
                    st.done = true;
                    let out = if st.enc.finished() {
                        String::new()
                    } else {
                        st.enc.encode(&Ev::Done {
                            finish: "stop".into(),
                            prompt_tokens: st.last_usage.0,
                            completion_tokens: st.last_usage.1,
                        })
                    };
                    return if out.is_empty() {
                        None
                    } else {
                        Some((Ok(axum::body::Bytes::from(out)), st))
                    };
                }
            }
        }
    })
}

#[cfg(test)]
mod bml11_dialect_keepalive_tests {
    use super::*;
    use futures_util::StreamExt;
    use std::time::{Duration, Instant};

    type Frame = Result<axum::body::Bytes, std::convert::Infallible>;

    /// A stand-in for the neutral stream: `n` times `frame`, `every` apart, then one text chunk and the end.
    fn neutral(
        frame: &'static str,
        n: usize,
        every: Duration,
    ) -> impl futures_util::Stream<Item = Frame> + Unpin {
        Box::pin(futures_util::stream::unfold(0, move |i| async move {
            let data = match i {
                i if i < n => {
                    tokio::time::sleep(every).await;
                    frame
                }
                i if i == n => concat!(
                    "data: {\"choices\":[{\"delta\":{\"content\":\"answer\"},\"finish_reason\":null}]}\n\n",
                    "data: {\"choices\":[{\"delta\":{},\"finish_reason\":\"stop\"}]}\n\n"
                ),
                _ => return None,
            };
            Some((Ok(axum::body::Bytes::from_static(data.as_bytes())), i + 1))
        }))
    }

    /// Runs a dialect stream to its end. Returns the frames sent to the client, each with the silence before it.
    async fn collect(
        upstream: impl futures_util::Stream<Item = Frame> + Unpin,
        wire: DialectWire,
        keepalive: Duration,
    ) -> Vec<(Duration, String)> {
        let mut out = Vec::new();
        let mut last = Instant::now();
        let mut body = std::pin::pin!(dialect_sse_body(upstream, wire, "m", keepalive));
        while let Some(Ok(bytes)) = body.next().await {
            let now = Instant::now();
            out.push((now - last, String::from_utf8(bytes.to_vec()).unwrap()));
            last = now;
        }
        out
    }

    /// Whether a frame is a keep-alive: an SSE comment, with Anthropic's `ping` event on that wire.
    fn is_keep_alive(frame: &str, wire: DialectWire) -> bool {
        match wire {
            DialectWire::Anthropic => frame.contains("event: ping"),
            DialectWire::Responses => frame.starts_with(": "),
        }
    }

    /// Text that the OCR model read from a page is checked before it is stored, so a search cannot return it.
    ///
    /// SECURITY test: CWE-693. The sentence is harmless; the broad screen is known to stop it
    /// (docs/features/child-safety-broad-screen.md, section 1).
    #[tokio::test]
    async fn the_text_of_a_scanned_page_is_checked_before_it_is_indexed() {
        let dir = std::env::temp_dir().join(format!("nexus-ocr-gate-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let state = crate::server::RuntimeAppState::new(&dir, Some(512));
        let flagged = "Fork a child process. Later, set explicit permissions.";
        let Err(e) = super::index_read_page(&state, "page.png", b"picture", flagged, "ocr").await
        else {
            panic!("not refused")
        };
        assert!(e.0.to_string().contains("content-blocked:"), "{:?}", e.0);
        let found = state
            .documents
            .read()
            .await
            .search_text("child", 5, "documents");
        assert!(found.is_empty());
        let kept =
            super::index_read_page(&state, "page.png", b"picture", "The river is wide.", "ocr")
                .await;
        assert!(kept.is_ok_and(|stored| stored.is_ok()));
        let found = state
            .documents
            .read()
            .await
            .search_text("river", 5, "documents");
        assert_eq!(found.len(), 1);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The runtime's own keep-alives inside the neutral stream must not hold back the client's keep-alives. Before the
    /// fix this gave none: every comment restarted the timer.
    #[tokio::test]
    async fn a_client_gets_keep_alives_while_the_model_is_busy() {
        let keepalive = Duration::from_millis(50);
        for wire in [DialectWire::Anthropic, DialectWire::Responses] {
            // 40 comments 10 ms apart: at least 400 ms without anything for the client.
            let frames = collect(
                neutral(":\n\n", 40, Duration::from_millis(10)),
                wire,
                keepalive,
            )
            .await;
            let text_at = frames
                .iter()
                .position(|(_, f)| f.contains("answer"))
                .expect("the text arrives");
            let pings = frames[..text_at]
                .iter()
                .filter(|(_, f)| is_keep_alive(f, wire))
                .count();
            assert!(pings >= 3, "{pings} keep-alives in {frames:?}");
            // The neutral stream's own comments are not passed on, so the opening, the keep-alives and the text are all.
            assert_eq!(text_at, pings + 1, "{frames:?}");
        }
    }

    /// A keep-alive is sent only after the client has received nothing for the whole interval: text restarts the timer.
    #[tokio::test]
    async fn text_restarts_the_keep_alive_timer() {
        let keepalive = Duration::from_millis(100);
        const TEXT: &str =
            "data: {\"choices\":[{\"delta\":{\"content\":\"word \"},\"finish_reason\":null}]}\n\n";
        for wire in [DialectWire::Anthropic, DialectWire::Responses] {
            // Text every 40 ms for 400 ms: a timer that text does not restart would send three keep-alives.
            let frames = collect(
                neutral(TEXT, 10, Duration::from_millis(40)),
                wire,
                keepalive,
            )
            .await;
            for (silence, frame) in &frames {
                if is_keep_alive(frame, wire) {
                    // Only a stalled test machine gets here. A timer that text does not restart would be due 20 ms
                    // after a word; half the interval tells the two apart and leaves room for a slow machine.
                    assert!(
                        *silence >= keepalive / 2,
                        "a keep-alive after only {silence:?}"
                    );
                }
            }
            let words: usize = frames.iter().map(|(_, f)| f.matches("word ").count()).sum();
            assert!(words >= 10, "all text arrives: {frames:?}");
        }
    }
}

/// `POST /v1/messages` (`PAR-B3`, `UNX-API-10`): the Anthropic messages
/// dialect. Disabled by default.
pub async fn handle_v1_dialect_anthropic_messages(
    State(state): State<Arc<RuntimeAppState>>,
    Json(body): Json<serde_json::Value>,
) -> Response {
    if !dialect_enabled(&state, "anthropic-messages").await {
        return dialect_disabled_response("anthropic-messages");
    }
    let (neutral, notes) = match crate::dialects::translate_anthropic_messages(&body) {
        Ok(t) => t,
        Err(reason) => {
            // NTI-100: a refusal is HTTP 400 as Anthropic's own API answers it (it was 200, which clients took
            // for a malformed success).
            return (
                StatusCode::BAD_REQUEST,
                Json(crate::dialects::anthropic_error(
                    "invalid_request_error",
                    &reason,
                )),
            )
                .into_response();
        }
    };
    let model = body
        .get("model")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    // BML-11: the client's thinking budget. The translation above has already refused a malformed one.
    let think_budget = crate::dialects::anthropic_think_budget(&body)
        .ok()
        .flatten();
    if neutral.get("stream").and_then(Value::as_bool) == Some(true) {
        // NTI-100: Claude Code always streams.
        return match stream_chat_dialect(
            state,
            neutral,
            DialectWire::Anthropic,
            model,
            think_budget,
        )
        .await
        {
            Ok(resp) => resp,
            Err((status, refused)) => {
                let message = refused
                    .get("refused")
                    .and_then(Value::as_str)
                    .unwrap_or("the neutral surface refused the request");
                (
                    status,
                    Json(crate::dialects::anthropic_error(
                        anthropic_error_kind(status),
                        message,
                    )),
                )
                    .into_response()
            }
        };
    }
    match run_chat_dialect(state, neutral, "anthropic-messages", think_budget).await {
        Ok(chat) => {
            let mut answer = crate::dialects::chat_to_anthropic_message(&chat, &model);
            // BML-11: the counters are there when the budget was used as a cap, so a client can tell.
            if let Some(t) = chat.get("nexus_think") {
                answer["nexus_think"] = t.clone();
            }
            if !notes.is_empty() {
                answer["nexus_dialect_notes"] =
                    Value::Array(notes.into_iter().map(Value::String).collect());
            }
            Json(answer).into_response()
        }
        Err((status, refused)) => {
            let message = refused
                .get("refused")
                .and_then(Value::as_str)
                .unwrap_or("the neutral surface refused the request")
                .to_string();
            (
                status,
                Json(crate::dialects::anthropic_error(
                    anthropic_error_kind(status),
                    &message,
                )),
            )
                .into_response()
        }
    }
}

/// `POST /v1/responses` (`PAR-B4`, `UNX-API-10`): the Responses-style
/// dialect. Disabled by default.
pub async fn handle_v1_dialect_responses(
    State(state): State<Arc<RuntimeAppState>>,
    Json(body): Json<serde_json::Value>,
) -> Response {
    if !dialect_enabled(&state, "responses").await {
        return dialect_disabled_response("responses");
    }
    let (neutral, notes) = match crate::dialects::translate_responses(&body) {
        Ok(t) => t,
        Err(reason) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({
                    "error": { "code": "invalid_request_error", "message": reason }
                })),
            )
                .into_response()
        }
    };
    let model = body
        .get("model")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    if neutral.get("stream").and_then(Value::as_bool) == Some(true) {
        // NTI-100: Codex always streams.
        return match stream_chat_dialect(state, neutral, DialectWire::Responses, model, None).await
        {
            Ok(resp) => resp,
            Err((status, refused)) => {
                let message = refused
                    .get("refused")
                    .and_then(Value::as_str)
                    .unwrap_or("the neutral surface refused the request");
                (
                    status,
                    Json(serde_json::json!({ "error": {
                        "code": if status.as_u16() == 404 { "model_not_found" } else { "invalid_request_error" },
                        "message": message
                    } })),
                )
                    .into_response()
            }
        };
    }
    match run_chat_dialect(state, neutral, "responses", None).await {
        Ok(chat) => {
            let mut answer = crate::dialects::chat_to_responses(&chat, &model);
            if !notes.is_empty() {
                answer["nexus_dialect_notes"] =
                    Value::Array(notes.into_iter().map(Value::String).collect());
            }
            Json(answer).into_response()
        }
        Err((status, refused)) => {
            let message = refused
                .get("refused")
                .and_then(Value::as_str)
                .unwrap_or("the neutral surface refused the request")
                .to_string();
            (
                status,
                Json(serde_json::json!({
                    "error": {
                        "code": if status.as_u16() == 404 { "model_not_found" } else { "invalid_request_error" },
                        "message": message
                    }
                })),
            )
                .into_response()
        }
    }
}

/// `POST /sdapi/v1/txt2img` (page 06 `J1`, `UNX-API-10`): the AUTOMATIC1111
/// txt2img dialect. The translation runs; the decode reports the declared
/// image backend honestly (`UNX-D6`), never a fabricated image.
pub async fn handle_v1_dialect_txt2img(
    State(state): State<Arc<RuntimeAppState>>,
    Json(body): Json<serde_json::Value>,
) -> Response {
    if !dialect_enabled(&state, "image-ui-txt2img").await {
        return dialect_disabled_response("image-ui-txt2img");
    }
    match crate::dialects::translate_txt2img(&body) {
        Ok((neutral, notes)) => Json(serde_json::json!({
            "ok": false,
            "error": "backend-unavailable",
            "detail": "the image decode backend is declared, not bundled; the translated request is returned, never a fabricated image",
            "neutral_request": neutral,
            "nexus_dialect_notes": notes,
        }))
        .into_response(),
        Err(reason) => (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({
                "error": "invalid_request",
                "detail": reason,
            })),
        )
            .into_response(),
    }
}

// -----------------------------------------------------------------------------
// `UNX-RUN-16`: the vision-encoder contract. The decode stays behind the
// engine boundary (`UNX-D6`); the zero-shot scoring is pure over vectors
// supplied by the caller's encoder.
// -----------------------------------------------------------------------------

/// `GET /v1/nexus/vision/contract` (`UNX-RUN-16`): the declared vision
/// tasks, the `DR-15` grounds-images rule and the honest decode status.
pub async fn handle_v1_nexus_vision_contract(
    State(_state): State<Arc<RuntimeAppState>>,
) -> Response {
    Json(crate::vision::contract_json()).into_response()
}

#[derive(Debug, Deserialize)]
pub struct ZeroShotRequest {
    /// The image embedding, as supplied by the caller's encoder (pure mode).
    #[serde(default)]
    pub image_vector: Vec<f32>,
    /// UNX-RUN-16 native mode: the picture itself (data URL or base64 PNG/JPEG), encoded by the native CLIP backend.
    #[serde(default)]
    pub image: Option<String>,
    /// UNX-RUN-16 native mode: the CLIP folder name under the models directory (default: the first `clip*` folder).
    #[serde(default)]
    pub model: Option<String>,
    /// Candidate labels: objects with their embeddings (pure mode) or plain strings (native mode).
    pub labels: Vec<ZeroShotLabelIn>,
    #[serde(default = "default_k")]
    pub k: usize,
}

/// A label as text (native mode) or with its vector (pure mode).
#[derive(Debug, Deserialize)]
#[serde(untagged)]
pub enum ZeroShotLabelIn {
    Text(String),
    WithVector(ZeroShotLabel),
}

/// `POST /v1/nexus/vision/embed` body (`UNX-RUN-16`).
#[derive(Debug, Deserialize)]
pub struct VisionEmbedRequest {
    /// The picture (data URL or base64 PNG/JPEG).
    #[serde(default)]
    pub image: Option<String>,
    /// Or a text to embed into the same space (CLIP text tower).
    #[serde(default)]
    pub text: Option<String>,
    #[serde(default)]
    pub model: Option<String>,
}

/// Runs a CLIP job off the async runtime with the cached backend.
async fn with_clip<T: Send + 'static>(
    state: &Arc<RuntimeAppState>,
    model: Option<String>,
    f: impl FnOnce(&crate::vision_clip::ClipBackend) -> Result<T, String> + Send + 'static,
) -> Result<(T, String, String), String> {
    let models_dir = state.models_dir.clone();
    tokio::task::spawn_blocking(move || {
        let dir = crate::vision_clip::find_clip_dir(&models_dir, model.as_deref())?;
        let b = crate::vision_clip::cached(&dir)?;
        let out = f(&b)?;
        Ok((out, b.name.clone(), b.model_sha256.clone()))
    })
    .await
    .map_err(|_| "clip-task-failed".to_string())?
}

/// `POST /v1/nexus/ocr` body (`UNX-RUN-14` `nx:ocr`).
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OcrRequest {
    /// The page or line picture: base64 or `data:image/png|jpeg;base64,`.
    pub image: String,
    /// The OCR model folder (default: the first `trocr*` folder).
    #[serde(default)]
    pub model: Option<String>,
}

/// `POST /v1/nexus/ocr` (`UNX-RUN-14` `nx:ocr`): reads the printed text of a picture natively (line finding plus a
/// local TrOCR model) and answers the text with one box per line. Refusals are fixed codes (422).
pub async fn handle_v1_nexus_ocr(
    State(state): State<Arc<RuntimeAppState>>,
    Json(req): Json<OcrRequest>,
) -> Response {
    let models_dir = state.models_dir.clone();
    let t0 = std::time::Instant::now();
    let r = tokio::task::spawn_blocking(
        move || -> Result<(crate::ocr::OcrPage, String, String), String> {
            let rgb = crate::vision_clip::decode_request_image(&req.image)?;
            let dir = crate::ocr::find_ocr_dir(&models_dir, req.model.as_deref())?;
            let b = crate::ocr::cached(&dir)?;
            Ok((
                b.recognize_page(&rgb)?,
                b.name.clone(),
                b.model_sha256.clone(),
            ))
        },
    )
    .await
    .map_err(|_| "ocr-task-failed".to_string())
    .and_then(|r| r);
    match r {
        Ok((page, name, sha)) => {
            // SECURITY: the recognised text is written by a model, like a transcript, and passes the same check
            // (CWE-693). `lines` holds the same words.
            if let Err(e) = crate::server::gate_chat_text(
                &state,
                &page.text,
                crate::media_content_gate::Stage::Output,
            )
            .await
            {
                return e.into_response();
            }
            Json(serde_json::json!({
                "ok": true, "model": name, "model_sha256": sha, "text": page.text, "lines": page.lines,
                "truncated": page.truncated, "elapsed_ms": t0.elapsed().as_millis() as u64,
            }))
            .into_response()
        }
        Err(reason) => (
            StatusCode::UNPROCESSABLE_ENTITY,
            Json(serde_json::json!({ "ok": false, "refused": reason })),
        )
            .into_response(),
    }
}

/// `POST /v1/nexus/vision/embed` (`UNX-RUN-16`): an L2-normalised CLIP embedding of a picture (or of a text, in the
/// same space), computed by the native backend.
pub async fn handle_v1_nexus_vision_embed(
    State(state): State<Arc<RuntimeAppState>>,
    Json(req): Json<VisionEmbedRequest>,
) -> Response {
    let (image, text) = (req.image, req.text);
    let r = match (image, text) {
        (Some(img), None) => {
            with_clip(&state, req.model, move |b| {
                let rgb = crate::vision_clip::decode_request_image(&img)?;
                b.embed_image(&rgb)
            })
            .await
        }
        (None, Some(t)) => {
            if t.trim().is_empty() || t.chars().count() > 4096 || t.chars().any(char::is_control) {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(serde_json::json!({ "ok": false, "refused": "text-invalid" })),
                )
                    .into_response();
            }
            with_clip(&state, req.model, move |b| b.embed_text(&t)).await
        }
        _ => {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({ "ok": false, "refused": "give-image-or-text" })),
            )
                .into_response()
        }
    };
    match r {
        Ok((v, name, sha)) => Json(serde_json::json!({
            "ok": true, "model": name, "model_sha256": sha, "dimension": v.len(), "embedding": v,
        }))
        .into_response(),
        Err(reason) => (
            StatusCode::UNPROCESSABLE_ENTITY,
            Json(serde_json::json!({ "ok": false, "refused": reason })),
        )
            .into_response(),
    }
}

#[derive(Debug, Deserialize)]
pub struct ZeroShotLabel {
    pub label: String,
    pub vector: Vec<f32>,
}

/// `POST /v1/nexus/vision/zero-shot` (`UNX-RUN-16`): softmax-normalised
/// cosine ranking of candidate labels against one image embedding. Pure:
/// the vectors arrive as data; nothing is decoded here.
pub async fn handle_v1_nexus_vision_zero_shot(
    State(_state): State<Arc<RuntimeAppState>>,
    Json(req): Json<ZeroShotRequest>,
) -> Response {
    // UNX-RUN-16 native mode: a picture and plain-text labels, scored by the CLIP backend.
    if let Some(img) = req.image {
        let mut texts = Vec::with_capacity(req.labels.len());
        for l in req.labels {
            match l {
                ZeroShotLabelIn::Text(t) => texts.push(t),
                ZeroShotLabelIn::WithVector(_) => return Json(
                    serde_json::json!({ "ok": false, "refused": "labels-must-be-text-with-image" }),
                )
                .into_response(),
            }
        }
        let k = req.k;
        return match with_clip(&_state, req.model, move |b| {
            let rgb = crate::vision_clip::decode_request_image(&img)?;
            b.zero_shot(&rgb, &texts)
        })
        .await
        {
            Ok((mut scores, name, sha)) => {
                scores.truncate(k.clamp(1, crate::vision_clip::MAX_LABELS));
                Json(serde_json::json!({ "ok": true, "mode": "native", "model": name, "model_sha256": sha, "scores": scores }))
                    .into_response()
            }
            Err(reason) => {
                Json(serde_json::json!({ "ok": false, "refused": reason })).into_response()
            }
        };
    }
    let mut labels: Vec<(String, Vec<f32>)> = Vec::with_capacity(req.labels.len());
    for l in req.labels {
        match l {
            ZeroShotLabelIn::WithVector(l) => labels.push((l.label, l.vector)),
            ZeroShotLabelIn::Text(_) => {
                return Json(
                    serde_json::json!({ "ok": false, "refused": "text-labels-need-image" }),
                )
                .into_response()
            }
        }
    }
    match crate::vision::zero_shot_classify(&req.image_vector, &labels, req.k) {
        Ok(scores) => Json(serde_json::json!({ "ok": true, "scores": scores })).into_response(),
        Err(reason) => Json(serde_json::json!({ "ok": false, "refused": reason })).into_response(),
    }
}

// -----------------------------------------------------------------------------
// `UNX-RUN-06`: the speech backend contract and the published metrics.
// The decode stays with the user-installed isolated worker (`UNX-D6`);
// the WER/CER scorer is real arithmetic over supplied pairs.
// -----------------------------------------------------------------------------

/// `GET /v1/nexus/speech/contract` (`UNX-RUN-06`): the declared speech
/// tasks with their conformance deciders, the worker dialect and the
/// published metrics registry.
pub async fn handle_v1_nexus_speech_contract(
    State(_state): State<Arc<RuntimeAppState>>,
) -> Response {
    Json(crate::speech::contract_json()).into_response()
}

#[derive(Debug, Deserialize)]
pub struct SpeechScoreRequest {
    /// Reference/hypothesis text pairs (a transcription run to score).
    pub pairs: Vec<SpeechScorePair>,
}

#[derive(Debug, Deserialize)]
pub struct SpeechScorePair {
    pub reference: String,
    pub hypothesis: String,
}

/// `POST /v1/nexus/speech/score` (`UNX-RUN-06`, shared with `QA-04`):
/// WER/CER over supplied pairs with the operation counts and the
/// publication fields (sample set, hardware, settings).
pub async fn handle_v1_nexus_speech_score(
    State(_state): State<Arc<RuntimeAppState>>,
    Json(req): Json<SpeechScoreRequest>,
) -> Response {
    let pairs: Vec<(String, String)> = req
        .pairs
        .into_iter()
        .map(|p| (p.reference, p.hypothesis))
        .collect();
    match crate::speech::score_pairs(&pairs) {
        Ok(report) => Json(serde_json::json!({ "ok": true, "report": report })).into_response(),
        Err(reason) => Json(serde_json::json!({ "ok": false, "refused": reason })).into_response(),
    }
}

// -----------------------------------------------------------------------------
// `UNX-API-07`: the transcription and speech routes in the OpenAI shapes
// existing clients already send (`UNX-RUN-06` owns the backend contract).
// The shapes, the caps and the audio sniffing are real; the decode answers
// the honest backend-unavailable refusal in the client's error envelope
// until the isolated engine runs (`UNX-D6`).
// -----------------------------------------------------------------------------

/// Reads the request body bounded by the audio transport cap.
// The error is the ready-made HTTP response the route returns at once, so its size does not matter.
#[allow(clippy::result_large_err)]
async fn read_audio_body(request: axum::extract::Request) -> Result<Vec<u8>, Response> {
    let bytes = axum::body::to_bytes(
        request.into_body(),
        crate::api_surface::LIMIT_MEDIA_BYTES as usize,
    )
    .await
    .map_err(|e| {
        (
            StatusCode::BAD_REQUEST,
            Json(crate::speech::openai_error(
                &format!("the audio body could not be read: {e}"),
                "audio-body-unreadable",
            )),
        )
            .into_response()
    })?;
    Ok(bytes.to_vec())
}

/// Query settings of `POST /v1/nexus/audio/vad` (the realtime `server_vad` names).
#[derive(Debug, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct VadQuery {
    pub threshold: Option<f32>,
    pub prefix_padding_ms: Option<u32>,
    pub silence_duration_ms: Option<u32>,
    pub min_speech_ms: Option<u32>,
}

/// `POST /v1/nexus/audio/vad` (`UNX-RUN-06`, the `voice-activity-detection`
/// task): finds the speech in a WAV recording with the native detector
/// (`speech_vad.rs`). Body: a raw WAV (`audio/wav`) or OpenAI-style multipart
/// with a `file` part. Answer: segments in ms, the speech share, the noise
/// floor. Nothing is stored; no audio or transcript is logged (`UNX-SR-22`).
///
/// SECURITY: the body is capped by the media class limit, the WAV goes through
/// the bounded decoder, the settings are range-checked and unknown query keys
/// are refused (`CWE-20`, `CWE-400`). The work runs on a blocking thread.
pub async fn handle_v1_nexus_audio_vad(
    Query(q): Query<VadQuery>,
    request: axum::extract::Request,
) -> Response {
    let content_type = request
        .headers()
        .get(axum::http::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();
    let body = match read_audio_body(request).await {
        Ok(b) => b,
        Err(resp) => return resp,
    };
    let wav = if content_type
        .to_ascii_lowercase()
        .starts_with("multipart/form-data")
    {
        match crate::speech::parse_multipart_audio(&content_type, &body) {
            Ok(upload) => upload.bytes,
            Err(e) => return err_resp(StatusCode::BAD_REQUEST, format!("vad-refused:{e}")),
        }
    } else {
        body
    };
    let d = crate::speech_vad::VadParams::default();
    let params = crate::speech_vad::VadParams {
        threshold: q.threshold.unwrap_or(d.threshold),
        prefix_padding_ms: q.prefix_padding_ms.unwrap_or(d.prefix_padding_ms),
        silence_duration_ms: q.silence_duration_ms.unwrap_or(d.silence_duration_ms),
        min_speech_ms: q.min_speech_ms.unwrap_or(d.min_speech_ms),
    };
    let started = std::time::Instant::now();
    let result =
        tokio::task::spawn_blocking(move || crate::speech_vad::detect_wav(&wav, &params)).await;
    match result {
        Ok(Ok(report)) => Json(json!({
            "ok": true,
            "backend": "nexus-native-spectral-vad",
            "settings": params,
            "report": report,
            "elapsed_ms": started.elapsed().as_millis() as u64,
        }))
        .into_response(),
        Ok(Err(reason)) => err_resp(StatusCode::BAD_REQUEST, format!("vad-refused:{reason}")),
        Err(_) => err_resp(
            StatusCode::INTERNAL_SERVER_ERROR,
            "vad-task-failed".to_string(),
        ),
    }
}

#[allow(unused_assignments)] // RRB-071: style lint accepted, rewriting this code is out of scope for a formatting pass
async fn run_audio_transcription(
    state: Arc<RuntimeAppState>,
    request: axum::extract::Request,
    mode: &str,
) -> Response {
    let content_type = request
        .headers()
        .get(axum::http::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();
    let body = match read_audio_body(request).await {
        Ok(b) => b,
        Err(resp) => return resp,
    };
    let lower = content_type.to_ascii_lowercase();
    // The two accepted shapes: OpenAI multipart (file + model + fields)
    // and the whisper.cpp raw audio body (model defaults, noted).
    let mut audio_bytes: Vec<u8> = Vec::new();
    let mut stream = false;
    let mut words = false;
    let (model, language, response_format, format, duration, received, raw_body) =
        if lower.starts_with("multipart/form-data") {
            match crate::speech::parse_multipart_audio(&content_type, &body) {
                Ok(upload) => match crate::speech::validate_transcription_fields(&upload.fields) {
                    Ok((m, l, r)) => {
                        // UNX-API-07 (2026-12-08): OpenAI `stream=true` answers with server-sent events.
                        stream = upload
                            .fields
                            .get("stream")
                            .is_some_and(|v| v.trim().eq_ignore_ascii_case("true"));
                        words = match crate::speech::wants_words(&upload.fields, &r) {
                            Ok(w) => w,
                            Err(e) => {
                                return (
                                    StatusCode::BAD_REQUEST,
                                    Json(crate::speech::openai_error(&e, "invalid-parameter")),
                                )
                                    .into_response()
                            }
                        };
                        let duration = if upload.format == "wav" {
                            crate::speech::wav_duration_secs(&upload.bytes)
                        } else {
                            None
                        };
                        let n = upload.bytes.len();
                        let fmt = upload.format.to_string();
                        audio_bytes = upload.bytes;
                        (m, l, r, fmt, duration, n, false)
                    }
                    Err(reason) => {
                        return (
                            StatusCode::BAD_REQUEST,
                            Json(crate::speech::openai_error(&reason, "invalid-parameter")),
                        )
                            .into_response()
                    }
                },
                Err(reason) => {
                    return (
                        StatusCode::BAD_REQUEST,
                        Json(crate::speech::openai_error(&reason, "invalid-multipart")),
                    )
                        .into_response()
                }
            }
        } else if lower.starts_with("audio/") {
            match crate::speech::sniff_audio(&body) {
                Ok(fmt) => {
                    let duration = if fmt == "wav" {
                        crate::speech::wav_duration_secs(&body)
                    } else {
                        None
                    };
                    audio_bytes = body.clone();
                    (
                        "default-worker-model".to_string(),
                        "auto".to_string(),
                        "json".to_string(),
                        fmt.to_string(),
                        duration,
                        body.len(),
                        true,
                    )
                }
                Err(reason) => {
                    return (
                        StatusCode::BAD_REQUEST,
                        Json(crate::speech::openai_error(&reason, "invalid-audio")),
                    )
                        .into_response()
                }
            }
        } else {
            return (
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            Json(crate::speech::openai_error(
                "the request must be multipart/form-data with a file part, or a raw audio/* body",
                "content-type-unsupported",
            )),
        )
            .into_response();
        };
    // Real transcription (W5-F12): a WAV upload is transcribed by the native
    // Whisper backend when a Whisper folder is installed; since 2026-12-08 FLAC,
    // MP3, Ogg Vorbis and MP4/M4A AAC are decoded first (`audio_decode.rs`).
    // WebM/Opus keeps the honest refusal below.
    if format == "wav" || crate::audio_decode::decodes(&format) {
        let task = if mode == "translations" {
            crate::speech_asr_candle::Task::Translate
        } else {
            crate::speech_asr_candle::Task::Transcribe
        };
        if let Some(resp) = crate::speech_transcribe::transcribe_upload(
            &state,
            &model,
            &language,
            &response_format,
            std::mem::take(&mut audio_bytes),
            task,
            stream,
            words,
        )
        .await
        {
            return resp;
        }
    }
    // WebM (normally Opus) is recognised but not decoded natively: say so by name rather than blaming a missing
    // backend (2026-12-08; Opus needs a decoder this build does not carry).
    if !(format == "wav" || crate::audio_decode::decodes(&format)) {
        return (
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            Json(crate::speech::openai_error(
                &format!("audio-format-unsupported:{format} is not decoded; send wav, flac, mp3, ogg (vorbis) or m4a"),
                "audio-format-unsupported",
            )),
        )
            .into_response();
    }
    // The decode refuses honestly when no backend serves it (`UNX-D6`); the
    // refusal is in the client's envelope with the audio facts so a conformant
    // client can render it.
    let mut audio_facts = json!({
        "format": format,
        "received_bytes": received,
        "model": model,
        "language": language,
        "response_format": response_format,
        "raw_body": raw_body,
        "worker_dialect": "whisper.cpp POST /inference",
    });
    if let Some(secs) = duration {
        audio_facts["duration_estimate_secs"] = json!(secs);
    }
    (
        StatusCode::SERVICE_UNAVAILABLE,
        Json(serde_json::json!({
            "error": {
                "message": "no speech backend is installed; the speech-to-text worker is user-installed and isolated, and the audio was validated but not transcribed",
                "type": "server_error",
                "param": serde_json::Value::Null,
                "code": "backend-unavailable",
            },
            "nexus_audio": audio_facts,
        })),
    )
        .into_response()
}

/// `POST /v1/audio/transcriptions` (`UNX-API-07`, `UNX-RUN-06`): the
/// OpenAI transcription shape existing clients already send.
pub async fn handle_v1_audio_transcriptions(
    State(state): State<Arc<RuntimeAppState>>,
    request: axum::extract::Request,
) -> Response {
    run_audio_transcription(state, request, "transcriptions").await
}

/// `POST /v1/audio/translations` (`UNX-API-07`, `UNX-RUN-06`): the same
/// shape; the translation to English is the worker's job.
pub async fn handle_v1_audio_translations(
    State(state): State<Arc<RuntimeAppState>>,
    request: axum::extract::Request,
) -> Response {
    run_audio_transcription(state, request, "translations").await
}

/// `POST /v1/audio/speech` (`UNX-API-07`, `UNX-RUN-06`): the OpenAI
/// speech shape; the body is validated (model, input, voice, format,
/// speed) and the decode reports the declared TTS backend honestly.
pub async fn handle_v1_audio_speech(
    State(state): State<Arc<RuntimeAppState>>,
    Json(body): Json<serde_json::Value>,
) -> Response {
    match crate::speech::validate_speech_request(&body) {
        Ok((model, input, voice, speed)) => {
            // Real synthesis (W5-F12) when a Piper worker and a voice are installed
            // and this computer can isolate the worker; otherwise the built-in voice,
            // and without one the honest refusal below.
            let wants = body
                .get("response_format")
                .and_then(|v| v.as_str())
                .unwrap_or("mp3")
                .to_ascii_lowercase();
            if let Some(resp) = crate::speech_synthesize::synthesize_speech(
                &state, &model, &input, &voice, speed, &wants,
            )
            .await
            {
                return resp;
            }
            // Set when an external voice is installed that this computer cannot isolate: it was skipped above, and
            // the answer says so, because another voice than the configured one speaks.
            let skipped = crate::speech_tts_worker::unused_here(&state.models_dir);
            // OGEC-6: the native in-process engine when no Piper worker can be used.
            if let Some(mut resp) =
                crate::ogec_speech::synthesize_native(&state, &input, &voice, speed, &wants).await
            {
                if let Some(note) = skipped {
                    resp.headers_mut().insert(
                        "x-nexus-speech-note",
                        axum::http::HeaderValue::from_static(note),
                    );
                }
                return resp;
            }
            let message = match skipped {
                Some(note) => format!(
                    "{note}. No built-in voice is installed either, so no audio was synthesized"
                ),
                None => "no speech backend is installed; the text-to-speech worker is user-installed and isolated; the request was validated but no audio was synthesized".to_string(),
            };
            (
                StatusCode::SERVICE_UNAVAILABLE,
                Json(serde_json::json!({
                    "error": {
                        "message": message,
                        "type": "server_error",
                        "param": serde_json::Value::Null,
                        "code": "backend-unavailable",
                    },
                    "nexus_speech": {
                        "model": model,
                        "input_chars": input.chars().count(),
                        "voice": voice,
                        "speed": speed,
                        "voice_model": "Piper ONNX + JSON sidecar",
                        "qa03_suite": "text-to-speech (declared)",
                    },
                })),
            )
                .into_response()
        }
        Err(reason) => {
            let code = if reason.starts_with("response-format-unsupported")
                || reason.starts_with("speed-unsupported")
                || reason.starts_with("input-too-long")
                || reason == "input-empty"
                || reason == "input-required"
            {
                "invalid-parameter"
            } else {
                "missing-parameter"
            };
            (
                StatusCode::BAD_REQUEST,
                Json(crate::speech::openai_error(&reason, code)),
            )
                .into_response()
        }
    }
}

// -----------------------------------------------------------------------------
// `UNX-RUN-07`: the cascade voice pipeline. The plan and the record are
// pure; the stages complete when the isolated workers and a loaded model
// serve them (`UNX-RUN-06`, the chat surface).
// -----------------------------------------------------------------------------

/// `GET /v1/nexus/voice/cascade` (`UNX-RUN-07`): the declared stages, the
/// request fields, the consent gate and the honest done-when.
pub async fn handle_v1_nexus_voice_cascade_get(
    State(_state): State<Arc<RuntimeAppState>>,
) -> Response {
    Json(crate::voice_cascade::contract_json()).into_response()
}

/// `POST /v1/nexus/voice/cascade` (`UNX-RUN-07`): plan one cascade run.
/// Supplied artifacts (transcript, response) skip their stages; missing
/// pieces are named refusals; voice cloning hits the consent gate.
pub async fn handle_v1_nexus_voice_cascade_post(
    State(_state): State<Arc<RuntimeAppState>>,
    Json(req): Json<crate::voice_cascade::CascadeRequest>,
) -> Response {
    match crate::voice_cascade::plan_cascade(&req) {
        Ok(plan) => {
            Json(serde_json::json!({ "ok": plan.loadable(), "plan": plan })).into_response()
        }
        Err(reason) => Json(serde_json::json!({ "ok": false, "refused": reason })).into_response(),
    }
}

// -----------------------------------------------------------------------------
// `UNX-QA-04`: speech measures on a public sample set, published with
// hardware and settings. The protocol and the record shape are real; no
// measurement runs exist until a backend and hardware run it.
// -----------------------------------------------------------------------------

/// `GET /v1/nexus/speech/protocol` (`UNX-QA-04`): the public sample sets,
/// the record fields (hardware and settings required) and the honest
/// status.
pub async fn handle_v1_nexus_speech_protocol(
    State(_state): State<Arc<RuntimeAppState>>,
) -> Response {
    Json(crate::speech_measure::protocol_json()).into_response()
}

/// `GET /v1/nexus/speech/reports` (`UNX-QA-04`): the published records,
/// oldest first.
pub async fn handle_v1_nexus_speech_reports_get(
    State(state): State<Arc<RuntimeAppState>>,
) -> Response {
    let store = state.speech_reports.read().await;
    Json(serde_json::json!({
        "reports": store.list(),
        "count": store.len(),
        "empty_means": "no measurement run has been published yet (the backend is user-installed; no target hardware has run the protocol)",
    }))
    .into_response()
}

/// `POST /v1/nexus/speech/reports` (`UNX-QA-04`): record one publication.
/// The record validation enforces the acceptance - a record without
/// hardware or settings is refused, never stored.
pub async fn handle_v1_nexus_speech_reports_post(
    State(state): State<Arc<RuntimeAppState>>,
    Json(req): Json<crate::speech_measure::SpeechReport>,
) -> Response {
    let mut store = state.speech_reports.write().await;
    match store.record(req) {
        Ok(count) => Json(serde_json::json!({ "ok": true, "count": count })).into_response(),
        Err(reason) => Json(serde_json::json!({ "ok": false, "refused": reason })).into_response(),
    }
}

// -----------------------------------------------------------------------------
// `UNX-RUN-17`: audio encoders and video frame sampling as inputs to a
// language model. The binding plan, the sampling math and the request
// planner are pure; the decode stays behind the engine boundary.
// -----------------------------------------------------------------------------

/// `GET /v1/nexus/av/contract` (`UNX-RUN-17`): the tasks, the binding
/// vocabulary (page-05 section 7.1), the sampling policy and the
/// done-when.
pub async fn handle_v1_nexus_av_contract(State(_state): State<Arc<RuntimeAppState>>) -> Response {
    Json(crate::av::contract_json()).into_response()
}

/// `POST /v1/nexus/av/plan` (`UNX-RUN-17`): plan one audio/video run -
/// stages, bindings, frame table, named refusals.
pub async fn handle_v1_nexus_av_plan(
    State(_state): State<Arc<RuntimeAppState>>,
    Json(req): Json<crate::av::AvRequest>,
) -> Response {
    match crate::av::plan_av_request(&req) {
        Ok(plan) => {
            Json(serde_json::json!({ "ok": plan.loadable(), "plan": plan })).into_response()
        }
        Err(reason) => Json(serde_json::json!({ "ok": false, "refused": reason })).into_response(),
    }
}

/// `POST /v1/nexus/media/safeguards/toggle` body (`UNX-SEC-07`).
#[derive(Debug, Deserialize)]
pub struct ToggleRequest {
    /// The rule id to toggle.
    pub rule_id: String,
    /// The requested state; `false` on a locked rule is refused.
    pub enabled: bool,
}

/// `POST /v1/nexus/media/safeguards/preset` body (`UNX-SEC-07`).
#[derive(Debug, Deserialize)]
pub struct PresetRequest {
    /// The preset to apply.
    pub preset: crate::media_safeguards::MediaPresetId,
}

/// `POST /v1/nexus/media/consent/revoke` body (`UNX-SEC-07`).
#[derive(Debug, Deserialize)]
pub struct RevokeRequest {
    /// The consent record id to revoke.
    pub id: String,
    /// The revocation date, ISO 8601.
    pub date: String,
}

// -----------------------------------------------------------------------------
// `UNX-SEC-07`: media safeguard presets and consent records. The locked
// core cannot be switched off (UNX-D10); the consent records carry the
// legal bar (written, per-person, per-purpose); the job gate is the one
// UNX-RUN-06/UNX-RUN-07 name.
// -----------------------------------------------------------------------------

/// `GET /v1/nexus/media/safeguards` (`UNX-SEC-07`): the rules, the
/// states, the locked core, the presets and the consent registry shape.
pub async fn handle_v1_nexus_media_safeguards(
    State(state): State<Arc<RuntimeAppState>>,
) -> Response {
    let ms = state.media_safety.read().await;
    Json(crate::media_safeguards::contract_json(
        &ms.registry,
        &ms.consents,
    ))
    .into_response()
}

/// `POST /v1/nexus/media/safeguards/toggle` (`UNX-SEC-07`): toggle one
/// rule; a locked rule is refused - never silently ignored.
pub async fn handle_v1_nexus_media_toggle(
    State(state): State<Arc<RuntimeAppState>>,
    Json(req): Json<ToggleRequest>,
) -> Response {
    let mut ms = state.media_safety.write().await;
    match ms.registry.set_rule_enabled(&req.rule_id, req.enabled) {
        // SECURITY: switching off a rule with legal weight answers with
        // its fixed warning, so the client must show it (UNX-D10).
        Ok(()) => Json(serde_json::json!({
            "ok": true,
            "locked_core_intact": ms.registry.locked_core_intact(),
            "warning": if req.enabled { None } else { crate::media_safeguards::switch_off_warning(&req.rule_id) },
        })).into_response(),
        Err(reason) => Json(serde_json::json!({ "ok": false, "refused": reason })).into_response(),
    }
}

/// `POST /v1/nexus/media/safeguards/preset` (`UNX-SEC-07`): apply a
/// preset; the locked core is re-enforced first, so no preset ships a
/// locked rule off.
pub async fn handle_v1_nexus_media_preset(
    State(state): State<Arc<RuntimeAppState>>,
    Json(req): Json<PresetRequest>,
) -> Response {
    let mut ms = state.media_safety.write().await;
    let changed = ms.registry.apply_preset(req.preset);
    Json(serde_json::json!({
        "ok": true,
        "changed": changed,
        "locked_core_intact": ms.registry.locked_core_intact(),
    }))
    .into_response()
}

/// `POST /v1/nexus/media/consent` (`UNX-SEC-07`): record one written
/// consent (per-person, per-purpose, dated).
pub async fn handle_v1_nexus_media_consent_post(
    State(state): State<Arc<RuntimeAppState>>,
    Json(record): Json<crate::media_safeguards::ConsentRecord>,
) -> Response {
    // SECURITY (DSV-53): a proof comes only from listening to a recording or from a signature, never from a body.
    if record.proof.is_some() {
        return Json(serde_json::json!({ "ok": false, "refused": "consent-proof-not-accepted" }))
            .into_response();
    }
    let mut ms = state.media_safety.write().await;
    match ms.consents.record(record) {
        Ok(id) => Json(serde_json::json!({ "ok": true, "id": id })).into_response(),
        Err(reason) => Json(serde_json::json!({ "ok": false, "refused": reason })).into_response(),
    }
}

/// `GET /v1/nexus/media/consent` (`UNX-SEC-07`): the stored records
/// (local data).
pub async fn handle_v1_nexus_media_consent_get(
    State(state): State<Arc<RuntimeAppState>>,
) -> Response {
    let ms = state.media_safety.read().await;
    Json(serde_json::json!({
        "records": ms.consents.list(),
        "count": ms.consents.list().len(),
        "note": "records stay local; only ids enter production records or exports",
    }))
    .into_response()
}

/// `POST /v1/nexus/media/consent/revoke` (`UNX-SEC-07`): revoke one
/// consent; later checks see it (quarantine is `UNX-SEC-18`).
pub async fn handle_v1_nexus_media_consent_revoke(
    State(state): State<Arc<RuntimeAppState>>,
    Json(req): Json<RevokeRequest>,
) -> Response {
    revoke_everywhere(&state, &req.id, &req.date).await
}

/// Revokes one consent and locks away what it allowed: outputs and training jobs. Also used when a signed revocation
/// arrives from another computer (DSV-53).
pub(crate) async fn revoke_everywhere(
    state: &Arc<RuntimeAppState>,
    id: &str,
    date: &str,
) -> Response {
    let revoked = {
        let mut ms = state.media_safety.write().await;
        ms.consents.revoke(id, date)
    };
    match revoked {
        Ok(()) => {
            // SECURITY (W5-F3, UNX-SEC-18): revocation also quarantines the
            // outputs the consent authorised. Copies already exported cannot
            // be recalled (UNX-SR-25), and the answer says so.
            // SECURITY (UNX-SEC-18): the training jobs linked to the consent
            // are stopped and quarantined too (training_consent_link.rs).
            let training = crate::media_produce::quarantine_consent_training(state, id, date).await;
            let media = crate::media_produce::quarantine_consent_outputs(state, id, date).await;
            match (media, training) {
                (Ok(n), Ok((jobs, _moved))) => Json(serde_json::json!({
                    "ok": true,
                    "revoked": id,
                    "quarantined_outputs": n,
                    "quarantined_training_jobs": jobs,
                    "note": "copies already exported cannot be recalled",
                }))
                .into_response(),
                (Err(reason), _) | (_, Err(reason)) => Json(
                    serde_json::json!({ "ok": true, "revoked": id, "quarantine_error": reason }),
                )
                .into_response(),
            }
        }
        Err(reason) => Json(serde_json::json!({ "ok": false, "refused": reason })).into_response(),
    }
}

/// `POST /v1/nexus/media/job-check` (`UNX-SEC-07`): the gate a media
/// production job must pass; refusals name the missing consent.
pub async fn handle_v1_nexus_media_job_check(
    State(state): State<Arc<RuntimeAppState>>,
    Json(req): Json<crate::media_safeguards::MediaJobRequest>,
) -> Response {
    let ms = state.media_safety.read().await;
    match crate::media_safeguards::evaluate_job(&ms.registry, &ms.consents, &req) {
        Ok(applied) => {
            Json(serde_json::json!({ "ok": true, "applied_rules": applied })).into_response()
        }
        Err(reason) => Json(serde_json::json!({ "ok": false, "refused": reason })).into_response(),
    }
}

// ----------------------------------------------------------------------------
// `UNX-SEC-18` (P9): consent for training on a person's voice or
// likeness - the consent step and the `sensitive:` tags extended to
// production jobs, and revocation that quarantines the outputs.
// ----------------------------------------------------------------------------

/// `POST /v1/nexus/production/consent-check` body (`UNX-SEC-18`).
#[derive(Debug, Deserialize)]
pub struct ProductionConsentCheckRequest {
    /// The `UNX-SEC-18` consent request for one production job.
    pub request: crate::production_consent::ProductionConsentRequest,
}

/// `POST /v1/nexus/production/consent-check` (`UNX-SEC-18`): the consent
/// gate a production job must pass. A job on a voice or face dataset is
/// refused without a valid, unrevoked, scope-matching record; the
/// `sensitive:` tags the produced model would carry are returned on
/// success.
pub async fn handle_v1_nexus_production_consent_check(
    State(state): State<Arc<RuntimeAppState>>,
    Json(req): Json<ProductionConsentCheckRequest>,
) -> Response {
    let ms = state.media_safety.read().await;
    match crate::production_consent::check_production_consent_switched(
        &ms.registry,
        &ms.consents,
        &req.request,
    ) {
        Ok(record) => Json(serde_json::json!({
            "ok": true,
            "consent_on_file": record.map(|r| r.id.clone()),
            "sensitive_tags": crate::production_consent::sensitive_tags_for_job(&req.request)
                .iter()
                .map(|t| t.as_str())
                .collect::<Vec<_>>(),
        }))
        .into_response(),
        Err(reason) => Json(serde_json::json!({ "ok": false, "refused": reason })).into_response(),
    }
}

/// `POST /v1/nexus/production/consent/quarantine` body (`UNX-SEC-18`).
#[derive(Debug, Deserialize)]
pub struct ProductionConsentQuarantineRequest {
    /// The consent to revoke.
    pub consent_id: String,
    /// The revocation date (`YYYY-MM-DD`).
    pub date: String,
}

/// `POST /v1/nexus/production/consent/quarantine` (`UNX-SEC-18`): revoke
/// one consent and quarantine the outputs it authorized. The record is
/// marked revoked first (so later checks refuse it), then the outputs
/// are quarantined and counted.
pub async fn handle_v1_nexus_production_consent_quarantine(
    State(state): State<Arc<RuntimeAppState>>,
    Json(req): Json<ProductionConsentQuarantineRequest>,
) -> Response {
    let revoked = {
        let mut ms = state.media_safety.write().await;
        ms.consents.revoke(&req.consent_id, &req.date)
    };
    match revoked {
        Ok(()) => {
            let training = crate::media_produce::quarantine_consent_training(
                &state,
                &req.consent_id,
                &req.date,
            )
            .await;
            let media = crate::media_produce::quarantine_consent_outputs(
                &state,
                &req.consent_id,
                &req.date,
            )
            .await;
            match (media, training) {
                (Ok(n), Ok((jobs, _))) if n + jobs > 0 => Json(serde_json::json!({
                    "ok": true,
                    "revoked": req.consent_id,
                    "quarantined_outputs": n,
                    "quarantined_training_jobs": jobs,
                }))
                .into_response(),
                // The record is already revoked; the revocation stands and the
                // reason is named (nothing was produced under this consent).
                (Ok(_), Ok(_)) => Json(serde_json::json!({ "ok": false, "refused": format!("no-outputs-to-quarantine:{}", req.consent_id) })).into_response(),
                (Err(reason), _) | (_, Err(reason)) => Json(serde_json::json!({ "ok": false, "refused": reason })).into_response(),
            }
        }
        Err(reason) => Json(serde_json::json!({ "ok": false, "refused": reason })).into_response(),
    }
}

// ----------------------------------------------------------------------------
// `UNX-SEC-19` (P9): the review of each production tool - the licence
// table, advisories, pins with hashes, telemetry, the installer and the
// copyleft separation; one recorded review per tool before it is offered.
// ----------------------------------------------------------------------------

/// `POST /v1/nexus/tools/review` (`UNX-SEC-19`): record one review of one
/// production tool. A tool is offered only after one review exists; a
/// copyleft tool may not be bundled and a pin needs a lockfile hash.
pub async fn handle_v1_nexus_tools_review_post(
    State(state): State<Arc<RuntimeAppState>>,
    Json(review): Json<crate::tool_review::ToolReview>,
) -> Response {
    let mut reviews = state.tool_reviews.write().await;
    match reviews.record_review(review) {
        Ok(()) => Json(serde_json::json!({ "ok": true })).into_response(),
        Err(reason) => Json(serde_json::json!({ "ok": false, "refused": reason })).into_response(),
    }
}

/// `GET /v1/nexus/tools/review` (`UNX-SEC-19`): the recorded reviews and
/// each tool's offer status.
pub async fn handle_v1_nexus_tools_review_get(
    State(state): State<Arc<RuntimeAppState>>,
) -> Response {
    let reviews = state.tool_reviews.read().await;
    let mut offered = Vec::new();
    for review in reviews.reviews() {
        offered.push(serde_json::json!({
            "tool_id": review.tool_id,
            "version": review.version,
            "licence": review.licence.as_str(),
            "copyleft": review.licence.is_copyleft(),
            "connection_mode": review.connection_mode,
            "offered": reviews.is_offered(&review.tool_id).unwrap_or(false),
        }));
    }
    Json(serde_json::json!({
        "reviews": reviews.reviews(),
        "count": reviews.reviews().len(),
        "offered": offered,
        "not_used": crate::tool_review::NOT_USED_TOOLS,
    }))
    .into_response()
}

/// `GET /v1/nexus/tools/review/licence/:tool_id` (`UNX-SEC-19`): the
/// licence named before install for one tool (`UNX-D13`).
pub async fn handle_v1_nexus_tools_review_licence(
    State(state): State<Arc<RuntimeAppState>>,
    axum::extract::Path(tool_id): axum::extract::Path<String>,
) -> Response {
    let reviews = state.tool_reviews.read().await;
    match reviews.licence_before_install(&tool_id) {
        Ok(licence) => {
            Json(serde_json::json!({ "ok": true, "tool_id": tool_id, "licence": licence }))
                .into_response()
        }
        Err(reason) => Json(serde_json::json!({ "ok": false, "refused": reason })).into_response(),
    }
}

/// `POST /v1/nexus/metadata/sanitize` body (`UNX-SEC-20`).
#[derive(Debug, Deserialize)]
pub struct MetadataSanitizeRequest {
    /// The corpus files to sanitize before packing or export, keyed by
    /// file name.
    pub files: std::collections::BTreeMap<String, std::collections::BTreeMap<String, String>>,
}

/// `POST /v1/nexus/metadata/sanitize` (`UNX-SEC-20`): sanitize a corpus's
/// producer metadata before packing or export - every field that names a
/// folder, caption, prompt, person or machine is stripped or hashed, and
/// the report says whether any local detail remains.
pub async fn handle_v1_nexus_metadata_sanitize(
    Json(req): Json<MetadataSanitizeRequest>,
) -> Response {
    let report = crate::metadata_hygiene::sanitize_corpus(&req.files);
    Json(serde_json::json!({
        "ok": true,
        "files": report.files,
        "stripped": report.stripped,
        "hashed": report.hashed,
        "no_local_detail": report.no_local_detail,
    }))
    .into_response()
}

/// `POST /v1/nexus/production/modification-record` body (`UNX-SEC-21`).
#[derive(Debug, Deserialize)]
pub struct ModificationRecordRequest {
    /// The produced model's output digest.
    pub output_component_digest: String,
    /// What changed.
    pub modification: String,
    /// The base the model was modified from, by content digest.
    pub base_component_digest: String,
    /// The datasets the modification used, by content digest.
    #[serde(default)]
    pub dataset_digests: Vec<String>,
    /// The tool that produced it.
    pub tool_id: String,
    pub tool_version: String,
}

/// `POST /v1/nexus/production/modification-record` (`UNX-SEC-21`):
/// generate the modification record for one produced model - what changed,
/// from which base, with which data, and the Commission's one-third
/// compute criterion shown as quoted text with its source and date. The
/// record makes no compliance claim, computes no ratio and shows no pass
/// or fail.
pub async fn handle_v1_nexus_modification_record_post(
    State(state): State<Arc<RuntimeAppState>>,
    Json(req): Json<ModificationRecordRequest>,
) -> Response {
    let modification = match req.modification.as_str() {
        "fine-tune" => crate::modification_record::ModificationKind::FineTune,
        "adapter" => crate::modification_record::ModificationKind::Adapter,
        "quantized" => crate::modification_record::ModificationKind::Quantized,
        "merge" => crate::modification_record::ModificationKind::Merge,
        "distilled" => crate::modification_record::ModificationKind::Distilled,
        "converted" => crate::modification_record::ModificationKind::Converted,
        other => {
            return Json(serde_json::json!({
                "ok": false,
                "refused": format!("modification-kind-unknown:{other}")
            }))
            .into_response()
        }
    };
    let record = match crate::modification_record::build_modification_record(
        &req.output_component_digest,
        modification,
        &req.base_component_digest,
        &req.dataset_digests,
        &req.tool_id,
        &req.tool_version,
    ) {
        Ok(r) => r,
        Err(reason) => {
            return Json(serde_json::json!({ "ok": false, "refused": reason })).into_response()
        }
    };
    let mut store = state.modification_records.write().await;
    match store.record(record) {
        Ok(()) => Json(serde_json::json!({ "ok": true })).into_response(),
        Err(reason) => Json(serde_json::json!({ "ok": false, "refused": reason })).into_response(),
    }
}

/// `GET /v1/nexus/production/modification-record` (`UNX-SEC-21`): the
/// modification records, each with the criterion shown as quoted text.
pub async fn handle_v1_nexus_modification_record_get(
    State(state): State<Arc<RuntimeAppState>>,
) -> Response {
    let store = state.modification_records.read().await;
    Json(serde_json::json!({
        "records": store.all(),
        "count": store.all().len(),
        "criterion_quote": crate::modification_record::COMPUTE_CRITERION_QUOTE,
        "criterion_source": crate::modification_record::COMPUTE_CRITERION_SOURCE,
        "criterion_source_date": crate::modification_record::COMPUTE_CRITERION_SOURCE_DATE,
    }))
    .into_response()
}

// ----------------------------------------------------------------------------
// `UNX-QA-10` (P9): the evaluation gate for produced models - the same
// suite run on the base and on the output per modality, with the results
// in the production record; no produced model reaches `available` without
// a report, and each report states what was not measured.
// ----------------------------------------------------------------------------

/// `POST /v1/nexus/production/eval-report` body (`UNX-QA-10`).
#[derive(Debug, Deserialize)]
pub struct EvalReportRequest {
    /// The produced model's output digest.
    pub output_digest: String,
    /// The modality.
    pub modality: String,
    /// The score the base got on the same suite.
    pub base_score: f64,
    /// The score the output got on the same suite.
    pub output_score: f64,
    /// Whether the output passed the threshold.
    pub passed_threshold: bool,
    /// Whether a below-threshold output was explicitly accepted.
    #[serde(default)]
    pub user_accepted_below_threshold: Option<bool>,
    /// What was not measured (the honest disclosure).
    #[serde(default)]
    pub not_measured: Vec<String>,
}

/// `POST /v1/nexus/production/eval-report` (`UNX-QA-10`): record the
/// evaluation report for one produced model - the same suite run on the
/// base and on the output. The report states what was not measured.
pub async fn handle_v1_nexus_eval_report_post(
    State(state): State<Arc<RuntimeAppState>>,
    Json(req): Json<EvalReportRequest>,
) -> Response {
    let modality = match req.modality.as_str() {
        "text" => crate::qa_eval_gate::Modality::Text,
        "image" => crate::qa_eval_gate::Modality::Image,
        "video" => crate::qa_eval_gate::Modality::Video,
        "speech" => crate::qa_eval_gate::Modality::Speech,
        other => {
            return Json(serde_json::json!({
                "ok": false,
                "refused": format!("modality-unknown:{other}")
            }))
            .into_response()
        }
    };
    let report = match crate::qa_eval_gate::build_report(
        modality,
        req.base_score,
        req.output_score,
        req.passed_threshold,
        req.user_accepted_below_threshold,
        req.not_measured,
    ) {
        Ok(r) => r,
        Err(reason) => {
            return Json(serde_json::json!({ "ok": false, "refused": reason })).into_response()
        }
    };
    let mut gate = state.qa_eval_gate.write().await;
    match gate.record(&req.output_digest, report) {
        Ok(()) => Json(serde_json::json!({ "ok": true })).into_response(),
        Err(reason) => Json(serde_json::json!({ "ok": false, "refused": reason })).into_response(),
    }
}

/// `GET /v1/nexus/production/eval-report/:output_digest` (`UNX-QA-10`):
/// the availability gate for one produced model - `available` only with
/// an authorizing report, `blocked` without one.
pub async fn handle_v1_nexus_eval_report_availability(
    State(state): State<Arc<RuntimeAppState>>,
    axum::extract::Path(output_digest): axum::extract::Path<String>,
) -> Response {
    let gate = state.qa_eval_gate.read().await;
    match gate.availability(&output_digest) {
        Ok(availability) => Json(serde_json::json!({
            "ok": true,
            "output_digest": output_digest,
            "availability": availability.as_str(),
            "report": gate.report_for(&output_digest),
        }))
        .into_response(),
        Err(reason) => Json(serde_json::json!({ "ok": false, "refused": reason })).into_response(),
    }
}

/// `POST /v1/nexus/media/generation-record/verify` body (`UNX-SEC-08`).
#[derive(Debug, Deserialize)]
pub struct VerifyGenerationRecordRequest {
    /// The record to verify.
    pub record: crate::generation_record::GenerationRecord,
    /// The sha256 of the actual produced bytes.
    pub actual_output_digest: String,
}

// -----------------------------------------------------------------------------
// `UNX-SEC-08` (P4 split per F-G33): the generation record format and
// the recorded provenance-marking decision - speech here, image and
// video specifics in P5. No strip feature ships.
// -----------------------------------------------------------------------------

/// `GET /v1/nexus/media/generation-record` (`UNX-SEC-08`): the record
/// format, the marking decision, the layered-marking rule and the store
/// state.
pub async fn handle_v1_nexus_generation_record_get(
    State(state): State<Arc<RuntimeAppState>>,
) -> Response {
    let store = state.generation_records.read().await;
    Json(crate::generation_record::contract_json(&store)).into_response()
}

/// `POST /v1/nexus/media/generation-record` (`UNX-SEC-08`): record one
/// produced output; one record per output digest.
pub async fn handle_v1_nexus_generation_record_post(
    State(state): State<Arc<RuntimeAppState>>,
    Json(rec): Json<crate::generation_record::GenerationRecord>,
) -> Response {
    let mut store = state.generation_records.write().await;
    match store.record(rec) {
        Ok(count) => Json(serde_json::json!({ "ok": true, "count": count })).into_response(),
        Err(reason) => Json(serde_json::json!({ "ok": false, "refused": reason })).into_response(),
    }
}

/// `POST /v1/nexus/media/generation-record/verify` (`UNX-SEC-08`): bind
/// the record to the actual bytes; a mismatch names both digests.
pub async fn handle_v1_nexus_generation_record_verify(
    State(_state): State<Arc<RuntimeAppState>>,
    Json(req): Json<VerifyGenerationRecordRequest>,
) -> Response {
    match req.record.verify_against_output(&req.actual_output_digest) {
        Ok(()) => Json(serde_json::json!({ "ok": true, "verified": req.record.output_digest }))
            .into_response(),
        Err(reason) => Json(serde_json::json!({ "ok": false, "refused": reason })).into_response(),
    }
}

/// `POST /v1/nexus/memory/policy` body (`UNX-RUN-25`).
#[derive(Debug, Deserialize)]
pub struct MemoryPolicyRequest {
    /// The device (`cpu` or `gpu:<n>`).
    pub device: String,
    /// The ceiling in bytes.
    pub ceiling_bytes: u64,
}

/// `POST /v1/nexus/memory/plan` body (`UNX-RUN-25`): the dry-run fit check.
#[derive(Debug, Deserialize)]
pub struct MemoryPlanRequest {
    /// The owner that wants to load (backend or component id).
    pub owner: String,
    /// The device to load onto.
    pub device: String,
    /// The estimated bytes (the `UNX-DET-13` estimate).
    pub bytes: u64,
    /// The eviction policy (default `lru`).
    pub policy: Option<String>,
}

/// `POST /v1/nexus/memory/reserve` body (`UNX-RUN-25`).
#[derive(Debug, Deserialize)]
pub struct MemoryReserveRequest {
    /// The owner to reserve for.
    pub owner: String,
    /// The device to reserve on.
    pub device: String,
    /// The estimated bytes.
    pub bytes: u64,
    /// Pin the reservation (never a victim).
    #[serde(default)]
    pub pinned: bool,
    /// The eviction policy (default `lru`).
    pub policy: Option<String>,
}

/// `POST /v1/nexus/memory/release` body (`UNX-RUN-25`).
#[derive(Debug, Deserialize)]
pub struct MemoryReleaseRequest {
    /// The owner whose reservation to release.
    pub owner: String,
}

// -----------------------------------------------------------------------------
// `UNX-RUN-25`: the memory arbiter - device budgets, reservations from
// the header-derived estimates, and the pre-load fit check: a load that
// would not fit is refused or evicts by policy, and the answer carries
// the numbers so the desktop is told why.
// -----------------------------------------------------------------------------

#[allow(clippy::result_large_err)] // RRB-071: style lint accepted
fn arbiter_policy(
    req_policy: &Option<String>,
) -> Result<crate::memory_arbiter::ArbiterPolicy, Response> {
    match req_policy.as_deref() {
        None => Ok(crate::memory_arbiter::ArbiterPolicy::Lru),
        Some(p) => crate::memory_arbiter::ArbiterPolicy::parse(p).map_err(|reason| {
            Json(serde_json::json!({ "ok": false, "refused": reason })).into_response()
        }),
    }
}

/// `GET /v1/nexus/memory/state` (`UNX-RUN-25`): the budgets, the
/// reservations and the estimate disclaimer.
pub async fn handle_v1_nexus_memory_state(State(state): State<Arc<RuntimeAppState>>) -> Response {
    let arbiter = state.memory_arbiter.read().await;
    let mut body = arbiter.state_json();
    body["contract"] = crate::memory_arbiter::contract_json();
    Json(body).into_response()
}

/// `POST /v1/nexus/memory/policy` (`UNX-RUN-25`): set one device's
/// ceiling; fail-closed until one is set.
pub async fn handle_v1_nexus_memory_policy(
    State(state): State<Arc<RuntimeAppState>>,
    Json(req): Json<MemoryPolicyRequest>,
) -> Response {
    let mut arbiter = state.memory_arbiter.write().await;
    match arbiter.set_budget(&req.device, req.ceiling_bytes) {
        Ok(()) => Json(serde_json::json!({
            "ok": true,
            "device": req.device,
            "ceiling_bytes": req.ceiling_bytes,
        }))
        .into_response(),
        Err(reason) => Json(serde_json::json!({ "ok": false, "refused": reason })).into_response(),
    }
}

/// `POST /v1/nexus/memory/plan` (`UNX-RUN-25`): the dry-run pre-load fit
/// check - fits, evicts by policy, or refuses with the arithmetic.
pub async fn handle_v1_nexus_memory_plan(
    State(state): State<Arc<RuntimeAppState>>,
    Json(req): Json<MemoryPlanRequest>,
) -> Response {
    let policy = match arbiter_policy(&req.policy) {
        Ok(p) => p,
        Err(resp) => return resp,
    };
    let arbiter = state.memory_arbiter.read().await;
    match arbiter.plan_fit(&req.owner, &req.device, req.bytes, policy) {
        Ok(plan) => Json(serde_json::json!({ "ok": !plan.refused, "plan": plan })).into_response(),
        Err(reason) => Json(serde_json::json!({ "ok": false, "refused": reason })).into_response(),
    }
}

/// `POST /v1/nexus/memory/reserve` (`UNX-RUN-25`): apply the fit check
/// and record the reservation (evicting the planned victims).
pub async fn handle_v1_nexus_memory_reserve(
    State(state): State<Arc<RuntimeAppState>>,
    Json(req): Json<MemoryReserveRequest>,
) -> Response {
    let policy = match arbiter_policy(&req.policy) {
        Ok(p) => p,
        Err(resp) => return resp,
    };
    let mut arbiter = state.memory_arbiter.write().await;
    match arbiter.reserve(&req.owner, &req.device, req.bytes, req.pinned, policy) {
        Ok(plan) => Json(serde_json::json!({ "ok": true, "plan": plan })).into_response(),
        Err(reason) => Json(serde_json::json!({ "ok": false, "refused": reason })).into_response(),
    }
}

/// `POST /v1/nexus/memory/release` (`UNX-RUN-25`): release one owner's
/// reservation (the loader's unload path).
pub async fn handle_v1_nexus_memory_release(
    State(state): State<Arc<RuntimeAppState>>,
    Json(req): Json<MemoryReleaseRequest>,
) -> Response {
    let mut arbiter = state.memory_arbiter.write().await;
    match arbiter.release(&req.owner) {
        Ok(freed) => Json(serde_json::json!({ "ok": true, "freed_bytes": freed })).into_response(),
        Err(reason) => Json(serde_json::json!({ "ok": false, "refused": reason })).into_response(),
    }
}

// =============================================================================
// 5. `.nxm` v2.1 Composite Endpoints (`UNX-P2`)
// =============================================================================

#[derive(Debug, Deserialize)]
pub struct ApiComponentEntry {
    pub id: String,
    pub name: String,
    pub role: String,
    pub format: String,
    #[serde(default = "default_true")]
    pub required: bool,
    pub file_name: String,
    #[serde(default)]
    pub storage_mode: Option<String>,
    #[serde(default)]
    pub spdx_license: Option<String>,
    #[serde(default)]
    pub license_flags: Vec<String>,
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Deserialize)]
pub struct CreateCompositeApiRequest {
    pub output_name: String,
    pub file_uuid: String,
    pub components: Vec<ApiComponentEntry>,
    #[serde(default)]
    pub bindings: Vec<CompositeBinding>,
    #[serde(default)]
    pub pipelines: Vec<CompositePipeline>,
}

#[allow(clippy::result_large_err)] // RRB-071: style lint accepted, rewriting this code is out of scope for a formatting pass
fn open_models_component_store(models_dir: &Path) -> Result<ComponentStore, Response> {
    let store_dir = models_dir.join(".nexus-component-store");
    let mut store = ComponentStore::open(&store_dir)
        .map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    store
        .register_approved_root("models", models_dir)
        .map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    Ok(store)
}

/// `POST /v1/nexus/composites/prompt-help/plan` body (`UNX-CMP-10`).
#[derive(Debug, Deserialize)]
pub struct PromptHelpPlanRequest {
    /// The composite's component table (id + role pairs as declared).
    pub components: Vec<PromptHelpComponentRef>,
}

/// One component reference of the prompt-help plan body.
#[derive(Debug, Deserialize)]
pub struct PromptHelpComponentRef {
    /// Display-safe component id.
    pub id: String,
    /// The component's declared role (the page-03 role vocabulary).
    pub role: String,
}

/// `POST /v1/nexus/composites/prompt-help/plan` (`UNX-CMP-10`): the
/// prompt-help pipelines the composite OFFERS as pipeline data - improve
/// a prompt when it holds a language model, describe an image when it
/// holds the complete vision path - with an honest refusal naming the
/// missing component for every pipeline it does not offer. The offered
/// rows are the same `CompositePipeline` data the export/import
/// machinery carries and pass the same table validation.
pub async fn handle_v1_nexus_composites_prompt_help_post(
    State(state): State<Arc<RuntimeAppState>>,
    Json(req): Json<PromptHelpPlanRequest>,
) -> Response {
    let _ = state;
    if req.components.len() > 256 {
        return err_resp(
            StatusCode::BAD_REQUEST,
            "the component table exceeds 256 entries",
        );
    }
    let mut components = Vec::with_capacity(req.components.len());
    for c in &req.components {
        let id = c.id.trim();
        let role = c.role.trim();
        if id.is_empty()
            || id.chars().count() > 128
            || id.chars().any(|ch| ch.is_control())
            || role.is_empty()
            || role.chars().count() > 64
            || role.chars().any(|ch| ch.is_control())
        {
            return err_resp(
                StatusCode::BAD_REQUEST,
                "component id and role must be non-empty, display-safe, and bounded",
            );
        }
        components.push(nexus_ollama::composite_v21::CompositeComponent {
            id: id.to_string(),
            name: id.to_string(),
            role: role.to_string(),
            format: "declared".to_string(),
            blob_sha256: "0".repeat(64),
            required: true,
            view: None,
            props: Default::default(),
            tag_record: None,
        });
    }
    let offered = nexus_ollama::composite_v21::offer_prompt_help(&components);
    let not_offered: Vec<serde_json::Value> =
        nexus_ollama::composite_v21::prompt_help_refusals(&components)
            .into_iter()
            .map(|(id, reason)| serde_json::json!({ "pipeline": id, "reason": reason }))
            .collect();
    Json(serde_json::json!({
        "offered": offered,
        "not_offered": not_offered,
        "note": "the offered rows are pipeline data: they pass the same table validation the write path enforces and can ride the export/import machinery",
    }))
    .into_response()
}

pub async fn handle_v1_nexus_composites_create(
    State(state): State<Arc<RuntimeAppState>>,
    Json(req): Json<CreateCompositeApiRequest>,
) -> Response {
    let clean_out = match validate_model_name(&req.output_name) {
        Ok(c) => format!("{c}.nxm"),
        Err(e) => return err_resp(StatusCode::BAD_REQUEST, e.to_string()),
    };
    let out_path = match resolve_confined_child(&state.models_dir, &clean_out) {
        Ok(p) => p,
        Err(r) => return r,
    };
    let store = match open_models_component_store(&state.models_dir) {
        Ok(s) => s,
        Err(r) => return r,
    };

    let mut inputs = Vec::with_capacity(req.components.len());
    for c in req.components {
        let src_file = match resolve_confined_child(&state.models_dir, &c.file_name) {
            Ok(p) => p,
            Err(r) => return r,
        };
        if !src_file.is_file() {
            crate::security_events::record(
                crate::security_events::EventKind::Refusal,
                "composites",
                "component-missing",
                &c.file_name,
            );
            return err_resp(
                StatusCode::NOT_FOUND,
                format!("component file '{}' not found in models_dir", c.file_name),
            );
        }
        let source = if c.storage_mode.as_deref() == Some("linked") {
            ComponentSource::LinkedFile {
                root_alias: "models".to_string(),
                rel_path: c.file_name.clone(),
            }
        } else {
            ComponentSource::PackedFile(src_file)
        };
        let lic = c.spdx_license.map(|spdx| ComponentLicense {
            component_id: c.id.clone(),
            spdx_or_family: spdx,
            flags: if c.license_flags.is_empty() {
                vec!["unknown-license".to_string()]
            } else {
                c.license_flags
            },
        });
        inputs.push(ComponentAddInput {
            id: c.id,
            name: c.name,
            role: c.role,
            format: c.format,
            required: c.required,
            view: None,
            props: BTreeMap::new(),
            tag_record: None,
            license: lic,
            source,
        });
    }

    match create_composite(
        &out_path,
        &req.file_uuid,
        inputs,
        req.bindings,
        req.pipelines,
        json!({"schema_version": 1}),
        &store,
        None,
    ) {
        Ok(opened) => {
            Json(json!({ "ok": true, "output": clean_out, "composite": opened })).into_response()
        }
        Err(e) => {
            crate::security_events::record(
                crate::security_events::EventKind::Refusal,
                "composites",
                "create-refused",
                &e.to_string(),
            );
            err_resp(StatusCode::BAD_REQUEST, e.to_string())
        }
    }
}

#[derive(Debug, Deserialize)]
pub struct CompositeTargetRequest {
    pub container_name: String,
    #[serde(default)]
    pub verify_all_blobs: bool,
    #[serde(default)]
    pub component_id: Option<String>,
    #[serde(default)]
    pub add: Option<ApiComponentEntry>,
    #[serde(default)]
    pub blob_sha256: Option<String>,
    #[serde(default)]
    pub new_rel_path: Option<String>,
}

pub async fn handle_v1_nexus_composites_verify(
    State(state): State<Arc<RuntimeAppState>>,
    Json(req): Json<CompositeTargetRequest>,
) -> Response {
    let path = match resolve_model_path(&state.models_dir, &req.container_name) {
        Ok(p) => p,
        Err(e) => return err_resp(StatusCode::NOT_FOUND, e.to_string()),
    };
    let store = match open_models_component_store(&state.models_dir) {
        Ok(s) => s,
        Err(r) => return r,
    };
    match verify_composite(
        &path,
        &store,
        &VerifyOptions {
            verify_all_blobs: req.verify_all_blobs,
            trusted_pubkeys_hex: None,
            require_signature: false,
            allow_explicit_rollback: false,
        },
    ) {
        Ok(rep) => {
            let opened = open_composite(&path).ok();
            // D31: expose the runtime licence manifest (per-loadable-unit records +
            // aggregate) so routing/gateway decisions can evaluate the conjunction
            // without trusting raw metadata strings. Manifest carries ids/scopes/
            // declared licence evidence only (no prompt/secret/content, CWE-532).
            let license_manifest = opened
                .as_ref()
                .map(|o| nexus_ollama::runtime_license_manifest(&o.directory.identity));
            Json(
                json!({ "report": rep, "composite": opened, "license_manifest": license_manifest }),
            )
            .into_response()
        }
        Err(e) => {
            crate::security_events::record(
                crate::security_events::EventKind::IntegrityFailure,
                "composites",
                "verify-failed",
                &e.to_string(),
            );
            err_resp(StatusCode::BAD_REQUEST, e.to_string())
        }
    }
}

/// Body of `POST /v1/nexus/composites/licence-pool` (D31).
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LicencePoolRequest {
    /// Container name inside the models folder (resolved and confined by
    /// `resolve_model_path`, CWE-22).
    pub container_name: String,
    /// The accepted licences, uses and unknown exception for this run.
    pub policy: nexus_ollama::licence_pool::LicencePoolPolicy,
}

/// `POST /v1/nexus/composites/licence-pool`: which components of a `.nxm`
/// composite the given licence policy lets the runtime load (D31 runtime
/// licence pools). Read-only: nothing is loaded or changed.
///
/// # Security
/// The container is opened only through the bounded composite parser; the
/// policy is strict JSON (`deny_unknown_fields`) and can only narrow; the
/// answer carries ids, scopes, licence ids and fixed reason codes only
/// (CWE-532). A refused pool is recorded as a security event (NIST AU-2),
/// with the fixed reason only.
pub async fn handle_v1_nexus_composites_licence_pool(
    State(state): State<Arc<RuntimeAppState>>,
    Json(req): Json<LicencePoolRequest>,
) -> Response {
    let path = match resolve_model_path(&state.models_dir, &req.container_name) {
        Ok(p) => p,
        Err(e) => return err_resp(StatusCode::NOT_FOUND, e.to_string()),
    };
    let opened = match open_composite(&path) {
        Ok(o) => o,
        Err(_) => {
            return err_resp(
                StatusCode::BAD_REQUEST,
                "the container is not a valid .nxm composite".to_string(),
            )
        }
    };
    let sel = nexus_ollama::licence_pool::select_licence_pool(
        nexus_detect::record::Vocabulary::builtin(),
        &opened.directory.identity,
        &req.policy,
    );
    if sel.outcome == "licence_pool_denied" || sel.outcome == "invalid_policy" {
        crate::security_events::record(
            crate::security_events::EventKind::Refusal,
            "composites",
            "licence-pool-refused",
            &sel.outcome,
        );
    }
    Json(json!({ "selection": sel })).into_response()
}

pub async fn handle_v1_nexus_composites_mutate(
    action: &'static str,
    State(state): State<Arc<RuntimeAppState>>,
    Json(req): Json<CompositeTargetRequest>,
) -> Response {
    let path = match resolve_model_path(&state.models_dir, &req.container_name) {
        Ok(p) => p,
        Err(e) => return err_resp(StatusCode::NOT_FOUND, e.to_string()),
    };
    let store = match open_models_component_store(&state.models_dir) {
        Ok(s) => s,
        Err(r) => return r,
    };
    let res = match action {
        "add" => {
            let Some(c) = req.add else {
                return err_resp(StatusCode::BAD_REQUEST, "missing 'add' component payload");
            };
            let src_file = match resolve_confined_child(&state.models_dir, &c.file_name) {
                Ok(p) => p,
                Err(r) => return r,
            };
            let source = if c.storage_mode.as_deref() == Some("linked") {
                ComponentSource::LinkedFile {
                    root_alias: "models".to_string(),
                    rel_path: c.file_name.clone(),
                }
            } else {
                ComponentSource::PackedFile(src_file)
            };
            let lic = c.spdx_license.map(|spdx| ComponentLicense {
                component_id: c.id.clone(),
                spdx_or_family: spdx,
                flags: c.license_flags,
            });
            add_component(
                &path,
                ComponentAddInput {
                    id: c.id,
                    name: c.name,
                    role: c.role,
                    format: c.format,
                    required: c.required,
                    view: None,
                    props: BTreeMap::new(),
                    tag_record: None,
                    license: lic,
                    source,
                },
                None,
                &store,
                None,
            )
        }
        "remove" => {
            let Some(cid) = req.component_id.as_deref() else {
                return err_resp(StatusCode::BAD_REQUEST, "missing 'component_id'");
            };
            remove_component(&path, cid, None, &store, None)
        }
        "relink" => {
            let (Some(sha), Some(rel)) = (req.blob_sha256.as_deref(), req.new_rel_path.as_deref())
            else {
                return err_resp(
                    StatusCode::BAD_REQUEST,
                    "missing 'blob_sha256' or 'new_rel_path'",
                );
            };
            relink_composite(&path, sha, "models", rel, &store)
        }
        "compact" => {
            // DRV-15: compaction copies blobs; it gets the drive write safeguards from the Safeguards page.
            let write_cfg = state.safeguards.read().await.drive_write_config();
            match nexus_ollama::write_guard::WriteGuard::new(write_cfg) {
                Ok(guard) => {
                    let _scope = nexus_ollama::write_guard::enter_scope(Arc::new(guard));
                    compact_composite(&path, &store)
                }
                Err(e) => Err(e),
            }
        }
        "rollback" => rollback_composite(&path, &store, None),
        _ => return err_resp(StatusCode::BAD_REQUEST, "unknown composite action"),
    };

    match res {
        Ok(opened) => {
            Json(json!({ "ok": true, "action": action, "composite": opened })).into_response()
        }
        Err(e) => {
            crate::security_events::record(
                crate::security_events::EventKind::Refusal,
                "composites",
                "mutate-refused",
                &format!("{action}: {e}"),
            );
            err_resp(StatusCode::BAD_REQUEST, e.to_string())
        }
    }
}

// =============================================================================
// 6. Model Production & Provenance Endpoints (`UNX-P9`)
// =============================================================================

#[derive(Debug, Deserialize)]
pub struct DatasetImportApiRequest {
    pub rel_path: String,
    /// `"jsonl"` | `"image-folder"` | `"speech-folder"`
    pub format: String,
    #[serde(default = "default_training_role")]
    pub role: String,
    #[serde(default = "default_private_spdx")]
    pub spdx_license: String,
    #[serde(default)]
    pub private_data: Option<bool>,
    #[serde(default)]
    pub consent_record_ids: Vec<String>,
}

fn default_training_role() -> String {
    "training-set".to_string()
}

fn default_private_spdx() -> String {
    "LicenseRef-Private-Local".to_string()
}

pub async fn handle_v1_nexus_production_dataset_import(
    State(state): State<Arc<RuntimeAppState>>,
    Json(req): Json<DatasetImportApiRequest>,
) -> Response {
    let target = match resolve_confined_child(&state.models_dir, &req.rel_path) {
        Ok(p) => p,
        Err(r) => return r,
    };
    let manifest = match req.format.as_str() {
        "jsonl" => import_jsonl_dataset(&target, &req.role, &req.spdx_license, req.private_data),
        "image-folder" => {
            import_paired_media_dataset(&target, "image", &req.spdx_license, req.consent_record_ids)
        }
        "speech-folder" => import_paired_media_dataset(
            &target,
            "speech",
            &req.spdx_license,
            req.consent_record_ids,
        ),
        other => Err(format!("unsupported dataset import format '{other}'")),
    };
    match manifest {
        Ok(m) => Json(json!({ "ok": true, "dataset": m })).into_response(),
        Err(e) => {
            crate::security_events::record(
                crate::security_events::EventKind::Refusal,
                "production",
                "dataset-import-refused",
                &e,
            );
            err_resp(StatusCode::BAD_REQUEST, e)
        }
    }
}

#[derive(Debug, Deserialize)]
pub struct CreateProductionRecordApiRequest {
    pub output_component_sha256: String,
    pub ledger_generation: u64,
    pub job_kind: String,
    pub modality: String,
    #[serde(default)]
    pub requires_voice_or_likeness_consent: bool,
    pub tool: ProductionToolRef,
    pub recipe_blob_sha256: String,
    pub parents: Vec<ProductionParentRef>,
    #[serde(default)]
    pub parent_flags: Vec<String>,
    #[serde(default)]
    pub datasets: Vec<ProductionDatasetRef>,
    #[serde(default)]
    pub dataset_flags: Vec<String>,
    #[serde(default)]
    pub consent_record_ids: Vec<String>,
    pub evaluation_report_blob_sha256: String,
    pub evaluation_summary: EvaluationSummary,
    #[serde(default)]
    pub created_at: Option<String>,
}

pub async fn handle_v1_nexus_production_records_get(
    State(state): State<Arc<RuntimeAppState>>,
) -> Json<Value> {
    let records = state.production_records.read().await.clone();
    Json(json!({ "records": records }))
}

pub async fn handle_v1_nexus_production_records_post(
    State(state): State<Arc<RuntimeAppState>>,
    Json(req): Json<CreateProductionRecordApiRequest>,
) -> Response {
    let p_flags = req.parent_flags.clone();
    let parents: Vec<(ProductionParentRef, Vec<String>)> = req
        .parents
        .into_iter()
        .map(|p| (p, p_flags.clone()))
        .collect();
    let d_flags = req.dataset_flags.clone();
    let datasets: Vec<(ProductionDatasetRef, Vec<String>)> = req
        .datasets
        .into_iter()
        .map(|d| (d, d_flags.clone()))
        .collect();
    let ts = req
        .created_at
        // The real time, not a fixed date (mock audit MA-06).
        .unwrap_or_else(crate::native_work::utc_now);

    match build_validated_production_record(
        req.output_component_sha256,
        req.ledger_generation,
        &req.job_kind,
        &req.modality,
        req.requires_voice_or_likeness_consent,
        req.tool,
        req.recipe_blob_sha256,
        parents,
        datasets,
        req.consent_record_ids,
        req.evaluation_report_blob_sha256,
        req.evaluation_summary,
        ts,
    ) {
        Ok(rec) => {
            state.production_records.write().await.push(rec.clone());
            Json(json!({ "ok": true, "record": rec })).into_response()
        }
        Err(e) => err_resp(StatusCode::BAD_REQUEST, e),
    }
}

pub async fn handle_v1_nexus_production_eu_export(
    Json(rec): Json<ProductionRecordV1>,
) -> Json<Value> {
    Json(export_eu_ai_act_modification_record(&rec))
}

/// `UNX-CMP-12`: a produced output enters the store as a new component.
#[derive(Debug, Deserialize)]
pub struct RegisterProducedComponentRequest {
    pub record: ProductionRecordV1,
    /// The produced file: a name, a path or a full path inside the models folder. It is read and copied into the store.
    pub output_path: String,
    pub component_id: String,
    #[serde(default = "default_chunk_size")]
    pub chunk_size_bytes: u32,
}

fn default_chunk_size() -> u32 {
    DEFAULT_CHUNK_SIZE_BYTES
}

pub async fn handle_v1_nexus_production_component_register(
    State(state): State<Arc<RuntimeAppState>>,
    Json(req): Json<RegisterProducedComponentRequest>,
) -> Response {
    use crate::produced_component::{export_block_reason, register_produced_component};
    // SECURITY: the file is copied into the store, so only a file inside the models folder is taken; checked before
    // anything is opened or made (CWE-22, CWE-59, CWE-73).
    let output_path = match crate::models_folder_file::resolve_logged(
        &state.models_dir,
        &req.output_path,
        "production",
    ) {
        Ok(p) => p,
        Err(e) => return err_resp(StatusCode::UNPROCESSABLE_ENTITY, e.to_string()),
    };
    let store = match ComponentStore::open(state.models_dir.join(".nexus-composite-store")) {
        Ok(s) => s,
        Err(e) => return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    };
    let mut registry = state.produced_components.write().await;
    match register_produced_component(
        &mut registry,
        &store,
        &req.record,
        &output_path,
        &req.component_id,
        req.chunk_size_bytes,
    ) {
        Ok(component) => {
            let block = export_block_reason(&component).map(|r| r.to_string());
            Json(json!({
                "ok": true,
                "component": component,
                "export_allowed": block.is_none(),
                "export_block": block,
            }))
            .into_response()
        }
        Err(refusal) => err_resp(StatusCode::UNPROCESSABLE_ENTITY, refusal.reason),
    }
}

/// `UNX-CMP-12` / `UNX-SR-22`: record the operator decision that unblocks (or
/// re-blocks) export of a produced component.
#[derive(Debug, Deserialize)]
pub struct ProducedComponentDecisionRequest {
    pub component_id: String,
    pub decision: bool,
}

pub async fn handle_v1_nexus_production_component_decision(
    State(state): State<Arc<RuntimeAppState>>,
    Json(req): Json<ProducedComponentDecisionRequest>,
) -> Response {
    use crate::produced_component::{export_block_reason, record_export_decision};
    let mut registry = state.produced_components.write().await;
    match record_export_decision(&mut registry, &req.component_id, req.decision) {
        Ok(()) => {
            let component = registry.components.get(&req.component_id).cloned().unwrap();
            let block = export_block_reason(&component).map(|r| r.to_string());
            Json(json!({
                "ok": true,
                "component_id": req.component_id,
                "export_allowed": block.is_none(),
                "export_block": block,
            }))
            .into_response()
        }
        Err(refusal) => err_resp(StatusCode::NOT_FOUND, refusal.reason),
    }
}

/// `UNX-CMP-13`: bind an adapter to its base by digest.
#[derive(Debug, Deserialize)]
pub struct AdapterBindRequest {
    pub base_sha256: String,
    pub adapter_sha256: String,
    pub base_component_id: String,
    pub adapter_component_id: String,
    #[serde(default = "now_iso")]
    pub created_at: String,
}

fn now_iso() -> String {
    "2026-11-27T00:00:00Z".to_string()
}

pub async fn handle_v1_nexus_adapter_bind(
    State(state): State<Arc<RuntimeAppState>>,
    Json(req): Json<AdapterBindRequest>,
) -> Response {
    use crate::adapter_lifecycle::bind_adapter_to_base;
    let mut registry = state.adapter_bindings.write().await;
    match bind_adapter_to_base(
        &mut registry,
        &req.base_sha256,
        &req.adapter_sha256,
        &req.base_component_id,
        &req.adapter_component_id,
        &req.created_at,
    ) {
        Ok(binding) => Json(json!({ "ok": true, "binding": binding })).into_response(),
        Err(refusal) => err_resp(StatusCode::UNPROCESSABLE_ENTITY, refusal.reason),
    }
}

/// `UNX-CMP-13`: merge a bound adapter into a new component with a production
/// record; the base and adapter stay bound until the user removes them.
#[derive(Debug, Deserialize)]
pub struct AdapterMergeRequest {
    pub binding_id: String,
    /// The merged file: a name, a path or a full path inside the models folder. It is read and copied into the store.
    pub output_path: String,
    pub record: crate::production::ProductionRecordV1,
    #[serde(default = "default_chunk_size")]
    pub chunk_size_bytes: u32,
}

pub async fn handle_v1_nexus_adapter_merge(
    State(state): State<Arc<RuntimeAppState>>,
    Json(req): Json<AdapterMergeRequest>,
) -> Response {
    use crate::adapter_lifecycle::merge_adapter;
    use nexus_ollama::composite_v21::ComponentStore;
    // SECURITY: the file is copied into the store, so only a file inside the models folder is taken; checked before
    // anything is opened or made (CWE-22, CWE-59, CWE-73).
    let output_path = match crate::models_folder_file::resolve_logged(
        &state.models_dir,
        &req.output_path,
        "adapters",
    ) {
        Ok(p) => p,
        Err(e) => return err_resp(StatusCode::UNPROCESSABLE_ENTITY, e.to_string()),
    };
    let store = match ComponentStore::open(state.models_dir.join(".nexus-composite-store")) {
        Ok(s) => s,
        Err(e) => return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    };
    let mut registry = state.adapter_bindings.write().await;
    match merge_adapter(
        &mut registry,
        &store,
        &req.binding_id,
        &output_path,
        &req.record,
        req.chunk_size_bytes,
    ) {
        Ok(merged) => Json(json!({ "ok": true, "merged": merged })).into_response(),
        Err(refusal) => err_resp(StatusCode::UNPROCESSABLE_ENTITY, refusal.reason),
    }
}

/// `UNX-CMP-13`: remove an adapter binding (the explicit user removal of the
/// kept base/adapter pair).
#[derive(Debug, Deserialize)]
pub struct AdapterBindingRemoveRequest {
    pub binding_id: String,
}

pub async fn handle_v1_nexus_adapter_binding_remove(
    State(state): State<Arc<RuntimeAppState>>,
    Json(req): Json<AdapterBindingRemoveRequest>,
) -> Response {
    use crate::adapter_lifecycle::remove_adapter_binding;
    let mut registry = state.adapter_bindings.write().await;
    match remove_adapter_binding(&mut registry, &req.binding_id) {
        Ok(()) => Json(json!({ "ok": true, "binding_id": req.binding_id })).into_response(),
        Err(refusal) => err_resp(StatusCode::NOT_FOUND, refusal.reason),
    }
}

// =============================================================================
// 7. `NX-P9` Read-Only P2P Flow Validation & Trace Inspection
// =============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FlowValidateRequest {
    pub flow: FlowSpec,
    #[serde(default)]
    pub stages: Vec<FlowStageTraceEvent>,
}

pub async fn handle_v1_nexus_p2p_flows_validate(
    State(state): State<Arc<RuntimeAppState>>,
    Json(req): Json<FlowValidateRequest>,
) -> Response {
    let order = match toposort_flow_dag(&req.flow) {
        Ok(o) => o,
        Err(e) => return err_resp(StatusCode::BAD_REQUEST, e),
    };
    let trace_id = format!(
        "trace-{}-{}",
        req.flow.flow_id,
        state.p2p_flow_traces.read().await.len() + 1
    );
    let trace = match FlowExecutionTrace::summarize(&trace_id, &req.flow, req.stages) {
        Ok(t) => t,
        Err(e) => return err_resp(StatusCode::BAD_REQUEST, e),
    };
    let mut guard = state.p2p_flow_traces.write().await;
    if guard.len() >= 64 {
        guard.remove(0);
    }
    guard.push(trace.clone());
    Json(json!({
        "valid": true,
        "topological_order": order,
        "trace": trace,
    }))
    .into_response()
}

pub async fn handle_v1_nexus_p2p_flows_traces_get(
    State(state): State<Arc<RuntimeAppState>>,
) -> Json<Value> {
    let traces = state.p2p_flow_traces.read().await.clone();
    Json(json!({ "traces": traces }))
}

// =============================================================================
// Capability router and load policy (`UNX-RUN-04`): register components, set
// the policy, route a request and inspect the state. The plan route applies
// bookkeeping only - no weights are loaded by these routes.
// =============================================================================

#[derive(Debug, Deserialize)]
pub struct RouterComponentRequest {
    /// `register` | `remove` | `pin`.
    pub action: String,
    #[serde(default)]
    pub component: Option<crate::capability_router::ComponentDescriptor>,
    /// The id for `remove` and `pin`.
    #[serde(default)]
    pub id: Option<String>,
    /// The pinned flag for `pin` (default true).
    #[serde(default)]
    pub pinned: Option<bool>,
}

pub async fn handle_v1_nexus_router_components(
    State(state): State<Arc<RuntimeAppState>>,
    Json(req): Json<RouterComponentRequest>,
) -> Response {
    let mut router = state.capability_router.write().await;
    let result = match req.action.as_str() {
        "register" => {
            let Some(desc) = req.component else {
                return err_resp(
                    StatusCode::BAD_REQUEST,
                    "missing 'component' payload for register",
                );
            };
            router.register(desc)
        }
        "remove" => {
            let Some(id) = req.id else {
                return err_resp(StatusCode::BAD_REQUEST, "missing 'id' for remove");
            };
            router.remove(&id)
        }
        "pin" => {
            let Some(id) = req.id else {
                return err_resp(StatusCode::BAD_REQUEST, "missing 'id' for pin");
            };
            router.pin(&id, req.pinned.unwrap_or(true))
        }
        other => {
            return err_resp(
                StatusCode::BAD_REQUEST,
                format!("unknown action '{other}' (allowed: register, remove, pin)"),
            );
        }
    };
    match result {
        Ok(()) => Json(json!({ "outcome": "ok" })).into_response(),
        Err(reason) => err_resp(StatusCode::BAD_REQUEST, reason),
    }
}

#[derive(Debug, Deserialize)]
pub struct RouterPolicyRequest {
    /// `lru` | `largest-first` | `priority-then-lru`.
    pub policy: String,
    /// Load budget in bytes; `0` un-sets the budget and refuses all loads.
    pub budget_bytes: u64,
    /// How many components may be loaded at once (1..=64).
    pub max_loaded: usize,
}

pub async fn handle_v1_nexus_router_policy(
    State(state): State<Arc<RuntimeAppState>>,
    Json(req): Json<RouterPolicyRequest>,
) -> Response {
    let policy = match crate::capability_router::EvictionPolicy::parse(&req.policy) {
        Ok(p) => p,
        Err(reason) => return err_resp(StatusCode::BAD_REQUEST, reason),
    };
    let mut router = state.capability_router.write().await;
    match router.set_policy(policy, req.budget_bytes, req.max_loaded) {
        Ok(()) => Json(json!({ "outcome": "ok" })).into_response(),
        Err(reason) => err_resp(StatusCode::BAD_REQUEST, reason),
    }
}

#[derive(Debug, Deserialize)]
pub struct RouterPlanRequest {
    /// The task to route.
    pub task: String,
    /// The media kinds the request carries (default: `["text"]`).
    #[serde(default = "default_router_media")]
    pub media: Vec<String>,
    /// When true, a successful plan is applied to the router's load
    /// bookkeeping. No weights are loaded either way.
    #[serde(default)]
    pub apply: bool,
}

fn default_router_media() -> Vec<String> {
    vec!["text".to_string()]
}

pub async fn handle_v1_nexus_router_plan(
    State(state): State<Arc<RuntimeAppState>>,
    Json(req): Json<RouterPlanRequest>,
) -> Response {
    let mut router = state.capability_router.write().await;
    match router.route(&req.task, &req.media, req.apply) {
        Ok(decision) => Json(decision).into_response(),
        Err(reason) => err_resp(StatusCode::BAD_REQUEST, reason),
    }
}

/// `POST /v1/nexus/router/surface` body (`UNX-CMP-09`).
#[derive(Debug, Deserialize)]
pub struct RouterSurfaceRequest {
    /// The registered component ids the surface covers (1..=64).
    pub components: Vec<String>,
}

/// `POST /v1/nexus/router/surface` (`UNX-CMP-09`): the strict
/// capability surface - the Hub id `any-to-any` appears only for a
/// single jointly trained component; a router over separate models
/// yields the individual capabilities plus the `orchestrated` note.
pub async fn handle_v1_nexus_router_surface(
    State(state): State<Arc<RuntimeAppState>>,
    Json(req): Json<RouterSurfaceRequest>,
) -> Response {
    let ids: Vec<&str> = req.components.iter().map(String::as_str).collect();
    let router = state.capability_router.read().await;
    match router.capability_surface_of(&ids) {
        Ok(surface) => Json(serde_json::json!({ "surface": surface })).into_response(),
        Err(reason) => err_resp(StatusCode::BAD_REQUEST, reason),
    }
}

/// `POST /v1/nexus/graphs/import` (`UNX-RUN-18`): import a foreign workflow
/// document - the documented subset of ComfyUI's API-format workflow JSON -
/// as a capability graph. Every step outside the subset is reported by name;
/// a graph is produced only when every step mapped; nothing imported is
/// ever executed as code (the graph vocabulary has no code nodes).
pub async fn handle_v1_nexus_graphs_import(
    State(_state): State<Arc<RuntimeAppState>>,
    Json(req): Json<serde_json::Value>,
) -> Response {
    let Some(workflow) = req.get("workflow") else {
        return err_resp(StatusCode::BAD_REQUEST, "missing 'workflow' document");
    };
    match crate::capability_graph::import_comfyui_workflow(workflow) {
        Ok(report) => Json(json!({ "outcome": "ok", "import": report })).into_response(),
        Err(reason) => err_resp(StatusCode::BAD_REQUEST, reason),
    }
}

/// `POST /v1/nexus/graphs/run` (`UNX-RUN-18`): plan and run a saved
/// capability graph through conformant backends only. Every node must
/// resolve through the router (a routed registered component or an exact
/// registered id) or the run refuses with every refusal named and nothing
/// applied. `apply` defaults to true; `apply: false` is a dry plan.
pub async fn handle_v1_nexus_graphs_run(
    State(state): State<Arc<RuntimeAppState>>,
    Json(req): Json<serde_json::Value>,
) -> Response {
    let Some(graph_value) = req.get("graph") else {
        return err_resp(StatusCode::BAD_REQUEST, "missing 'graph' document");
    };
    let graph: crate::capability_graph::CapabilityGraph =
        match serde_json::from_value(graph_value.clone()) {
            Ok(graph) => graph,
            Err(e) => return err_resp(StatusCode::BAD_REQUEST, format!("invalid graph: {e}")),
        };
    let apply = req.get("apply").and_then(|v| v.as_bool()).unwrap_or(true);
    let mut router = state.capability_router.write().await;
    match crate::capability_graph::run_graph(&graph, &mut router, apply) {
        Ok(report) => {
            if report.refusals.is_empty() {
                Json(json!({ "outcome": "ok", "run": report })).into_response()
            } else {
                // The refusal is the done-when: a graph that cannot run on
                // conformant backends refuses with every node named.
                (
                    StatusCode::UNPROCESSABLE_ENTITY,
                    Json(json!({ "outcome": "refused", "run": report })),
                )
                    .into_response()
            }
        }
        Err(reason) => err_resp(StatusCode::BAD_REQUEST, reason),
    }
}

/// `POST /v1/nexus/datasets/import` (`UNX-FMT-17`): import an additional
/// training-dataset format through the `.nxdataset` v1 pipeline. The member
/// is a relative path confined inside `models_dir` (`UNX-SR-21`); the format
/// selects one of the bounded importers. Loader scripts (`.py`) and pickle
/// members (`.pkl`/`.pickle`/`.npz`) are refused fail-closed with a named
/// reason. The route is management-guarded.
pub async fn handle_v1_nexus_datasets_import(
    State(state): State<Arc<RuntimeAppState>>,
    Json(req): Json<serde_json::Value>,
) -> Response {
    let Some(format) = req.get("format").and_then(|v| v.as_str()) else {
        return err_resp(StatusCode::BAD_REQUEST, "missing 'format' field");
    };
    let Some(member) = req.get("member").and_then(|v| v.as_str()) else {
        return err_resp(StatusCode::BAD_REQUEST, "missing 'member' field");
    };
    let skip_pii = req
        .get("skip_pii")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    // UNX-SR-21 (`UNX-SEC-17`): the Datasets library must be at the pinned
    // minimum version before any member is read.
    let datasets_library_version = req
        .get("datasets_library_version")
        .and_then(|v| v.as_str())
        .unwrap_or(crate::dataset_intake::DATASETS_LIBRARY_MIN_VERSION);
    let rel_member = member.to_string();
    // UNX-SR-21: the member must stay inside models_dir.
    let _target = match resolve_confined_child(&state.models_dir, member) {
        Ok(p) => p,
        Err(r) => return r,
    };
    // Keep `models_dir` as the confinement root so relative nested paths
    // (e.g. `wavs/metadata.csv`) are not double-prefixed; `import_piper_csv`
    // resolves WAV sidecars relative to the member's own parent directory.
    let root = &state.models_dir;
    // The full intake gate: data formats only, no loading script, no pickle,
    // paths confined, decompression bounded (`UNX-SEC-17`).
    if let Err(refusal) =
        crate::dataset_intake::enforce_intake_rules(root, &rel_member, datasets_library_version)
    {
        crate::security_events::record(
            crate::security_events::EventKind::Refusal,
            "dataset",
            "intake-refused",
            &format!("{}: {}", refusal.reason, refusal.member),
        );
        return err_resp(
            StatusCode::UNPROCESSABLE_ENTITY,
            format!("{}: {}", refusal.reason, refusal.member),
        );
    }
    let report =
        match crate::dataset_formats::import_dataset_member(root, format, &rel_member, skip_pii) {
            Ok(report) => report,
            Err(refusal) => {
                crate::security_events::record(
                    crate::security_events::EventKind::Refusal,
                    "dataset",
                    "format-import-refused",
                    &format!("{}: {}", refusal.reason, refusal.member),
                );
                return err_resp(
                    StatusCode::UNPROCESSABLE_ENTITY,
                    format!("{}: {}", refusal.reason, refusal.member),
                );
            }
        };
    Json(json!({
        "outcome": "ok",
        "report": format_import_report_json(&report),
    }))
    .into_response()
}

pub async fn handle_v1_nexus_router_state(
    State(state): State<Arc<RuntimeAppState>>,
) -> Json<Value> {
    let router = state.capability_router.read().await;
    Json(router.state_summary())
}

// =============================================================================
// Sandboxed S2 converter (`UNX-SEC-03`): the only route that accepts unsafe
// formats. The S2 bytes are hashed (never parsed) by the runtime and the
// conversion runs in the pinned converter child under the isolation profile
// of `docs/specs/unx-backend-protocol-and-isolation.md`; the runtime accepts
// the output only after the safe-format sniff passes.
// =============================================================================

#[derive(Debug, Deserialize)]
pub struct SandboxedConvertRequest {
    /// The S2 source inside the approved models folder: a file name or a
    /// relative path in a sub-folder (`my-model/pytorch_model.bin`), or a
    /// sharded checkpoint's `pytorch_model.bin.index.json`.
    pub source: String,
    /// The output name (validated like every model name). The output is a
    /// fresh `<name>.safetensors` next to the source, so the model folder's
    /// `config.json` and tokenizer stay beside it; a sharded source gives
    /// `<name>-0000k-of-0000n.safetensors` plus `<name>.safetensors.index.json`.
    pub output_name: String,
    /// The format label: `pickle` or `pytorch-bin`, both for a file written by
    /// PyTorch's `torch.save`. `torchscript` and `keras-h5` are refused
    /// (`format-not-readable`): no converter here reads such files.
    pub format: String,
}

/// Most shards one sharded checkpoint may list (`CWE-400`).
const MAX_S2_SHARDS: usize = 512;

/// Resolves the S2 source inside `models_dir` (mock audit MA-10: the route
/// accepted only a bare file name at the top of the folder, so the usual
/// `<model>/pytorch_model.bin` next to its `config.json` was refused).
///
/// # Security
/// Normal components only (no `..`, root, prefix, NUL, backslash or `:`), at
/// most 8 of them; no component may be a symlink; the canonical result must
/// stay inside the canonical models folder; the target must be a regular
/// file (CWE-22, CWE-59).
fn resolve_s2_source(models_dir: &Path, raw: &str) -> Result<PathBuf, (StatusCode, String)> {
    let bad = || {
        (
            StatusCode::BAD_REQUEST,
            "invalid source (must be a relative path inside models_dir)".to_string(),
        )
    };
    let raw = raw.trim();
    if raw.is_empty()
        || raw.len() > 1024
        || raw.contains('\0')
        || raw.contains('\\')
        || raw.contains(':')
    {
        return Err(bad());
    }
    let rel = Path::new(raw);
    let comps: Vec<_> = rel.components().collect();
    if comps.is_empty()
        || comps.len() > 8
        || !comps.iter().all(|c| matches!(c, Component::Normal(_)))
    {
        return Err(bad());
    }
    let mut cur = models_dir.to_path_buf();
    for c in &comps {
        cur.push(c.as_os_str());
        match std::fs::symlink_metadata(&cur) {
            Ok(m) if m.file_type().is_symlink() => {
                return Err((
                    StatusCode::BAD_REQUEST,
                    "source must not go through a symlink".into(),
                ))
            }
            Ok(_) => {}
            Err(_) => {
                return Err((
                    StatusCode::NOT_FOUND,
                    format!("source '{raw}' not found in models_dir"),
                ))
            }
        }
    }
    let root = models_dir.canonicalize().map_err(|_| bad())?;
    let canon = cur.canonicalize().map_err(|_| bad())?;
    if !canon.starts_with(&root) {
        return Err(bad());
    }
    match std::fs::symlink_metadata(&canon) {
        Ok(m) if m.file_type().is_file() => Ok(canon),
        _ => Err((
            StatusCode::BAD_REQUEST,
            "source must be a regular file (no symlinks)".into(),
        )),
    }
}

/// The converter binary to pin: `NEXUS_SANDBOXED_CONVERTER_BIN` when set, else
/// the bundled `nexus-s2-converter` next to this runtime binary (a small binary
/// with only the PyTorch converter and no GUI/GL imports, so it also starts in
/// the Windows AppContainer profile; mock audit MA-10). On Linux, where no such
/// imports matter, the runtime binary itself (`--sandboxed-converter-v1`) is the
/// fallback when the sibling is missing. A self-pin is used only when the
/// running program is `nexus-runtime` (an embedding host never pins itself).
pub(crate) fn pinned_s2_converter() -> Option<(PathBuf, &'static str)> {
    if let Some(v) = std::env::var_os("NEXUS_SANDBOXED_CONVERTER_BIN").filter(|v| !v.is_empty()) {
        return Some((PathBuf::from(v), "pinned"));
    }
    let exe = std::env::current_exe().ok()?.canonicalize().ok()?;
    if exe.file_stem()?.to_str()? != "nexus-runtime" {
        return None;
    }
    // SECURITY: the sibling is resolved from this binary's own canonical folder, never
    // from PATH or the working directory (CWE-427); it must be a regular file.
    let sibling = exe.with_file_name(format!(
        "nexus-s2-converter{}",
        std::env::consts::EXE_SUFFIX
    ));
    if let Ok(c) = sibling.canonicalize() {
        if c.is_file() {
            return Some((c, "bundled"));
        }
    }
    cfg!(target_os = "linux").then_some((exe, "bundled"))
}

/// Reads a sharded checkpoint index (`pytorch_model.bin.index.json`) and
/// returns its shard file names in first-use order plus the weight map.
///
/// # Security
/// The index is JSON (S0), capped at 16 MiB; every shard must be a plain file
/// name (no separators, no `..`) in the index's own folder (CWE-22, CWE-400).
pub(crate) fn read_s2_index(
    index: &Path,
) -> Result<(Vec<String>, serde_json::Map<String, Value>), String> {
    let meta = std::fs::metadata(index).map_err(|_| "the index is unreadable".to_string())?;
    if meta.len() > 16 * 1024 * 1024 {
        return Err("the index is larger than 16 MiB".into());
    }
    let v: Value = serde_json::from_slice(
        &std::fs::read(index).map_err(|_| "the index is unreadable".to_string())?,
    )
    .map_err(|_| "the index is not valid JSON".to_string())?;
    let map = v
        .get("weight_map")
        .and_then(Value::as_object)
        .cloned()
        .ok_or("the index has no weight_map")?;
    let mut shards: Vec<String> = Vec::new();
    for f in map.values() {
        let f = f.as_str().ok_or("a weight_map entry is not a file name")?;
        if f.is_empty()
            || f.contains('/')
            || f.contains('\\')
            || f.contains("..")
            || f.contains('\0')
        {
            return Err("a shard name is not a plain file name".into());
        }
        if !shards.iter().any(|s| s == f) {
            shards.push(f.to_string());
        }
    }
    if shards.is_empty() || shards.len() > MAX_S2_SHARDS {
        return Err(format!("the index must list 1..={MAX_S2_SHARDS} shards"));
    }
    Ok((shards, map))
}

/// `POST /v1/nexus/converter/sandboxed` (`UNX-SEC-03`, mock audit MA-10).
/// The converter is pinned with `NEXUS_SANDBOXED_CONVERTER_BIN` (one absolute
/// path) or, by default, is the runtime binary's own sandboxed PyTorch
/// converter. Without either the route refuses honestly: no unpinned binary is
/// ever spawned.
pub async fn handle_v1_nexus_converter_sandboxed(
    State(state): State<Arc<RuntimeAppState>>,
    Json(req): Json<SandboxedConvertRequest>,
) -> Response {
    use crate::sandboxed_converter::{SandboxRefusal, SandboxedConverter};
    let source = match resolve_s2_source(&state.models_dir, &req.source) {
        Ok(p) => p,
        Err((code, msg)) => return err_resp(code, msg),
    };
    let clean_out = match validate_model_name(&req.output_name) {
        Ok(v) => v,
        Err(e) => return err_resp(StatusCode::BAD_REQUEST, e.to_string()),
    };
    let folder = source
        .parent()
        .map(Path::to_path_buf)
        .unwrap_or_else(|| state.models_dir.clone());
    let scratch = state.models_dir.join(".nexus-scratch");

    let (runner, converter_kind) = match pinned_s2_converter() {
        Some((bin, kind)) => match SandboxedConverter::new(vec![bin]) {
            Ok(r) => (r, kind),
            Err(reason) => return err_resp(StatusCode::BAD_REQUEST, reason),
        },
        None => {
            return err_resp(
                StatusCode::BAD_REQUEST,
                "no converter binary is pinned; set NEXUS_SANDBOXED_CONVERTER_BIN to one \
                 absolute path to enable the sandboxed S2 converter",
            );
        }
    };

    // A sharded checkpoint: one sandboxed run per shard, then a safetensors index.
    let is_index = source
        .file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|n| n.ends_with(".index.json"));
    let plan: Result<Vec<(PathBuf, PathBuf)>, String> = if is_index {
        read_s2_index(&source).map(|(shards, _)| {
            let n = shards.len();
            shards
                .iter()
                .enumerate()
                .map(|(i, s)| {
                    (
                        folder.join(s),
                        folder.join(format!("{clean_out}-{:05}-of-{n:05}.safetensors", i + 1)),
                    )
                })
                .collect()
        })
    } else {
        Ok(vec![(
            source.clone(),
            folder.join(format!("{clean_out}.safetensors")),
        )])
    };
    let plan = match plan {
        Ok(p) => p,
        Err(reason) => {
            return Json(json!({ "outcome": "index-refused", "reason": reason })).into_response()
        }
    };
    let index_out = is_index.then(|| folder.join(format!("{clean_out}.safetensors.index.json")));
    if index_out.as_ref().is_some_and(|p| p.exists()) {
        return Json(json!({ "outcome": "output-exists", "reason": "the output index already exists; the sandboxed converter never overwrites" })).into_response();
    }

    let models_dir = state.models_dir.clone();
    let format = req.format.clone();
    let index_src = source.clone();
    let outcome = tokio::task::spawn_blocking(move || {
        let mut results = Vec::new();
        for (src, out) in &plan {
            match runner.run(src, out, &format, &models_dir, &scratch) {
                Ok(o) => results.push(serde_json::to_value(&o).unwrap_or_default()),
                Err(r) => {
                    // All or nothing: shards written so far are removed.
                    for (_, done) in plan.iter().take(results.len()) {
                        let _ = std::fs::remove_file(done);
                    }
                    return Err(serde_json::to_value::<&SandboxRefusal>(&r).unwrap_or_default());
                }
            }
        }
        let Some(index_out) = index_out else {
            return Ok(results.pop().unwrap_or_default());
        };
        // The safetensors index maps every tensor to the converted shard that
        // replaced its PyTorch shard (same order, same tensor names).
        let (shards, map) = read_s2_index(&index_src).map_err(|e| json!({ "outcome": "index-refused", "reason": e }))?;
        let rename: BTreeMap<&str, String> = shards
            .iter()
            .zip(plan.iter())
            .map(|(s, (_, out))| (s.as_str(), out.file_name().and_then(|n| n.to_str()).unwrap_or_default().to_string()))
            .collect();
        let weight_map: serde_json::Map<String, Value> = map
            .iter()
            .map(|(k, v)| (k.clone(), json!(rename.get(v.as_str().unwrap_or_default()).cloned().unwrap_or_default())))
            .collect();
        let total: u64 = plan.iter().filter_map(|(_, o)| std::fs::metadata(o).ok()).map(|m| m.len()).sum();
        let body = json!({ "metadata": { "total_size": total, "converted_by": "nexus-runtime sandboxed converter" }, "weight_map": weight_map });
        let written = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&index_out)
            .and_then(|mut f| std::io::Write::write_all(&mut f, &serde_json::to_vec_pretty(&body).unwrap_or_default()));
        if written.is_err() {
            for (_, done) in &plan {
                let _ = std::fs::remove_file(done);
            }
            return Err(json!({ "outcome": "output-exists", "reason": "the safetensors index could not be written fresh" }));
        }
        Ok(json!({
            "shards": results,
            "index": index_out.file_name().and_then(|n| n.to_str()).unwrap_or_default(),
        }))
    })
    .await
    .unwrap_or_else(|e| {
        Err(serde_json::json!({
            "outcome": "converter-failed",
            "reason": format!("the sandbox task failed: {e}"),
        }))
    });
    crate::security_events::record(
        crate::security_events::EventKind::PolicyBlock,
        "sandboxed-converter",
        "attempt",
        &match &outcome {
            Ok(v) => format!(
                "sandboxed conversion completed ({})",
                v["profile"].as_str().unwrap_or("")
            ),
            Err(r) => format!(
                "sandboxed conversion refused ({})",
                r["outcome"].as_str().unwrap_or("unknown")
            ),
        },
    );
    match outcome {
        Ok(v) => Json(json!({ "outcome": "completed", "converter": converter_kind, "result": v }))
            .into_response(),
        Err(r) => Json(json!({ "outcome": r["outcome"], "reason": r["reason"] })).into_response(),
    }
}
