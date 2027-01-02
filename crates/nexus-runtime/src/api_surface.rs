//! `UNX-API-14`: route placement per modality, per-route body limits,
//! streamed uploads and file-handle outputs.
//!
//! Security: NIST SP 800-53 SI-10, CWE-22, CWE-200, CWE-400 (per-route caps, streamed upload limits, path containment).
//!
//! The declared surface answers four questions for every public route so
//! the proxy, the runtime and the desktop read one source of truth:
//!
//! 1. **Placement** - which process serves a route, decided by its
//!    modality: media routes live on the **runtime** only (uploads never
//!    cross the proxy as base64-in-JSON; the proxy's JSON bodies stay
//!    small), text-compat routes are served by **both** (the proxy
//!    forwards to the runtime stages unchanged), control routes live
//!    wherever their surface lives.
//! 2. **Per-route body limits** - classes instead of one global cap:
//!    control JSON 1 MiB, text inference 4 MiB (the historical global
//!    default, [`crate::server::DEFAULT_MAX_BODY_BYTES`]), media uploads
//!    64 MiB. Unlisted POST paths keep the 4 MiB default.
//! 3. **Streamed uploads** - a media upload is consumed chunk by chunk
//!    ([`UploadStream`]): the cap is enforced at the first over-cap
//!    chunk (nothing is buffered), the digest is computed while reading
//!    and the temp file is renamed into place only after the digest is
//!    known, so a partial or oversized upload never appears complete.
//! 4. **File-handle outputs** - media results are files under the media
//!    root returned as relative handles (`path`, `sha256`, `bytes`,
//!    `mime`), never base64 blobs; fetching a handle streams the file
//!    bytes with the content type, and the handle path is validated
//!    against traversal (`CWE-22`) and never leaves the media root.
//!
//! **Media passthrough**: text-only stages (sampler, adapters, schema
//! validation, the proxy's session plumbing) never see media bytes -
//! media parts cross such stages as opaque [`MediaPart`] digests and
//! [`pass_media_through`] carries them unchanged, so a media part that
//! enters a chat body leaves it byte-identical (`UNX-API-05`'s image
//! parts are never decoded or re-encoded by a text stage).
//!
//! Every refusal names its field and reason. No absolute path is ever
//! returned or accepted (`CWE-200`).

use sha2::{Digest, Sha256};
use std::io::Read;
use std::path::{Path, PathBuf};

/// Control-JSON body cap (`CWE-400`).
pub const LIMIT_CONTROL_BYTES: u64 = 1024 * 1024;
/// Text-inference body cap - the historical global default.
pub const LIMIT_TEXT_BYTES: u64 = 4 * 1024 * 1024;
/// Media-upload body cap: a large audio recording fits with room to
/// spare; the cap is enforced chunk-wise, never by buffering.
pub const LIMIT_MEDIA_BYTES: u64 = 64 * 1024 * 1024;
/// Body cap of the two sweep routes. They accept 8 MiB of slice text (`sweep_exec::MAX_TOTAL_BYTES`), and as JSON that
/// text is longer: a line break takes two bytes, and a client that writes `é` as an escape needs six bytes for two.
/// So the cap is three times the text, plus 2 MiB for slice ids, the saved state and the options.
/// SECURITY: still a fixed bound, below the media cap; the text itself is measured again after parsing (CWE-400,
/// CWE-770).
pub const LIMIT_SWEEP_BYTES: u64 = 3 * crate::sweep_exec::MAX_TOTAL_BYTES as u64 + 2 * 1024 * 1024;
/// Digest-while-reading buffer for uploads and file handles.
pub const HASH_CHUNK_BYTES: usize = 64 * 1024;
/// The media root lives under the models dir (`<models>/media/`).
pub const MEDIA_ROOT_DIR: &str = "media";
/// Uploaded media lands in `media/uploads/` keyed by digest prefix.
pub const UPLOADS_DIR: &str = "uploads";

/// Which process serves a route.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RoutePlacement {
    /// The engine-adjacent runtime only.
    Runtime,
    /// The network-facing proxy only.
    Proxy,
    /// Served by both (the proxy forwards to the runtime unchanged).
    Both,
}

/// What kind of payload a route carries.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RouteModality {
    /// Small JSON control traffic.
    Control,
    /// Text inference (chat, completions, embeddings, rerank).
    Text,
    /// Audio/image bytes (upload, fetch, and the media backends to come).
    Media,
}

/// What a route answers with.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RouteOutput {
    /// A JSON document (or a JSON event stream).
    Json,
    /// A file handle: `path`, `sha256`, `bytes`, `mime` - the bytes stay
    /// in the store and are streamed on fetch.
    FileHandle,
}

/// One declared route row.
#[derive(Clone, Copy, Debug)]
pub struct RoutePolicy {
    /// `GET`, `POST` or `ANY` (any method; limits apply to bodies).
    pub method: &'static str,
    /// Exact path, or a family prefix ending in `/`.
    pub path: &'static str,
    pub placement: RoutePlacement,
    pub modality: RouteModality,
    /// `None`: no body expected (GET); `Some`: the per-route cap.
    pub body_limit_bytes: Option<u64>,
    /// The body is consumed chunk-wise, never buffered whole.
    pub streamed_upload: bool,
    pub output: RouteOutput,
    /// Text-only stages carry media parts as digests, never bytes.
    pub media_passthrough: bool,
}

/// The declared surface. Families use prefix rows (`method: ANY`).
pub fn route_table() -> &'static [RoutePolicy] {
    ROUTE_TABLE
}

static ROUTE_TABLE: &[RoutePolicy] = &[
    // ---- Text compat (both surfaces; media parts pass through) ----
    RoutePolicy {
        method: "POST",
        path: "/api/chat",
        placement: RoutePlacement::Both,
        modality: RouteModality::Text,
        body_limit_bytes: Some(LIMIT_TEXT_BYTES),
        streamed_upload: false,
        output: RouteOutput::Json,
        media_passthrough: true,
    },
    RoutePolicy {
        method: "POST",
        path: "/v1/chat/completions",
        placement: RoutePlacement::Both,
        modality: RouteModality::Text,
        body_limit_bytes: Some(LIMIT_TEXT_BYTES),
        streamed_upload: false,
        output: RouteOutput::Json,
        media_passthrough: true,
    },
    RoutePolicy {
        method: "POST",
        path: "/api/generate",
        placement: RoutePlacement::Both,
        modality: RouteModality::Text,
        body_limit_bytes: Some(LIMIT_TEXT_BYTES),
        streamed_upload: false,
        output: RouteOutput::Json,
        media_passthrough: false,
    },
    RoutePolicy {
        method: "POST",
        path: "/v1/completions",
        placement: RoutePlacement::Both,
        modality: RouteModality::Text,
        body_limit_bytes: Some(LIMIT_TEXT_BYTES),
        streamed_upload: false,
        output: RouteOutput::Json,
        media_passthrough: false,
    },
    RoutePolicy {
        method: "POST",
        path: "/api/embed",
        placement: RoutePlacement::Both,
        modality: RouteModality::Text,
        body_limit_bytes: Some(LIMIT_TEXT_BYTES),
        streamed_upload: false,
        output: RouteOutput::Json,
        media_passthrough: false,
    },
    RoutePolicy {
        method: "POST",
        path: "/v1/embeddings",
        placement: RoutePlacement::Both,
        modality: RouteModality::Text,
        body_limit_bytes: Some(LIMIT_TEXT_BYTES),
        streamed_upload: false,
        output: RouteOutput::Json,
        media_passthrough: false,
    },
    RoutePolicy {
        method: "POST",
        path: "/v1/rerank",
        placement: RoutePlacement::Both,
        modality: RouteModality::Text,
        body_limit_bytes: Some(LIMIT_TEXT_BYTES),
        streamed_upload: false,
        output: RouteOutput::Json,
        media_passthrough: false,
    },
    // ---- Control: shared surfaces ----
    RoutePolicy {
        method: "GET",
        path: "/v1/models",
        placement: RoutePlacement::Both,
        modality: RouteModality::Control,
        body_limit_bytes: None,
        streamed_upload: false,
        output: RouteOutput::Json,
        media_passthrough: false,
    },
    // NTI-14 LM Studio-compatible layer (runtime only; opt-in). Chat carries text and image data URLs.
    RoutePolicy {
        method: "POST",
        path: "/api/v1/chat",
        placement: RoutePlacement::Runtime,
        modality: RouteModality::Text,
        body_limit_bytes: Some(LIMIT_TEXT_BYTES),
        streamed_upload: false,
        output: RouteOutput::Json,
        media_passthrough: true,
    },
    RoutePolicy {
        method: "ANY",
        path: "/api/v1/models",
        placement: RoutePlacement::Runtime,
        modality: RouteModality::Control,
        body_limit_bytes: Some(LIMIT_CONTROL_BYTES),
        streamed_upload: false,
        output: RouteOutput::Json,
        media_passthrough: false,
    },
    // NTI-73 token counts with a model's own tokenizer (inference-class: like /v1/completions it may load the model);
    // text bodies, so the text limit applies.
    RoutePolicy {
        method: "POST",
        path: "/v1/nexus/tokens/count",
        placement: RoutePlacement::Runtime,
        modality: RouteModality::Text,
        body_limit_bytes: Some(LIMIT_TEXT_BYTES),
        streamed_upload: false,
        output: RouteOutput::Json,
        media_passthrough: false,
    },
    // NTI-79 LM Studio SDK WebSocket namespace (chat models: load, predict, tokenize); opt-in. The upgrade has no body; frames are capped
    // at 4 MiB inside the socket (lmstudio_ws::MAX_FRAME_BYTES).
    RoutePolicy {
        method: "GET",
        path: "/llm",
        placement: RoutePlacement::Runtime,
        modality: RouteModality::Text,
        body_limit_bytes: None,
        streamed_upload: false,
        output: RouteOutput::Json,
        media_passthrough: false,
    },
    // NTI-79 LM Studio SDK WebSocket namespace (embedding models: load, embedString, tokenize); opt-in. The upgrade has no body; frames are capped
    // at 4 MiB inside the socket (lmstudio_ws::MAX_FRAME_BYTES).
    RoutePolicy {
        method: "GET",
        path: "/embedding",
        placement: RoutePlacement::Runtime,
        modality: RouteModality::Text,
        body_limit_bytes: None,
        streamed_upload: false,
        output: RouteOutput::Json,
        media_passthrough: false,
    },
    // NTI-79 LM Studio SDK WebSocket namespace (model list, version); opt-in. The upgrade has no body; frames are capped
    // at 4 MiB inside the socket (lmstudio_ws::MAX_FRAME_BYTES).
    RoutePolicy {
        method: "GET",
        path: "/system",
        placement: RoutePlacement::Runtime,
        modality: RouteModality::Control,
        body_limit_bytes: None,
        streamed_upload: false,
        output: RouteOutput::Json,
        media_passthrough: false,
    },
    RoutePolicy {
        method: "GET",
        path: "/api/tags",
        placement: RoutePlacement::Both,
        modality: RouteModality::Control,
        body_limit_bytes: None,
        streamed_upload: false,
        output: RouteOutput::Json,
        media_passthrough: false,
    },
    RoutePolicy {
        method: "GET",
        path: "/api/ps",
        placement: RoutePlacement::Both,
        modality: RouteModality::Control,
        body_limit_bytes: None,
        streamed_upload: false,
        output: RouteOutput::Json,
        media_passthrough: false,
    },
    RoutePolicy {
        method: "GET",
        path: "/api/version",
        placement: RoutePlacement::Both,
        modality: RouteModality::Control,
        body_limit_bytes: None,
        streamed_upload: false,
        output: RouteOutput::Json,
        media_passthrough: false,
    },
    RoutePolicy {
        method: "POST",
        path: "/api/show",
        placement: RoutePlacement::Both,
        modality: RouteModality::Control,
        body_limit_bytes: Some(LIMIT_CONTROL_BYTES),
        streamed_upload: false,
        output: RouteOutput::Json,
        media_passthrough: false,
    },
    // ---- Control: proxy-native ----
    RoutePolicy {
        method: "ANY",
        path: "/nexus/state/",
        placement: RoutePlacement::Proxy,
        modality: RouteModality::Control,
        body_limit_bytes: Some(LIMIT_CONTROL_BYTES),
        streamed_upload: false,
        output: RouteOutput::Json,
        media_passthrough: false,
    },
    RoutePolicy {
        method: "ANY",
        path: "/nexus/memories",
        placement: RoutePlacement::Proxy,
        modality: RouteModality::Control,
        body_limit_bytes: Some(LIMIT_CONTROL_BYTES),
        streamed_upload: false,
        output: RouteOutput::Json,
        media_passthrough: false,
    },
    RoutePolicy {
        method: "ANY",
        path: "/nexus/failures",
        placement: RoutePlacement::Proxy,
        modality: RouteModality::Control,
        body_limit_bytes: Some(LIMIT_CONTROL_BYTES),
        streamed_upload: false,
        output: RouteOutput::Json,
        media_passthrough: false,
    },
    RoutePolicy {
        method: "GET",
        path: "/nexus/graph",
        placement: RoutePlacement::Proxy,
        modality: RouteModality::Control,
        body_limit_bytes: None,
        streamed_upload: false,
        output: RouteOutput::Json,
        media_passthrough: false,
    },
    RoutePolicy {
        method: "ANY",
        path: "/nexus/packer/",
        placement: RoutePlacement::Proxy,
        modality: RouteModality::Control,
        body_limit_bytes: Some(LIMIT_CONTROL_BYTES),
        streamed_upload: false,
        output: RouteOutput::Json,
        media_passthrough: false,
    },
    RoutePolicy {
        method: "ANY",
        path: "/nexus/config",
        placement: RoutePlacement::Proxy,
        modality: RouteModality::Control,
        body_limit_bytes: Some(LIMIT_CONTROL_BYTES),
        streamed_upload: false,
        output: RouteOutput::Json,
        media_passthrough: false,
    },
    RoutePolicy {
        method: "GET",
        path: "/nexus/events",
        placement: RoutePlacement::Proxy,
        modality: RouteModality::Control,
        body_limit_bytes: None,
        streamed_upload: false,
        output: RouteOutput::Json,
        media_passthrough: false,
    },
    RoutePolicy {
        method: "GET",
        path: "/nexus/metrics/tokens",
        placement: RoutePlacement::Proxy,
        modality: RouteModality::Control,
        body_limit_bytes: None,
        streamed_upload: false,
        output: RouteOutput::Json,
        media_passthrough: false,
    },
    RoutePolicy {
        method: "ANY",
        path: "/nexus/airlock/",
        placement: RoutePlacement::Proxy,
        modality: RouteModality::Control,
        body_limit_bytes: Some(LIMIT_CONTROL_BYTES),
        streamed_upload: false,
        output: RouteOutput::Json,
        media_passthrough: false,
    },
    RoutePolicy {
        method: "GET",
        path: "/nexus/artifacts",
        placement: RoutePlacement::Proxy,
        modality: RouteModality::Control,
        body_limit_bytes: None,
        streamed_upload: false,
        output: RouteOutput::Json,
        media_passthrough: false,
    },
    RoutePolicy {
        method: "ANY",
        path: "/nexus/tools",
        placement: RoutePlacement::Proxy,
        modality: RouteModality::Control,
        body_limit_bytes: Some(LIMIT_CONTROL_BYTES),
        streamed_upload: false,
        output: RouteOutput::Json,
        media_passthrough: false,
    },
    RoutePolicy {
        method: "ANY",
        path: "/nexus/workflows/",
        placement: RoutePlacement::Proxy,
        modality: RouteModality::Control,
        body_limit_bytes: Some(LIMIT_CONTROL_BYTES),
        streamed_upload: false,
        output: RouteOutput::Json,
        media_passthrough: false,
    },
    RoutePolicy {
        method: "ANY",
        path: "/api/pull",
        placement: RoutePlacement::Proxy,
        modality: RouteModality::Control,
        body_limit_bytes: Some(LIMIT_CONTROL_BYTES),
        streamed_upload: false,
        output: RouteOutput::Json,
        media_passthrough: false,
    },
    // ---- Control: runtime-native (`UNX-API-06` management families) ----
    // ---- Prompt-help pipelines as pipeline data (`UNX-CMP-10`, runtime only, management) ----
    RoutePolicy {
        method: "POST",
        path: "/v1/nexus/composites/prompt-help/plan",
        placement: RoutePlacement::Runtime,
        modality: RouteModality::Control,
        body_limit_bytes: Some(LIMIT_CONTROL_BYTES),
        streamed_upload: false,
        output: RouteOutput::Json,
        media_passthrough: false,
    },
    RoutePolicy {
        method: "ANY",
        path: "/v1/nexus/composites/",
        placement: RoutePlacement::Runtime,
        modality: RouteModality::Control,
        body_limit_bytes: Some(LIMIT_CONTROL_BYTES),
        streamed_upload: false,
        output: RouteOutput::Json,
        media_passthrough: false,
    },
    RoutePolicy {
        method: "ANY",
        path: "/v1/nexus/jobs/",
        placement: RoutePlacement::Runtime,
        modality: RouteModality::Control,
        body_limit_bytes: Some(LIMIT_CONTROL_BYTES),
        streamed_upload: false,
        output: RouteOutput::Json,
        media_passthrough: false,
    },
    // UIX-38: the raw bytes of a picture or sound. The 1 MiB of the family below refused most sounds.
    // SECURITY: 4 MiB is the size every text route may take; the bytes are read for their mark and not stored (CWE-400).
    RoutePolicy {
        method: "POST",
        path: "/v1/nexus/production/verify-file",
        placement: RoutePlacement::Runtime,
        modality: RouteModality::Media,
        body_limit_bytes: Some(LIMIT_TEXT_BYTES),
        streamed_upload: false,
        output: RouteOutput::Json,
        media_passthrough: false,
    },
    RoutePolicy {
        method: "ANY",
        path: "/v1/nexus/production/",
        placement: RoutePlacement::Runtime,
        modality: RouteModality::Control,
        body_limit_bytes: Some(LIMIT_CONTROL_BYTES),
        streamed_upload: false,
        output: RouteOutput::Json,
        media_passthrough: false,
    },
    RoutePolicy {
        method: "ANY",
        path: "/v1/nexus/p2p/",
        placement: RoutePlacement::Runtime,
        modality: RouteModality::Control,
        body_limit_bytes: Some(LIMIT_CONTROL_BYTES),
        streamed_upload: false,
        output: RouteOutput::Json,
        media_passthrough: false,
    },
    RoutePolicy {
        method: "ANY",
        path: "/v1/nexus/distributed/",
        placement: RoutePlacement::Runtime,
        modality: RouteModality::Control,
        body_limit_bytes: Some(LIMIT_CONTROL_BYTES),
        streamed_upload: false,
        output: RouteOutput::Json,
        media_passthrough: false,
    },
    RoutePolicy {
        method: "ANY",
        path: "/v1/nexus/records/remote",
        placement: RoutePlacement::Runtime,
        modality: RouteModality::Control,
        body_limit_bytes: Some(LIMIT_CONTROL_BYTES),
        streamed_upload: false,
        output: RouteOutput::Json,
        media_passthrough: false,
    },
    RoutePolicy {
        method: "ANY",
        path: "/v1/nexus/hub/",
        placement: RoutePlacement::Runtime,
        modality: RouteModality::Control,
        body_limit_bytes: Some(LIMIT_CONTROL_BYTES),
        streamed_upload: false,
        output: RouteOutput::Json,
        media_passthrough: false,
    },
    // ---- Strict capability surface (`UNX-CMP-09`, runtime only, management) ----
    RoutePolicy {
        method: "POST",
        path: "/v1/nexus/router/surface",
        placement: RoutePlacement::Runtime,
        modality: RouteModality::Control,
        body_limit_bytes: Some(LIMIT_CONTROL_BYTES),
        streamed_upload: false,
        output: RouteOutput::Json,
        media_passthrough: false,
    },
    RoutePolicy {
        method: "ANY",
        path: "/v1/nexus/router/",
        placement: RoutePlacement::Runtime,
        modality: RouteModality::Control,
        body_limit_bytes: Some(LIMIT_CONTROL_BYTES),
        streamed_upload: false,
        output: RouteOutput::Json,
        media_passthrough: false,
    },
    RoutePolicy {
        method: "ANY",
        path: "/v1/nexus/converter/",
        placement: RoutePlacement::Runtime,
        modality: RouteModality::Control,
        body_limit_bytes: Some(LIMIT_CONTROL_BYTES),
        streamed_upload: false,
        output: RouteOutput::Json,
        media_passthrough: false,
    },
    // CAP-549: calibration observations and reports are small JSON.
    RoutePolicy {
        method: "ANY",
        path: "/v1/nexus/epistemic/",
        placement: RoutePlacement::Runtime,
        modality: RouteModality::Control,
        body_limit_bytes: Some(LIMIT_CONTROL_BYTES),
        streamed_upload: false,
        output: RouteOutput::Json,
        media_passthrough: false,
    },
    // CAP-551: a canary suite is up to 256 prompts of 4 KiB with expected answers.
    RoutePolicy {
        method: "ANY",
        path: "/v1/nexus/eval/",
        placement: RoutePlacement::Runtime,
        modality: RouteModality::Control,
        body_limit_bytes: Some(LIMIT_TEXT_BYTES),
        streamed_upload: false,
        output: RouteOutput::Json,
        media_passthrough: false,
    },
    // CAP-546: workspace create/put/get (values <= 64 KiB).
    RoutePolicy {
        method: "ANY",
        path: "/v1/nexus/workspaces/",
        placement: RoutePlacement::Runtime,
        modality: RouteModality::Control,
        body_limit_bytes: Some(LIMIT_CONTROL_BYTES),
        streamed_upload: false,
        output: RouteOutput::Json,
        media_passthrough: false,
    },
    // CAP-547: sentinel subscriptions and event polls.
    RoutePolicy {
        method: "ANY",
        path: "/v1/nexus/daemon/",
        placement: RoutePlacement::Runtime,
        modality: RouteModality::Control,
        body_limit_bytes: Some(LIMIT_CONTROL_BYTES),
        streamed_upload: false,
        output: RouteOutput::Json,
        media_passthrough: false,
    },
    // CAP-558: slice registration carries up to 1 Mi ternary weights as JSON.
    RoutePolicy {
        method: "ANY",
        path: "/v1/nexus/pipe/",
        placement: RoutePlacement::Runtime,
        modality: RouteModality::Control,
        body_limit_bytes: Some(LIMIT_TEXT_BYTES),
        streamed_upload: false,
        output: RouteOutput::Json,
        media_passthrough: false,
    },
    // CAP-439: device registration and sealed-event polls.
    RoutePolicy {
        method: "ANY",
        path: "/v1/nexus/notify/",
        placement: RoutePlacement::Runtime,
        modality: RouteModality::Control,
        body_limit_bytes: Some(LIMIT_CONTROL_BYTES),
        streamed_upload: false,
        output: RouteOutput::Json,
        media_passthrough: false,
    },
    // CAP-531 / CAP-533 / CAP-557: growth plane (consolidation, traced responses, engram packs).
    RoutePolicy {
        method: "ANY",
        path: "/v1/nexus/growth/consolidate",
        placement: RoutePlacement::Runtime,
        modality: RouteModality::Control,
        body_limit_bytes: Some(LIMIT_TEXT_BYTES),
        streamed_upload: false,
        output: RouteOutput::Json,
        media_passthrough: false,
    },
    RoutePolicy {
        method: "ANY",
        path: "/v1/nexus/growth/schedules",
        placement: RoutePlacement::Runtime,
        modality: RouteModality::Control,
        body_limit_bytes: Some(LIMIT_CONTROL_BYTES),
        streamed_upload: false,
        output: RouteOutput::Json,
        media_passthrough: false,
    },
    RoutePolicy {
        method: "ANY",
        path: "/v1/nexus/growth/respond",
        placement: RoutePlacement::Runtime,
        modality: RouteModality::Control,
        body_limit_bytes: Some(LIMIT_CONTROL_BYTES),
        streamed_upload: false,
        output: RouteOutput::Json,
        media_passthrough: false,
    },
    RoutePolicy {
        method: "ANY",
        path: "/v1/nexus/growth/stacktrace/",
        placement: RoutePlacement::Runtime,
        modality: RouteModality::Control,
        body_limit_bytes: Some(LIMIT_CONTROL_BYTES),
        streamed_upload: false,
        output: RouteOutput::Json,
        media_passthrough: false,
    },
    RoutePolicy {
        method: "ANY",
        path: "/v1/nexus/engrams/",
        placement: RoutePlacement::Runtime,
        modality: RouteModality::Control,
        body_limit_bytes: Some(LIMIT_TEXT_BYTES),
        streamed_upload: false,
        output: RouteOutput::Json,
        media_passthrough: false,
    },
    // CAP-534 / CAP-535 / CAP-536: teacher harvest, streamed conversion (SSE body), chimera graft.
    RoutePolicy {
        method: "ANY",
        path: "/v1/nexus/harvest/",
        placement: RoutePlacement::Runtime,
        modality: RouteModality::Control,
        body_limit_bytes: Some(LIMIT_TEXT_BYTES),
        streamed_upload: false,
        output: RouteOutput::Json,
        media_passthrough: false,
    },
    RoutePolicy {
        method: "ANY",
        path: "/v1/nexus/convert/stream",
        placement: RoutePlacement::Runtime,
        modality: RouteModality::Control,
        body_limit_bytes: Some(LIMIT_CONTROL_BYTES),
        streamed_upload: false,
        output: RouteOutput::Json,
        media_passthrough: false,
    },
    RoutePolicy {
        method: "ANY",
        path: "/v1/nexus/chimera/",
        placement: RoutePlacement::Runtime,
        modality: RouteModality::Control,
        body_limit_bytes: Some(LIMIT_CONTROL_BYTES),
        streamed_upload: false,
        output: RouteOutput::Json,
        media_passthrough: false,
    },
    // Domain XIV quality layer control: cancel a background call by id (quality 25).
    RoutePolicy {
        method: "POST",
        path: "/v1/nexus/layer/cancel",
        placement: RoutePlacement::Runtime,
        modality: RouteModality::Control,
        body_limit_bytes: Some(LIMIT_CONTROL_BYTES),
        streamed_upload: false,
        output: RouteOutput::Json,
        media_passthrough: false,
    },
    // Domain XIV quality layer reads (spans, metrics, stats).
    RoutePolicy {
        method: "GET",
        path: "/v1/nexus/layer/",
        placement: RoutePlacement::Runtime,
        modality: RouteModality::Control,
        body_limit_bytes: Some(LIMIT_CONTROL_BYTES),
        streamed_upload: false,
        output: RouteOutput::Json,
        media_passthrough: false,
    },
    // CAP-553: repro capsules carry prompts and artifacts (up to 64 x 1 MiB before scrubbing).
    RoutePolicy {
        method: "ANY",
        path: "/v1/nexus/repro/",
        placement: RoutePlacement::Runtime,
        modality: RouteModality::Control,
        body_limit_bytes: Some(LIMIT_TEXT_BYTES),
        streamed_upload: false,
        output: RouteOutput::Json,
        media_passthrough: false,
    },
    // CAP-544: streaming JSON-Patch state documents (NDJSON answer; <= 1024 ops per batch).
    RoutePolicy {
        method: "POST",
        path: "/v1/nexus/stream/state-patch",
        placement: RoutePlacement::Runtime,
        modality: RouteModality::Control,
        body_limit_bytes: Some(LIMIT_CONTROL_BYTES),
        streamed_upload: false,
        output: RouteOutput::Json,
        media_passthrough: false,
    },
    // CAP-550: breakpoint debugger (POST control + GET WebSocket upgrade).
    RoutePolicy {
        method: "ANY",
        path: "/v1/nexus/debug/",
        placement: RoutePlacement::Runtime,
        modality: RouteModality::Control,
        body_limit_bytes: Some(LIMIT_CONTROL_BYTES),
        streamed_upload: false,
        output: RouteOutput::Json,
        media_passthrough: false,
    },
    // CAP-552: hardware-aware tuner profile (one run at a time).
    RoutePolicy {
        method: "POST",
        path: "/v1/nexus/tuner/profile",
        placement: RoutePlacement::Runtime,
        modality: RouteModality::Control,
        body_limit_bytes: Some(LIMIT_CONTROL_BYTES),
        streamed_upload: false,
        output: RouteOutput::Json,
        media_passthrough: false,
    },
    // CAP-554: model atlas map (read; describes local model files).
    RoutePolicy {
        method: "GET",
        path: "/v1/nexus/atlas/map",
        placement: RoutePlacement::Runtime,
        modality: RouteModality::Control,
        body_limit_bytes: None,
        streamed_upload: false,
        output: RouteOutput::Json,
        media_passthrough: false,
    },
    // CAP-559: NEXUS-Wire v1 WebSocket upgrade (frames <= 1 MiB).
    RoutePolicy {
        method: "GET",
        path: "/v1/nexus/wire",
        placement: RoutePlacement::Runtime,
        modality: RouteModality::Control,
        body_limit_bytes: None,
        streamed_upload: false,
        output: RouteOutput::Json,
        media_passthrough: false,
    },
    // CAP-560: polyglot gateway, OpenAI Assistants dialect (off by default).
    RoutePolicy {
        method: "ANY",
        path: "/v1/assistants",
        placement: RoutePlacement::Runtime,
        modality: RouteModality::Control,
        body_limit_bytes: Some(LIMIT_CONTROL_BYTES),
        streamed_upload: false,
        output: RouteOutput::Json,
        media_passthrough: false,
    },
    RoutePolicy {
        method: "ANY",
        path: "/v1/threads",
        placement: RoutePlacement::Runtime,
        modality: RouteModality::Control,
        body_limit_bytes: Some(LIMIT_CONTROL_BYTES),
        streamed_upload: false,
        output: RouteOutput::Json,
        media_passthrough: false,
    },
    // CAP-560: polyglot gateway, MCP server dialect (JSON-RPC, off by default).
    RoutePolicy {
        method: "POST",
        path: "/mcp",
        placement: RoutePlacement::Runtime,
        modality: RouteModality::Control,
        body_limit_bytes: Some(LIMIT_CONTROL_BYTES),
        streamed_upload: false,
        output: RouteOutput::Json,
        media_passthrough: false,
    },
    RoutePolicy {
        method: "ANY",
        path: "/v1/nexus/growth/unlearn",
        placement: RoutePlacement::Runtime,
        modality: RouteModality::Control,
        body_limit_bytes: Some(LIMIT_CONTROL_BYTES),
        streamed_upload: false,
        output: RouteOutput::Json,
        media_passthrough: false,
    },
    RoutePolicy {
        method: "ANY",
        path: "/v1/nexus/quorums",
        placement: RoutePlacement::Runtime,
        modality: RouteModality::Control,
        body_limit_bytes: Some(LIMIT_CONTROL_BYTES),
        streamed_upload: false,
        output: RouteOutput::Json,
        media_passthrough: false,
    },
    RoutePolicy {
        method: "ANY",
        path: "/v1/nexus/runtime/config",
        placement: RoutePlacement::Runtime,
        modality: RouteModality::Control,
        body_limit_bytes: Some(LIMIT_CONTROL_BYTES),
        streamed_upload: false,
        output: RouteOutput::Json,
        media_passthrough: false,
    },
    RoutePolicy {
        method: "ANY",
        path: "/v1/nexus/safeguards/",
        placement: RoutePlacement::Runtime,
        modality: RouteModality::Control,
        body_limit_bytes: Some(LIMIT_CONTROL_BYTES),
        streamed_upload: false,
        output: RouteOutput::Json,
        media_passthrough: false,
    },
    RoutePolicy {
        method: "ANY",
        path: "/v1/nexus/speculative/preview",
        placement: RoutePlacement::Runtime,
        modality: RouteModality::Control,
        body_limit_bytes: Some(LIMIT_CONTROL_BYTES),
        streamed_upload: false,
        output: RouteOutput::Json,
        media_passthrough: false,
    },
    RoutePolicy {
        method: "ANY",
        path: "/v1/nexus/state/",
        placement: RoutePlacement::Runtime,
        modality: RouteModality::Control,
        body_limit_bytes: Some(LIMIT_CONTROL_BYTES),
        streamed_upload: false,
        output: RouteOutput::Json,
        media_passthrough: false,
    },
    // The sweep routes carry a whole document as JSON, so they need more than the 4 MiB of a chat (their own cap).
    // They are listed as control rows because every text row keeps the 4 MiB chat cap (`table_invariants`).
    RoutePolicy {
        method: "POST",
        path: "/v1/nexus/sweep/run",
        placement: RoutePlacement::Runtime,
        modality: RouteModality::Control,
        body_limit_bytes: Some(LIMIT_SWEEP_BYTES),
        streamed_upload: false,
        output: RouteOutput::Json,
        media_passthrough: false,
    },
    RoutePolicy {
        method: "POST",
        path: "/v1/nexus/sweep/stream",
        placement: RoutePlacement::Runtime,
        modality: RouteModality::Control,
        body_limit_bytes: Some(LIMIT_SWEEP_BYTES),
        streamed_upload: false,
        output: RouteOutput::Json,
        media_passthrough: false,
    },
    RoutePolicy {
        method: "ANY",
        path: "/v1/nexus/sweeps/",
        placement: RoutePlacement::Runtime,
        modality: RouteModality::Control,
        body_limit_bytes: Some(LIMIT_CONTROL_BYTES),
        streamed_upload: false,
        output: RouteOutput::Json,
        media_passthrough: false,
    },
    RoutePolicy {
        method: "ANY",
        path: "/v1/nexus/tune-for-device",
        placement: RoutePlacement::Runtime,
        modality: RouteModality::Control,
        body_limit_bytes: Some(LIMIT_CONTROL_BYTES),
        streamed_upload: false,
        output: RouteOutput::Json,
        media_passthrough: false,
    },
    RoutePolicy {
        method: "POST",
        path: "/v1/nexus/format/verify",
        placement: RoutePlacement::Runtime,
        modality: RouteModality::Control,
        body_limit_bytes: Some(LIMIT_CONTROL_BYTES),
        streamed_upload: false,
        output: RouteOutput::Json,
        media_passthrough: false,
    },
    RoutePolicy {
        method: "GET",
        path: "/v1/nexus/conversions/lineage",
        placement: RoutePlacement::Runtime,
        modality: RouteModality::Control,
        body_limit_bytes: None,
        streamed_upload: false,
        output: RouteOutput::Json,
        media_passthrough: false,
    },
    RoutePolicy {
        method: "ANY",
        path: "/nexus/models/",
        placement: RoutePlacement::Runtime,
        modality: RouteModality::Control,
        body_limit_bytes: Some(LIMIT_CONTROL_BYTES),
        streamed_upload: false,
        output: RouteOutput::Json,
        media_passthrough: false,
    },
    RoutePolicy {
        method: "POST",
        path: "/v1/nexus/adapters/validate",
        placement: RoutePlacement::Runtime,
        modality: RouteModality::Control,
        body_limit_bytes: Some(LIMIT_CONTROL_BYTES),
        streamed_upload: false,
        output: RouteOutput::Json,
        media_passthrough: false,
    },
    RoutePolicy {
        method: "ANY",
        path: "/v1/nexus/adapters/draft",
        placement: RoutePlacement::Runtime,
        modality: RouteModality::Control,
        body_limit_bytes: Some(LIMIT_CONTROL_BYTES),
        streamed_upload: false,
        output: RouteOutput::Json,
        media_passthrough: false,
    },
    RoutePolicy {
        method: "ANY",
        path: "/v1/nexus/backends/",
        placement: RoutePlacement::Runtime,
        modality: RouteModality::Control,
        body_limit_bytes: Some(LIMIT_CONTROL_BYTES),
        streamed_upload: false,
        output: RouteOutput::Json,
        media_passthrough: false,
    },
    RoutePolicy {
        method: "POST",
        path: "/v1/nexus/cogentic",
        placement: RoutePlacement::Runtime,
        modality: RouteModality::Control,
        body_limit_bytes: Some(LIMIT_CONTROL_BYTES),
        streamed_upload: false,
        output: RouteOutput::Json,
        media_passthrough: false,
    },
    RoutePolicy {
        method: "GET",
        path: "/v1/nexus/handoff/plan",
        placement: RoutePlacement::Runtime,
        modality: RouteModality::Control,
        body_limit_bytes: None,
        streamed_upload: false,
        output: RouteOutput::Json,
        media_passthrough: false,
    },
    RoutePolicy {
        method: "GET",
        path: "/v1/nexus/helpers",
        placement: RoutePlacement::Runtime,
        modality: RouteModality::Control,
        body_limit_bytes: None,
        streamed_upload: false,
        output: RouteOutput::Json,
        media_passthrough: false,
    },
    RoutePolicy {
        method: "GET",
        path: "/v1/nexus/taxonomy",
        placement: RoutePlacement::Runtime,
        modality: RouteModality::Control,
        body_limit_bytes: None,
        streamed_upload: false,
        output: RouteOutput::Json,
        media_passthrough: false,
    },
    RoutePolicy {
        method: "GET",
        path: "/nexus/generation/schema",
        placement: RoutePlacement::Runtime,
        modality: RouteModality::Control,
        body_limit_bytes: None,
        streamed_upload: false,
        output: RouteOutput::Json,
        media_passthrough: false,
    },
    RoutePolicy {
        method: "GET",
        path: "/nexus/p2p/profile",
        placement: RoutePlacement::Runtime,
        modality: RouteModality::Control,
        body_limit_bytes: None,
        streamed_upload: false,
        output: RouteOutput::Json,
        media_passthrough: false,
    },
    // ADR-038 E10 / E9d swarm grants (p2p-ai profile only; the profile gate caps bodies as well).
    RoutePolicy {
        method: "GET",
        path: "/nexus/p2p/swarm",
        placement: RoutePlacement::Runtime,
        modality: RouteModality::Control,
        body_limit_bytes: None,
        streamed_upload: false,
        output: RouteOutput::Json,
        media_passthrough: false,
    },
    RoutePolicy {
        method: "POST",
        path: "/nexus/p2p/swarm/grant",
        placement: RoutePlacement::Runtime,
        modality: RouteModality::Control,
        body_limit_bytes: Some(LIMIT_CONTROL_BYTES),
        streamed_upload: false,
        output: RouteOutput::Json,
        media_passthrough: false,
    },
    RoutePolicy {
        method: "POST",
        path: "/nexus/p2p/swarm/revoke",
        placement: RoutePlacement::Runtime,
        modality: RouteModality::Control,
        body_limit_bytes: Some(LIMIT_CONTROL_BYTES),
        streamed_upload: false,
        output: RouteOutput::Json,
        media_passthrough: false,
    },
    RoutePolicy {
        method: "POST",
        path: "/nexus/p2p/swarm/generate",
        placement: RoutePlacement::Runtime,
        modality: RouteModality::Control,
        body_limit_bytes: Some(LIMIT_CONTROL_BYTES),
        streamed_upload: false,
        output: RouteOutput::Json,
        media_passthrough: false,
    },
    RoutePolicy {
        method: "ANY",
        path: "/v1/nexus/offline",
        placement: RoutePlacement::Runtime,
        modality: RouteModality::Control,
        body_limit_bytes: Some(LIMIT_CONTROL_BYTES),
        streamed_upload: false,
        output: RouteOutput::Json,
        media_passthrough: false,
    },
    RoutePolicy {
        method: "ANY",
        path: "/nexus/offline",
        placement: RoutePlacement::Runtime,
        modality: RouteModality::Control,
        body_limit_bytes: Some(LIMIT_CONTROL_BYTES),
        streamed_upload: false,
        output: RouteOutput::Json,
        media_passthrough: false,
    },
    // ---- Media: runtime only, streamed, file-handle outputs ----
    RoutePolicy {
        method: "POST",
        path: "/v1/nexus/media/upload",
        placement: RoutePlacement::Runtime,
        modality: RouteModality::Media,
        body_limit_bytes: Some(LIMIT_MEDIA_BYTES),
        streamed_upload: true,
        output: RouteOutput::FileHandle,
        media_passthrough: false,
    },
    // ---- Retrieval: documents and memories (`UNX-RUN-14`, runtime only) ----
    RoutePolicy {
        method: "POST",
        path: "/v1/nexus/documents/ingest",
        placement: RoutePlacement::Runtime,
        modality: RouteModality::Text,
        body_limit_bytes: Some(LIMIT_TEXT_BYTES),
        streamed_upload: false,
        output: RouteOutput::Json,
        media_passthrough: false,
    },
    RoutePolicy {
        method: "GET",
        path: "/v1/nexus/documents/search",
        placement: RoutePlacement::Runtime,
        modality: RouteModality::Text,
        body_limit_bytes: None,
        streamed_upload: false,
        output: RouteOutput::Json,
        media_passthrough: false,
    },
    RoutePolicy {
        method: "POST",
        path: "/v1/nexus/documents/vector-search",
        placement: RoutePlacement::Runtime,
        modality: RouteModality::Control,
        body_limit_bytes: Some(LIMIT_CONTROL_BYTES),
        streamed_upload: false,
        output: RouteOutput::Json,
        media_passthrough: false,
    },
    RoutePolicy {
        method: "POST",
        path: "/v1/nexus/documents/attach",
        placement: RoutePlacement::Runtime,
        modality: RouteModality::Control,
        body_limit_bytes: Some(LIMIT_CONTROL_BYTES),
        streamed_upload: false,
        output: RouteOutput::Json,
        media_passthrough: false,
    },
    RoutePolicy {
        method: "POST",
        path: "/v1/nexus/documents/remember",
        placement: RoutePlacement::Runtime,
        modality: RouteModality::Text,
        body_limit_bytes: Some(LIMIT_CONTROL_BYTES),
        streamed_upload: false,
        output: RouteOutput::Json,
        media_passthrough: false,
    },
    RoutePolicy {
        method: "POST",
        path: "/v1/nexus/documents/embed",
        placement: RoutePlacement::Runtime,
        modality: RouteModality::Control,
        body_limit_bytes: Some(LIMIT_CONTROL_BYTES),
        streamed_upload: false,
        output: RouteOutput::Json,
        media_passthrough: false,
    },
    RoutePolicy {
        method: "GET",
        path: "/v1/nexus/documents/stats",
        placement: RoutePlacement::Runtime,
        modality: RouteModality::Control,
        body_limit_bytes: None,
        streamed_upload: false,
        output: RouteOutput::Json,
        media_passthrough: false,
    },
    // ---- Optional dialect adapters (`UNX-API-10`, runtime only, off by default) ----
    RoutePolicy {
        method: "POST",
        path: "/v1/messages",
        placement: RoutePlacement::Runtime,
        modality: RouteModality::Text,
        body_limit_bytes: Some(LIMIT_TEXT_BYTES),
        streamed_upload: false,
        output: RouteOutput::Json,
        media_passthrough: true,
    },
    RoutePolicy {
        method: "POST",
        path: "/v1/responses",
        placement: RoutePlacement::Runtime,
        modality: RouteModality::Text,
        body_limit_bytes: Some(LIMIT_TEXT_BYTES),
        streamed_upload: false,
        output: RouteOutput::Json,
        media_passthrough: true,
    },
    RoutePolicy {
        method: "POST",
        path: "/sdapi/v1/txt2img",
        placement: RoutePlacement::Runtime,
        modality: RouteModality::Media,
        body_limit_bytes: Some(LIMIT_MEDIA_BYTES),
        streamed_upload: false,
        output: RouteOutput::Json,
        media_passthrough: false,
    },
    RoutePolicy {
        method: "GET",
        path: "/v1/nexus/dialects",
        placement: RoutePlacement::Runtime,
        modality: RouteModality::Control,
        body_limit_bytes: None,
        streamed_upload: false,
        output: RouteOutput::Json,
        media_passthrough: false,
    },
    RoutePolicy {
        method: "POST",
        path: "/v1/nexus/dialects",
        placement: RoutePlacement::Runtime,
        modality: RouteModality::Control,
        body_limit_bytes: Some(LIMIT_CONTROL_BYTES),
        streamed_upload: false,
        output: RouteOutput::Json,
        media_passthrough: false,
    },
    // ---- Vision contract (`UNX-RUN-16`, runtime only; decode waits on the backend) ----
    RoutePolicy {
        method: "GET",
        path: "/v1/nexus/vision/contract",
        placement: RoutePlacement::Runtime,
        modality: RouteModality::Control,
        body_limit_bytes: None,
        streamed_upload: false,
        output: RouteOutput::Json,
        media_passthrough: false,
    },
    RoutePolicy {
        method: "POST",
        path: "/v1/nexus/vision/zero-shot",
        placement: RoutePlacement::Runtime,
        // UNX-RUN-16: native mode carries the picture itself.
        modality: RouteModality::Media,
        body_limit_bytes: Some(LIMIT_TEXT_BYTES),
        streamed_upload: false,
        output: RouteOutput::Json,
        media_passthrough: false,
    },
    RoutePolicy {
        method: "POST",
        path: "/v1/nexus/vision/embed",
        placement: RoutePlacement::Runtime,
        modality: RouteModality::Media,
        body_limit_bytes: Some(LIMIT_TEXT_BYTES),
        streamed_upload: false,
        output: RouteOutput::Json,
        media_passthrough: false,
    },
    RoutePolicy {
        method: "POST",
        path: "/v1/nexus/ocr",
        placement: RoutePlacement::Runtime,
        modality: RouteModality::Media,
        body_limit_bytes: Some(LIMIT_TEXT_BYTES),
        streamed_upload: false,
        output: RouteOutput::Json,
        media_passthrough: false,
    },
    // ---- Speech contract (`UNX-RUN-06`, runtime only) ----
    RoutePolicy {
        method: "GET",
        path: "/v1/nexus/speech/contract",
        placement: RoutePlacement::Runtime,
        modality: RouteModality::Control,
        body_limit_bytes: None,
        streamed_upload: false,
        output: RouteOutput::Json,
        media_passthrough: false,
    },
    RoutePolicy {
        method: "POST",
        path: "/v1/nexus/speech/score",
        placement: RoutePlacement::Runtime,
        modality: RouteModality::Control,
        body_limit_bytes: Some(LIMIT_CONTROL_BYTES),
        streamed_upload: false,
        output: RouteOutput::Json,
        media_passthrough: false,
    },
    // ---- Audio compat (`UNX-API-07`, `UNX-RUN-06`): the OpenAI shapes ----
    RoutePolicy {
        method: "POST",
        path: "/v1/nexus/audio/vad",
        placement: RoutePlacement::Runtime,
        modality: RouteModality::Media,
        body_limit_bytes: Some(LIMIT_MEDIA_BYTES),
        streamed_upload: false,
        output: RouteOutput::Json,
        media_passthrough: false,
    },
    // Voice cloning (`UNX-RUN-06`): consent-gated, management token.
    RoutePolicy {
        method: "POST",
        path: "/v1/nexus/audio/voice-clone",
        placement: RoutePlacement::Runtime,
        modality: RouteModality::Media,
        body_limit_bytes: Some(LIMIT_MEDIA_BYTES),
        streamed_upload: false,
        output: RouteOutput::FileHandle,
        media_passthrough: false,
    },
    RoutePolicy {
        method: "POST",
        path: "/v1/audio/transcriptions",
        placement: RoutePlacement::Runtime,
        modality: RouteModality::Media,
        body_limit_bytes: Some(LIMIT_MEDIA_BYTES),
        streamed_upload: false,
        output: RouteOutput::Json,
        media_passthrough: false,
    },
    RoutePolicy {
        method: "POST",
        path: "/v1/audio/translations",
        placement: RoutePlacement::Runtime,
        modality: RouteModality::Media,
        body_limit_bytes: Some(LIMIT_MEDIA_BYTES),
        streamed_upload: false,
        output: RouteOutput::Json,
        media_passthrough: false,
    },
    RoutePolicy {
        method: "POST",
        path: "/v1/audio/speech",
        placement: RoutePlacement::Runtime,
        modality: RouteModality::Media,
        body_limit_bytes: Some(LIMIT_CONTROL_BYTES),
        streamed_upload: false,
        output: RouteOutput::FileHandle,
        media_passthrough: false,
    },
    // ---- Voice cascade (`UNX-RUN-07`, runtime only) ----
    RoutePolicy {
        method: "POST",
        path: "/v1/nexus/voice/cascade",
        placement: RoutePlacement::Runtime,
        modality: RouteModality::Control,
        body_limit_bytes: Some(LIMIT_CONTROL_BYTES),
        streamed_upload: false,
        output: RouteOutput::Json,
        media_passthrough: false,
    },
    RoutePolicy {
        method: "GET",
        path: "/v1/nexus/voice/cascade",
        placement: RoutePlacement::Runtime,
        modality: RouteModality::Control,
        body_limit_bytes: None,
        streamed_upload: false,
        output: RouteOutput::Json,
        media_passthrough: false,
    },
    // Executes the cascade (2026-12-07): a WAV in base64, so the body is media-sized.
    RoutePolicy {
        method: "POST",
        path: "/v1/nexus/voice/cascade/run",
        placement: RoutePlacement::Runtime,
        modality: RouteModality::Media,
        body_limit_bytes: Some(LIMIT_MEDIA_BYTES),
        streamed_upload: false,
        output: RouteOutput::Json,
        media_passthrough: false,
    },
    // ---- Speech measurement protocol (`UNX-QA-04`, runtime only) ----
    RoutePolicy {
        method: "GET",
        path: "/v1/nexus/speech/protocol",
        placement: RoutePlacement::Runtime,
        modality: RouteModality::Control,
        body_limit_bytes: None,
        streamed_upload: false,
        output: RouteOutput::Json,
        media_passthrough: false,
    },
    // ---- Audio/video encoder contract (`UNX-RUN-17`, runtime only) ----
    RoutePolicy {
        method: "GET",
        path: "/v1/nexus/av/contract",
        placement: RoutePlacement::Runtime,
        modality: RouteModality::Control,
        body_limit_bytes: None,
        streamed_upload: false,
        output: RouteOutput::Json,
        media_passthrough: false,
    },
    RoutePolicy {
        method: "POST",
        path: "/v1/nexus/av/plan",
        placement: RoutePlacement::Runtime,
        modality: RouteModality::Control,
        body_limit_bytes: Some(LIMIT_CONTROL_BYTES),
        streamed_upload: false,
        output: RouteOutput::Json,
        media_passthrough: false,
    },
    // ---- Media safeguards + consent records (`UNX-SEC-07`, runtime only) ----
    RoutePolicy {
        method: "GET",
        path: "/v1/nexus/media/safeguards",
        placement: RoutePlacement::Runtime,
        modality: RouteModality::Control,
        body_limit_bytes: None,
        streamed_upload: false,
        output: RouteOutput::Json,
        media_passthrough: false,
    },
    RoutePolicy {
        method: "POST",
        path: "/v1/nexus/media/safeguards/toggle",
        placement: RoutePlacement::Runtime,
        modality: RouteModality::Control,
        body_limit_bytes: Some(LIMIT_CONTROL_BYTES),
        streamed_upload: false,
        output: RouteOutput::Json,
        media_passthrough: false,
    },
    RoutePolicy {
        method: "POST",
        path: "/v1/nexus/media/safeguards/preset",
        placement: RoutePlacement::Runtime,
        modality: RouteModality::Control,
        body_limit_bytes: Some(LIMIT_CONTROL_BYTES),
        streamed_upload: false,
        output: RouteOutput::Json,
        media_passthrough: false,
    },
    RoutePolicy {
        method: "GET",
        path: "/v1/nexus/media/consent",
        placement: RoutePlacement::Runtime,
        modality: RouteModality::Control,
        body_limit_bytes: None,
        streamed_upload: false,
        output: RouteOutput::Json,
        media_passthrough: false,
    },
    RoutePolicy {
        method: "POST",
        path: "/v1/nexus/media/consent",
        placement: RoutePlacement::Runtime,
        modality: RouteModality::Control,
        body_limit_bytes: Some(LIMIT_CONTROL_BYTES),
        streamed_upload: false,
        output: RouteOutput::Json,
        media_passthrough: false,
    },
    RoutePolicy {
        method: "POST",
        path: "/v1/nexus/media/consent/revoke",
        placement: RoutePlacement::Runtime,
        modality: RouteModality::Control,
        body_limit_bytes: Some(LIMIT_CONTROL_BYTES),
        streamed_upload: false,
        output: RouteOutput::Json,
        media_passthrough: false,
    },
    RoutePolicy {
        method: "POST",
        path: "/v1/nexus/media/job-check",
        placement: RoutePlacement::Runtime,
        modality: RouteModality::Control,
        body_limit_bytes: Some(LIMIT_CONTROL_BYTES),
        streamed_upload: false,
        output: RouteOutput::Json,
        media_passthrough: false,
    },
    // ---- Generation records (`UNX-SEC-08`, runtime only) ----
    RoutePolicy {
        method: "GET",
        path: "/v1/nexus/media/generation-record",
        placement: RoutePlacement::Runtime,
        modality: RouteModality::Control,
        body_limit_bytes: None,
        streamed_upload: false,
        output: RouteOutput::Json,
        media_passthrough: false,
    },
    RoutePolicy {
        method: "POST",
        path: "/v1/nexus/media/generation-record",
        placement: RoutePlacement::Runtime,
        modality: RouteModality::Control,
        body_limit_bytes: Some(LIMIT_CONTROL_BYTES),
        streamed_upload: false,
        output: RouteOutput::Json,
        media_passthrough: false,
    },
    RoutePolicy {
        method: "POST",
        path: "/v1/nexus/media/generation-record/verify",
        placement: RoutePlacement::Runtime,
        modality: RouteModality::Control,
        body_limit_bytes: Some(LIMIT_CONTROL_BYTES),
        streamed_upload: false,
        output: RouteOutput::Json,
        media_passthrough: false,
    },
    // ---- Memory arbiter (`UNX-RUN-25`, runtime only, management) ----
    RoutePolicy {
        method: "GET",
        path: "/v1/nexus/memory/state",
        placement: RoutePlacement::Runtime,
        modality: RouteModality::Control,
        body_limit_bytes: None,
        streamed_upload: false,
        output: RouteOutput::Json,
        media_passthrough: false,
    },
    RoutePolicy {
        method: "POST",
        path: "/v1/nexus/memory/policy",
        placement: RoutePlacement::Runtime,
        modality: RouteModality::Control,
        body_limit_bytes: Some(LIMIT_CONTROL_BYTES),
        streamed_upload: false,
        output: RouteOutput::Json,
        media_passthrough: false,
    },
    RoutePolicy {
        method: "POST",
        path: "/v1/nexus/memory/plan",
        placement: RoutePlacement::Runtime,
        modality: RouteModality::Control,
        body_limit_bytes: Some(LIMIT_CONTROL_BYTES),
        streamed_upload: false,
        output: RouteOutput::Json,
        media_passthrough: false,
    },
    RoutePolicy {
        method: "POST",
        path: "/v1/nexus/memory/reserve",
        placement: RoutePlacement::Runtime,
        modality: RouteModality::Control,
        body_limit_bytes: Some(LIMIT_CONTROL_BYTES),
        streamed_upload: false,
        output: RouteOutput::Json,
        media_passthrough: false,
    },
    RoutePolicy {
        method: "POST",
        path: "/v1/nexus/memory/release",
        placement: RoutePlacement::Runtime,
        modality: RouteModality::Control,
        body_limit_bytes: Some(LIMIT_CONTROL_BYTES),
        streamed_upload: false,
        output: RouteOutput::Json,
        media_passthrough: false,
    },
    // ---- Job queue, previews and arrays (`UNX-RUN-08`, runtime only, management) ----
    // ---- Image backend contract (`UNX-RUN-09`, runtime only, management) ----
    RoutePolicy {
        method: "GET",
        path: "/v1/nexus/image/contract",
        placement: RoutePlacement::Runtime,
        modality: RouteModality::Control,
        body_limit_bytes: Some(LIMIT_CONTROL_BYTES),
        streamed_upload: false,
        output: RouteOutput::Json,
        media_passthrough: false,
    },
    // ---- Video/audio generation contracts (`UNX-RUN-10`, runtime only, management) ----
    RoutePolicy {
        method: "GET",
        path: "/v1/nexus/video/contract",
        placement: RoutePlacement::Runtime,
        modality: RouteModality::Control,
        body_limit_bytes: Some(LIMIT_CONTROL_BYTES),
        streamed_upload: false,
        output: RouteOutput::Json,
        media_passthrough: false,
    },
    RoutePolicy {
        method: "GET",
        path: "/v1/nexus/audio/contract",
        placement: RoutePlacement::Runtime,
        modality: RouteModality::Control,
        body_limit_bytes: Some(LIMIT_CONTROL_BYTES),
        streamed_upload: false,
        output: RouteOutput::Json,
        media_passthrough: false,
    },
    RoutePolicy {
        method: "POST",
        path: "/v1/nexus/video/generate",
        placement: RoutePlacement::Runtime,
        modality: RouteModality::Control,
        body_limit_bytes: Some(LIMIT_CONTROL_BYTES),
        streamed_upload: false,
        output: RouteOutput::Json,
        media_passthrough: false,
    },
    // ---- Realtime voice transport (`UNX-RUN-11`, runtime only, management) ----
    RoutePolicy {
        method: "GET",
        path: "/v1/nexus/realtime/contract",
        placement: RoutePlacement::Runtime,
        modality: RouteModality::Control,
        body_limit_bytes: Some(LIMIT_CONTROL_BYTES),
        streamed_upload: false,
        output: RouteOutput::Json,
        media_passthrough: false,
    },
    RoutePolicy {
        method: "POST",
        path: "/v1/nexus/realtime/channel",
        placement: RoutePlacement::Runtime,
        modality: RouteModality::Control,
        body_limit_bytes: Some(LIMIT_CONTROL_BYTES),
        streamed_upload: false,
        output: RouteOutput::Json,
        media_passthrough: false,
    },
    RoutePolicy {
        method: "POST",
        path: "/v1/nexus/audio/generate",
        placement: RoutePlacement::Runtime,
        modality: RouteModality::Control,
        body_limit_bytes: Some(LIMIT_CONTROL_BYTES),
        streamed_upload: false,
        output: RouteOutput::Json,
        media_passthrough: false,
    },
    RoutePolicy {
        method: "POST",
        path: "/v1/nexus/image/generate",
        placement: RoutePlacement::Runtime,
        modality: RouteModality::Control,
        body_limit_bytes: Some(LIMIT_CONTROL_BYTES),
        streamed_upload: false,
        output: RouteOutput::Json,
        media_passthrough: false,
    },
    // ---- Image job route (`UNX-API-08`, runtime only, management) ----
    // UNX-RUN-11 (2026-12-08): realtime voice channel WebSocket upgrade (messages <= 128 KiB).
    RoutePolicy {
        method: "GET",
        path: "/v1/nexus/realtime/ws",
        placement: RoutePlacement::Runtime,
        modality: RouteModality::Control,
        body_limit_bytes: None,
        streamed_upload: false,
        output: RouteOutput::Json,
        media_passthrough: false,
    },
    // ---- Video/audio job routes and the realtime channel (`UNX-API-09`, runtime only, management) ----
    RoutePolicy {
        method: "POST",
        path: "/v1/nexus/jobs/video",
        placement: RoutePlacement::Runtime,
        modality: RouteModality::Control,
        body_limit_bytes: Some(LIMIT_CONTROL_BYTES),
        streamed_upload: false,
        output: RouteOutput::Json,
        media_passthrough: false,
    },
    RoutePolicy {
        method: "POST",
        path: "/v1/nexus/jobs/audio",
        placement: RoutePlacement::Runtime,
        modality: RouteModality::Control,
        body_limit_bytes: Some(LIMIT_CONTROL_BYTES),
        streamed_upload: false,
        output: RouteOutput::Json,
        media_passthrough: false,
    },
    RoutePolicy {
        method: "GET",
        path: "/v1/nexus/realtime/contract",
        placement: RoutePlacement::Runtime,
        modality: RouteModality::Control,
        body_limit_bytes: Some(LIMIT_CONTROL_BYTES),
        streamed_upload: false,
        output: RouteOutput::Json,
        media_passthrough: false,
    },
    RoutePolicy {
        method: "POST",
        path: "/v1/nexus/realtime/channel",
        placement: RoutePlacement::Runtime,
        modality: RouteModality::Control,
        body_limit_bytes: Some(LIMIT_CONTROL_BYTES),
        streamed_upload: false,
        output: RouteOutput::Json,
        media_passthrough: false,
    },
    RoutePolicy {
        method: "POST",
        path: "/v1/nexus/jobs/image",
        placement: RoutePlacement::Runtime,
        modality: RouteModality::Control,
        body_limit_bytes: Some(LIMIT_CONTROL_BYTES),
        streamed_upload: false,
        output: RouteOutput::Json,
        media_passthrough: false,
    },
    RoutePolicy {
        method: "POST",
        path: "/v1/nexus/jobs/preview",
        placement: RoutePlacement::Runtime,
        modality: RouteModality::Control,
        body_limit_bytes: Some(LIMIT_CONTROL_BYTES),
        streamed_upload: false,
        output: RouteOutput::Json,
        media_passthrough: false,
    },
    RoutePolicy {
        method: "POST",
        path: "/v1/nexus/jobs/array",
        placement: RoutePlacement::Runtime,
        modality: RouteModality::Control,
        body_limit_bytes: Some(LIMIT_CONTROL_BYTES),
        streamed_upload: false,
        output: RouteOutput::Json,
        media_passthrough: false,
    },
    RoutePolicy {
        method: "POST",
        path: "/v1/nexus/jobs/queue/policy",
        placement: RoutePlacement::Runtime,
        modality: RouteModality::Control,
        body_limit_bytes: Some(LIMIT_CONTROL_BYTES),
        streamed_upload: false,
        output: RouteOutput::Json,
        media_passthrough: false,
    },
    RoutePolicy {
        method: "POST",
        path: "/v1/nexus/speech/reports",
        placement: RoutePlacement::Runtime,
        modality: RouteModality::Control,
        body_limit_bytes: Some(LIMIT_CONTROL_BYTES),
        streamed_upload: false,
        output: RouteOutput::Json,
        media_passthrough: false,
    },
    RoutePolicy {
        method: "GET",
        path: "/v1/nexus/speech/reports",
        placement: RoutePlacement::Runtime,
        modality: RouteModality::Control,
        body_limit_bytes: None,
        streamed_upload: false,
        output: RouteOutput::Json,
        media_passthrough: false,
    },
    RoutePolicy {
        method: "GET",
        path: "/v1/nexus/media/fetch",
        placement: RoutePlacement::Runtime,
        modality: RouteModality::Media,
        body_limit_bytes: None,
        streamed_upload: false,
        output: RouteOutput::FileHandle,
        media_passthrough: false,
    },
    // ---- The declared-surface route itself ----
    RoutePolicy {
        method: "GET",
        path: "/v1/nexus/api/surface",
        placement: RoutePlacement::Runtime,
        modality: RouteModality::Control,
        body_limit_bytes: None,
        streamed_upload: false,
        output: RouteOutput::Json,
        media_passthrough: false,
    },
];

/// The placement rule: media runs on the runtime only (uploads never
/// cross the proxy as JSON blobs), text is served by both, control
/// lives wherever its surface lives.
pub fn placement_rule(modality: RouteModality) -> &'static str {
    match modality {
        RouteModality::Media => "runtime",
        RouteModality::Text => "both",
        RouteModality::Control => "runtime-or-proxy",
    }
}

/// The per-route body-limit decision for a request.
#[derive(Clone, Copy, Debug)]
pub struct LimitDecision {
    /// The declared cap, or `None` when no body is expected. Unlisted
    /// POST paths carry `Some(LIMIT_TEXT_BYTES)` (the historical default).
    pub limit_bytes: Option<u64>,
    /// The matching row, when declared.
    pub policy: Option<&'static RoutePolicy>,
}

/// Longest-prefix match over the declared table: a row matches when the
/// path starts with the row path and the method matches the row method
/// (`ANY` matches everything). The longest matching path wins; ties
/// prefer the exact-method row. Unlisted POSTs fall back to the 4 MiB
/// text default, preserving the historical global cap.
pub fn limit_for_request(method: &str, path: &str) -> LimitDecision {
    let mut best: Option<&RoutePolicy> = None;
    for row in ROUTE_TABLE {
        if !path.starts_with(row.path) {
            continue;
        }
        let method_matches = row.method == "ANY" || row.method == method;
        if !method_matches {
            continue;
        }
        best = Some(match best {
            None => row,
            Some(b) => {
                if row.path.len() > b.path.len()
                    || (row.path.len() == b.path.len() && b.method == "ANY" && row.method != "ANY")
                {
                    row
                } else {
                    b
                }
            }
        });
    }
    match best {
        Some(row) => LimitDecision {
            limit_bytes: row.body_limit_bytes,
            policy: Some(row),
        },
        None => LimitDecision {
            limit_bytes: if method == "POST" || method == "PUT" {
                Some(LIMIT_TEXT_BYTES)
            } else {
                None
            },
            policy: None,
        },
    }
}

/// An opaque media part: text-only stages see the digest, the size and
/// the declared mime - never the bytes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MediaPart {
    pub mime: String,
    /// Lowercase hex SHA-256 of the media bytes.
    pub sha256: String,
    pub bytes_len: u64,
}

/// Builds the opaque handle for raw media bytes (`CWE-200`: no path, no
/// content, only the digest identity).
pub fn media_part_from_bytes(mime: &str, bytes: &[u8]) -> MediaPart {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    let digest = format!("{:x}", hasher.finalize());
    MediaPart {
        mime: mime.to_ascii_lowercase(),
        sha256: digest,
        bytes_len: bytes.len() as u64,
    }
}

/// The passthrough rule: a text-only stage returns the media handles it
/// received, unchanged, in order. The type carries no bytes, so a stage
/// cannot re-encode, trim or "optimise" media it was never given.
pub fn pass_media_through(parts: &[MediaPart]) -> Vec<MediaPart> {
    parts.to_vec()
}

/// A refusal naming its field and reason.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Refusal {
    pub field: &'static str,
    pub reason: String,
}

/// Digest-while-reading upload accumulator. `push` enforces the cap
/// **before** touching the chunk, so an oversized stream is refused at
/// the first over-cap chunk without buffering it; the digest is updated
/// with every accepted chunk.
pub struct UploadStream {
    cap_bytes: u64,
    total: u64,
    hasher: Sha256,
}

/// The completed upload digest.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UploadDigest {
    pub sha256: String,
    pub bytes: u64,
}

impl UploadStream {
    pub fn new(cap_bytes: u64) -> Self {
        Self {
            cap_bytes,
            total: 0,
            hasher: Sha256::new(),
        }
    }

    /// Accepts one chunk; returns the running total. Refuses with
    /// `field: "size"` the moment the cap would be exceeded (`CWE-400`).
    pub fn push(&mut self, chunk: &[u8]) -> Result<u64, Refusal> {
        if self.total.saturating_add(chunk.len() as u64) > self.cap_bytes {
            return Err(Refusal {
                field: "size",
                reason: format!(
                    "the upload is over the {} MiB media cap and was refused at {} bytes",
                    self.cap_bytes / (1024 * 1024),
                    self.total.saturating_add(chunk.len() as u64)
                ),
            });
        }
        self.hasher.update(chunk);
        self.total += chunk.len() as u64;
        Ok(self.total)
    }

    /// Completes the upload; an empty stream is refused (`field: "empty"`).
    pub fn finish(self) -> Result<UploadDigest, Refusal> {
        if self.total == 0 {
            return Err(Refusal {
                field: "empty",
                reason: "the upload carried no bytes; nothing to store".into(),
            });
        }
        Ok(UploadDigest {
            sha256: format!("{:x}", self.hasher.finalize()),
            bytes: self.total,
        })
    }
}

/// The mime types an upload may declare, with the file extension each
/// maps to. Anything else is refused with a fixed reason - the upload
/// route stages media for the media backends, it is not a file drop.
pub fn ext_for_mime(mime: &str) -> Result<&'static str, Refusal> {
    let base = mime
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    match base.as_str() {
        "audio/wav" | "audio/x-wav" => Ok("wav"),
        "audio/mpeg" => Ok("mp3"),
        "audio/ogg" => Ok("ogg"),
        "audio/flac" => Ok("flac"),
        "audio/webm" => Ok("weba"),
        "image/png" => Ok("png"),
        "image/jpeg" => Ok("jpg"),
        "image/webp" => Ok("webp"),
        "image/gif" => Ok("gif"),
        _ => Err(Refusal {
            field: "mime",
            reason:
                "the upload must declare an audio/* or image/* mime type the media backends accept"
                    .into(),
        }),
    }
}

/// The relative handle name for a finished upload:
/// `uploads/<32 hex of the digest>.<ext>`. Never absolute (`CWE-22`).
pub fn upload_relative_name(digest: &str, mime: &str) -> Result<String, Refusal> {
    let ext = ext_for_mime(mime)?;
    if digest.len() != 64 || !digest.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(Refusal {
            field: "digest",
            reason: "the upload digest is not 64 hex characters".into(),
        });
    }
    let hex: String = digest.chars().take(32).collect();
    Ok(format!("{UPLOADS_DIR}/{hex}.{ext}"))
}

/// Lexical + canonical containment for a media handle. `relative` must
/// be relative, use forward slashes, carry no `..` and at most two
/// segments (`uploads/name.ext`); the resolved path must stay inside
/// `media_root` (`CWE-22`). Refusals: `path`, `notfound`.
pub fn contained_media_path(media_root: &Path, relative: &str) -> Result<PathBuf, Refusal> {
    let trimmed = relative.trim();
    if trimmed.is_empty()
        || trimmed.starts_with('/')
        || trimmed.starts_with('\\')
        || trimmed.contains('\\')
        || trimmed.contains('\0')
    {
        return Err(Refusal {
            field: "path",
            reason: "the media handle must be a relative forward-slash path".into(),
        });
    }
    let segments: Vec<&str> = trimmed.split('/').filter(|s| !s.is_empty()).collect();
    if segments.len() > 2 || segments.iter().any(|s| *s == ".." || *s == ".") {
        return Err(Refusal {
            field: "path",
            reason: "the media handle must be `uploads/<name>` inside the media root".into(),
        });
    }
    let candidate = media_root.join(trimmed);
    let canonical_root = media_root.canonicalize().map_err(|_| Refusal {
        field: "notfound",
        reason: "the media root does not exist".into(),
    })?;
    let canonical = candidate.canonicalize().map_err(|_| Refusal {
        field: "notfound",
        reason: "no stored media under that handle".into(),
    })?;
    if !canonical.starts_with(&canonical_root) {
        return Err(Refusal {
            field: "path",
            reason: "the media handle resolves outside the media root".into(),
        });
    }
    Ok(canonical)
}

/// A file-handle output: the media stays in the store, callers get the
/// relative handle.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FileHandleOutput {
    /// Relative, forward slashes (`uploads/<hex>.<ext>`) - never absolute.
    pub path: String,
    pub sha256: String,
    pub bytes: u64,
    pub mime: String,
}

/// Moves a finished upload part file into its digest-keyed name
/// (`0600`) and returns the handle. Idempotent: re-uploading the same
/// bytes returns the existing file's handle and removes the new part.
pub fn finish_upload(
    media_root: &Path,
    part_path: &Path,
    digest: &UploadDigest,
    mime: &str,
) -> Result<FileHandleOutput, Refusal> {
    let relative = upload_relative_name(&digest.sha256, mime)?;
    let final_path = media_root.join(&relative);
    if let Some(parent) = final_path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    if final_path.exists() {
        let _ = std::fs::remove_file(part_path);
    } else {
        std::fs::rename(part_path, &final_path).map_err(|_| Refusal {
            field: "state",
            reason: "the finished upload could not be moved into the media root".into(),
        })?;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&final_path, std::fs::Permissions::from_mode(0o600));
    }
    Ok(FileHandleOutput {
        path: relative,
        sha256: digest.sha256.clone(),
        bytes: digest.bytes,
        mime: mime
            .split(';')
            .next()
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase(),
    })
}

/// Hashes a stored media file while reading it (64 KiB chunks) and
/// returns the handle. The digest is computed fresh, so a corrupted
/// file reports its own digest instead of a recorded lie.
pub fn file_handle_output(media_root: &Path, relative: &str) -> Result<FileHandleOutput, Refusal> {
    let canonical = contained_media_path(media_root, relative)?;
    let mut file = std::fs::File::open(&canonical).map_err(|_| Refusal {
        field: "notfound",
        reason: "no stored media under that handle".into(),
    })?;
    let mut hasher = Sha256::new();
    let mut total: u64 = 0;
    let mut buf = vec![0u8; HASH_CHUNK_BYTES];
    loop {
        let n = file.read(&mut buf).map_err(|_| Refusal {
            field: "state",
            reason: "the stored media could not be read".into(),
        })?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        total += n as u64;
    }
    let mime = mime_for_path(relative);
    Ok(FileHandleOutput {
        path: relative.trim_matches('/').to_string(),
        sha256: format!("{:x}", hasher.finalize()),
        bytes: total,
        mime,
    })
}

/// The declared mime for a stored handle, from its extension; unknown
/// extensions report `application/octet-stream`.
pub fn mime_for_path(relative: &str) -> String {
    let lower = relative.to_ascii_lowercase();
    let ext = lower.rsplit('.').next().unwrap_or("");
    match ext {
        "wav" => "audio/wav".into(),
        "mp3" => "audio/mpeg".into(),
        "ogg" => "audio/ogg".into(),
        "flac" => "audio/flac".into(),
        "weba" => "audio/webm".into(),
        "png" => "image/png".into(),
        "jpg" => "image/jpeg".into(),
        "webp" => "image/webp".into(),
        "gif" => "image/gif".into(),
        _ => "application/octet-stream".into(),
    }
}

/// Every invariant the declared table promises; the tests and the
/// mirror pin it.
pub fn table_invariants() -> Result<(), String> {
    for row in ROUTE_TABLE {
        if row.modality == RouteModality::Media {
            if row.placement != RoutePlacement::Runtime {
                return Err(format!("media row {} must live on the runtime", row.path));
            }
            if row.path.starts_with("/v1/nexus/media/") && row.output != RouteOutput::FileHandle {
                return Err(format!(
                    "media row {} must answer with a file handle",
                    row.path
                ));
            }
        }
        if row.modality == RouteModality::Text {
            if row.placement == RoutePlacement::Proxy {
                return Err(format!(
                    "text row {} must be served by runtime or both surfaces",
                    row.path
                ));
            }
            if row.placement == RoutePlacement::Both
                && row.body_limit_bytes != Some(LIMIT_TEXT_BYTES)
            {
                return Err(format!("text row {} carries the 4 MiB text cap", row.path));
            }
            if let Some(limit) = row.body_limit_bytes {
                if limit > LIMIT_TEXT_BYTES {
                    return Err(format!("text row {} exceeds the 4 MiB text cap", row.path));
                }
            }
        }
        if row.media_passthrough && row.modality != RouteModality::Text {
            return Err(format!(
                "passthrough belongs to text rows, not {}",
                row.path
            ));
        }
        if row.streamed_upload && (row.modality != RouteModality::Media || row.method == "GET") {
            return Err(format!(
                "streaming belongs to POST media rows, not {}",
                row.path
            ));
        }
        if let Some(limit) = row.body_limit_bytes {
            if limit > LIMIT_MEDIA_BYTES {
                return Err(format!("row {} exceeds the largest declared cap", row.path));
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn limits_match_by_longest_prefix_and_method() {
        // The chat body cap is the text class, whatever the depth.
        let d = limit_for_request("POST", "/v1/chat/completions");
        assert_eq!(d.limit_bytes, Some(LIMIT_TEXT_BYTES));
        assert_eq!(d.policy.map(|p| p.media_passthrough), Some(true));
        // A management family row matches deep paths by prefix.
        let d = limit_for_request("POST", "/v1/nexus/composites/operate");
        assert_eq!(d.limit_bytes, Some(LIMIT_CONTROL_BYTES));
        // GET rows declare no body cap.
        let d = limit_for_request("GET", "/v1/nexus/media/fetch");
        assert_eq!(d.limit_bytes, None);
        // Unlisted POST paths keep the historical 4 MiB default.
        let d = limit_for_request("POST", "/not/declared");
        assert_eq!(d.limit_bytes, Some(LIMIT_TEXT_BYTES));
        assert!(d.policy.is_none());
        // Both sweep routes take 8 MiB of text, also when every character is escaped to three times its size.
        for path in ["/v1/nexus/sweep/run", "/v1/nexus/sweep/stream"] {
            let limit = limit_for_request("POST", path).limit_bytes.unwrap();
            assert_eq!(limit, LIMIT_SWEEP_BYTES, "{path}");
            assert!(limit > 3 * crate::sweep_exec::MAX_TOTAL_BYTES as u64);
            assert!(limit < LIMIT_MEDIA_BYTES);
        }
        // UIX-38: a file to check may be 4 MiB; the other production routes keep 1 MiB.
        assert_eq!(
            limit_for_request("POST", "/v1/nexus/production/verify-file").limit_bytes,
            Some(LIMIT_TEXT_BYTES)
        );
        assert_eq!(
            limit_for_request("POST", "/v1/nexus/production/verify-output").limit_bytes,
            Some(LIMIT_CONTROL_BYTES)
        );
        // Unlisted GET paths have no body.
        assert_eq!(limit_for_request("GET", "/not/declared").limit_bytes, None);
        // The media upload carries the largest cap and streams.
        let d = limit_for_request("POST", "/v1/nexus/media/upload");
        assert_eq!(d.limit_bytes, Some(LIMIT_MEDIA_BYTES));
        assert!(d.policy.map(|p| p.streamed_upload).unwrap_or(false));
    }

    #[test]
    fn any_rows_match_every_method_but_exact_rows_win_ties() {
        // /nexus/models/ is an ANY family; its cap applies to POSTs.
        let d = limit_for_request("POST", "/nexus/models/label");
        assert_eq!(d.limit_bytes, Some(LIMIT_CONTROL_BYTES));
        // Family prefixes cover their subpaths.
        let d = limit_for_request("POST", "/nexus/memories/delete");
        assert_eq!(d.limit_bytes, Some(LIMIT_CONTROL_BYTES));
        let d = limit_for_request("POST", "/nexus/tools/execute");
        assert_eq!(d.limit_bytes, Some(LIMIT_CONTROL_BYTES));
        // An exact GET row answers its own cap.
        let d = limit_for_request("GET", "/v1/nexus/api/surface");
        assert_eq!(d.limit_bytes, None);
        assert_eq!(d.policy.map(|p| p.path), Some("/v1/nexus/api/surface"));
    }

    #[test]
    fn table_invariants_hold() {
        table_invariants().unwrap();
        // The placement rule is what the table follows.
        assert_eq!(placement_rule(RouteModality::Media), "runtime");
        assert_eq!(placement_rule(RouteModality::Text), "both");
        // The upload row is the acceptance case: a large audio upload
        // within stated limits.
        let upload = ROUTE_TABLE
            .iter()
            .find(|r| r.path == "/v1/nexus/media/upload")
            .unwrap();
        assert_eq!(upload.body_limit_bytes, Some(64 * 1024 * 1024));
        assert!(upload.streamed_upload);
        assert_eq!(upload.output, RouteOutput::FileHandle);
    }

    #[test]
    fn media_parts_cross_text_only_stages_as_digests() {
        let bytes = b"RIFF....WAVEfmt fake-audio-bytes";
        let part = media_part_from_bytes("audio/wav", bytes);
        assert_eq!(part.bytes_len, bytes.len() as u64);
        assert_eq!(part.sha256.len(), 64);
        // The stage returns exactly what it received - same order, same
        // digests, no mutation possible (the type carries no bytes).
        let out = pass_media_through(&[part.clone(), media_part_from_bytes("image/png", b"png")]);
        assert_eq!(out[0], part);
        assert_eq!(out.len(), 2);
    }

    #[test]
    fn upload_stream_enforces_the_cap_chunk_wise() {
        let mut acc = UploadStream::new(1024);
        // Two 600-byte chunks: the second is refused before hashing.
        assert_eq!(acc.push(&vec![0u8; 600]).unwrap(), 600);
        let err = acc.push(&vec![0u8; 600]).unwrap_err();
        assert_eq!(err.field, "size");
        // The digest of exactly-cap data is accepted.
        let mut acc = UploadStream::new(1024);
        acc.push(&vec![1u8; 1024]).unwrap();
        let d = acc.finish().unwrap();
        assert_eq!(d.bytes, 1024);
        // Empty uploads are refused.
        let err = UploadStream::new(1024).finish().unwrap_err();
        assert_eq!(err.field, "empty");
        // The digest is the real SHA-256 of the concatenated chunks.
        let mut acc = UploadStream::new(4096);
        acc.push(b"hello ").unwrap();
        acc.push(b"world").unwrap();
        let d = acc.finish().unwrap();
        assert_eq!(
            d.sha256,
            "b94d27b9934d3e08a52e52d7da7dabfac484efe37a5380ee9088f7ace2efcde9"
        );
    }

    #[test]
    fn upload_names_are_digest_keyed_with_whitelisted_extensions() {
        let d = UploadDigest {
            sha256: "936a185caaa266bb9cbe981e9e05cbf787dc20411ba2e6f8714c7d5f40f2add3".into(),
            bytes: 11,
        };
        let name = upload_relative_name(&d.sha256, "audio/wav; charset=binary").unwrap();
        assert_eq!(name, "uploads/936a185caaa266bb9cbe981e9e05cbf7.wav");
        // An undeclared mime is refused with a fixed reason.
        let err = upload_relative_name(&d.sha256, "application/x-msdownload").unwrap_err();
        assert_eq!(err.field, "mime");
        // A malformed digest is refused.
        let err = upload_relative_name("zz", "audio/wav").unwrap_err();
        assert_eq!(err.field, "digest");
    }

    #[test]
    fn file_handles_stay_inside_the_media_root() {
        let root = std::env::temp_dir().join(format!("api-surface-{}", std::process::id()));
        let uploads = root.join("uploads");
        std::fs::create_dir_all(&uploads).unwrap();
        let bytes = b"PNGDATA-fake-image";
        std::fs::write(uploads.join("aaaa.png"), bytes).unwrap();
        // The handle hashes the file fresh and reports the declared mime.
        let h = file_handle_output(&root, "uploads/aaaa.png").unwrap();
        assert_eq!(h.bytes, bytes.len() as u64);
        assert_eq!(h.mime, "image/png");
        assert_eq!(h.path, "uploads/aaaa.png");
        assert_eq!(h.sha256.len(), 64);
        // Traversal and absolute paths are refused (CWE-22).
        for bad in [
            "../outside.png",
            "/etc/passwd",
            "uploads/../../escape.png",
            "a/b/c.png",
            "uploads\\name.png",
            "",
        ] {
            let err = contained_media_path(&root, bad).unwrap_err();
            assert!(err.field == "path" || err.field == "notfound", "{bad}");
        }
        // A missing file is refused, not invented.
        let err = file_handle_output(&root, "uploads/missing.png").unwrap_err();
        assert_eq!(err.field, "notfound");
        std::fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn finish_upload_is_idempotent_and_private() {
        let root = std::env::temp_dir().join(format!("api-finish-{}", std::process::id()));
        let uploads = root.join("uploads");
        std::fs::create_dir_all(&uploads).unwrap();
        let bytes = b"IDEMPOTENT-BYTES";
        let part = uploads.join(".part-1");
        std::fs::write(&part, bytes).unwrap();
        let d = {
            let mut acc = UploadStream::new(1024);
            acc.push(bytes).unwrap();
            acc.finish().unwrap()
        };
        let h1 = finish_upload(&root, &part, &d, "audio/wav").unwrap();
        assert!(root.join(&h1.path).exists());
        // Re-uploading the same bytes returns the same handle and
        // removes the duplicate part file.
        let part2 = uploads.join(".part-2");
        std::fs::write(&part2, bytes).unwrap();
        let h2 = finish_upload(&root, &part2, &d, "audio/wav").unwrap();
        assert_eq!(h1, h2);
        assert!(!part2.exists());
        // The stored file is private (0600 on unix).
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(root.join(&h1.path))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        std::fs::remove_dir_all(&root).ok();
    }
}
