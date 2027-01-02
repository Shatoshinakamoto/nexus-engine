//! File: claude-rust/core/src/limits.rs
//!
//! Purpose: every size, count, time and rate limit the Rust shell enforces on bridge calls, in one place (plan
//! section 4.6). The same numbers as claude-electron `src/main/limits.ts`; `tests/parity.rs` checks they match.
//! Inputs/outputs: constants only.
//! Security: bounded inputs and outputs stop a compromised or buggy renderer, a misbehaving service or a hostile
//! catalog answer from exhausting memory, disk or the person's attention (CWE-400, CWE-770, NIST SC-5).
//! Dependencies: none.

const KIB: usize = 1024;
const MIB: usize = 1024 * KIB;

/// Largest serialised payload accepted for any bridge call (the vault's 8 MiB value plus envelope).
pub const MAX_IPC_PAYLOAD_BYTES: usize = 8 * MIB + 64 * KIB;

/// Largest serialised (JSON, UTF-8) payload per method; see the TypeScript file for how each cap was chosen.
pub fn method_payload_bytes(method: &str) -> usize {
    match method {
        "proxy.call" | "runtime.call" => 256 * KIB + KIB,
        // Text (2 MiB) plus pictures for a vision model, within the IPC cap (chat::MAX_CHAT_IMAGE_BYTES applies too).
        "chat.start" => MAX_IPC_PAYLOAD_BYTES,
        // MPI-12: up to 32 KiB of injected text (three bytes per character at most once encoded) plus the envelope.
        "chat.inject" => 3 * 32 * KIB + KIB,
        "config.set" => 64 * KIB + KIB,
        "config.importJson" => 2 * 64 * KIB + KIB,
        "secrets.set" => 2 * 16 * KIB + KIB,
        "vault.write" => MAX_IPC_PAYLOAD_BYTES,
        "models.scan" => 16 * 3 * 4 * KIB + KIB,
        // One path of at most 1,024 characters (three bytes each at most once encoded) plus the envelope.
        "setup.find" | "setup.checkProgram" => 3 * KIB + KIB,
        // A folder path of at most 1,024 characters, as for setup.find.
        "workspace.attach" => 3 * KIB + KIB,
        // A file path and up to 1 MiB of new text; JSON escaping can grow ordinary text a little, and a text that
        // needs more than the margin is refused as too large rather than cut (CWE-400).
        "workspace.diff" | "workspace.apply" | "sheets.calc" => 2 * MIB + 8 * KIB,
        // Develop board actions: one note body of at most 64 Ki characters (three bytes each once encoded) plus
        // the envelope (crate::develop::MAX_BODY).
        "develop.act" => 3 * 64 * KIB + 4 * KIB,
        // A whole conversation for a remote chat (plan DEV-27): the same cap as chat.start.
        "connections.complete" => MAX_IPC_PAYLOAD_BYTES,
        // Tool arguments (crate::mcp_client::MAX_ARGS_BYTES) plus the envelope.
        "mcp.call" => 128 * KIB,
        // A local connector: 32 arguments of at most 512 characters (crate::mcp_stdio), escaped, plus keys/folders.
        "localMcp.save" => 64 * KIB,
        // NTI-34: a system prompt of at most 4,000 characters (four bytes each at most) plus the other settings.
        "modelPrefs.set" => 20 * KIB,
        // NTI-37: a link of at most 16 KiB plus the envelope.
        "localMcp.fromLink" => 17 * KIB,
        // NTI-117: a model.yaml text (64 KiB cap in model_yaml.rs) plus JSON escaping headroom.
        "hub.modelYaml" => 160 * KIB,
        // One WAV recording of at most 4 MiB (crate::voice::MAX_WAV_BYTES), base64-encoded, plus the envelope.
        "voice.transcribe" => 6 * MIB,
        // NTI-75: one picked file of at most crate::bridge catdb_bridge MAX_TEACH_FILE_BYTES (2.5 MiB), base64,
        // plus the database/category/name fields.
        "catdb.teachFile" => 3 * MIB + 512 * KIB,
        // Read aloud: at most 1000 characters (up to 4 bytes each) plus JSON.
        "voice.speak" => 16 * KIB,
        // UIX-18: a task of at most 2,000 characters and a folder; an agent with 8,000 characters of instructions
        // (four bytes each at most) and a folder.
        "schedules.add" => 24 * KIB,
        "ownAgents.save" => 64 * KIB,
        _ => DEFAULT_PAYLOAD_BYTES,
    }
}

/// Request body of the runtime actions that send a whole document or scan (`sends_a_document` in bridge.rs). Every other proxy.call and
/// runtime.call action keeps [`MAX_BODY_BYTES`].
/// SECURITY: one fixed bound, together with its envelope no larger than any bridge call may be (CWE-400, CWE-770).
pub const MAX_SWEEP_BODY_BYTES: usize = MAX_IPC_PAYLOAD_BYTES - KIB;

/// Methods with their own payload cap (for the parity test).
pub const METHODS_WITH_OWN_CAP: [&str; 10] = [
    "proxy.call",
    "runtime.call",
    "chat.start",
    "config.set",
    "config.importJson",
    "secrets.set",
    "vault.write",
    "models.scan",
    "setup.find",
    "setup.checkProgram",
];

/// Methods added after the Electron shell was frozen (2026-11-24) that have their own cap; the parity test keeps
/// METHODS_WITH_OWN_CAP equal to the frozen TypeScript list, and this list is checked in this crate's tests.
pub const POST_FREEZE_METHODS_WITH_OWN_CAP: [&str; 11] = [
    "workspace.attach",
    "workspace.diff",
    "workspace.apply",
    "chat.inject",
    "develop.act",
    "connections.complete",
    "mcp.call",
    "localMcp.save",
    "voice.transcribe",
    "voice.speak",
    "catdb.teachFile",
];

/// Payload cap for every other method (they take ids, names, limits or nothing).
pub const DEFAULT_PAYLOAD_BYTES: usize = 4 * KIB;

/// proxy.call / runtime.call request body and reply.
pub const MAX_BODY_BYTES: usize = 256 * KIB;
pub const MAX_BODY_DEPTH: usize = 32;
pub const MAX_REPLY_BYTES: usize = 8 * MIB;
pub const CALL_TIMEOUT_MS: u64 = 30_000;
/// Tool and workflow runs can take longer than other calls.
pub const LONG_CALL_TIMEOUT_MS: u64 = 120_000;
/// Error text taken from a service reply (sanitised and cut to this length).
pub const MAX_UPSTREAM_ERROR_CHARS: usize = 300;

/// chat.start
pub const MAX_CHAT_MESSAGES: usize = 500;
pub const MAX_CHAT_MESSAGE_CHARS: usize = 100_000;
pub const MAX_CHAT_REQUEST_BYTES: usize = 2 * MIB;
pub const MAX_CHAT_STREAM_BYTES: usize = 16 * MIB;
pub const CHAT_IDLE_TIMEOUT_MS: u64 = 120_000;
pub const MAX_CHAT_STREAMS: usize = 4;
/// Model names: `^[A-Za-z0-9._:/@-]{1,256}$`.
pub const MODEL_NAME: &str = r"^[A-Za-z0-9._:/@-]{1,256}$";
/// Chat stream ids: `^stream_[0-9a-f]{16}$`.
pub const STREAM_ID: &str = r"^stream_[0-9a-f]{16}$";

/// models.scan
pub const MAX_SCAN_ROOTS: usize = 16;
pub const MAX_SCAN_ROOT_CHARS: usize = 4096;
pub const MAX_SCAN_DEPTH: usize = 6;
pub const MAX_SCAN_ENTRIES: usize = 20_000;
pub const SCAN_TIMEOUT_MS: u64 = 10_000;

/// models.pull
pub const MAX_PULLS: usize = 2;
/// Free space required in the home folder's volume before a download starts.
pub const MIN_FREE_BYTES_FOR_PULL: u64 = 2 * 1024 * MIB as u64;
pub const PULL_IDLE_TIMEOUT_MS: u64 = 120_000;

/// catalog.search
pub const MAX_CATALOG_QUERY_CHARS: usize = 200;
pub const MAX_CATALOG_REPLY_BYTES: usize = 2 * MIB;
pub const CATALOG_TIMEOUT_MS: u64 = 10_000;

/// secrets: names `^[A-Za-z0-9_.-]{1,64}$`.
pub const SECRET_NAME: &str = r"^[A-Za-z0-9_.-]{1,64}$";
pub const MAX_SECRET_BYTES: usize = 16 * KIB;
pub const MAX_SECRETS: usize = 256;

/// audit.list and audit file rotation.
pub const MAX_AUDIT_LIST: usize = 1000;
pub const AUDIT_ROTATE_BYTES: u64 = 5 * MIB as u64;
pub const AUDIT_KEEP_FILES: usize = 5;

/// services.logs and per-service ring buffers.
pub const MAX_LOG_LINES: usize = 4000;
pub const MAX_LOG_LINE_CHARS: usize = 2000;
/// At most this many log events per second per service are forwarded live; the ring buffer keeps the rest.
pub const MAX_LOG_EVENTS_PER_SECOND: usize = 200;
/// Service log files: rotated at this size, this many old files kept, deleted after 7 days.
pub const LOG_FILE_ROTATE_BYTES: u64 = 5 * MIB as u64;
pub const LOG_FILE_KEEP: usize = 3;
pub const LOG_FILE_MAX_AGE_MS: u64 = 7 * 24 * 3_600_000;

/// app.openExternal: at most this many links per minute.
pub const OPEN_EXTERNAL_PER_MINUTE: usize = 5;

/// app.diagnostics bundle.
pub const MAX_DIAGNOSTICS_BYTES: usize = 2 * MIB;
pub const DIAGNOSTICS_LOG_LINES: usize = 500;

/// Approvals: how long a native confirmation stays open, and how many may wait at once.
pub const APPROVAL_TIMEOUT_MS: u64 = 120_000;
pub const MAX_PENDING_APPROVALS: usize = 5;

/// Saved config history (plan idea 35).
pub const CONFIG_HISTORY_KEEP: usize = 10;

/// Most bridge calls running at once (the Electron dispatcher's MAX_INFLIGHT_CALLS).
pub const MAX_INFLIGHT_CALLS: usize = 64;
