/**
 * File: claude-electron/src/main/limits.ts
 * Purpose: Every size, count, time and rate limit the Electron shell enforces on bridge calls, in one place
 *          (plan section 4.6). The renderer has its own checks for quick feedback; these are the ones that count.
 * Inputs/outputs: constants only.
 * Security: bounded inputs and outputs stop a compromised or buggy renderer, a misbehaving service or a hostile
 *           catalog answer from exhausting memory, disk or the person's attention (CWE-400, CWE-770, NIST SC-5).
 *           claude-rust keeps the same numbers in `core/src/limits.rs`.
 * Dependencies: none.
 */

const KiB = 1024;
const MiB = 1024 * KiB;

/** Largest serialised payload accepted for any bridge call (the vault's 8 MiB value plus envelope). */
export const MAX_IPC_PAYLOAD_BYTES = 8 * MiB + 64 * KiB;
/**
 * Largest serialised (JSON, UTF-8) payload per method, checked before the payload is read further. Each cap is the
 * method's own limit from plan section 4.6 plus room for the envelope; text sent inside a JSON string (an imported
 * settings file, a key value) is allowed twice its size because quotes and backslashes are escaped, and folder
 * paths three bytes per character for non-Latin names.
 */
export const METHOD_PAYLOAD_BYTES: Readonly<Record<string, number>> = {
  "proxy.call": 256 * KiB + 1 * KiB,
  "runtime.call": 256 * KiB + 1 * KiB,
  "chat.start": 2 * MiB + 16 * KiB,
  "config.set": 64 * KiB + 1 * KiB,
  "config.importJson": 2 * 64 * KiB + 1 * KiB,
  "secrets.set": 2 * 16 * KiB + 1 * KiB,
  "vault.write": MAX_IPC_PAYLOAD_BYTES,
  "models.scan": 16 * 3 * 4 * KiB + 1 * KiB,
  // One path of at most 1,024 characters (three bytes each at most once encoded) plus the envelope.
  "setup.find": 3 * KiB + 1 * KiB,
  "setup.checkProgram": 3 * KiB + 1 * KiB,
};
/** Payload cap for every other method (they take ids, names, limits or nothing). */
export const DEFAULT_PAYLOAD_BYTES = 4 * KiB;

/** proxy.call / runtime.call request body. */
export const MAX_BODY_BYTES = 256 * KiB;
export const MAX_BODY_DEPTH = 32;
/** proxy.call / runtime.call reply. */
export const MAX_REPLY_BYTES = 8 * MiB;
export const CALL_TIMEOUT_MS = 30_000;
/** Tool and workflow runs can take longer than other calls. */
export const LONG_CALL_TIMEOUT_MS = 120_000;
/** Error text taken from a service reply (sanitised and cut to this length). */
export const MAX_UPSTREAM_ERROR_CHARS = 300;

/** chat.start */
export const MAX_CHAT_MESSAGES = 500;
export const MAX_CHAT_MESSAGE_CHARS = 100_000;
export const MAX_CHAT_REQUEST_BYTES = 2 * MiB;
export const MAX_CHAT_STREAM_BYTES = 16 * MiB;
export const CHAT_IDLE_TIMEOUT_MS = 120_000;
export const MAX_CHAT_STREAMS = 4;
export const MODEL_NAME = /^[A-Za-z0-9._:/@-]{1,256}$/;
export const STREAM_ID = /^stream_[0-9a-f]{16}$/;

/** models.scan */
export const MAX_SCAN_ROOTS = 16;
export const MAX_SCAN_ROOT_CHARS = 4096;
export const MAX_SCAN_DEPTH = 6;
export const MAX_SCAN_ENTRIES = 20_000;
export const SCAN_TIMEOUT_MS = 10_000;

/** models.pull */
export const MAX_PULLS = 2;
/** Free space required in the home folder's volume before a download starts. */
export const MIN_FREE_BYTES_FOR_PULL = 2 * 1024 * MiB;
export const PULL_IDLE_TIMEOUT_MS = 120_000;

/** catalog.search */
export const MAX_CATALOG_QUERY_CHARS = 200;
export const MAX_CATALOG_REPLY_BYTES = 2 * MiB;
export const CATALOG_TIMEOUT_MS = 10_000;

/** secrets */
export const SECRET_NAME = /^[A-Za-z0-9_.-]{1,64}$/;
export const MAX_SECRET_BYTES = 16 * KiB;
export const MAX_SECRETS = 256;

/** audit.list */
export const MAX_AUDIT_LIST = 1000;
/** Audit file rotation: a new file starts at this size; this many old files are kept. */
export const AUDIT_ROTATE_BYTES = 5 * MiB;
export const AUDIT_KEEP_FILES = 5;

/** services.logs and per-service ring buffers. */
export const MAX_LOG_LINES = 4000;
export const MAX_LOG_LINE_CHARS = 2000;
/** At most this many log events per second per service are forwarded live; the ring buffer keeps the rest. */
export const MAX_LOG_EVENTS_PER_SECOND = 200;
/** Service log files: rotated at this size, this many old files kept, deleted after 7 days. */
export const LOG_FILE_ROTATE_BYTES = 5 * MiB;
export const LOG_FILE_KEEP = 3;
export const LOG_FILE_MAX_AGE_MS = 7 * 24 * 3600_000;

/** app.openExternal: at most this many links per minute. */
export const OPEN_EXTERNAL_PER_MINUTE = 5;
/** app.diagnostics bundle. */
export const MAX_DIAGNOSTICS_BYTES = 2 * MiB;
export const DIAGNOSTICS_LOG_LINES = 500;

/** Approvals: how long a native confirmation stays open, and how many may wait at once. */
export const APPROVAL_TIMEOUT_MS = 120_000;
export const MAX_PENDING_APPROVALS = 5;

/** Saved config history (plan idea 35). */
export const CONFIG_HISTORY_KEEP = 10;
