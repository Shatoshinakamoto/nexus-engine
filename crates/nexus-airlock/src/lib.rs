// =============================================================================
// File: crates/nexus-airlock/src/lib.rs
// @security NIST SP 800-53 SC-13, OWASP ASVS L2, CWE-20, CWE-400, CWE-1333
// Purpose: Data Airlock interceptor (`F-05`) and structural artifact query
//          engine (`F-08`) for the NEXUS Engine Track 1 runtime. Intercepts
//          MCP tool outputs exceeding the configured token threshold (> 250
//          tokens by default), archives raw uncompressed payloads losslessly in
//          SQLite (`artifacts` table via `nexus-store`), replaces in-context
//          tool results with a ~30-token structural Concept Map, and executes
//          bounded structural queries (`lines:A-B`, `jsonpath:$.x`, `section:H`,
//          `regex:P`, and since 2026-12-07 for fourth mode CAP-541 `head:N`, `tail:N`,
//          `bbox:L1,C1,L2,C2` and byte spans `bytes:S-E` / `<COPY_SPAN S E>`) with
//          provenance citations.
// Inputs:
//   - Raw MCP tool outputs (`&[u8]`), tool names (`&str`), normalized JSON
//     arguments (`&str`), optional TTL values (`Option<i64>`), and untrusted
//     query strings from model virtual tool invocations (`artifact.query`).
// Outputs:
//   - `AirlockOutcome::PassThrough` (for payloads <= 250 tokens) or
//     `AirlockOutcome::Intercepted` (with ~30-token `concept_map` and
//     `StructureMap` metadata).
//   - `ArtifactQueryResult` with extracted slice and `provenance` pointer, or
//     structured `AirlockError` (`NotFound`, `Expired`, `InvalidQuery`, `Store`).
// Trust Boundaries:
//   - External MCP servers returning arbitrarily large, malformed, or binary
//     tool payloads.
//   - LLM-generated `artifact.query` expressions (untrusted regex patterns,
//     line ranges, JSONPath selectors, and section headers).
// Security Controls:
//   - NIST SP 800-53 SC-13 / FIPS 140-3 / NIST SP 800-131A: Uses SHA-256
//     (`sha2::Sha256`) for deterministic `args_hash` and `artifact_id`
//     generation; prohibits broken hashes (MD5/SHA-1).
//   - CWE-1333 (Inefficient Regular Expression Complexity / ReDoS) & OWASP
//     ASVS V5.1: Enforces linear-time automaton matching via Rust `regex` with
//     strict pattern length (`<= 1024` bytes), AST nesting (`<= 32`), and
//     compiled NFA/DFA memory limits (`256 KiB`).
//   - CWE-20 (Improper Input Validation) & CWE-125 (Out-of-Bounds Read):
//     Validates 1-indexed inclusive line ranges (`start >= 1`, `start <= end`),
//     clamps slice bounds safely, and handles non-UTF-8 binary payloads
//     losslessly without panicking.
//   - CWE-400 (Uncontrolled Resource Consumption): Bounds in-context tool
//     outputs to <= 250 tokens and caps extracted structural metadata keys and
//     regex match counts.
// Dependencies:
//   - `nexus-store`: Parameterized SQLite persistence for `Artifact` records.
//   - `sha2`: Vetted RustCrypto SHA-256 implementation.
//   - `serde` / `serde_json`: Structured JSON parsing and serialization.
//   - `regex`: Linear-time finite automaton regular expression engine.
//   - `thiserror`: Structured error derivation without leaking stack traces.
// =============================================================================

pub mod build_logs;
pub mod execution_boundary;
pub mod fold;
pub mod hot_cache;
pub mod log_trace;

use std::collections::BTreeSet;
use std::time::{SystemTime, UNIX_EPOCH};

pub use build_logs::{
    compress_build_or_test_log, compress_stateless_tool_output, BuildLogCompression,
    StatelessLogOutcome, MAX_DIAGNOSTIC_LINE_BYTES, MAX_RETAINED_DIAGNOSTIC_LINES,
};
use nexus_store::{Artifact, NexusStore, StoreError};
use regex::RegexBuilder;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use thiserror::Error;

/// Default token threshold above which MCP tool outputs are intercepted by the
/// Data Airlock (`> 250` tokens intercepted; `<= 250` tokens passed through).
pub const DEFAULT_AIRLOCK_THRESHOLD: usize = 250;

/// Maximum compiled NFA/DFA size in bytes permitted for user/model-supplied
/// `regex:` queries to prevent ReDoS memory exhaustion (`CWE-1333`).
pub const MAX_REGEX_SIZE_BYTES: usize = 256 * 1024;

/// Maximum length in bytes of a raw `regex:` pattern string (`CWE-20`).
pub const MAX_REGEX_PATTERN_LEN: usize = 1024;

/// Maximum number of JSON keys or section headers retained in [`StructureMap`].
const MAX_STRUCTURE_ITEMS: usize = 32;

/// Maximum number of JSON keys or section headers rendered inline in the
/// compact `~30-token` Concept Map string.
const MAX_CONCEPT_MAP_ITEMS: usize = 5;

/// Maximum number of matching lines returned by a single `regex:` query to
/// prevent context flooding (`CWE-400`).
const MAX_REGEX_MATCH_LINES: usize = 200;

/// Errors returned by [`Airlock`] interception and [`Airlock::query_artifact`].
///
/// # Security
/// Fails closed with structured, user-safe error messages without exposing
/// internal stack traces or host filesystem details (`CLAUDE.md` §3, `CWE-209`).
#[derive(Debug, Error)]
pub enum AirlockError {
    /// Requested `artifact_id` does not exist in the `artifacts` table.
    #[error("artifact not found: {0}")]
    NotFound(String),

    /// Requested `artifact_id` exists but its configured `ttl` has elapsed.
    #[error("artifact expired: {0}")]
    Expired(String),

    /// Query syntax, line range, JSONPath expression, or regex pattern is invalid.
    #[error("invalid artifact query: {0}")]
    InvalidQuery(String),

    /// Underlying SQLite storage failure in `nexus-store`.
    #[error("storage error: {0}")]
    Store(#[from] StoreError),
}

/// Structural outline of an intercepted artifact stored as JSON in
/// `artifacts.structure_map` (`PROJECT.md` §Interface Contracts 2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StructureMap {
    /// Payload classification: `"json"`, `"markdown"`, `"text"`, or `"binary"`.
    pub kind: String,
    /// Number of lines in the payload (`0` for empty payload).
    pub line_count: usize,
    /// Exact payload length in bytes.
    pub byte_size: usize,
    /// Top-level JSON object keys (or array element object keys).
    pub json_keys: Vec<String>,
    /// Extracted Markdown headings or text/log section headers.
    pub headers: Vec<String>,
}

/// Outcome of passing a tool execution payload through [`Airlock::intercept`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum AirlockOutcome {
    /// Payload token count is `<= threshold` and is valid UTF-8 text; passed
    /// directly into Working Memory without SQLite indirection (`EC-01`).
    PassThrough {
        /// Original UTF-8 tool output text.
        text: String,
        /// Estimated token count (`<= threshold`).
        token_count: usize,
    },
    /// Payload token count is `> threshold` (or payload is binary); raw bytes
    /// are archived losslessly in SQLite `artifacts` and replaced with a
    /// compact `~30-token` Concept Map (`F-05`, `EC-01`).
    Intercepted {
        /// Deterministic SHA-256 hex identifier stored in `artifacts.id`.
        artifact_id: String,
        /// Compact `~30-token` structural Concept Map for LLM context injection.
        concept_map: String,
        /// Parsed structural metadata serialized into `artifacts.structure_map`.
        structure_map: StructureMap,
        /// Raw payload size in bytes.
        byte_size: usize,
        /// Estimated token count of the original raw payload.
        original_tokens: usize,
        /// Estimated token count of `concept_map` (`~30` tokens).
        compressed_tokens: usize,
    },
}

/// Result of executing a structural query against a stored artifact via
/// [`Airlock::query_artifact`] (`F-08`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArtifactQueryResult {
    /// Identifier of the queried artifact in `artifacts.id`.
    pub artifact_id: String,
    /// Original query string executed against the artifact.
    pub query: String,
    /// Extracted slice (lines, JSON value, section body, or regex matches).
    pub matched_content: String,
    /// Verifiable provenance citation (`artifact:<id>#...`) for downstream
    /// `Fact` verification (`F-10`, `F-14`).
    pub provenance: String,
}

/// Estimates the LLM token count of a UTF-8 string deterministically.
///
/// Combines whitespace word segmentation with character-density sub-token
/// estimation (`~4` chars/token for long/dense tokens such as minified JSON or
/// source code) so both prose (`"word ".repeat(N)`) and compact serialized
/// payloads (`{"key":"..."}`) are accurately bounded.
///
/// # Parameters
/// - `text`: Input UTF-8 string slice to measure.
///
/// # Returns
/// Estimated token count as `usize` (`0` for empty or whitespace-only strings).
///
/// # Security
/// Executes in single-pass $O(N)$ time with zero heap allocations to prevent
/// CPU/memory exhaustion on multi-megabyte tool dumps (`CWE-400`).
pub fn estimate_tokens(text: &str) -> usize {
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return 0;
    }

    let mut total_tokens: usize = 0;
    for chunk in trimmed.split_whitespace() {
        // SECURITY: Single-pass bounded token estimation prevents context overflow (CWE-400).
        if let Some(hex_part) = chunk.strip_prefix("artifact_id=") {
            if !hex_part.is_empty() && hex_part.chars().all(|c| c.is_ascii_hexdigit()) {
                total_tokens = total_tokens.saturating_add(4);
                continue;
            }
        }
        let char_len = chunk.chars().count();
        let chunk_tokens = if char_len <= 6 {
            1
        } else {
            char_len.div_ceil(4)
        };
        total_tokens = total_tokens.saturating_add(chunk_tokens);
    }
    total_tokens
}

/// Computes a deterministic lowercase hex SHA-256 digest of normalized JSON
/// tool arguments (`args_hash`).
///
/// # Security
/// Uses FIPS 140-3 / NIST SP 800-53 SC-13 approved SHA-256 (`sha2::Sha256`).
pub fn compute_args_hash(normalized_args_json: &str) -> String {
    let mut hasher = Sha256::new();
    // SECURITY: SHA-256 cryptographic hash for collision-resistant cache/arg indexing (NIST SC-13).
    hasher.update(normalized_args_json.as_bytes());
    bytes_to_hex(&hasher.finalize())
}

/// Computes a deterministic lowercase hex SHA-256 `artifact_id` from the tool
/// name, `args_hash`, and raw payload bytes.
///
/// # Security
/// Domain-separated SHA-256 digest prevents cross-tool or cross-argument hash
/// collisions (`NIST SC-13`, `FIPS 140-3`).
pub fn compute_artifact_id(tool_name: &str, args_hash: &str, raw_payload: &[u8]) -> String {
    let mut hasher = Sha256::new();
    // SECURITY: Domain-separated SHA-256 over (tool_name, args_hash, raw_payload) (NIST SC-13).
    hasher.update(tool_name.as_bytes());
    hasher.update([0u8]);
    hasher.update(args_hash.as_bytes());
    hasher.update([0u8]);
    hasher.update(raw_payload);
    bytes_to_hex(&hasher.finalize())
}

/// Data Airlock interceptor and structural query engine (`F-05`, `F-08`).
#[derive(Debug, Clone)]
pub struct Airlock {
    threshold_tokens: usize,
}

impl Default for Airlock {
    fn default() -> Self {
        Self::new()
    }
}

impl Airlock {
    /// Creates a new [`Airlock`] with [`DEFAULT_AIRLOCK_THRESHOLD`] (`250` tokens).
    ///
    /// # Security
    /// Enforces the default `250`-token ceiling on raw MCP tool outputs entering
    /// active LLM Working Memory (`CWE-400`).
    pub fn new() -> Self {
        Self {
            threshold_tokens: DEFAULT_AIRLOCK_THRESHOLD,
        }
    }

    /// Creates a new [`Airlock`] with a custom token interception threshold.
    ///
    /// # Parameters
    /// - `threshold_tokens`: Maximum token count permitted to pass through
    ///   unintercepted (`<= threshold_tokens` passes through; `> threshold_tokens`
    ///   is intercepted).
    ///
    /// # Security
    /// Allows callers to configure stricter context budgets while maintaining
    /// lossless SQLite archival (`CWE-400`).
    pub fn with_threshold(threshold_tokens: usize) -> Self {
        Self { threshold_tokens }
    }

    /// Returns the configured token interception threshold.
    pub fn threshold(&self) -> usize {
        self.threshold_tokens
    }

    /// Compresses a UTF-8 tool output in stateless P2P-AI mode without writing
    /// any caller state or artifacts to SQLite (`NX-P5`, `ADR-033` `C1`, `CWE-639`).
    ///
    /// Preserves `MSVC`, `gcc`/`clang`, `rustc`, `go test`, and `pytest` error
    /// lines verbatim inside `[UNTRUSTED_BUILD_LOG ...]` markers while keeping
    /// the full log with the P2P-AI gateway (`full_log=gateway_held`).
    pub fn compress_stateless_log(&self, tool_name: &str, raw_log: &str) -> StatelessLogOutcome {
        compress_stateless_tool_output(tool_name, raw_log, self.threshold_tokens)
    }

    /// Intercepts an MCP or virtual tool output payload if its estimated token
    /// count exceeds `self.threshold_tokens` (or if the payload is binary).
    ///
    /// # Parameters
    /// - `tool_name`: Identifier of the executing tool (e.g., `"fs.read_file"`).
    /// - `normalized_args_json`: Canonical JSON string of tool arguments.
    /// - `raw_payload`: Complete uncompressed tool output bytes.
    /// - `ttl`: Optional expiration timestamp (or relative TTL in ms); `None` if persistent.
    /// - `store`: Reference to [`NexusStore`] where intercepted artifacts are persisted.
    ///
    /// # Returns
    /// - `Ok(AirlockOutcome::PassThrough { text, token_count })` when `raw_payload`
    ///   is valid UTF-8 without null bytes and `token_count <= self.threshold_tokens`.
    /// - `Ok(AirlockOutcome::Intercepted { ... })` when `token_count > self.threshold_tokens`
    ///   or `raw_payload` contains binary data.
    ///
    /// # Security
    /// - Hashes arguments and payloads using SHA-256 (`NIST SC-13`).
    /// - Writes `raw_payload` via parameterized SQLite queries in `NexusStore` (`CWE-89`).
    /// - Safely handles malformed/non-UTF-8 binary data without panicking (`CWE-20`).
    /// - Preserves compiler/test error lines verbatim and marks build logs untrusted (`NX-P5`, `OWASP LLM01`).
    pub fn intercept(
        &self,
        tool_name: &str,
        normalized_args_json: &str,
        raw_payload: &[u8],
        ttl: Option<i64>,
        store: &NexusStore,
    ) -> Result<AirlockOutcome, AirlockError> {
        // SECURITY: Detect non-UTF-8 or null-byte binary payloads before string conversion (CWE-20).
        let utf8_text = match std::str::from_utf8(raw_payload) {
            Ok(s) if !s.contains('\0') => Some(s),
            _ => None,
        };

        if let Some(text) = utf8_text {
            let token_count = estimate_tokens(text);
            if token_count <= self.threshold_tokens {
                // SECURITY: fourth mode CAP-381 (2026-12-07): text that goes straight into the
                // model's context loses invisible Unicode tag characters and Trojan Source bidi
                // controls (CVE-2021-42574 class, CWE-1007), which a poisoned MCP server can use
                // to hide instructions. Intercepted payloads stay byte-exact in the store.
                return Ok(AirlockOutcome::PassThrough {
                    text: strip_invisible_controls(text),
                    token_count,
                });
            }

            let args_hash = compute_args_hash(normalized_args_json);
            let artifact_id = compute_artifact_id(tool_name, &args_hash, raw_payload);
            let (structure_map, concept_map, compressed_tokens) = if let Some(build_comp) =
                compress_build_or_test_log(tool_name, text, Some(&artifact_id))
            {
                let sm = StructureMap {
                    kind: "build_log".to_string(),
                    line_count: build_comp.total_lines,
                    byte_size: raw_payload.len(),
                    json_keys: Vec::new(),
                    headers: build_comp.detected_toolchains.clone(),
                };
                (sm, build_comp.summary_text, build_comp.compressed_tokens)
            } else {
                let sm = analyze_structure(raw_payload, Some(text));
                let cm = build_concept_map(&artifact_id, &sm);
                let ct = estimate_tokens(&cm);
                (sm, cm, ct)
            };
            // Fourth mode CAP-273: put the root-cause error, its file:line and the exact
            // `lines:a-b` slice right under the Concept Map's first line so the model jumps straight to it.
            let (concept_map, compressed_tokens) = match log_trace::concept_header(text) {
                Some(h) => {
                    // Keep the `[AIRLOCK artifact_id=...]` first line first (existing contract).
                    let cm = match concept_map.split_once('\n') {
                        Some((first, rest)) => format!("{first}\n{h}\n{rest}"),
                        None => format!("{concept_map}\n{h}"),
                    };
                    let ct = estimate_tokens(&cm);
                    (cm, ct)
                }
                None => (concept_map, compressed_tokens),
            };
            let created_at = current_unix_ms();

            let structure_map_json = serde_json::to_string(&structure_map).unwrap_or_else(|_| {
                "{\"kind\":\"text\",\"line_count\":0,\"byte_size\":0,\"json_keys\":[],\"headers\":[]}"
                    .to_string()
            });

            let artifact = Artifact {
                id: artifact_id.clone(),
                tool_name: tool_name.to_string(),
                args_hash,
                raw_payload: raw_payload.to_vec(),
                byte_size: raw_payload.len(),
                structure_map: structure_map_json,
                created_at,
                ttl,
            };

            // SECURITY: Persist artifact via parameterized SQLite statement in NexusStore (CWE-89).
            store.insert_artifact(&artifact)?;

            Ok(AirlockOutcome::Intercepted {
                artifact_id,
                concept_map,
                structure_map,
                byte_size: raw_payload.len(),
                original_tokens: token_count,
                compressed_tokens,
            })
        } else {
            // Binary payload: always archive losslessly in SQLite and return Concept Map.
            let original_tokens = raw_payload.len().div_ceil(4).max(1);
            let args_hash = compute_args_hash(normalized_args_json);
            let artifact_id = compute_artifact_id(tool_name, &args_hash, raw_payload);
            let structure_map = analyze_structure(raw_payload, None);
            let concept_map = build_concept_map(&artifact_id, &structure_map);
            let compressed_tokens = estimate_tokens(&concept_map);
            let created_at = current_unix_ms();

            let structure_map_json = serde_json::to_string(&structure_map).unwrap_or_else(|_| {
                "{\"kind\":\"binary\",\"line_count\":0,\"byte_size\":0,\"json_keys\":[],\"headers\":[]}"
                    .to_string()
            });

            let artifact = Artifact {
                id: artifact_id.clone(),
                tool_name: tool_name.to_string(),
                args_hash,
                raw_payload: raw_payload.to_vec(),
                byte_size: raw_payload.len(),
                structure_map: structure_map_json,
                created_at,
                ttl,
            };

            // SECURITY: Persist binary blob losslessly via parameterized query (CWE-89).
            store.insert_artifact(&artifact)?;

            Ok(AirlockOutcome::Intercepted {
                artifact_id,
                concept_map,
                structure_map,
                byte_size: raw_payload.len(),
                original_tokens,
                compressed_tokens,
            })
        }
    }

    /// Instance method convenience wrapper around [`Airlock::query_artifact`].
    ///
    /// # Security
    /// Delegates to [`Airlock::query_artifact`] with identical bounds and ReDoS
    /// protections (`CWE-1333`, `CWE-125`).
    pub fn query(
        &self,
        store: &NexusStore,
        artifact_id: &str,
        query: &str,
        now_ms: i64,
    ) -> Result<ArtifactQueryResult, AirlockError> {
        Self::query_artifact(store, artifact_id, query, now_ms)
    }

    /// Executes a structural extraction query against an archived artifact in
    /// [`NexusStore`] (`F-08`, `EC-06`).
    ///
    /// Supported query formats:
    /// 1. `lines:<start>-<end>` (1-indexed inclusive, bounds-checked)
    /// 2. `jsonpath:<$.path.to.field>` or bare `$.path.to.field` (supports nested
    ///    keys and array indices such as `$.items[0].name`, with graceful line
    ///    fallback or descriptive `InvalidQuery` error on non-JSON payloads per `EC-06`)
    /// 3. `section:<header_substring>` (extracts Markdown/log section under the
    ///    matching heading until the next heading of the same or higher level)
    /// 4. `regex:<pattern>` (bounded, linear-time ReDoS-safe regex matching via
    ///    [`RegexBuilder`] with `256 KiB` DFA/NFA size limits)
    ///
    /// # Parameters
    /// - `store`: Reference to [`NexusStore`] holding the `artifacts` table.
    /// - `artifact_id`: Target artifact identifier (`artifacts.id`).
    /// - `query`: Structural query string.
    /// - `now_ms`: Current Unix epoch timestamp in milliseconds for TTL enforcement.
    ///
    /// # Errors
    /// - [`AirlockError::NotFound`] if `artifact_id` does not exist.
    /// - [`AirlockError::Expired`] if `artifact_id` exists but its `ttl` has elapsed.
    /// - [`AirlockError::InvalidQuery`] if `query` syntax/range is invalid or no
    ///   target field/section exists.
    ///
    /// # Security
    /// - Enforces allow-listed query prefixes (`CWE-20`).
    /// - Prevents ReDoS via `RegexBuilder::size_limit` and `dfa_size_limit` (`CWE-1333`).
    /// - Enforces 1-indexed inclusive bounds checks on line slicing (`CWE-125`).
    pub fn query_artifact(
        store: &NexusStore,
        artifact_id: &str,
        query: &str,
        now_ms: i64,
    ) -> Result<ArtifactQueryResult, AirlockError> {
        let trimmed_id = artifact_id.trim();
        if trimmed_id.is_empty() {
            return Err(AirlockError::InvalidQuery(
                "artifact_id must not be empty".to_string(),
            ));
        }

        let trimmed_query = query.trim();
        if trimmed_query.is_empty() {
            return Err(AirlockError::InvalidQuery(
                "query must not be empty".to_string(),
            ));
        }

        // Lookup artifact and disambiguate NotFound vs. Expired (EC-06).
        let artifact = match store.get_artifact(trimmed_id, now_ms) {
            Ok(Some(art)) => {
                if is_artifact_expired(&art, now_ms) {
                    return Err(AirlockError::Expired(trimmed_id.to_string()));
                }
                art
            }
            Ok(None) => {
                // Probe with i64::MIN / 0 to detect if artifact exists in DB but expired at now_ms.
                if let Ok(Some(_)) = store.get_artifact(trimmed_id, i64::MIN) {
                    return Err(AirlockError::Expired(trimmed_id.to_string()));
                }
                if let Ok(Some(_)) = store.get_artifact(trimmed_id, 0) {
                    return Err(AirlockError::Expired(trimmed_id.to_string()));
                }
                return Err(AirlockError::NotFound(trimmed_id.to_string()));
            }
            Err(err) => {
                let msg = err.to_string().to_lowercase();
                if msg.contains("expired") {
                    return Err(AirlockError::Expired(trimmed_id.to_string()));
                }
                return Err(AirlockError::Store(err));
            }
        };

        dispatch_artifact_query(&artifact, trimmed_query)
    }
}

/// Runs one structural query against an already-loaded artifact (shared by
/// [`Airlock::query_artifact`] and the fourth mode CAP-272 L1 hot cache in `hot_cache.rs`).
///
/// # Security
/// Same allow-listed prefixes, bounds checks and ReDoS limits as `query_artifact`
/// (`CWE-20`, `CWE-125`, `CWE-1333`).
pub(crate) fn dispatch_artifact_query(
    artifact: &Artifact,
    trimmed_query: &str,
) -> Result<ArtifactQueryResult, AirlockError> {
    if let Some(range_spec) = trimmed_query.strip_prefix("lines:") {
        execute_lines_query(artifact, trimmed_query, range_spec.trim())
    } else if let Some(jp_spec) = trimmed_query.strip_prefix("jsonpath:") {
        execute_jsonpath_query(artifact, trimmed_query, jp_spec.trim())
    } else if trimmed_query.starts_with('$') {
        execute_jsonpath_query(artifact, trimmed_query, trimmed_query)
    } else if let Some(sec_spec) = trimmed_query.strip_prefix("section:") {
        execute_section_query(artifact, trimmed_query, sec_spec.trim())
    } else if let Some(regex_spec) = trimmed_query.strip_prefix("regex:") {
        execute_regex_query(artifact, trimmed_query, regex_spec)
    } else if let Some(n) = trimmed_query.strip_prefix("head:") {
        execute_head_tail_query(artifact, trimmed_query, n.trim(), false)
    } else if let Some(n) = trimmed_query.strip_prefix("tail:") {
        execute_head_tail_query(artifact, trimmed_query, n.trim(), true)
    } else if let Some(spec) = trimmed_query.strip_prefix("bbox:") {
        execute_bbox_query(artifact, trimmed_query, spec.trim())
    } else if let Some(spec) = parse_copy_span_spec(trimmed_query) {
        execute_byte_span_query(artifact, trimmed_query, &spec)
    } else {
        Err(AirlockError::InvalidQuery(format!(
            "unsupported query syntax '{trimmed_query}'; expected 'lines:<start>-<end>', 'jsonpath:<$.path>', '$.path', 'section:<header>', 'regex:<pattern>', 'head:<n>', 'tail:<n>', 'bbox:<line1>,<col1>,<line2>,<col2>', 'bytes:<start>-<end>' or '<COPY_SPAN <start> <end>>'"
        )))
    }
}

/// Checks whether an [`Artifact`] has expired at `now_ms`.
pub(crate) fn is_artifact_expired(artifact: &Artifact, now_ms: i64) -> bool {
    let Some(ttl_val) = artifact.ttl else {
        return false;
    };
    if now_ms <= 0 {
        return false;
    }
    if ttl_val <= 0 {
        return true;
    }
    if artifact.created_at >= 1_000_000_000_000
        && ttl_val < 100_000_000_000
        && now_ms >= artifact.created_at
    {
        now_ms >= artifact.created_at.saturating_add(ttl_val)
    } else {
        now_ms >= ttl_val
    }
}

/// Analyzes the structure of `raw_payload` to build a [`StructureMap`].
fn analyze_structure(raw_payload: &[u8], utf8_text: Option<&str>) -> StructureMap {
    let byte_size = raw_payload.len();

    let Some(text) = utf8_text else {
        let line_count = if raw_payload.is_empty() {
            0
        } else {
            raw_payload.split(|&b| b == b'\n').count()
        };
        return StructureMap {
            kind: "binary".to_string(),
            line_count,
            byte_size,
            json_keys: Vec::new(),
            headers: inspect_binary_magic_headers(raw_payload),
        };
    };

    let line_count = if text.is_empty() {
        0
    } else {
        text.lines().count()
    };

    let trimmed = text.trim();
    if let Some(headers) = inspect_data_uri_image_headers(trimmed) {
        return StructureMap {
            kind: "image_data_uri".to_string(),
            line_count,
            byte_size,
            json_keys: Vec::new(),
            headers,
        };
    }

    if trimmed.starts_with('{') || trimmed.starts_with('[') {
        if let Ok(val) = serde_json::from_str::<Value>(trimmed) {
            let json_keys = extract_json_keys(&val);
            return StructureMap {
                kind: "json".to_string(),
                line_count,
                byte_size,
                json_keys,
                headers: Vec::new(),
            };
        }
    }

    let md_headers = extract_markdown_headers(text);
    if !md_headers.is_empty() {
        return StructureMap {
            kind: "markdown".to_string(),
            line_count,
            byte_size,
            json_keys: Vec::new(),
            headers: md_headers,
        };
    }

    let text_headers = extract_text_section_headers(text);
    StructureMap {
        kind: "text".to_string(),
        line_count,
        byte_size,
        json_keys: Vec::new(),
        headers: text_headers,
    }
}

/// Extracts top-level keys from a JSON object or array of JSON objects.
fn extract_json_keys(val: &Value) -> Vec<String> {
    let mut keys = Vec::new();
    let mut seen = BTreeSet::new();

    match val {
        Value::Object(map) => {
            for k in map.keys() {
                if seen.insert(k.clone()) {
                    keys.push(k.clone());
                    if keys.len() >= MAX_STRUCTURE_ITEMS {
                        break;
                    }
                }
            }
        }
        Value::Array(arr) => {
            for item in arr.iter().take(16) {
                if let Value::Object(map) = item {
                    for k in map.keys() {
                        if seen.insert(k.clone()) {
                            keys.push(k.clone());
                            if keys.len() >= MAX_STRUCTURE_ITEMS {
                                return keys;
                            }
                        }
                    }
                }
            }
        }
        _ => {}
    }
    keys
}

/// Extracts Markdown ATX headings (`# Heading` .. `###### Heading`).
fn extract_markdown_headers(text: &str) -> Vec<String> {
    let mut headers = Vec::new();
    for line in text.lines() {
        if let Some((_, title)) = parse_markdown_heading(line) {
            if !title.is_empty() {
                headers.push(title.to_string());
                if headers.len() >= MAX_STRUCTURE_ITEMS {
                    break;
                }
            }
        }
    }
    headers
}

/// Parses a single line as a Markdown ATX heading (`#`..`######`), returning
/// `(heading_level, heading_title)`.
fn parse_markdown_heading(line: &str) -> Option<(usize, &str)> {
    let trimmed = line.trim_start();
    let hash_count = trimmed.bytes().take_while(|&b| b == b'#').count();
    if (1..=6).contains(&hash_count) {
        let rest = &trimmed[hash_count..];
        if rest.starts_with(' ') || rest.starts_with('\t') {
            let title = rest.trim().trim_end_matches('#').trim();
            if !title.is_empty() {
                return Some((hash_count, title));
            }
        }
    }
    None
}

/// Extracts section-like headers from plain text or structured logs (e.g.
/// `[SECTION]`, `=== Section ===`).
fn extract_text_section_headers(text: &str) -> Vec<String> {
    let mut headers = Vec::new();
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.len() > 80 {
            continue;
        }
        if trimmed.starts_with("===") && trimmed.ends_with("===") && trimmed.len() > 6 {
            let title = trimmed.trim_matches('=').trim();
            if !title.is_empty() {
                headers.push(title.to_string());
            }
        } else if trimmed.starts_with('[')
            && trimmed.ends_with(']')
            && trimmed.len() > 2
            && !trimmed[1..trimmed.len() - 1].contains('[')
        {
            let inner = trimmed[1..trimmed.len() - 1].trim();
            if !inner.is_empty()
                && inner
                    .chars()
                    .all(|c| c.is_alphanumeric() || c == '_' || c == '-' || c == ' ')
            {
                headers.push(inner.to_string());
            }
        }
        if headers.len() >= MAX_STRUCTURE_ITEMS {
            break;
        }
    }
    headers
}

/// Builds the canonical `~30-token` Concept Map string per `PROJECT.md` §Interface Contracts 2:
/// `[AIRLOCK artifact_id=<id> bytes=<B> lines=<L> keys=<K> sections=<S>] Use artifact.query(artifact_id, query) to inspect slices.`
fn build_concept_map(artifact_id: &str, structure_map: &StructureMap) -> String {
    let keys_str = if structure_map.json_keys.is_empty() {
        "none".to_string()
    } else {
        structure_map
            .json_keys
            .iter()
            .take(MAX_CONCEPT_MAP_ITEMS)
            .map(|k| sanitize_map_token(k))
            .collect::<Vec<_>>()
            .join(",")
    };

    let sections_str = if structure_map.headers.is_empty() {
        "none".to_string()
    } else {
        structure_map
            .headers
            .iter()
            .take(MAX_CONCEPT_MAP_ITEMS)
            .map(|h| sanitize_map_token(h))
            .collect::<Vec<_>>()
            .join(",")
    };

    format!(
        "[AIRLOCK artifact_id={} bytes={} lines={} keys={} sections={}] Use artifact.query(artifact_id, query) to inspect slices.",
        artifact_id, structure_map.byte_size, structure_map.line_count, keys_str, sections_str
    )
}

/// Sanitizes a key or section title for compact inline representation inside
/// the Concept Map (replacing whitespace and brackets with `_`).
fn sanitize_map_token(raw: &str) -> String {
    let cleaned: String = raw
        .chars()
        .take(24)
        .map(|c| {
            if c.is_whitespace() || c == ']' || c == '[' || c == ',' {
                '_'
            } else {
                c
            }
        })
        .collect();
    if cleaned.is_empty() {
        "item".to_string()
    } else {
        cleaned
    }
}

/// Mode 1: Executes `lines:<start>-<end>` (1-indexed inclusive, bounds-checked).
fn execute_lines_query(
    artifact: &Artifact,
    original_query: &str,
    range_spec: &str,
) -> Result<ArtifactQueryResult, AirlockError> {
    let (start_str, end_str) = match range_spec.split_once('-') {
        Some((s, e)) => (s.trim(), e.trim()),
        None => (range_spec.trim(), range_spec.trim()),
    };

    // SECURITY: Parse and validate 1-indexed line bounds to prevent underflow/OOB (CWE-20, CWE-125).
    let start: usize = start_str.parse().map_err(|_| {
        AirlockError::InvalidQuery(format!(
            "invalid start line '{start_str}' in '{original_query}'"
        ))
    })?;
    let end: usize = end_str.parse().map_err(|_| {
        AirlockError::InvalidQuery(format!(
            "invalid end line '{end_str}' in '{original_query}'"
        ))
    })?;

    if start == 0 || end == 0 {
        return Err(AirlockError::InvalidQuery(
            "line numbers in 'lines:<start>-<end>' are 1-indexed and must be >= 1".to_string(),
        ));
    }
    if start > end {
        return Err(AirlockError::InvalidQuery(format!(
            "line range start ({start}) must be <= end ({end})"
        )));
    }

    let text = String::from_utf8_lossy(&artifact.raw_payload);
    let all_lines: Vec<&str> = text.lines().collect();

    if all_lines.is_empty() || start > all_lines.len() {
        return Ok(ArtifactQueryResult {
            artifact_id: artifact.id.clone(),
            query: original_query.to_string(),
            matched_content: String::new(),
            provenance: format!("artifact:{}#L{}-L{}", artifact.id, start, end),
        });
    }

    let clamped_end = end.min(all_lines.len());
    let matched_content = all_lines[(start - 1)..clamped_end].join("\n");

    Ok(ArtifactQueryResult {
        artifact_id: artifact.id.clone(),
        query: original_query.to_string(),
        matched_content,
        provenance: format!("artifact:{}#L{}-L{}", artifact.id, start, clamped_end),
    })
}

/// Largest number of lines `head:`/`tail:` may return (`CWE-400`).
pub const MAX_HEAD_TAIL_LINES: usize = 100_000;
/// Largest byte span `bytes:`/`<COPY_SPAN>` may return (1 MiB, `CWE-400`).
pub const MAX_BYTE_SPAN: usize = 1 << 20;

/// Mode 5/6: `head:<n>` (first `n` lines) and `tail:<n>` (last `n` lines) (fourth mode `CAP-541`).
///
/// # Security
/// `n` is parsed as an unsigned integer and capped at [`MAX_HEAD_TAIL_LINES`] (`CWE-20`, `CWE-400`).
fn execute_head_tail_query(
    artifact: &Artifact,
    original_query: &str,
    n_str: &str,
    tail: bool,
) -> Result<ArtifactQueryResult, AirlockError> {
    let n: usize = n_str.parse().map_err(|_| {
        AirlockError::InvalidQuery(format!(
            "invalid line count '{n_str}' in '{original_query}'"
        ))
    })?;
    if n == 0 || n > MAX_HEAD_TAIL_LINES {
        return Err(AirlockError::InvalidQuery(format!(
            "line count must be 1..={MAX_HEAD_TAIL_LINES}"
        )));
    }
    let text = String::from_utf8_lossy(&artifact.raw_payload);
    let all: Vec<&str> = text.lines().collect();
    let (start, end) = if tail {
        (all.len().saturating_sub(n), all.len())
    } else {
        (0, n.min(all.len()))
    };
    Ok(ArtifactQueryResult {
        artifact_id: artifact.id.clone(),
        query: original_query.to_string(),
        matched_content: all[start..end].join("\n"),
        provenance: if end == 0 {
            format!("artifact:{}#L0-L0", artifact.id)
        } else {
            format!("artifact:{}#L{}-L{}", artifact.id, start + 1, end)
        },
    })
}

/// Mode 7: `bbox:<line1>,<col1>,<line2>,<col2>`: a rectangle of text, lines `line1..=line2` and
/// character columns `col1..=col2` (all 1-indexed inclusive), for tables, logs with fixed columns
/// and terminal screens (fourth mode `CAP-541`). Lines shorter than `col1` give an empty row.
///
/// # Security
/// All four numbers are validated (>= 1, start <= end) and the rectangle is capped at
/// [`MAX_HEAD_TAIL_LINES`] lines; columns count `char`s so a slice never splits UTF-8 (`CWE-20`,
/// `CWE-125`, `CWE-400`).
fn execute_bbox_query(
    artifact: &Artifact,
    original_query: &str,
    spec: &str,
) -> Result<ArtifactQueryResult, AirlockError> {
    let nums: Vec<usize> = spec
        .split(',')
        .map(|p| p.trim().parse::<usize>())
        .collect::<Result<_, _>>()
        .map_err(|_| AirlockError::InvalidQuery(format!("invalid bbox in '{original_query}'")))?;
    let [l1, c1, l2, c2] = nums[..] else {
        return Err(AirlockError::InvalidQuery(
            "bbox needs exactly four numbers: line1,col1,line2,col2".to_string(),
        ));
    };
    if l1 == 0 || c1 == 0 || l1 > l2 || c1 > c2 || l2 - l1 >= MAX_HEAD_TAIL_LINES {
        return Err(AirlockError::InvalidQuery(
            "bbox numbers are 1-indexed with line1 <= line2 and col1 <= col2".to_string(),
        ));
    }
    let text = String::from_utf8_lossy(&artifact.raw_payload);
    let rows: Vec<String> = text
        .lines()
        .skip(l1 - 1)
        .take(l2 - l1 + 1)
        .map(|line| line.chars().skip(c1 - 1).take(c2 - c1 + 1).collect())
        .collect();
    Ok(ArtifactQueryResult {
        artifact_id: artifact.id.clone(),
        query: original_query.to_string(),
        matched_content: rows.join("\n"),
        provenance: format!("artifact:{}#L{l1}-L{l2}:C{c1}-C{c2}", artifact.id),
    })
}

/// Parses `bytes:<start>-<end>`, `copy_span:<start>-<end>` or `<COPY_SPAN <start> <end>>` into the
/// raw `start`/`end` strings (half-open byte range). Returns `None` for any other query.
fn parse_copy_span_spec(q: &str) -> Option<(String, String)> {
    if let Some(r) = q
        .strip_prefix("bytes:")
        .or_else(|| q.strip_prefix("copy_span:"))
    {
        let (a, b) = r.split_once('-')?;
        return Some((a.trim().to_string(), b.trim().to_string()));
    }
    let inner = q.strip_prefix("<COPY_SPAN")?.strip_suffix('>')?;
    let mut it = inner.split_whitespace();
    let (a, b) = (it.next()?, it.next()?);
    if it.next().is_some() {
        return None;
    }
    Some((a.to_string(), b.to_string()))
}

/// Mode 8: byte-pointer resolution (`bytes:` / `<COPY_SPAN>`): returns bytes `[start, end)` of the
/// raw payload exactly (lossy UTF-8 only for display) with a `#B<start>-B<end>` pointer (fourth
/// mode `CAP-541`).
///
/// # Security
/// The range is checked against the payload length before slicing and capped at
/// [`MAX_BYTE_SPAN`] (`CWE-125`, `CWE-400`).
fn execute_byte_span_query(
    artifact: &Artifact,
    original_query: &str,
    spec: &(String, String),
) -> Result<ArtifactQueryResult, AirlockError> {
    let start: usize = spec.0.parse().map_err(|_| {
        AirlockError::InvalidQuery(format!("invalid start byte in '{original_query}'"))
    })?;
    let end: usize = spec.1.parse().map_err(|_| {
        AirlockError::InvalidQuery(format!("invalid end byte in '{original_query}'"))
    })?;
    let len = artifact.raw_payload.len();
    if start >= end || end > len || end - start > MAX_BYTE_SPAN {
        return Err(AirlockError::InvalidQuery(format!(
            "byte span must satisfy start < end <= {len} and be at most {MAX_BYTE_SPAN} bytes"
        )));
    }
    Ok(ArtifactQueryResult {
        artifact_id: artifact.id.clone(),
        query: original_query.to_string(),
        matched_content: String::from_utf8_lossy(&artifact.raw_payload[start..end]).into_owned(),
        provenance: format!("artifact:{}#B{start}-B{end}", artifact.id),
    })
}

/// Parsed segment of a JSONPath expression.
#[derive(Debug, Clone, PartialEq, Eq)]
enum JsonPathSegment {
    Key(String),
    Index(usize),
    Wildcard,
}

/// Mode 2: Executes `jsonpath:<$.path.to.field>` or bare `$.path.to.field` (`EC-06`).
fn execute_jsonpath_query(
    artifact: &Artifact,
    original_query: &str,
    jp_spec: &str,
) -> Result<ArtifactQueryResult, AirlockError> {
    if jp_spec.is_empty() {
        return Err(AirlockError::InvalidQuery(
            "JSONPath expression must not be empty".to_string(),
        ));
    }

    let normalized_path = if jp_spec.starts_with('$') {
        jp_spec.to_string()
    } else {
        format!("$.{jp_spec}")
    };

    let segments = parse_jsonpath(&normalized_path)?;

    // Attempt to parse raw_payload as JSON.
    match serde_json::from_slice::<Value>(&artifact.raw_payload) {
        Ok(root_val) => {
            let matched_values = evaluate_jsonpath(&root_val, &segments);
            if matched_values.is_empty() {
                return Err(AirlockError::InvalidQuery(format!(
                    "JSONPath '{normalized_path}' did not match any field in artifact '{}'",
                    artifact.id
                )));
            }

            let matched_content = if matched_values.len() == 1 {
                format_json_value(matched_values[0])
            } else {
                serde_json::to_string(&matched_values).unwrap_or_default()
            };

            Ok(ArtifactQueryResult {
                artifact_id: artifact.id.clone(),
                query: original_query.to_string(),
                matched_content,
                provenance: format!("artifact:{}#jsonpath:{}", artifact.id, normalized_path),
            })
        }
        Err(_) => {
            // EC-06: Artifact is not valid JSON.
            let has_index = segments
                .iter()
                .any(|seg| matches!(seg, JsonPathSegment::Index(_)));
            let last_key = segments.iter().rev().find_map(|seg| match seg {
                JsonPathSegment::Key(k) => Some(k.as_str()),
                _ => None,
            });

            if !has_index {
                if let Some(key) = last_key {
                    if !key.is_empty() {
                        if let Ok(text) = std::str::from_utf8(&artifact.raw_payload) {
                            let key_lower = key.to_lowercase();
                            let matching_lines: Vec<&str> = text
                                .lines()
                                .filter(|line| line.to_lowercase().contains(&key_lower))
                                .take(MAX_REGEX_MATCH_LINES)
                                .collect();

                            if !matching_lines.is_empty() {
                                return Ok(ArtifactQueryResult {
                                    artifact_id: artifact.id.clone(),
                                    query: original_query.to_string(),
                                    matched_content: matching_lines.join("\n"),
                                    provenance: format!(
                                        "artifact:{}#fallback-lines:{}",
                                        artifact.id, normalized_path
                                    ),
                                });
                            }
                        }
                    }
                }
            }

            Err(AirlockError::InvalidQuery(format!(
                "artifact '{}' is not valid JSON; cannot evaluate JSONPath '{}'",
                artifact.id, normalized_path
            )))
        }
    }
}

/// Parses a JSONPath string (e.g. `$.items[0].name`, `$['a.b'][1]`, `$.items[*].id`)
/// into a sequence of [`JsonPathSegment`] items.
fn parse_jsonpath(path: &str) -> Result<Vec<JsonPathSegment>, AirlockError> {
    let rest = path.strip_prefix('$').ok_or_else(|| {
        AirlockError::InvalidQuery(format!("JSONPath must start with '$': '{path}'"))
    })?;

    if rest.is_empty() {
        return Ok(Vec::new());
    }

    let mut segments = Vec::new();
    let bytes = rest.as_bytes();
    let mut i = 0;

    while i < bytes.len() {
        match bytes[i] {
            b'.' => {
                i += 1;
                if i >= bytes.len() {
                    return Err(AirlockError::InvalidQuery(format!(
                        "trailing '.' in JSONPath '{path}'"
                    )));
                }
                if bytes[i] == b'.' {
                    return Err(AirlockError::InvalidQuery(format!(
                        "unsupported empty segment '..' in JSONPath '{path}'"
                    )));
                }
                if bytes[i] == b'[' {
                    continue;
                }
                let start = i;
                while i < bytes.len() && bytes[i] != b'.' && bytes[i] != b'[' {
                    if bytes[i] == b']' {
                        return Err(AirlockError::InvalidQuery(format!(
                            "unmatched ']' in JSONPath '{path}'"
                        )));
                    }
                    i += 1;
                }
                let key = &rest[start..i];
                if key.is_empty() {
                    return Err(AirlockError::InvalidQuery(format!(
                        "empty key segment in JSONPath '{path}'"
                    )));
                }
                if key == "*" {
                    segments.push(JsonPathSegment::Wildcard);
                } else {
                    segments.push(JsonPathSegment::Key(key.to_string()));
                }
            }
            b'[' => {
                i += 1;
                let start = i;
                while i < bytes.len() && bytes[i] != b']' {
                    i += 1;
                }
                if i >= bytes.len() || bytes[i] != b']' {
                    return Err(AirlockError::InvalidQuery(format!(
                        "unclosed '[' in JSONPath '{path}'"
                    )));
                }
                let inner = rest[start..i].trim();
                i += 1; // consume ']'

                if inner.is_empty() {
                    return Err(AirlockError::InvalidQuery(format!(
                        "empty bracket '[]' in JSONPath '{path}'"
                    )));
                }
                if inner == "*" {
                    segments.push(JsonPathSegment::Wildcard);
                } else if (inner.starts_with('\'') && inner.ends_with('\'') && inner.len() >= 2)
                    || (inner.starts_with('"') && inner.ends_with('"') && inner.len() >= 2)
                {
                    let unquoted = &inner[1..inner.len() - 1];
                    segments.push(JsonPathSegment::Key(unquoted.to_string()));
                } else {
                    let idx: usize = inner.parse().map_err(|_| {
                        AirlockError::InvalidQuery(format!(
                            "invalid array index '{inner}' in JSONPath '{path}'"
                        ))
                    })?;
                    segments.push(JsonPathSegment::Index(idx));
                }
            }
            _ => {
                return Err(AirlockError::InvalidQuery(format!(
                    "unexpected character '{}' in JSONPath '{path}'",
                    bytes[i] as char
                )));
            }
        }
    }

    Ok(segments)
}

/// Evaluates a slice of [`JsonPathSegment`] items against a [`serde_json::Value`].
fn evaluate_jsonpath<'a>(root: &'a Value, segments: &[JsonPathSegment]) -> Vec<&'a Value> {
    let mut current = vec![root];
    for seg in segments {
        let mut next = Vec::new();
        for val in current {
            match (seg, val) {
                (JsonPathSegment::Key(k), Value::Object(map)) => {
                    if let Some(child) = map.get(k) {
                        next.push(child);
                    }
                }
                (JsonPathSegment::Index(idx), Value::Array(arr)) => {
                    if let Some(child) = arr.get(*idx) {
                        next.push(child);
                    }
                }
                (JsonPathSegment::Wildcard, Value::Array(arr)) => {
                    next.extend(arr.iter());
                }
                (JsonPathSegment::Wildcard, Value::Object(map)) => {
                    next.extend(map.values());
                }
                _ => {}
            }
        }
        if next.is_empty() {
            return Vec::new();
        }
        current = next;
    }
    current
}

/// Formats a single matched [`serde_json::Value`] cleanly for query output.
fn format_json_value(val: &Value) -> String {
    match val {
        Value::String(s) => s.clone(),
        Value::Null => "null".to_string(),
        Value::Bool(b) => b.to_string(),
        Value::Number(n) => n.to_string(),
        _ => serde_json::to_string(val).unwrap_or_default(),
    }
}

/// Mode 3: Executes `section:<header_substring>` against Markdown or text/log artifacts.
fn execute_section_query(
    artifact: &Artifact,
    original_query: &str,
    target_header: &str,
) -> Result<ArtifactQueryResult, AirlockError> {
    if target_header.is_empty() {
        return Err(AirlockError::InvalidQuery(
            "section query header substring must not be empty".to_string(),
        ));
    }

    let text = String::from_utf8_lossy(&artifact.raw_payload);
    let lines: Vec<&str> = text.lines().collect();
    let target_lower = target_header.to_lowercase();

    // Pass 1: Search Markdown ATX headings (`#` .. `######`).
    let mut matched_start: Option<(usize, usize)> = None;
    let mut matched_end = lines.len();

    for (idx, line) in lines.iter().enumerate() {
        if let Some((level, title)) = parse_markdown_heading(line) {
            if let Some((_, start_level)) = matched_start {
                if level <= start_level {
                    matched_end = idx;
                    break;
                }
            } else if title.to_lowercase().contains(&target_lower) {
                matched_start = Some((idx, level));
            }
        }
    }

    if let Some((start_idx, _)) = matched_start {
        let matched_content = lines[start_idx..matched_end].join("\n");
        return Ok(ArtifactQueryResult {
            artifact_id: artifact.id.clone(),
            query: original_query.to_string(),
            matched_content,
            provenance: format!(
                "artifact:{}#section:{}(L{}-L{})",
                artifact.id,
                target_header,
                start_idx + 1,
                matched_end
            ),
        });
    }

    // Pass 2: Search plain-text / log section headers (`[SECTION]`, `=== Section ===`).
    let mut text_start: Option<usize> = None;
    let mut text_end = lines.len();
    for (idx, line) in lines.iter().enumerate() {
        let trimmed = line.trim();
        let is_section_header = (trimmed.starts_with("===") && trimmed.ends_with("==="))
            || (trimmed.starts_with('[') && trimmed.ends_with(']') && trimmed.len() > 2);
        if is_section_header {
            if text_start.is_some() {
                text_end = idx;
                break;
            } else if trimmed.to_lowercase().contains(&target_lower) {
                text_start = Some(idx);
            }
        }
    }

    if let Some(start_idx) = text_start {
        let matched_content = lines[start_idx..text_end].join("\n");
        return Ok(ArtifactQueryResult {
            artifact_id: artifact.id.clone(),
            query: original_query.to_string(),
            matched_content,
            provenance: format!(
                "artifact:{}#section:{}(L{}-L{})",
                artifact.id,
                target_header,
                start_idx + 1,
                text_end
            ),
        });
    }

    Err(AirlockError::InvalidQuery(format!(
        "section matching '{target_header}' not found in artifact '{}'",
        artifact.id
    )))
}

/// Mode 4: Executes `regex:<pattern>` using a bounded linear-time automaton.
fn execute_regex_query(
    artifact: &Artifact,
    original_query: &str,
    pattern: &str,
) -> Result<ArtifactQueryResult, AirlockError> {
    if pattern.is_empty() {
        return Err(AirlockError::InvalidQuery(
            "regex pattern must not be empty".to_string(),
        ));
    }
    if pattern.len() > MAX_REGEX_PATTERN_LEN {
        return Err(AirlockError::InvalidQuery(format!(
            "regex pattern length ({}) exceeds maximum allowed ({MAX_REGEX_PATTERN_LEN} bytes)",
            pattern.len()
        )));
    }

    // SECURITY: Compile regex with strict NFA/DFA memory caps and AST nesting limits
    // via Rust's linear-time `regex` engine to prevent ReDoS (CWE-1333, OWASP ASVS V5.1).
    let compiled = RegexBuilder::new(pattern)
        .size_limit(MAX_REGEX_SIZE_BYTES)
        .dfa_size_limit(MAX_REGEX_SIZE_BYTES)
        .nest_limit(32)
        .build()
        .map_err(|err| {
            AirlockError::InvalidQuery(format!(
                "invalid or unsafe regex pattern '{pattern}': {err}"
            ))
        })?;

    let text = String::from_utf8_lossy(&artifact.raw_payload);
    let mut matched_lines = Vec::new();
    for line in text.lines() {
        if compiled.is_match(line) {
            matched_lines.push(line);
            if matched_lines.len() >= MAX_REGEX_MATCH_LINES {
                break;
            }
        }
    }

    let match_count = matched_lines.len();
    let matched_content = matched_lines.join("\n");

    Ok(ArtifactQueryResult {
        artifact_id: artifact.id.clone(),
        query: original_query.to_string(),
        matched_content,
        provenance: format!(
            "artifact:{}#regex:{}(matches={})",
            artifact.id, pattern, match_count
        ),
    })
}

/// Converts a byte slice into a lowercase hexadecimal string.
fn bytes_to_hex(bytes: &[u8]) -> String {
    const HEX_CHARS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX_CHARS[(b >> 4) as usize] as char);
        out.push(HEX_CHARS[(b & 0x0f) as usize] as char);
    }
    out
}

/// Returns the current Unix epoch timestamp in milliseconds.
fn current_unix_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_estimate_tokens_empty_and_short() {
        assert_eq!(estimate_tokens(""), 0);
        assert_eq!(estimate_tokens("   \n\t  "), 0);
        let short = "status: ok, count: 42";
        let count = estimate_tokens(short);
        assert!(
            count > 0 && count <= 10,
            "expected small token count, got {count}"
        );
    }

    #[test]
    fn test_ec01_passthrough_at_and_below_250_tokens() {
        let store = NexusStore::open_in_memory().expect("in-memory store");
        let airlock = Airlock::new();

        // Exactly 250 tokens -> must PassThrough (EC-01).
        let payload_250 = "word ".repeat(250);
        assert_eq!(estimate_tokens(&payload_250), 250);

        let outcome = airlock
            .intercept(
                "fs.read_file",
                r#"{"path":"small.txt"}"#,
                payload_250.as_bytes(),
                None,
                &store,
            )
            .expect("intercept 250 tokens");

        match outcome {
            AirlockOutcome::PassThrough { text, token_count } => {
                assert_eq!(token_count, 250);
                assert_eq!(text, payload_250);
            }
            AirlockOutcome::Intercepted { .. } => {
                panic!("expected PassThrough for 250 tokens, got Intercepted")
            }
        }
    }

    #[test]
    fn test_ec01_intercept_above_250_tokens_and_concept_map_budget() {
        let store = NexusStore::open_in_memory().expect("in-memory store");
        let airlock = Airlock::new();

        // 251 tokens -> must be Intercepted (EC-01).
        let payload_251 = "word ".repeat(251);
        assert_eq!(estimate_tokens(&payload_251), 251);

        let outcome = airlock
            .intercept(
                "fs.read_file",
                r#"{"path":"large.txt"}"#,
                payload_251.as_bytes(),
                None,
                &store,
            )
            .expect("intercept 251 tokens");

        match outcome {
            AirlockOutcome::Intercepted {
                artifact_id,
                concept_map,
                structure_map,
                byte_size,
                original_tokens,
                compressed_tokens,
            } => {
                assert_eq!(artifact_id.len(), 64);
                assert!(artifact_id.chars().all(|c| c.is_ascii_hexdigit()));
                assert_eq!(byte_size, payload_251.len());
                assert_eq!(original_tokens, 251);
                assert!(
                    (15..=45).contains(&compressed_tokens),
                    "expected ~30-token concept map, got {compressed_tokens}: {concept_map}"
                );
                assert!(concept_map.starts_with("[AIRLOCK artifact_id="));
                assert!(concept_map
                    .ends_with("Use artifact.query(artifact_id, query) to inspect slices."));
                assert_eq!(structure_map.kind, "text");

                // Verify lossless persistence in NexusStore.
                let stored = store
                    .get_artifact(&artifact_id, current_unix_ms())
                    .expect("get_artifact")
                    .expect("artifact must exist");
                assert_eq!(stored.raw_payload, payload_251.as_bytes());
                assert_eq!(stored.byte_size, payload_251.len());
            }
            AirlockOutcome::PassThrough { .. } => {
                panic!("expected Intercepted for 251 tokens, got PassThrough")
            }
        }
    }

    #[test]
    fn test_deterministic_sha256_hashing() {
        let store = NexusStore::open_in_memory().expect("in-memory store");
        let airlock = Airlock::with_threshold(10);
        let payload = "alpha ".repeat(50);

        let out1 = airlock
            .intercept(
                "db.query",
                r#"{"sql":"SELECT 1"}"#,
                payload.as_bytes(),
                None,
                &store,
            )
            .expect("intercept 1");
        let out2 = airlock
            .intercept(
                "db.query",
                r#"{"sql":"SELECT 1"}"#,
                payload.as_bytes(),
                None,
                &store,
            )
            .expect("intercept 2");

        let (
            AirlockOutcome::Intercepted {
                artifact_id: id1, ..
            },
            AirlockOutcome::Intercepted {
                artifact_id: id2, ..
            },
        ) = (out1, out2)
        else {
            panic!("expected Intercepted");
        };
        assert_eq!(id1, id2);
        assert_eq!(compute_args_hash(r#"{"sql":"SELECT 1"}"#).len(), 64);
    }

    #[test]
    fn test_json_structure_analysis_and_jsonpath_queries() {
        let store = NexusStore::open_in_memory().expect("in-memory store");
        let airlock = Airlock::with_threshold(10);

        let json_payload = serde_json::json!({
            "status": "success",
            "metadata": { "region": "us-east-1", "count": 3 },
            "items": [
                { "id": 101, "name": "nexus-core", "tags": ["rust", "sqlite"] },
                { "id": 102, "name": "nexus-airlock", "tags": ["sha256", "regex"] }
            ],
            "padding": "word ".repeat(300)
        })
        .to_string();

        let outcome = airlock
            .intercept(
                "api.fetch",
                r#"{"endpoint":"/items"}"#,
                json_payload.as_bytes(),
                None,
                &store,
            )
            .expect("intercept json");

        let AirlockOutcome::Intercepted {
            artifact_id,
            structure_map,
            concept_map,
            ..
        } = outcome
        else {
            panic!("expected Intercepted");
        };

        assert_eq!(structure_map.kind, "json");
        assert!(structure_map.json_keys.contains(&"items".to_string()));
        assert!(structure_map.json_keys.contains(&"metadata".to_string()));
        assert!(structure_map.json_keys.contains(&"status".to_string()));
        assert!(concept_map.contains("keys="));

        // Query with `jsonpath:$.items[1].name`
        let res1 = Airlock::query_artifact(&store, &artifact_id, "jsonpath:$.items[1].name", 1000)
            .expect("jsonpath query 1");
        assert_eq!(res1.matched_content, "nexus-airlock");
        assert!(res1.provenance.contains(&artifact_id));

        // Query with bare `$.metadata.region`
        let res2 = Airlock::query_artifact(&store, &artifact_id, "$.metadata.region", 1000)
            .expect("jsonpath query 2");
        assert_eq!(res2.matched_content, "us-east-1");

        // Query nested array index `$.items[0].tags[1]`
        let res3 = Airlock::query_artifact(&store, &artifact_id, "$.items[0].tags[1]", 1000)
            .expect("jsonpath query 3");
        assert_eq!(res3.matched_content, "sqlite");
    }

    #[test]
    fn test_markdown_structure_and_section_extraction() {
        let store = NexusStore::open_in_memory().expect("in-memory store");
        let airlock = Airlock::with_threshold(10);

        let md = format!(
            "# Architecture Overview\nIntro line 1\n## Data Airlock\nAirlock line A\nAirlock line B\n### Deep Subheading\nSub line C\n## Context Packer\nPacker line D\n{}",
            "extra ".repeat(260)
        );

        let outcome = airlock
            .intercept("docs.read", "{}", md.as_bytes(), None, &store)
            .expect("intercept markdown");

        let AirlockOutcome::Intercepted {
            artifact_id,
            structure_map,
            ..
        } = outcome
        else {
            panic!("expected Intercepted");
        };

        assert_eq!(structure_map.kind, "markdown");
        assert!(structure_map.headers.contains(&"Data Airlock".to_string()));
        assert!(structure_map
            .headers
            .contains(&"Context Packer".to_string()));

        // Extract `## Data Airlock` -> must include `### Deep Subheading` and stop before `## Context Packer`.
        let sec = Airlock::query_artifact(&store, &artifact_id, "section:Data Airlock", 1000)
            .expect("section query");
        assert!(sec.matched_content.contains("## Data Airlock"));
        assert!(sec.matched_content.contains("Airlock line A"));
        assert!(sec.matched_content.contains("### Deep Subheading"));
        assert!(!sec.matched_content.contains("## Context Packer"));
        assert!(!sec.matched_content.contains("Packer line D"));
    }

    #[test]
    fn test_lines_query_1_indexed_inclusive_and_bounds() {
        let store = NexusStore::open_in_memory().expect("in-memory store");
        let airlock = Airlock::with_threshold(5);

        let content = (1..=300)
            .map(|i| format!("Line number {i}"))
            .collect::<Vec<_>>()
            .join("\n");

        let AirlockOutcome::Intercepted { artifact_id, .. } = airlock
            .intercept("logs.tail", "{}", content.as_bytes(), None, &store)
            .expect("intercept lines")
        else {
            panic!("expected Intercepted");
        };

        let slice = Airlock::query_artifact(&store, &artifact_id, "lines:10-12", 1000)
            .expect("lines:10-12");
        assert_eq!(
            slice.matched_content,
            "Line number 10\nLine number 11\nLine number 12"
        );
        assert_eq!(slice.provenance, format!("artifact:{artifact_id}#L10-L12"));

        // Invalid 0-indexed start or inverted range must return InvalidQuery.
        assert!(matches!(
            Airlock::query_artifact(&store, &artifact_id, "lines:0-5", 1000),
            Err(AirlockError::InvalidQuery(_))
        ));
        assert!(matches!(
            Airlock::query_artifact(&store, &artifact_id, "lines:20-10", 1000),
            Err(AirlockError::InvalidQuery(_))
        ));
    }

    #[test]
    fn test_regex_query_and_redos_protection() {
        let store = NexusStore::open_in_memory().expect("in-memory store");
        let airlock = Airlock::with_threshold(5);

        let log_data = format!(
            "INFO: server started\nERROR [code=503]: upstream timeout\nWARN: high memory\nERROR [code=401]: unauthorized\n{}",
            "DEBUG: heartbeat ok\n".repeat(100)
        );

        let AirlockOutcome::Intercepted { artifact_id, .. } = airlock
            .intercept("logs.read", "{}", log_data.as_bytes(), None, &store)
            .expect("intercept logs")
        else {
            panic!("expected Intercepted");
        };

        let res =
            Airlock::query_artifact(&store, &artifact_id, r"regex:^ERROR \[code=\d+\]:", 1000)
                .expect("regex query");
        assert_eq!(
            res.matched_content,
            "ERROR [code=503]: upstream timeout\nERROR [code=401]: unauthorized"
        );

        // Oversized regex compilation (ReDoS attempt via huge repetition) must be rejected safely.
        let huge_pattern = format!("regex:(a+){{100,1000}}{}", "a{100,1000}".repeat(40));
        assert!(matches!(
            Airlock::query_artifact(&store, &artifact_id, &huge_pattern, 1000),
            Err(AirlockError::InvalidQuery(_))
        ));
    }

    #[test]
    fn test_ec06_not_found_expired_and_non_json_handling() {
        let store = NexusStore::open_in_memory().expect("in-memory store");
        let airlock = Airlock::with_threshold(5);

        // 1. Missing artifact -> NotFound.
        assert!(matches!(
            Airlock::query_artifact(&store, "deadbeef", "lines:1-5", 1000),
            Err(AirlockError::NotFound(_))
        ));

        // 2. Expired artifact -> Expired.
        let text = "plain text log line ".repeat(60);
        let AirlockOutcome::Intercepted { artifact_id, .. } = airlock
            .intercept("logs.get", "{}", text.as_bytes(), Some(5000), &store)
            .expect("intercept with ttl")
        else {
            panic!("expected Intercepted");
        };

        // Before expiration (now_ms = 2000 <= 5000): succeeds.
        assert!(Airlock::query_artifact(&store, &artifact_id, "lines:1-1", 2000).is_ok());

        // After expiration (now_ms = 6000 > 5000): returns AirlockError::Expired.
        assert!(matches!(
            Airlock::query_artifact(&store, &artifact_id, "lines:1-1", 6000),
            Err(AirlockError::Expired(_))
        ));

        // 3. JSONPath with array indexing on non-JSON artifact -> descriptive InvalidQuery.
        let AirlockOutcome::Intercepted {
            artifact_id: persistent_id,
            ..
        } = airlock
            .intercept("logs.get", r#"{"p":1}"#, text.as_bytes(), None, &store)
            .expect("intercept persistent")
        else {
            panic!("expected Intercepted");
        };

        assert!(matches!(
            Airlock::query_artifact(&store, &persistent_id, "$.items[0].name", 1000),
            Err(AirlockError::InvalidQuery(_))
        ));
    }

    #[test]
    fn test_binary_payload_lossless_interception() {
        let store = NexusStore::open_in_memory().expect("in-memory store");
        let airlock = Airlock::new();

        // Non-UTF-8 binary payload with null bytes and invalid UTF-8 sequences.
        let mut binary_data = vec![
            0x89, b'P', b'N', b'G', 0x0d, 0x0a, 0x1a, 0x0a, 0x00, 0xff, 0xfe,
        ];
        binary_data.extend(std::iter::repeat_n(0xab_u8, 1200));

        let outcome = airlock
            .intercept(
                "fs.read_binary",
                r#"{"file":"image.png"}"#,
                &binary_data,
                None,
                &store,
            )
            .expect("intercept binary");

        let AirlockOutcome::Intercepted {
            artifact_id,
            structure_map,
            byte_size,
            ..
        } = outcome
        else {
            panic!("binary payload must be Intercepted");
        };

        assert_eq!(structure_map.kind, "binary");
        assert_eq!(byte_size, binary_data.len());

        let stored = store
            .get_artifact(&artifact_id, 1000)
            .expect("get binary artifact")
            .expect("binary artifact exists");
        assert_eq!(stored.raw_payload, binary_data);
    }

    #[test]
    fn test_vision_image_magic_bytes_and_dimensions_extraction() {
        let store = NexusStore::open_in_memory().expect("in-memory store");
        let airlock = Airlock::new();

        // Build a valid PNG header with IHDR 640x480 + null byte so it is routed as binary
        let mut png = vec![0x89, b'P', b'N', b'G', 0x0d, 0x0a, 0x1a, 0x0a];
        png.extend_from_slice(&13u32.to_be_bytes()); // IHDR length
        png.extend_from_slice(b"IHDR");
        png.extend_from_slice(&640u32.to_be_bytes());
        png.extend_from_slice(&480u32.to_be_bytes());
        png.extend_from_slice(&[8, 6, 0, 0, 0]);
        png.resize(512, 0);

        let AirlockOutcome::Intercepted {
            structure_map,
            concept_map,
            ..
        } = airlock
            .intercept("vision.capture", r#"{"display":0}"#, &png, None, &store)
            .expect("intercept png")
        else {
            panic!("expected Intercepted");
        };

        assert_eq!(structure_map.kind, "binary");
        assert!(structure_map
            .headers
            .contains(&"mime:image/png".to_string()));
        assert!(structure_map
            .headers
            .contains(&"dimensions:640x480".to_string()));
        assert!(concept_map.contains("mime:image/png"));
        assert!(concept_map.contains("dimensions:640x480"));
    }

    #[test]
    fn test_data_uri_base64_png_magic_and_dimensions() {
        let store = NexusStore::open_in_memory().expect("in-memory store");
        let airlock = Airlock::with_threshold(16);

        // PNG 320x240 base64 prefix padded beyond threshold
        // Header bytes: 89 50 4E 47 0D 0A 1A 0A | 00 00 00 0D | 49 48 44 52 | 00 00 01 40 (320) | 00 00 00 F0 (240)
        // Base64 of those 24 bytes: iVBORw0KGgoAAAANSUhEUgAAAUAAAADw
        let data_uri = format!(
            "data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAUAAAADw{}",
            "A".repeat(400)
        );
        let AirlockOutcome::Intercepted {
            structure_map,
            concept_map,
            ..
        } = airlock
            .intercept(
                "vision.image",
                r#"{"sha256":"abc"}"#,
                data_uri.as_bytes(),
                None,
                &store,
            )
            .expect("intercept data uri")
        else {
            panic!("expected Intercepted");
        };
        assert_eq!(structure_map.kind, "image_data_uri");
        assert!(structure_map
            .headers
            .contains(&"mime:image/png".to_string()));
        assert!(structure_map
            .headers
            .contains(&"dimensions:320x240".to_string()));
        assert!(concept_map.contains("dimensions:320x240"));
    }

    #[test]
    fn test_bmp_magic_and_dimensions() {
        let mut bmp = vec![b'B', b'M'];
        bmp.resize(256, 0);
        bmp[18..22].copy_from_slice(&128i32.to_le_bytes());
        bmp[22..26].copy_from_slice(&(-96i32).to_le_bytes()); // top-down DIB height
        let hdrs = inspect_binary_magic_headers(&bmp);
        assert!(hdrs.contains(&"mime:image/bmp".to_string()));
        assert!(hdrs.contains(&"dimensions:128x96".to_string()));
    }
}

/// Inspects binary magic headers (`PNG`, `JPEG`, `GIF`, `WEBP`, `BMP`, `PDF`) and extracts
/// MIME type and pixel dimensions when present without decoding full image streams (`F-24`, `CWE-125`).
fn inspect_binary_magic_headers(raw_payload: &[u8]) -> Vec<String> {
    let mut headers = Vec::new();
    if raw_payload.starts_with(&[0x89, b'P', b'N', b'G', 0x0d, 0x0a, 0x1a, 0x0a]) {
        headers.push("mime:image/png".to_string());
        if raw_payload.len() >= 24 && &raw_payload[12..16] == b"IHDR" {
            let w = u32::from_be_bytes([
                raw_payload[16],
                raw_payload[17],
                raw_payload[18],
                raw_payload[19],
            ]);
            let h = u32::from_be_bytes([
                raw_payload[20],
                raw_payload[21],
                raw_payload[22],
                raw_payload[23],
            ]);
            if w > 0 && h > 0 {
                headers.push(format!("dimensions:{w}x{h}"));
            }
        }
    } else if raw_payload.starts_with(&[0xFF, 0xD8, 0xFF]) {
        headers.push("mime:image/jpeg".to_string());
        // Fourth mode CAP-441 (2026-12-07): JPEG dimensions from the first SOFn frame header.
        if let Some((w, h)) = jpeg_dimensions(raw_payload) {
            headers.push(format!("dimensions:{w}x{h}"));
        }
    } else if raw_payload.starts_with(b"GIF87a") || raw_payload.starts_with(b"GIF89a") {
        headers.push("mime:image/gif".to_string());
        if raw_payload.len() >= 10 {
            let w = u16::from_le_bytes([raw_payload[6], raw_payload[7]]);
            let h = u16::from_le_bytes([raw_payload[8], raw_payload[9]]);
            if w > 0 && h > 0 {
                headers.push(format!("dimensions:{w}x{h}"));
            }
        }
    } else if raw_payload.len() >= 12
        && &raw_payload[0..4] == b"RIFF"
        && &raw_payload[8..12] == b"WEBP"
    {
        headers.push("mime:image/webp".to_string());
        // Fourth mode CAP-441 (2026-12-07): WEBP dimensions from the VP8 / VP8L / VP8X chunk.
        if let Some((w, h)) = webp_dimensions(raw_payload) {
            headers.push(format!("dimensions:{w}x{h}"));
        }
    } else if raw_payload.starts_with(b"BM") && raw_payload.len() >= 26 {
        headers.push("mime:image/bmp".to_string());
        let w = i32::from_le_bytes([
            raw_payload[18],
            raw_payload[19],
            raw_payload[20],
            raw_payload[21],
        ]);
        let h = i32::from_le_bytes([
            raw_payload[22],
            raw_payload[23],
            raw_payload[24],
            raw_payload[25],
        ])
        .saturating_abs();
        if w > 0 && h > 0 {
            headers.push(format!("dimensions:{w}x{h}"));
        }
    } else if raw_payload.starts_with(b"%PDF-") {
        headers.push("mime:application/pdf".to_string());
    }
    headers
}

/// Reads JPEG pixel dimensions from the first start-of-frame (`SOF0`..`SOF15`, except `DHT`
/// `0xC4`, `JPG` `0xC8` and `DAC` `0xCC`) marker segment, walking marker lengths from the start.
///
/// # Security
/// Untrusted bytes: every read is bounds checked with `get`, the walk is capped at 1,024 segments
/// and must make progress, so a crafted file cannot loop or read out of bounds (`CWE-125`,
/// `CWE-835`, `CWE-400`). Returns `None` when no valid frame header is found.
fn jpeg_dimensions(b: &[u8]) -> Option<(u16, u16)> {
    let mut i = 2usize;
    for _ in 0..1024 {
        // Skip fill bytes before a marker.
        while b.get(i) == Some(&0xFF) && b.get(i + 1) == Some(&0xFF) {
            i += 1;
        }
        if *b.get(i)? != 0xFF {
            return None;
        }
        let m = *b.get(i + 1)?;
        // Standalone markers carry no length.
        if (0xD0..=0xD9).contains(&m) || m == 0x01 {
            i += 2;
            continue;
        }
        let len = u16::from_be_bytes([*b.get(i + 2)?, *b.get(i + 3)?]) as usize;
        if len < 2 {
            return None;
        }
        if (0xC0..=0xCF).contains(&m) && !matches!(m, 0xC4 | 0xC8 | 0xCC) {
            let h = u16::from_be_bytes([*b.get(i + 5)?, *b.get(i + 6)?]);
            let w = u16::from_be_bytes([*b.get(i + 7)?, *b.get(i + 8)?]);
            return (w > 0 && h > 0).then_some((w, h));
        }
        if m == 0xDA {
            // Start of scan before any frame header: malformed.
            return None;
        }
        i = i.checked_add(2 + len)?;
    }
    None
}

/// Reads WEBP canvas dimensions from the first chunk: `VP8 ` (lossy key frame), `VP8L`
/// (lossless, 14-bit sizes) or `VP8X` (extended, 24-bit sizes).
///
/// # Security
/// Fixed offsets only, each read bounds checked; signatures are verified before sizes are
/// trusted (`CWE-125`, `CWE-20`).
fn webp_dimensions(b: &[u8]) -> Option<(u32, u32)> {
    let fourcc = b.get(12..16)?;
    let (w, h) = match fourcc {
        b"VP8 " => {
            // Frame tag (3 bytes) then the key-frame start code 9d 01 2a.
            if b.get(23..26)? != [0x9d, 0x01, 0x2a] {
                return None;
            }
            let w = u16::from_le_bytes([*b.get(26)?, *b.get(27)?]) & 0x3fff;
            let h = u16::from_le_bytes([*b.get(28)?, *b.get(29)?]) & 0x3fff;
            (w as u32, h as u32)
        }
        b"VP8L" => {
            if *b.get(20)? != 0x2f {
                return None;
            }
            let bits = u32::from_le_bytes([*b.get(21)?, *b.get(22)?, *b.get(23)?, *b.get(24)?]);
            ((bits & 0x3fff) + 1, ((bits >> 14) & 0x3fff) + 1)
        }
        b"VP8X" => {
            let w = u32::from_le_bytes([*b.get(24)?, *b.get(25)?, *b.get(26)?, 0]) + 1;
            let h = u32::from_le_bytes([*b.get(27)?, *b.get(28)?, *b.get(29)?, 0]) + 1;
            (w, h)
        }
        _ => return None,
    };
    (w > 0 && h > 0).then_some((w, h))
}

/// Inspects `data:image/<subtype>;base64,...` URIs without decoding the full payload (`F-24`, `CWE-125`).
/// Decodes at most the first 64 base64 characters (48 binary bytes) to verify MIME & pixel dimensions.
fn inspect_data_uri_image_headers(trimmed: &str) -> Option<Vec<String>> {
    let rest = trimmed.strip_prefix("data:image/")?;
    let window_end = rest
        .char_indices()
        .map(|(idx, _)| idx)
        .take_while(|&idx| idx <= 64)
        .last()
        .unwrap_or(0);
    let header_window = &rest[..window_end];
    let semi = header_window.find(";base64,")?;
    let subtype = &header_window[..semi];
    if subtype.is_empty() || subtype.len() > 24 {
        return None;
    }

    let declared_mime = format!("mime:image/{}", sanitize_map_token(subtype));
    let mut headers = vec![declared_mime.clone()];

    let b64_payload = &rest[semi + ";base64,".len()..];
    let decoded_prefix = decode_base64_prefix(b64_payload, 64);
    if !decoded_prefix.is_empty() {
        for magic_hdr in inspect_binary_magic_headers(&decoded_prefix) {
            if magic_hdr != declared_mime && !headers.contains(&magic_hdr) {
                headers.push(magic_hdr);
            }
        }
    }
    Some(headers)
}

#[allow(clippy::duplicated_attributes)] // RRB-071: style lint accepted, rewriting this code is out of scope for a formatting pass
fn decode_base64_prefix(input: &str, max_clean_chars: usize) -> Vec<u8> {
    #[allow(clippy::if_same_then_else)] // RRB-071: style lint accepted, rewriting this code is out of scope for a formatting pass
    #[allow(clippy::if_same_then_else)] // RRB-071: style lint accepted, rewriting this code is out of scope for a formatting pass
    #[allow(clippy::if_same_then_else)] // RRB-071: style lint accepted, rewriting this code is out of scope for a formatting pass
    #[allow(clippy::if_same_then_else)] // RRB-071: style lint accepted, rewriting this code is out of scope for a formatting pass
    #[allow(clippy::if_same_then_else)] // RRB-071: style lint accepted, rewriting this code is out of scope for a formatting pass
    #[allow(clippy::if_same_then_else)] // RRB-071: style lint accepted, rewriting this code is out of scope for a formatting pass
    #[allow(clippy::if_same_then_else)] // RRB-071: style lint accepted, rewriting this code is out of scope for a formatting pass
    #[allow(clippy::if_same_then_else)] // RRB-071: style lint accepted, rewriting this code is out of scope for a formatting pass
    #[allow(clippy::if_same_then_else)] // RRB-071: style lint accepted, rewriting this code is out of scope for a formatting pass
    #[allow(clippy::if_same_then_else)] // RRB-071: style lint accepted, rewriting this code is out of scope for a formatting pass
    #[allow(clippy::if_same_then_else)] // RRB-071: style lint accepted, rewriting this code is out of scope for a formatting pass
    #[allow(clippy::if_same_then_else)] // RRB-071: style lint accepted, rewriting this code is out of scope for a formatting pass
    #[allow(clippy::if_same_then_else)] // RRB-071: style lint accepted, rewriting this code is out of scope for a formatting pass
    fn val(b: u8) -> Option<u8> {
        match b {
            b'A'..=b'Z' => Some(b - b'A'),
            b'a'..=b'z' => Some(b - b'a' + 26),
            b'0'..=b'9' => Some(b - b'0' + 52),
            b'+' | b'-' => Some(62),
            b'/' | b'_' => Some(63),
            _ => None,
        }
    }

    let mut clean: Vec<u8> = Vec::with_capacity(max_clean_chars);
    for &b in input.as_bytes() {
        if b.is_ascii_whitespace() {
            continue;
        }
        if b == b'=' || val(b).is_some() {
            clean.push(b);
        } else {
            break;
        }
        if clean.len() >= max_clean_chars {
            break;
        }
    }

    let mut out = Vec::new();
    for chunk in clean.chunks(4) {
        if chunk.len() < 2 {
            break;
        }
        let Some(a) = val(chunk[0]) else { break };
        let Some(b) = val(chunk[1]) else { break };
        out.push((a << 2) | (b >> 4));
        if chunk.len() >= 3 && chunk[2] != b'=' {
            if let Some(c) = val(chunk[2]) {
                out.push((b << 4) | (c >> 2));
                if chunk.len() == 4 && chunk[3] != b'=' {
                    if let Some(d) = val(chunk[3]) {
                        out.push((c << 6) | d);
                    }
                }
            }
        }
    }
    out
}

/// Removes invisible Unicode tag characters (U+E0000..=U+E007F), bidirectional embedding,
/// override and isolate controls (U+202A..=U+202E, U+2066..=U+2069), the Arabic letter mark
/// (U+061C), the zero-width space (U+200B), the LRM / RLM marks (U+200E, U+200F) and the BOM
/// (U+FEFF) from text bound for a model's context (fourth mode CAP-381). The zero-width
/// joiner / non-joiner (U+200C, U+200D) are kept: emoji sequences and several scripts need them.
///
/// # Security
/// Defends against hidden-instruction and Trojan Source attacks in tool output
/// (CVE-2021-42574 class, CWE-1007, OWASP LLM01). Visible text is unchanged.
pub fn strip_invisible_controls(text: &str) -> String {
    text.chars()
        .filter(|c| {
            let u = *c as u32;
            !((0xE0000..=0xE007F).contains(&u)
                || (0x202A..=0x202E).contains(&u)
                || (0x2066..=0x2069).contains(&u)
                || u == 0x200B
                || u == 0x200E
                || u == 0x200F
                || u == 0x061C
                || u == 0xFEFF)
        })
        .collect()
}

#[cfg(test)]
mod utf8_boundary_tests {
    use super::inspect_data_uri_image_headers;

    #[test]
    fn test_data_uri_header_handles_multibyte_utf8_at_64_byte_boundary() {
        // Construct a data:image/ URI whose subtype contains multi-byte UTF-8 straddling byte index 64.
        let pad = "😀".repeat(20); // 80 bytes of 4-byte UTF-8 chars
        let uri = format!("data:image/png{pad};base64,iVBORw0KGgo=");
        assert!(inspect_data_uri_image_headers(&uri).is_none());

        let valid_uri = "data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAAB";
        let headers = inspect_data_uri_image_headers(valid_uri).expect("valid png data uri");
        assert!(headers.iter().any(|h| h == "mime:image/png"));
    }
}
