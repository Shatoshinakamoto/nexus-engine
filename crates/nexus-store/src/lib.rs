// =============================================================================
// File: crates/nexus-store/src/lib.rs
// Purpose: Unified Transactional SQLite State & Hybrid Retrieval Store (`F-03`,
//          `F-09`, `F-12`) for the NEXUS Engine Track 1 runtime. Manages the 5
//          core tables (`artifacts`, `episodic_memories`, `task_nodes`,
//          `task_edges`, `tool_cards`), synchronized FTS5 virtual tables
//          (`episodic_memories_fts`, `tool_cards_fts`), little-endian float32
//          vector `BLOB` embeddings, deterministic local feature-hashed
//          embeddings, and hybrid BM25 + cosine similarity rank fusion for
//          `memory.recall` and `ToolCard` engram routing.
// Inputs:
//   - Structured domain records (`Artifact`, `EpisodicMemory`, `TaskNode`,
//     `TaskEdge`, `ToolCard`) and untrusted search queries (`&str`) from model
//     virtual tool invocations or MCP gateway registration.
// Outputs:
//   - Ranked `ScoredMemory` slices bounded by `budget_tokens` (`EC-07`),
//     top-k `ScoredToolCard` engrams with low-confidence detection (`EC-02`),
//     session Task State Graphs, and lossless `Artifact` payloads.
// Trust Boundaries:
//   - Untrusted LLM tool-call arguments, user prompts, and external MCP server
//     metadata crossing into persistent SQLite storage and FTS5 index queries.
// Security Controls:
//   - CWE-89 (SQL Injection) & OWASP ASVS L2 V5.3.4 / DISA STIG APSC-DV-002510:
//     Every SQL statement uses parameterized `?1, ?2, ...` bindings via
//     `rusqlite::params!`; FTS5 `MATCH` queries are sanitized through an
//     alphanumeric token allow-list before parameterized binding.
//   - CWE-20 (Improper Input Validation) & NIST SP 800-53 SI-10 / STIG
//     APSC-DV-002540: Enforces strict allow-list validation on `entry_type`,
//     `node_type`, `status`, `relation`, `side_effect_level`, and closed-interval
//     `confidence` (`[0.0, 1.0]`) both in Rust and in SQLite `CHECK` constraints.
//   - NIST SP 800-53 SC-28 (Protection of Information at Rest): Enables
//     `PRAGMA foreign_keys = ON;` and `PRAGMA journal_mode = WAL;` for
//     referential integrity and crash-safe atomic transactions.
//   - CWE-400 (Uncontrolled Resource Consumption): Enforces `budget_tokens`
//     ceilings during `recall_memories` (`EC-07`) and `top_k` bounds during
//     `route_tools`.
// Dependencies:
//   - `rusqlite` (`0.32.1`, features `["bundled", "fts5"]`): Memory-safe SQLite
//     bindings with compiled FTS5 extension.
//   - `serde` / `serde_json`: Structured serialization.
//   - `thiserror`: Structured error reporting without leaking internal state.
// =============================================================================

pub mod audit_chain;
#[cfg(feature = "sqlite-nx")]
pub mod capsule;
/// Owner-gated connection cell: atomic transitions and SLA deadlines (fourth mode Domain VII profiles).
pub mod conncell;
/// Multi-agent coordination on the task graph (fourth mode CAP-418..420): CAS, leases, hypothesis gate.
pub mod coordination;
pub mod degradation;
pub mod failure_memory;
/// Fourth-mode embedded database engine (Domain VII); opt-in with the `sqlite-nx` feature.
#[cfg(feature = "sqlite-nx")]
pub mod sqlite_nx;
/// Database telemetry bus (CAP-1286..1293): off by default, streamed by the proxy over SSE.
pub mod telemetry;
/// Durable job/task/event ledger for the workflow-v1 runtime (persistence only).
pub mod workflow;

use std::collections::{BTreeSet, HashMap, HashSet};
use std::path::Path;

pub use failure_memory::{
    OsFailureMemory, ALLOWED_FAILURE_OS_TARGETS, MAX_FAILURE_MEMORY_QUERY_LIMIT,
};
use rusqlite::{params, Connection, OptionalExtension, TransactionBehavior};
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Default embedding vector dimensionality when generating deterministic local embeddings.
pub const DEFAULT_EMBEDDING_DIMS: usize = 64;

/// Low-confidence threshold for Hybrid Tool Routing (`EC-02`).
pub const LOW_ROUTING_CONFIDENCE_THRESHOLD: f64 = 0.15;

/// Allow-listed values for `episodic_memories.entry_type` (`CWE-20`).
const ALLOWED_ENTRY_TYPES: &[&str] = &["fact", "observation", "summary", "decision", "artifact"];

/// Allow-listed values for `task_nodes.node_type` (`CWE-20`).
const ALLOWED_NODE_TYPES: &[&str] = &[
    "Goal",
    "Subgoal",
    "Constraint",
    "Fact",
    "Artifact",
    "ToolCall",
    "Observation",
    "Decision",
    "Error",
];

/// Allow-listed values for `task_nodes.status` (`CWE-20`).
const ALLOWED_TASK_STATUSES: &[&str] = &["active", "completed", "pruned", "failed"];

/// Allow-listed values for `task_edges.relation` (`CWE-20`).
const ALLOWED_EDGE_RELATIONS: &[&str] = &[
    "depends_on",
    "derived_from",
    "produced_by",
    "contradicts",
    "supports",
    "supersedes",
];

/// Allow-listed values for `tool_cards.side_effect_level` (`CWE-20`).
const ALLOWED_SIDE_EFFECT_LEVELS: &[&str] = &["readonly", "write", "destructive"];

/// Structured errors returned by [`NexusStore`] operations.
///
/// # Security
/// Fails closed without leaking raw internal memory addresses or system stack
/// traces (`CLAUDE.md` §3, `CWE-209`).
#[derive(Debug, Error)]
pub enum StoreError {
    /// Underlying SQLite database error.
    #[error("SQLite storage error: {0}")]
    Sqlite(#[from] rusqlite::Error),

    /// JSON serialization or deserialization error.
    #[error("JSON serialization error: {0}")]
    Json(#[from] serde_json::Error),

    /// Input validation failure against allow-list constraints (`CWE-20`).
    #[error("Input validation error: {0}")]
    Validation(String),

    /// Invalid or corrupted float32 embedding byte buffer.
    #[error("Invalid embedding buffer: {0}")]
    InvalidEmbedding(String),

    /// Requested record was not found.
    #[error("Record not found: {0}")]
    NotFound(String),
}

/// Lossless raw tool execution output archived by the Data Airlock (`artifacts` table).
///
/// # Security
/// Persisted using parameterized `BLOB` bindings (`CWE-89`) with optional `ttl`
/// expiration enforcement.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Artifact {
    /// Deterministic SHA-256 hex digest or unique identifier of the artifact.
    pub id: String,
    /// Name of the MCP or virtual tool that produced the output.
    pub tool_name: String,
    /// SHA-256 hex digest of the normalized execution arguments.
    pub args_hash: String,
    /// Complete, uncompressed raw payload bytes.
    pub raw_payload: Vec<u8>,
    /// Exact payload length in bytes (`raw_payload.len()`).
    pub byte_size: usize,
    /// JSON string describing structural outline (keys, line counts, section headers).
    pub structure_map: String,
    /// Creation timestamp in Unix epoch milliseconds.
    pub created_at: i64,
    /// Optional expiration epoch in milliseconds (`None` if persistent).
    pub ttl: Option<i64>,
}

/// Historical context entry stored in the `episodic_memories` table.
///
/// # Security
/// `entry_type` is validated against `ALLOWED_ENTRY_TYPES` and `confidence` is
/// restricted to `[0.0, 1.0]` (`CWE-20`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EpisodicMemory {
    /// Unique identifier for the memory entry.
    pub id: String,
    /// Logical session identifier scoping this memory.
    pub session_id: String,
    /// Allow-listed category: `'fact' | 'observation' | 'summary' | 'decision' | 'artifact'`.
    pub entry_type: String,
    /// Cleaned text content suitable for prompt injection.
    pub content: String,
    /// Optional foreign-key reference to `artifacts(id)` providing verifiable provenance.
    pub source_artifact_id: Option<String>,
    /// Confidence score in the closed interval `[0.0, 1.0]`.
    pub confidence: f64,
    /// Optional float32 vector embedding (`DEFAULT_EMBEDDING_DIMS` generated if `None`).
    pub embedding: Option<Vec<f32>>,
    /// Creation timestamp in Unix epoch milliseconds.
    pub created_at: i64,
}

/// Ranked episodic memory returned by [`NexusStore::recall_memories`] (`F-09`, `EC-07`).
///
/// # Security
/// Includes `token_estimate` so callers and `recall_memories` strictly bound
/// total recalled tokens within `budget_tokens` (`CWE-400`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ScoredMemory {
    /// Underlying episodic memory record.
    pub memory: EpisodicMemory,
    /// Hybrid fused relevance score in `[0.0, 1.0]`.
    pub score: f64,
    /// Normalized FTS5 BM25 keyword score component.
    pub bm25_score: f64,
    /// Cosine similarity score component in `[0.0, 1.0]`.
    pub vector_score: f64,
    /// Estimated token count of `memory.content`.
    pub token_estimate: usize,
}

impl std::ops::Deref for ScoredMemory {
    type Target = EpisodicMemory;
    fn deref(&self) -> &Self::Target {
        &self.memory
    }
}

/// Node in the session Task State Graph (`task_nodes` table).
///
/// # Security
/// `node_type` and `status` are validated against strict allow-lists (`CWE-20`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TaskNode {
    /// Unique task node identifier.
    pub id: String,
    /// Session identifier owning this node.
    pub session_id: String,
    /// Operational node type: `'Goal' | 'Subgoal' | 'Constraint' | 'Fact' | 'Artifact' | 'ToolCall' | 'Observation' | 'Decision' | 'Error'`.
    pub node_type: String,
    /// Execution status: `'active' | 'completed' | 'pruned' | 'failed'`.
    pub status: String,
    /// Concise textual summary of the node state.
    pub summary: String,
    /// Optional provenance pointer referencing a source `artifacts(id)` or `episodic_memories(id)`.
    pub provenance_id: Option<String>,
}

/// Directed edge between two [`TaskNode`]s in the Task State Graph (`task_edges` table).
///
/// # Security
/// Enforces foreign-key integrity to `task_nodes(id)` and allow-listed `relation`
/// types (`CWE-20`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TaskEdge {
    /// Origin `task_nodes(id)`.
    pub source_id: String,
    /// Destination `task_nodes(id)`.
    pub target_id: String,
    /// Relationship type: `'depends_on' | 'derived_from' | 'produced_by' | 'contradicts' | 'supports' | 'supersedes'`.
    pub relation: String,
}

/// Pre-compiled compact MCP tool representation (`tool_cards` table).
///
/// # Security
/// `side_effect_level` is validated against `'readonly' | 'write' | 'destructive'`
/// to govern downstream caching and execution approval (`CWE-20`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ToolCard {
    /// Unique identifier formatted as `"server_name:tool_name"`.
    pub id: String,
    /// Source MCP server name.
    pub server_name: String,
    /// Executable tool name.
    pub tool_name: String,
    /// Comma-separated domain capability tags (e.g. `"fs.read,file,search"`).
    pub capability_tags: String,
    /// High-density `<= 15`-word description of the tool's purpose.
    pub one_line_purpose: String,
    /// Minified function signature string (e.g. `read_file(path: string) -> string`).
    pub compact_signature: String,
    /// Complete JSON Schema specification loaded lazily on demand.
    pub full_schema_json: String,
    /// Side-effect safety classification: `'readonly' | 'write' | 'destructive'`.
    pub side_effect_level: String,
    /// Optional float32 vector embedding of the tool description and tags.
    pub embedding: Option<Vec<f32>>,
}

/// Ranked tool card returned by [`NexusStore::route_tools`] (`F-12`, `EC-02`).
///
/// # Security
/// Exposes `low_confidence` when the fused routing score falls below
/// [`LOW_ROUTING_CONFIDENCE_THRESHOLD`] so callers can trigger fallback
/// discovery (`EC-02`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ScoredToolCard {
    /// Underlying pre-compiled tool card.
    pub card: ToolCard,
    /// Hybrid fused routing score in `[0.0, 1.0]`.
    pub score: f64,
    /// Normalized FTS5 BM25 keyword score component.
    pub bm25_score: f64,
    /// Cosine similarity score component in `[0.0, 1.0]`.
    pub vector_score: f64,
    /// Flag indicating routing score fell below [`LOW_ROUTING_CONFIDENCE_THRESHOLD`] (`EC-02`).
    pub low_confidence: bool,
}

impl std::ops::Deref for ScoredToolCard {
    type Target = ToolCard;
    fn deref(&self) -> &Self::Target {
        &self.card
    }
}

/// Aggregate table row counts returned by [`NexusStore::state_summary`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StateSummary {
    /// Total rows in `artifacts`.
    pub artifacts_count: usize,
    /// Total rows in `episodic_memories`.
    pub episodic_memories_count: usize,
    /// Total rows in `task_nodes`.
    pub task_nodes_count: usize,
    /// Total rows in `task_edges`.
    pub task_edges_count: usize,
    /// Total rows in `tool_cards`.
    pub tool_cards_count: usize,
}

/// Lightweight metadata view of an Airlock [`Artifact`] excluding heavy `raw_payload` BLOBs (`CWE-400`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArtifactSummary {
    pub id: String,
    pub tool_name: String,
    pub args_hash: String,
    pub byte_size: usize,
    pub structure_map: String,
    pub created_at: i64,
    pub ttl: Option<i64>,
}

/// SQLite engine and WAL storage statistics returned by [`NexusStore::database_stats`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DatabaseStats {
    pub page_count: u64,
    pub page_size: u64,
    pub freelist_count: u64,
    pub journal_mode: String,
    pub total_artifact_bytes: u64,
    pub active_sessions_count: usize,
}

/// Encodes a slice of `f32` values into a little-endian `BLOB` byte vector.
///
/// # Security
/// Uses fixed 4-byte IEEE-754 little-endian encoding with pre-allocated capacity
/// to avoid unaligned memory casts (`CWE-190`).
pub fn encode_embedding_blob(vec: &[f32]) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(vec.len().saturating_mul(4));
    for &val in vec {
        bytes.extend_from_slice(&val.to_le_bytes());
    }
    bytes
}

/// Decodes a little-endian `BLOB` byte slice back into a `Vec<f32>`.
///
/// # Errors
/// Returns [`StoreError::InvalidEmbedding`] if `bytes.len()` is not a multiple
/// of 4 bytes or if any decoded float is non-finite (`NaN` / `Inf`).
///
/// # Security
/// Validates buffer alignment and rejects `NaN`/`Inf` values that could poison
/// downstream cosine similarity rankings (`CWE-20`).
#[allow(unknown_lints, clippy::chunks_exact_to_as_chunks)] // Keep compatibility with the workspace Rust 1.75 MSRV.
pub fn decode_embedding_blob(bytes: &[u8]) -> Result<Vec<f32>, StoreError> {
    // SECURITY: Ensure byte buffer length is divisible by sizeof(f32) == 4 (CWE-20, CWE-125).
    let chunks = bytes.chunks_exact(4);
    if !chunks.remainder().is_empty() {
        return Err(StoreError::InvalidEmbedding(format!(
            "embedding BLOB length ({}) is not divisible by 4",
            bytes.len()
        )));
    }
    let mut vec = Vec::with_capacity(bytes.len() / 4);
    for chunk in chunks {
        let val = f32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
        if !val.is_finite() {
            return Err(StoreError::InvalidEmbedding(
                "embedding BLOB contains non-finite (NaN or Infinite) float32 value".to_string(),
            ));
        }
        vec.push(val);
    }
    Ok(vec)
}

/// Computes the cosine similarity between two `f32` embedding vectors in `[-1.0, 1.0]`.
///
/// # Security
/// Guards against zero-norm division (`CWE-369`) and non-finite inputs, returning
/// `0.0` safely when either vector is empty or has near-zero magnitude.
pub fn cosine_similarity(a: &[f32], b: &[f32]) -> f64 {
    let len = a.len().min(b.len());
    if len == 0 {
        return 0.0;
    }

    let mut dot = 0.0_f64;
    let mut norm_a = 0.0_f64;
    let mut norm_b = 0.0_f64;

    for i in 0..len {
        let va = a[i] as f64;
        let vb = b[i] as f64;
        if !va.is_finite() || !vb.is_finite() {
            return 0.0;
        }
        dot += va * vb;
        norm_a += va * va;
        norm_b += vb * vb;
    }

    // SECURITY: Prevent divide-by-zero on zero-magnitude vectors (CWE-369).
    let denom = norm_a.sqrt() * norm_b.sqrt();
    if denom <= 1e-12 {
        return 0.0;
    }

    (dot / denom).clamp(-1.0, 1.0)
}

/// Computes a deterministic, L2-normalized `f32` embedding vector of length `dims`
/// from `text` using multi-granular signed feature hashing (word unigrams, 4/5-char
/// morphological prefixes, word bigrams, and character 3-grams).
///
/// Used as a fast, zero-external-dependency local embedding generator when
/// upstream Ollama `/api/embed` is offline or in deterministic tests.
///
/// # Parameters
/// - `text`: Input text to embed.
/// - `dims`: Target dimensionality (e.g., [`DEFAULT_EMBEDDING_DIMS`] = `64`).
///
/// # Returns
/// L2-normalized `Vec<f32>` of length `dims` (`Vec::new()` if `dims == 0`).
///
/// # Security
/// Executes in bounded $O(N)$ time with fixed `dims` memory allocation (`CWE-400`).
pub fn compute_deterministic_embedding(text: &str, dims: usize) -> Vec<f32> {
    if dims == 0 {
        return Vec::new();
    }

    let mut vec = vec![0.0_f32; dims];
    let lower = text.to_lowercase();
    let words: Vec<&str> = lower
        .split(|c: char| !c.is_alphanumeric())
        .filter(|w| !w.is_empty())
        .take(2048)
        .collect();

    if words.is_empty() {
        vec[0] = 1.0;
        return vec;
    }

    let mut add_feature = |feat: &str, weight: f32| {
        let h = fnv1a_64(feat.as_bytes());
        let idx1 = (h as usize) % dims;
        let sign1 = if ((h >> 32) & 1) == 0 { 1.0 } else { -1.0 };
        vec[idx1] += sign1 * weight;

        let idx2 = ((h >> 16) as usize) % dims;
        let sign2 = if ((h >> 48) & 1) == 0 { 1.0 } else { -1.0 };
        vec[idx2] += sign2 * (weight * 0.5);
    };

    for (i, &w) in words.iter().enumerate() {
        // 1. Word unigram
        add_feature(w, 3.0);

        // 2. 4-char and 5-char morphological stems/prefixes
        let char_indices: Vec<(usize, char)> = w.char_indices().collect();
        if char_indices.len() >= 4 {
            let end4 = char_indices.get(4).map(|&(idx, _)| idx).unwrap_or(w.len());
            add_feature(&format!("p4:{}", &w[..end4]), 2.0);
        }
        if char_indices.len() >= 5 {
            let end5 = char_indices.get(5).map(|&(idx, _)| idx).unwrap_or(w.len());
            add_feature(&format!("p5:{}", &w[..end5]), 2.0);
        }

        // 3. Word bigram
        if i + 1 < words.len() {
            add_feature(&format!("bg:{}_{}", w, words[i + 1]), 1.5);
        }

        // 4. Character 3-grams (up to first 24 chars per word)
        if char_indices.len() >= 3 {
            let limit = char_indices.len().min(24);
            for c_idx in 0..=(limit - 3) {
                let start_b = char_indices[c_idx].0;
                let end_b = char_indices
                    .get(c_idx + 3)
                    .map(|&(idx, _)| idx)
                    .unwrap_or(w.len());
                add_feature(&format!("c3:{}", &w[start_b..end_b]), 0.75);
            }
        }
    }

    // L2 normalize the resulting vector
    let norm = vec
        .iter()
        .map(|&v| (v as f64) * (v as f64))
        .sum::<f64>()
        .sqrt() as f32;
    if norm > 1e-8 {
        for v in &mut vec {
            *v /= norm;
        }
    } else {
        vec[0] = 1.0;
    }

    vec
}

/// 64-bit FNV-1a hash helper for deterministic feature hashing.
fn fnv1a_64(bytes: &[u8]) -> u64 {
    let mut hash: u64 = 0xcbf29ce484222325;
    for &b in bytes {
        hash ^= b as u64;
        hash = hash.wrapping_mul(0x00000100000001b3);
    }
    hash
}

/// Estimates token count of a UTF-8 string for memory recall budgeting (`EC-07`).
fn estimate_memory_tokens(text: &str) -> usize {
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return 0;
    }
    let words = trimmed.split_whitespace().count();
    let estimated = (words as f64 * 1.15).ceil() as usize;
    estimated.max(1)
}

/// Share of a request's content words a tool card must contain to be a confident hit without a matching tag or name.
const MIN_WORD_COVERAGE: f64 = 0.4;

/// Words that say nothing about what a request is for.
const FILLER_WORDS: &[&str] = &[
    "a", "all", "an", "and", "any", "are", "as", "at", "be", "by", "can", "do", "for", "from",
    "get", "how", "i", "in", "into", "is", "it", "its", "me", "my", "need", "of", "on", "or",
    "our", "please", "some", "that", "the", "this", "to", "use", "using", "want", "what", "with",
    "you", "your",
];

/// The different words of `text` that carry meaning, lower-cased, without a plural `s`; at most 64 (CWE-400).
fn content_words(text: &str) -> BTreeSet<String> {
    text.split(|c: char| !c.is_alphanumeric())
        .map(str::to_lowercase)
        .filter(|w| !w.is_empty() && !FILLER_WORDS.contains(&w.as_str()))
        .map(|w| match w.strip_suffix('s') {
            Some(stem) if stem.chars().count() >= 3 && !stem.ends_with('s') => stem.to_string(),
            _ => w,
        })
        .take(64)
        .collect()
}

/// Share (0 to 1) of `words` that `text` contains; 0 for no words.
fn word_coverage(words: &BTreeSet<String>, text: &str) -> f64 {
    let have = content_words(text);
    let hits = words.iter().filter(|w| have.contains(*w)).count();
    hits as f64 / words.len().max(1) as f64
}

/// Sanitizes an arbitrary user or LLM search string into a safe FTS5 `MATCH`
/// disjunction expression (`"token1" OR "token2"`).
///
/// # Security
/// Strips all SQL/FTS5 syntax operators (`"`, `'`, `;`, `--`, `*`, `:`, `(`, `)`,
/// `^`, `-`) and reserved keywords (`AND`, `OR`, `NOT`, `NEAR`) so untrusted
/// input can never trigger FTS5 query parser errors or injection (`CWE-89`).
fn sanitize_fts5_query(raw_query: &str) -> Option<String> {
    // SECURITY: Allow-list only alphanumeric tokens and quote each token for FTS5 MATCH (CWE-89).
    let mut seen = BTreeSet::new();
    let mut quoted_tokens = Vec::new();

    for token in raw_query
        .split(|c: char| !c.is_alphanumeric() && c != '_')
        .map(|t| t.trim_matches('_').to_lowercase())
        .filter(|t| !t.is_empty())
    {
        if matches!(token.as_str(), "and" | "or" | "not" | "near") {
            continue;
        }
        if seen.insert(token.clone()) {
            quoted_tokens.push(format!("\"{token}\""));
            if quoted_tokens.len() >= 32 {
                break;
            }
        }
    }

    if quoted_tokens.is_empty() {
        None
    } else {
        Some(quoted_tokens.join(" OR "))
    }
}

/// Unified transactional SQLite state and hybrid retrieval store (`F-03`, `F-09`, `F-12`).
///
/// Wraps the SQLite connection in a `Mutex` so `NexusStore` is `Send + Sync` and
/// can be safely shared across async `axum` handlers in `nexus-proxy`.
#[derive(Debug)]
pub struct NexusStore {
    conn: conncell::ConnCell,
}

impl NexusStore {
    /// Opens or creates a persistent SQLite database file at `path`, enables
    /// `PRAGMA foreign_keys = ON;` and `PRAGMA journal_mode = WAL;`, and
    /// initializes all 5 core tables and 2 FTS5 virtual tables.
    ///
    /// # Parameters
    /// - `path`: Filesystem path to the SQLite database (e.g., `./nexus_state.db`).
    ///
    /// # Errors
    /// Returns [`StoreError::Sqlite`] if the file cannot be opened or schema
    /// initialization fails.
    ///
    /// # Security
    /// Enforces foreign-key constraints and WAL journaling for ACID integrity
    /// (`NIST SC-28`).
    pub fn open(path: impl AsRef<Path>) -> Result<Self, StoreError> {
        let conn = Connection::open(path)?;
        let store = Self {
            conn: conncell::ConnCell::new(conn),
        };
        store.initialize_schema()?;
        Ok(store)
    }

    /// Opens an isolated in-memory SQLite database (`:memory:`) with full schema
    /// and FTS5 initialization.
    ///
    /// # Security
    /// Provides complete session/test isolation with `PRAGMA foreign_keys = ON;`.
    pub fn open_in_memory() -> Result<Self, StoreError> {
        let conn = Connection::open_in_memory()?;
        let store = Self {
            conn: conncell::ConnCell::new(conn),
        };
        store.initialize_schema()?;
        Ok(store)
    }

    /// Opens a [`NexusStore`] at the path specified by the `NEXUS_DB_PATH`
    /// environment variable, defaulting to `"./nexus_state.db"` when unset.
    ///
    /// # Security
    /// Avoids hard-coded production paths by honoring environment configuration (`CLAUDE.md` §3).
    pub fn from_env() -> Result<Self, StoreError> {
        let db_path =
            std::env::var("NEXUS_DB_PATH").unwrap_or_else(|_| "./nexus_state.db".to_string());
        Self::open(db_path)
    }

    /// Computes a deterministic L2-normalized `f32` embedding vector of length `dims`.
    ///
    /// Exposed as an associated function on [`NexusStore`] per `PROJECT.md`
    /// §Interface Contracts 1 in addition to the crate-root function
    /// [`compute_deterministic_embedding`].
    ///
    /// # Security
    /// Bounded $O(N)$ local feature hashing (`CWE-400`).
    pub fn compute_deterministic_embedding(text: &str, dims: usize) -> Vec<f32> {
        compute_deterministic_embedding(text, dims)
    }

    /// Acquires the internal SQLite connection guard, recovering safely if a
    /// previous thread panicked while holding the lock.
    fn lock_conn(&self) -> std::sync::MutexGuard<'_, Connection> {
        // Owner-gated (transitions, conncell.rs); poisoned locks are recovered there.
        self.conn.lock()
    }

    /// Initializes SQLite PRAGMAs, the 5 core tables (`artifacts`,
    /// `episodic_memories`, `task_nodes`, `task_edges`, `tool_cards`), and the
    /// 2 FTS5 virtual tables (`episodic_memories_fts`, `tool_cards_fts`) with
    /// automatic synchronization triggers.
    fn initialize_schema(&self) -> Result<(), StoreError> {
        let conn = self.lock_conn();
        // SECURITY: Enable relational foreign-key enforcement and WAL crash resilience (NIST SC-28).
        conn.execute_batch(
            "
            PRAGMA foreign_keys = ON;
            PRAGMA journal_mode = WAL;
            PRAGMA synchronous = NORMAL;
            PRAGMA busy_timeout = 5000;

            CREATE TABLE IF NOT EXISTS artifacts (
                id TEXT PRIMARY KEY,
                tool_name TEXT NOT NULL,
                args_hash TEXT NOT NULL,
                raw_payload BLOB NOT NULL,
                byte_size INTEGER NOT NULL CHECK(byte_size >= 0),
                structure_map TEXT NOT NULL,
                created_at INTEGER NOT NULL,
                ttl INTEGER
            );
            CREATE INDEX IF NOT EXISTS idx_artifacts_tool_args ON artifacts(tool_name, args_hash);
            -- Fourth mode CAP-248: covering index so artifact_exists reads (created_at, ttl) from
            -- the index b-tree alone and never touches the table row that holds the BLOBs.
            CREATE INDEX IF NOT EXISTS idx_artifacts_exists ON artifacts(id, created_at, ttl);

            CREATE TABLE IF NOT EXISTS episodic_memories (
                id TEXT PRIMARY KEY,
                session_id TEXT NOT NULL,
                entry_type TEXT NOT NULL CHECK(entry_type IN ('fact','observation','summary','decision','artifact')),
                content TEXT NOT NULL,
                source_artifact_id TEXT REFERENCES artifacts(id),
                confidence REAL NOT NULL CHECK(confidence >= 0.0 AND confidence <= 1.0),
                embedding BLOB,
                created_at INTEGER NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_episodic_memories_session ON episodic_memories(session_id, created_at DESC);

            CREATE VIRTUAL TABLE IF NOT EXISTS episodic_memories_fts USING fts5(
                id UNINDEXED,
                session_id UNINDEXED,
                content
            );

            CREATE TRIGGER IF NOT EXISTS trg_episodic_memories_ai AFTER INSERT ON episodic_memories BEGIN
                DELETE FROM episodic_memories_fts WHERE id = new.id;
                INSERT INTO episodic_memories_fts(id, session_id, content)
                VALUES (new.id, new.session_id, new.content);
            END;

            CREATE TRIGGER IF NOT EXISTS trg_episodic_memories_ad AFTER DELETE ON episodic_memories BEGIN
                DELETE FROM episodic_memories_fts WHERE id = old.id;
            END;

            CREATE TRIGGER IF NOT EXISTS trg_episodic_memories_au AFTER UPDATE ON episodic_memories BEGIN
                DELETE FROM episodic_memories_fts WHERE id = old.id;
                INSERT INTO episodic_memories_fts(id, session_id, content)
                VALUES (new.id, new.session_id, new.content);
            END;

            CREATE TABLE IF NOT EXISTS task_nodes (
                id TEXT PRIMARY KEY,
                session_id TEXT NOT NULL,
                node_type TEXT NOT NULL CHECK(node_type IN ('Goal','Subgoal','Constraint','Fact','Artifact','ToolCall','Observation','Decision','Error')),
                status TEXT NOT NULL CHECK(status IN ('active','completed','pruned','failed')),
                summary TEXT NOT NULL,
                provenance_id TEXT
            );
            CREATE INDEX IF NOT EXISTS idx_task_nodes_session ON task_nodes(session_id, status);

            CREATE TABLE IF NOT EXISTS task_edges (
                source_id TEXT NOT NULL REFERENCES task_nodes(id),
                target_id TEXT NOT NULL REFERENCES task_nodes(id),
                relation TEXT NOT NULL CHECK(relation IN ('depends_on','derived_from','produced_by','contradicts','supports','supersedes')),
                PRIMARY KEY (source_id, target_id, relation)
            );
            CREATE INDEX IF NOT EXISTS idx_task_edges_source ON task_edges(source_id);
            CREATE INDEX IF NOT EXISTS idx_task_edges_target ON task_edges(target_id);

            CREATE TABLE IF NOT EXISTS tool_cards (
                id TEXT PRIMARY KEY,
                server_name TEXT NOT NULL,
                tool_name TEXT NOT NULL,
                capability_tags TEXT NOT NULL,
                one_line_purpose TEXT NOT NULL,
                compact_signature TEXT NOT NULL,
                full_schema_json TEXT NOT NULL,
                side_effect_level TEXT NOT NULL CHECK(side_effect_level IN ('readonly','write','destructive')),
                embedding BLOB
            );
            CREATE INDEX IF NOT EXISTS idx_tool_cards_tool_name ON tool_cards(tool_name);

            -- Small operator settings that must survive a restart (backend idea 57: the proxy's live tuning).
            -- Keys are fixed names chosen by the code, values are JSON text (validated again when read).
            CREATE TABLE IF NOT EXISTS settings (
                key TEXT PRIMARY KEY NOT NULL,
                value TEXT NOT NULL,
                updated_at INTEGER NOT NULL
            );

            -- Owner-held, project- and OS-scoped deletable failure memory (NX-P10; never exposed on p2p-ai).
            CREATE TABLE IF NOT EXISTS os_failure_memories (
                id TEXT PRIMARY KEY NOT NULL,
                project_id TEXT NOT NULL,
                os_target TEXT NOT NULL CHECK(os_target IN ('universal','linux','windows','macos')),
                error_signature TEXT NOT NULL,
                remediation_note TEXT NOT NULL,
                created_at INTEGER NOT NULL,
                updated_at INTEGER NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_os_failure_memories_project_os
                ON os_failure_memories(project_id, os_target, updated_at DESC);

            CREATE VIRTUAL TABLE IF NOT EXISTS tool_cards_fts USING fts5(
                id UNINDEXED,
                tool_name,
                capability_tags,
                one_line_purpose
            );

            CREATE TRIGGER IF NOT EXISTS trg_tool_cards_ai AFTER INSERT ON tool_cards BEGIN
                DELETE FROM tool_cards_fts WHERE id = new.id;
                INSERT INTO tool_cards_fts(id, tool_name, capability_tags, one_line_purpose)
                VALUES (new.id, new.tool_name, new.capability_tags, new.one_line_purpose);
            END;

            CREATE TRIGGER IF NOT EXISTS trg_tool_cards_ad AFTER DELETE ON tool_cards BEGIN
                DELETE FROM tool_cards_fts WHERE id = old.id;
            END;

            CREATE TRIGGER IF NOT EXISTS trg_tool_cards_au AFTER UPDATE ON tool_cards BEGIN
                DELETE FROM tool_cards_fts WHERE id = old.id;
                INSERT INTO tool_cards_fts(id, tool_name, capability_tags, one_line_purpose)
                VALUES (new.id, new.tool_name, new.capability_tags, new.one_line_purpose);
            END;
            ",
        )?;
        Ok(())
    }

    /// Inserts or replaces an [`Artifact`] in the `artifacts` table.
    ///
    /// # Parameters
    /// - `artifact`: The [`Artifact`] record to persist.
    ///
    /// # Errors
    /// Returns [`StoreError::Validation`] if `id` or `tool_name` is empty, or
    /// [`StoreError::Sqlite`] on database failure.
    ///
    /// # Security
    /// Uses parameterized SQLite bindings (`?1..=?8`) to prevent SQL injection (`CWE-89`).
    pub fn insert_artifact(&self, artifact: &Artifact) -> Result<(), StoreError> {
        if artifact.id.trim().is_empty() {
            return Err(StoreError::Validation(
                "artifact.id must not be empty".to_string(),
            ));
        }
        if artifact.tool_name.trim().is_empty() {
            return Err(StoreError::Validation(
                "artifact.tool_name must not be empty".to_string(),
            ));
        }

        let conn = self.lock_conn();
        // SECURITY: Parameterized query prevents SQL injection on untrusted tool payloads (CWE-89).
        conn.execute(
            "INSERT INTO artifacts (id, tool_name, args_hash, raw_payload, byte_size, structure_map, created_at, ttl)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
             ON CONFLICT(id) DO UPDATE SET
                 tool_name = excluded.tool_name,
                 args_hash = excluded.args_hash,
                 raw_payload = excluded.raw_payload,
                 byte_size = excluded.byte_size,
                 structure_map = excluded.structure_map,
                 created_at = excluded.created_at,
                 ttl = excluded.ttl",
            params![
                artifact.id,
                artifact.tool_name,
                artifact.args_hash,
                artifact.raw_payload,
                artifact.byte_size as i64,
                artifact.structure_map,
                artifact.created_at,
                artifact.ttl,
            ],
        )?;
        Ok(())
    }

    /// Retrieves an [`Artifact`] by `id` while enforcing `ttl` expiration at `now_ms`.
    ///
    /// - If `artifact.ttl` is `None`, the artifact never expires.
    /// - If `now_ms <= 0` (e.g., `0` or `i64::MIN`), TTL filtering is bypassed so
    ///   callers such as `Airlock::query_artifact` can distinguish `Expired` from `NotFound`.
    /// - When `now_ms > 0` and `artifact.ttl` is `Some(ttl_val)`:
    ///   - If `artifact.created_at >= 1_000_000_000_000 && ttl_val < 100_000_000_000 && now_ms >= artifact.created_at`,
    ///     `ttl_val` is treated as a relative duration in ms (`expires_at = created_at + ttl_val`).
    ///   - Otherwise, `ttl_val` is treated as an absolute expiration timestamp in ms (`now_ms >= ttl_val`).
    ///
    /// # Security
    /// Parameterized query (`?1`) prevents SQL injection (`CWE-89`).
    pub fn get_artifact(&self, id: &str, now_ms: i64) -> Result<Option<Artifact>, StoreError> {
        let conn = self.lock_conn();
        // SECURITY: Parameterized lookup prevents SQL injection on untrusted artifact IDs (CWE-89).
        let row = conn
            .query_row(
                "SELECT id, tool_name, args_hash, raw_payload, byte_size, structure_map, created_at, ttl
                 FROM artifacts
                 WHERE id = ?1",
                params![id],
                |row| {
                    let byte_size_i64: i64 = row.get(4)?;
                    Ok(Artifact {
                        id: row.get(0)?,
                        tool_name: row.get(1)?,
                        args_hash: row.get(2)?,
                        raw_payload: row.get(3)?,
                        byte_size: byte_size_i64.max(0) as usize,
                        structure_map: row.get(5)?,
                        created_at: row.get(6)?,
                        ttl: row.get(7)?,
                    })
                },
            )
            .optional()?;

        let Some(artifact) = row else {
            return Ok(None);
        };

        // SECURITY: Enforce TTL expiration when now_ms > 0 (`EC-06`).
        if now_ms > 0 {
            if let Some(ttl_val) = artifact.ttl {
                if ttl_val <= 0 {
                    return Ok(None);
                }
                let expired = if artifact.created_at >= 1_000_000_000_000
                    && ttl_val < 100_000_000_000
                    && now_ms >= artifact.created_at
                {
                    now_ms >= artifact.created_at.saturating_add(ttl_val)
                } else {
                    now_ms >= ttl_val
                };
                if expired {
                    return Ok(None);
                }
            }
        }

        Ok(Some(artifact))
    }

    /// Checks whether an artifact with `id` exists and has not expired at `now_ms`
    /// without reading `raw_payload` or `structure_map` BLOBs (`F-25`).
    ///
    /// # Security
    /// Parameterized query (`?1`) prevents SQL injection (`CWE-89`) and avoids
    /// large BLOB allocations during provenance and cache-validity checks (`CWE-400`).
    pub fn artifact_exists(&self, id: &str, now_ms: i64) -> Result<bool, StoreError> {
        // Telemetry (off unless enabled): running count of existence checks, coalesced to <= 60/s.
        if telemetry::enabled() {
            static LOOKUPS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
            let n = LOOKUPS.fetch_add(1, std::sync::atomic::Ordering::Relaxed) + 1;
            telemetry::publish(
                "db.exists",
                "lookups",
                telemetry::TelemetryKind::Progress,
                n as f64,
                None,
                false,
            );
        }
        let conn = self.lock_conn();
        // CAP-248: cached statement + covering index `idx_artifacts_exists` (no BLOB page read).
        let row: Option<(i64, Option<i64>)> = conn
            .prepare_cached("SELECT created_at, ttl FROM artifacts INDEXED BY idx_artifacts_exists WHERE id = ?1")?
            .query_row(params![id], |row| Ok((row.get(0)?, row.get(1)?)))
            .optional()?;

        let Some((created_at, ttl)) = row else {
            return Ok(false);
        };

        if now_ms > 0 {
            if let Some(ttl_val) = ttl {
                if ttl_val <= 0 {
                    return Ok(false);
                }
                let expired = if created_at >= 1_000_000_000_000
                    && ttl_val < 100_000_000_000
                    && now_ms >= created_at
                {
                    now_ms >= created_at.saturating_add(ttl_val)
                } else {
                    now_ms >= ttl_val
                };
                if expired {
                    return Ok(false);
                }
            }
        }

        Ok(true)
    }

    /// Inserts or updates an [`EpisodicMemory`] row and synchronizes the
    /// `episodic_memories_fts` FTS5 index via database triggers.
    ///
    /// Automatically computes a deterministic float32 embedding of length
    /// [`DEFAULT_EMBEDDING_DIMS`] when `mem.embedding` is `None`.
    ///
    /// # Errors
    /// Returns [`StoreError::Validation`] if `entry_type` is not in
    /// `ALLOWED_ENTRY_TYPES`, `confidence` is outside `[0.0, 1.0]`, or an
    /// existing globally unique memory ID belongs to a different session.
    ///
    /// # Security
    /// Enforces allow-list input validation (`CWE-20`) and parameterized SQL (`CWE-89`).
    pub fn insert_memory(&self, mem: &EpisodicMemory) -> Result<(), StoreError> {
        // SECURITY: Validate entry_type against strict allow-list (CWE-20, OWASP ASVS V5.1).
        if !ALLOWED_ENTRY_TYPES.contains(&mem.entry_type.as_str()) {
            return Err(StoreError::Validation(format!(
                "invalid episodic_memories.entry_type '{}'; expected one of {:?}",
                mem.entry_type, ALLOWED_ENTRY_TYPES
            )));
        }
        // SECURITY: Validate confidence is finite and within [0.0, 1.0] (CWE-20).
        if !mem.confidence.is_finite() || !(0.0..=1.0).contains(&mem.confidence) {
            return Err(StoreError::Validation(format!(
                "invalid episodic_memories.confidence '{}'; must be in [0.0, 1.0]",
                mem.confidence
            )));
        }
        if mem.id.trim().is_empty() || mem.session_id.trim().is_empty() {
            return Err(StoreError::Validation(
                "episodic_memories.id and session_id must not be empty".to_string(),
            ));
        }

        let emb_vec = match &mem.embedding {
            Some(v) if !v.is_empty() => v.clone(),
            _ => compute_deterministic_embedding(&mem.content, DEFAULT_EMBEDDING_DIMS),
        };
        let emb_blob = encode_embedding_blob(&emb_vec);

        let conn = self.lock_conn();
        // SECURITY: Parameterized INSERT prevents SQL injection (CWE-89).
        let changed = conn.execute(
            "INSERT INTO episodic_memories (id, session_id, entry_type, content, source_artifact_id, confidence, embedding, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
             ON CONFLICT(id) DO UPDATE SET
                 entry_type = excluded.entry_type,
                 content = excluded.content,
                 source_artifact_id = excluded.source_artifact_id,
                 confidence = excluded.confidence,
                 embedding = excluded.embedding,
                 created_at = excluded.created_at
             WHERE episodic_memories.session_id = excluded.session_id",
            params![
                mem.id,
                mem.session_id,
                mem.entry_type,
                mem.content,
                mem.source_artifact_id,
                mem.confidence,
                emb_blob,
                mem.created_at,
            ],
        )?;
        if changed == 0 {
            return Err(StoreError::Validation(
                "episodic memory ID already belongs to another session".to_string(),
            ));
        }
        Ok(())
    }

    /// Retrieves a single [`EpisodicMemory`] by `id` (optionally scoped to `session_id`).
    pub fn get_memory(
        &self,
        id: &str,
        session_id: Option<&str>,
    ) -> Result<Option<EpisodicMemory>, StoreError> {
        let conn = self.lock_conn();
        if let Some(sid) = session_id {
            conn.query_row(
                "SELECT id, session_id, entry_type, content, source_artifact_id, confidence, embedding, created_at
                 FROM episodic_memories
                 WHERE id = ?1 AND session_id = ?2",
                params![id, sid],
                Self::map_episodic_memory_row,
            )
            .optional()
            .map_err(StoreError::from)
        } else {
            conn.query_row(
                "SELECT id, session_id, entry_type, content, source_artifact_id, confidence, embedding, created_at
                 FROM episodic_memories
                 WHERE id = ?1",
                params![id],
                Self::map_episodic_memory_row,
            )
            .optional()
            .map_err(StoreError::from)
        }
    }

    /// Lists up to `limit` [`EpisodicMemory`] records ordered newest-first, optionally filtered by `session_id`.
    pub fn list_memories(
        &self,
        session_id: Option<&str>,
        limit: usize,
    ) -> Result<Vec<EpisodicMemory>, StoreError> {
        let bounded_limit = i64::try_from(limit.clamp(1, 500)).unwrap_or(500);
        let conn = self.lock_conn();
        if let Some(sid) = session_id {
            let mut stmt = conn.prepare(
                "SELECT id, session_id, entry_type, content, source_artifact_id, confidence, embedding, created_at
                 FROM episodic_memories
                 WHERE session_id = ?1
                 ORDER BY created_at DESC, id ASC
                 LIMIT ?2",
            )?;
            let mapped =
                stmt.query_map(params![sid, bounded_limit], Self::map_episodic_memory_row)?;
            mapped
                .collect::<Result<Vec<_>, _>>()
                .map_err(StoreError::from)
        } else {
            let mut stmt = conn.prepare(
                "SELECT id, session_id, entry_type, content, source_artifact_id, confidence, embedding, created_at
                 FROM episodic_memories
                 ORDER BY created_at DESC, id ASC
                 LIMIT ?1",
            )?;
            let mapped = stmt.query_map(params![bounded_limit], Self::map_episodic_memory_row)?;
            mapped
                .collect::<Result<Vec<_>, _>>()
                .map_err(StoreError::from)
        }
    }

    /// Updates an existing [`EpisodicMemory`] scoped strictly by `(id, session_id)`.
    pub fn update_memory(
        &self,
        id: &str,
        session_id: &str,
        entry_type: &str,
        content: &str,
        confidence: f64,
    ) -> Result<bool, StoreError> {
        if !ALLOWED_ENTRY_TYPES.contains(&entry_type) {
            return Err(StoreError::Validation(format!(
                "invalid episodic_memories.entry_type '{}'; expected one of {:?}",
                entry_type, ALLOWED_ENTRY_TYPES
            )));
        }
        if !confidence.is_finite() || !(0.0..=1.0).contains(&confidence) {
            return Err(StoreError::Validation(format!(
                "invalid episodic_memories.confidence '{}'; must be in [0.0, 1.0]",
                confidence
            )));
        }
        let emb_vec = compute_deterministic_embedding(content, DEFAULT_EMBEDDING_DIMS);
        let emb_blob = encode_embedding_blob(&emb_vec);
        let conn = self.lock_conn();
        let updated = conn.execute(
            "UPDATE episodic_memories
             SET entry_type = ?1, content = ?2, confidence = ?3, embedding = ?4
             WHERE id = ?5 AND session_id = ?6",
            params![entry_type, content, confidence, emb_blob, id, session_id],
        )?;
        Ok(updated > 0)
    }

    /// Deletes an [`EpisodicMemory`] by `id` (optionally scoped to `session_id`).
    pub fn delete_memory(&self, id: &str, session_id: Option<&str>) -> Result<bool, StoreError> {
        let conn = self.lock_conn();
        let deleted = if let Some(sid) = session_id {
            conn.execute(
                "DELETE FROM episodic_memories WHERE id = ?1 AND session_id = ?2",
                params![id, sid],
            )?
        } else {
            conn.execute("DELETE FROM episodic_memories WHERE id = ?1", params![id])?
        };
        Ok(deleted > 0)
    }

    /// Searches `episodic_memories` using hybrid FTS5 `bm25()` keyword matching
    /// and float32 vector cosine similarity rank fusion, pruning results to fit
    /// strictly within `budget_tokens` (`F-09`, `EC-07`).
    ///
    /// # Parameters
    /// - `session_id`: Optional session filter (`Some(sid)` restricts recall to
    ///   that session; `None` searches across all sessions).
    /// - `query`: Natural language or keyword search query.
    /// - `query_embedding`: Optional pre-computed query embedding vector; falls
    ///   back to [`compute_deterministic_embedding`] if `None`.
    /// - `budget_tokens`: Maximum cumulative token budget for returned memories.
    ///
    /// # Security
    /// - Sanitizes FTS5 queries via [`sanitize_fts5_query`] and binds all parameters (`CWE-89`).
    /// - Enforces `budget_tokens` cap to prevent prompt context exhaustion (`CWE-400`, `EC-07`).
    pub fn recall_memories(
        &self,
        session_id: Option<&str>,
        query: &str,
        query_embedding: Option<&[f32]>,
        budget_tokens: usize,
    ) -> Result<Vec<ScoredMemory>, StoreError> {
        if budget_tokens == 0 {
            return Ok(Vec::new());
        }

        let q_vec: Vec<f32> = match query_embedding {
            Some(slice) if !slice.is_empty() => slice.to_vec(),
            _ => compute_deterministic_embedding(query, DEFAULT_EMBEDDING_DIMS),
        };

        let conn = self.lock_conn();

        // Step 1: FTS5 BM25 keyword search over `episodic_memories_fts`.
        let mut bm25_map: HashMap<String, f64> = HashMap::new();
        let mut max_bm25: f64 = 0.0;

        if let Some(fts_query) = sanitize_fts5_query(query) {
            if let Some(sid) = session_id {
                // SECURITY: Parameterized FTS5 MATCH and session_id filter (CWE-89).
                let mut stmt = conn.prepare(
                    "SELECT id, -bm25(episodic_memories_fts) AS raw_bm25
                     FROM episodic_memories_fts
                     WHERE episodic_memories_fts MATCH ?1 AND session_id = ?2",
                )?;
                let rows = stmt.query_map(params![fts_query, sid], |r| {
                    Ok((r.get::<_, String>(0)?, r.get::<_, f64>(1)?))
                })?;
                for row in rows {
                    let (id, raw) = row?;
                    let pos = raw.max(0.0);
                    if pos > max_bm25 {
                        max_bm25 = pos;
                    }
                    bm25_map.insert(id, pos);
                }
            } else {
                // SECURITY: Parameterized FTS5 MATCH query (CWE-89).
                let mut stmt = conn.prepare(
                    "SELECT id, -bm25(episodic_memories_fts) AS raw_bm25
                     FROM episodic_memories_fts
                     WHERE episodic_memories_fts MATCH ?1",
                )?;
                let rows = stmt.query_map(params![fts_query], |r| {
                    Ok((r.get::<_, String>(0)?, r.get::<_, f64>(1)?))
                })?;
                for row in rows {
                    let (id, raw) = row?;
                    let pos = raw.max(0.0);
                    if pos > max_bm25 {
                        max_bm25 = pos;
                    }
                    bm25_map.insert(id, pos);
                }
            }
        }

        // Step 2: Load candidate rows from `episodic_memories` and compute vector similarity.
        let candidates: Vec<EpisodicMemory> = if let Some(sid) = session_id {
            // SECURITY: Parameterized session_id query (CWE-89).
            let mut stmt = conn.prepare(
                "SELECT id, session_id, entry_type, content, source_artifact_id, confidence, embedding, created_at
                 FROM episodic_memories
                 WHERE session_id = ?1",
            )?;
            let mapped = stmt.query_map(params![sid], Self::map_episodic_memory_row)?;
            mapped.collect::<Result<Vec<_>, _>>()?
        } else {
            let mut stmt = conn.prepare(
                "SELECT id, session_id, entry_type, content, source_artifact_id, confidence, embedding, created_at
                 FROM episodic_memories",
            )?;
            let mapped = stmt.query_map([], Self::map_episodic_memory_row)?;
            mapped.collect::<Result<Vec<_>, _>>()?
        };

        let mut scored: Vec<ScoredMemory> = Vec::with_capacity(candidates.len());
        for mem in candidates {
            let bm25_norm = if max_bm25 > 1e-12 {
                bm25_map.get(&mem.id).copied().unwrap_or(0.0) / max_bm25
            } else {
                0.0
            };

            let cand_vec = match &mem.embedding {
                Some(v) if v.len() == q_vec.len() => v.clone(),
                _ => compute_deterministic_embedding(&mem.content, q_vec.len()),
            };
            let vec_sim = cosine_similarity(&q_vec, &cand_vec).max(0.0);

            let fused_score = 0.55 * bm25_norm + 0.35 * vec_sim + 0.10 * mem.confidence;
            let token_estimate = estimate_memory_tokens(&mem.content);

            scored.push(ScoredMemory {
                memory: mem,
                score: fused_score,
                bm25_score: bm25_norm,
                vector_score: vec_sim,
                token_estimate,
            });
        }

        // Sort deterministically by fused score DESC, then created_at DESC, then id ASC.
        scored.sort_by(|a, b| {
            b.score
                .partial_cmp(&a.score)
                .unwrap_or(std::cmp::Ordering::Equal)
                .then_with(|| b.memory.created_at.cmp(&a.memory.created_at))
                .then_with(|| a.memory.id.cmp(&b.memory.id))
        });

        // Step 3: Enforce `budget_tokens` ceiling (`EC-07`, `CWE-400`).
        let mut selected = Vec::new();
        let mut used_tokens: usize = 0;
        for item in scored {
            if used_tokens.saturating_add(item.token_estimate) <= budget_tokens {
                used_tokens = used_tokens.saturating_add(item.token_estimate);
                selected.push(item);
            }
        }

        Ok(selected)
    }

    /// Helper to map a `rusqlite::Row` into an [`EpisodicMemory`].
    fn map_episodic_memory_row(row: &rusqlite::Row<'_>) -> Result<EpisodicMemory, rusqlite::Error> {
        let emb_bytes: Option<Vec<u8>> = row.get(6)?;
        let embedding = match emb_bytes {
            Some(b) if !b.is_empty() => decode_embedding_blob(&b).ok(),
            _ => None,
        };
        Ok(EpisodicMemory {
            id: row.get(0)?,
            session_id: row.get(1)?,
            entry_type: row.get(2)?,
            content: row.get(3)?,
            source_artifact_id: row.get(4)?,
            confidence: row.get(5)?,
            embedding,
            created_at: row.get(7)?,
        })
    }

    /// Inserts or updates a task node. IDs are globally unique; an existing
    /// ID cannot be reassigned to another session or change its node type.
    ///
    /// This consistency rule is not authentication or tenant authorization.
    pub fn upsert_task_node(&self, node: &TaskNode) -> Result<(), StoreError> {
        let conn = self.lock_conn();
        Self::upsert_task_node_in(&conn, node)
    }

    fn upsert_task_node_in(conn: &Connection, node: &TaskNode) -> Result<(), StoreError> {
        if !ALLOWED_NODE_TYPES.contains(&node.node_type.as_str()) {
            return Err(StoreError::Validation(format!(
                "invalid task_nodes.node_type '{}'; expected one of {:?}",
                node.node_type, ALLOWED_NODE_TYPES
            )));
        }
        if !ALLOWED_TASK_STATUSES.contains(&node.status.as_str()) {
            return Err(StoreError::Validation(format!(
                "invalid task_nodes.status '{}'; expected one of {:?}",
                node.status, ALLOWED_TASK_STATUSES
            )));
        }
        if node.id.trim().is_empty() || node.session_id.trim().is_empty() {
            return Err(StoreError::Validation(
                "task_nodes.id and session_id must not be empty".to_string(),
            ));
        }

        // The conditional UPSERT is atomic across separate SQLite connections.
        // No read-then-write window can reassign ownership or reinterpret a node.
        let changed = conn.execute(
            "INSERT INTO task_nodes (id, session_id, node_type, status, summary, provenance_id)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)
             ON CONFLICT(id) DO UPDATE SET
                 status = excluded.status,
                 summary = excluded.summary,
                 provenance_id = excluded.provenance_id
             WHERE task_nodes.session_id = excluded.session_id
               AND task_nodes.node_type = excluded.node_type",
            params![
                node.id,
                node.session_id,
                node.node_type,
                node.status,
                node.summary,
                node.provenance_id
            ],
        )?;
        if changed == 0 {
            return Err(StoreError::Validation(
                "task node ID conflicts with a different session or node type".to_string(),
            ));
        }
        Ok(())
    }

    /// Atomically completes a subgoal, prunes linked intermediate nodes, and
    /// creates its derived fact and edge. `provenance_id` is only checked for
    /// non-emptiness here; callers must separately verify its trust and scope.
    pub fn complete_subgoal(
        &self,
        session_id: &str,
        subgoal_id: &str,
        summary: &str,
        provenance_id: &str,
    ) -> Result<String, StoreError> {
        if session_id.trim().is_empty()
            || subgoal_id.trim().is_empty()
            || provenance_id.trim().is_empty()
        {
            return Err(StoreError::Validation(
                "session, subgoal and provenance must not be empty".to_string(),
            ));
        }
        let fact_id = format!("fact:{subgoal_id}");
        let mut conn = self.lock_conn();
        let tx = conncell::begin_write(&mut conn, TransactionBehavior::Immediate)?;
        let subgoal = TaskNode {
            id: subgoal_id.to_string(),
            session_id: session_id.to_string(),
            node_type: "Subgoal".to_string(),
            status: "completed".to_string(),
            summary: summary.to_string(),
            provenance_id: Some(provenance_id.to_string()),
        };
        Self::upsert_task_node_in(&tx, &subgoal)?;

        // Do not overwrite an unrelated pre-existing Fact with the reserved ID.
        // A repeated completion is allowed only if the prior derived edge exists.
        let fact_exists: bool = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM task_nodes WHERE id = ?1)",
            params![fact_id],
            |row| row.get(0),
        )?;
        if fact_exists {
            let linked: bool = tx.query_row(
                "SELECT EXISTS(SELECT 1 FROM task_edges WHERE source_id = ?1 AND target_id = ?2 AND relation = 'derived_from')",
                params![fact_id, subgoal_id], |row| row.get(0),
            )?;
            if !linked {
                return Err(StoreError::Validation(
                    "derived fact ID is already in use".to_string(),
                ));
            }
        }
        tx.execute(
            "UPDATE task_nodes SET status = 'pruned'
             WHERE session_id = ?1 AND node_type IN ('ToolCall', 'Observation') AND status != 'pruned'
             AND id IN (
                 SELECT source_id FROM task_edges WHERE target_id = ?2
                 UNION SELECT target_id FROM task_edges WHERE source_id = ?2
             )",
            params![session_id, subgoal_id],
        )?;
        let fact = TaskNode {
            id: fact_id.clone(),
            session_id: session_id.to_string(),
            node_type: "Fact".to_string(),
            status: "completed".to_string(),
            summary: summary.to_string(),
            provenance_id: Some(provenance_id.to_string()),
        };
        Self::upsert_task_node_in(&tx, &fact)?;
        tx.execute(
            "INSERT OR IGNORE INTO task_edges (source_id, target_id, relation) VALUES (?1, ?2, 'derived_from')",
            params![fact_id, subgoal_id],
        )?;
        tx.commit()?;
        Ok(fact_id)
    }

    /// Retrieves a single [`TaskNode`] by `id`.
    ///
    /// # Security
    /// Parameterized query (`?1`) prevents SQL injection (`CWE-89`).
    pub fn get_task_node(&self, id: &str) -> Result<Option<TaskNode>, StoreError> {
        let conn = self.lock_conn();
        // SECURITY: Parameterized query prevents SQL injection (CWE-89).
        let node = conn
            .query_row(
                "SELECT id, session_id, node_type, status, summary, provenance_id
                 FROM task_nodes
                 WHERE id = ?1",
                params![id],
                |row| {
                    Ok(TaskNode {
                        id: row.get(0)?,
                        session_id: row.get(1)?,
                        node_type: row.get(2)?,
                        status: row.get(3)?,
                        summary: row.get(4)?,
                        provenance_id: row.get(5)?,
                    })
                },
            )
            .optional()?;
        Ok(node)
    }

    /// Inserts a directed [`TaskEdge`] between two [`TaskNode`]s in `task_edges`.
    ///
    /// # Errors
    /// Returns [`StoreError::Validation`] if `relation` is not in
    /// `ALLOWED_EDGE_RELATIONS` or the endpoints belong to different sessions,
    /// or [`StoreError::Sqlite`] if foreign-key constraints fail.
    ///
    /// # Security
    /// Validates `relation` against allow-list (`CWE-20`) and binds parameters (`CWE-89`).
    pub fn insert_task_edge(&self, edge: &TaskEdge) -> Result<(), StoreError> {
        // SECURITY: Validate edge relation against allow-list (CWE-20).
        if !ALLOWED_EDGE_RELATIONS.contains(&edge.relation.as_str()) {
            return Err(StoreError::Validation(format!(
                "invalid task_edges.relation '{}'; expected one of {:?}",
                edge.relation, ALLOWED_EDGE_RELATIONS
            )));
        }
        if edge.source_id.trim().is_empty() || edge.target_id.trim().is_empty() {
            return Err(StoreError::Validation(
                "task_edges.source_id and target_id must not be empty".to_string(),
            ));
        }

        let mut conn = self.lock_conn();
        let tx = conncell::begin_write(&mut conn, TransactionBehavior::Immediate)?;
        let source_session: Option<String> = tx
            .query_row(
                "SELECT session_id FROM task_nodes WHERE id = ?1",
                params![edge.source_id],
                |row| row.get(0),
            )
            .optional()?;
        let target_session: Option<String> = tx
            .query_row(
                "SELECT session_id FROM task_nodes WHERE id = ?1",
                params![edge.target_id],
                |row| row.get(0),
            )
            .optional()?;
        if let (Some(source), Some(target)) = (&source_session, &target_session) {
            if source != target {
                return Err(StoreError::Validation(
                    "task edge endpoints must belong to the same session".to_string(),
                ));
            }
        }
        // SECURITY: DAG guard (CAP-268, CWE-835): a `depends_on` edge source -> target is refused
        // when target already reaches source through `depends_on` edges (or source == target),
        // because the cycle would hang the scheduler. Recursive CTE with UNION (not UNION ALL)
        // terminates on any graph; endpoints are bound parameters (CWE-89).
        if edge.relation == "depends_on" {
            let cycle: Option<i64> = tx
                .query_row(
                    "WITH RECURSIVE reach(id) AS (
                         SELECT ?1
                         UNION
                         SELECT e.target_id FROM task_edges e JOIN reach r ON e.source_id = r.id
                         WHERE e.relation = 'depends_on')
                     SELECT 1 FROM reach WHERE id = ?2 LIMIT 1",
                    params![edge.target_id, edge.source_id],
                    |row| row.get(0),
                )
                .optional()?;
            if cycle.is_some() {
                return Err(StoreError::Validation(
                    "depends_on edge would create a dependency cycle".to_string(),
                ));
            }
        }
        // Missing endpoints still fail via the existing foreign-key constraints.
        tx.execute(
            "INSERT OR IGNORE INTO task_edges (source_id, target_id, relation)
             VALUES (?1, ?2, ?3)",
            params![edge.source_id, edge.target_id, edge.relation],
        )?;
        tx.commit()?;
        Ok(())
    }

    /// Retrieves all [`TaskNode`]s and [`TaskEdge`]s belonging to `session_id`
    /// in deterministic order.
    ///
    /// # Security
    /// Uses parameterized queries (`?1`) to prevent SQL injection (`CWE-89`).
    pub fn get_session_task_graph(
        &self,
        session_id: &str,
    ) -> Result<(Vec<TaskNode>, Vec<TaskEdge>), StoreError> {
        let conn = self.lock_conn();
        // SECURITY: Parameterized query for session task nodes (CWE-89).
        let mut node_stmt = conn.prepare(
            "SELECT id, session_id, node_type, status, summary, provenance_id
             FROM task_nodes
             WHERE session_id = ?1
             ORDER BY id ASC",
        )?;
        let nodes = node_stmt
            .query_map(params![session_id], |row| {
                Ok(TaskNode {
                    id: row.get(0)?,
                    session_id: row.get(1)?,
                    node_type: row.get(2)?,
                    status: row.get(3)?,
                    summary: row.get(4)?,
                    provenance_id: row.get(5)?,
                })
            })?
            .collect::<Result<Vec<_>, _>>()?;

        // SECURITY: Parameterized join query for session task edges (CWE-89).
        let mut edge_stmt = conn.prepare(
            "SELECT e.source_id, e.target_id, e.relation
             FROM task_edges e
             INNER JOIN task_nodes n ON e.source_id = n.id
             INNER JOIN task_nodes target ON e.target_id = target.id
             WHERE n.session_id = ?1 AND target.session_id = ?1
             ORDER BY e.source_id ASC, e.target_id ASC, e.relation ASC",
        )?;
        let edges = edge_stmt
            .query_map(params![session_id], |row| {
                Ok(TaskEdge {
                    source_id: row.get(0)?,
                    target_id: row.get(1)?,
                    relation: row.get(2)?,
                })
            })?
            .collect::<Result<Vec<_>, _>>()?;

        Ok((nodes, edges))
    }

    /// Inserts or updates a pre-compiled [`ToolCard`] in `tool_cards` and
    /// synchronizes the `tool_cards_fts` FTS5 index via database triggers.
    ///
    /// Automatically computes a deterministic float32 embedding of length
    /// [`DEFAULT_EMBEDDING_DIMS`] when `card.embedding` is `None`.
    ///
    /// # Errors
    /// Returns [`StoreError::Validation`] if `side_effect_level` is not in
    /// `'readonly' | 'write' | 'destructive'` (`CWE-20`).
    ///
    /// # Security
    /// Enforces allow-list validation on `side_effect_level` (`CWE-20`) and
    /// parameterized SQL (`CWE-89`).
    pub fn upsert_tool_card(&self, card: &ToolCard) -> Result<(), StoreError> {
        self.upsert_tool_cards(std::slice::from_ref(card))
    }

    /// Atomically upsert all cards and their trigger-maintained FTS entries.
    /// Existing cards not in this batch are retained; this is not ownership or
    /// stale-card reconciliation. Duplicate IDs and invalid cards are rejected.
    pub fn upsert_tool_cards(&self, cards: &[ToolCard]) -> Result<(), StoreError> {
        let mut ids = HashSet::new();
        for card in cards {
            if !ALLOWED_SIDE_EFFECT_LEVELS.contains(&card.side_effect_level.as_str()) {
                return Err(StoreError::Validation(format!(
                    "invalid tool_cards.side_effect_level '{}'; expected one of {:?}",
                    card.side_effect_level, ALLOWED_SIDE_EFFECT_LEVELS
                )));
            }
            if card.id.trim().is_empty() || card.tool_name.trim().is_empty() {
                return Err(StoreError::Validation(
                    "tool_cards.id and tool_name must not be empty".to_string(),
                ));
            }
            if !ids.insert(card.id.as_str()) {
                return Err(StoreError::Validation(
                    "duplicate tool_cards.id in batch".to_string(),
                ));
            }
        }
        if cards.is_empty() {
            return Ok(());
        }

        let mut conn = self.lock_conn();
        let tx = conncell::begin_write(&mut conn, TransactionBehavior::Immediate)?;
        for card in cards {
            let emb_vec = match &card.embedding {
                Some(v) if !v.is_empty() => v.clone(),
                _ => {
                    let combined = format!(
                        "{} {} {} {}",
                        card.server_name,
                        card.tool_name,
                        card.capability_tags,
                        card.one_line_purpose
                    );
                    compute_deterministic_embedding(&combined, DEFAULT_EMBEDDING_DIMS)
                }
            };
            let emb_blob = encode_embedding_blob(&emb_vec);
            // SECURITY: Parameterized UPSERT prevents SQL injection (CWE-89).
            tx.execute(
                "INSERT INTO tool_cards (id, server_name, tool_name, capability_tags, one_line_purpose, compact_signature, full_schema_json, side_effect_level, embedding)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)
                 ON CONFLICT(id) DO UPDATE SET
                     server_name = excluded.server_name,
                     tool_name = excluded.tool_name,
                     capability_tags = excluded.capability_tags,
                     one_line_purpose = excluded.one_line_purpose,
                     compact_signature = excluded.compact_signature,
                     full_schema_json = excluded.full_schema_json,
                     side_effect_level = excluded.side_effect_level,
                     embedding = excluded.embedding",
                params![
                    card.id,
                    card.server_name,
                    card.tool_name,
                    card.capability_tags,
                    card.one_line_purpose,
                    card.compact_signature,
                    card.full_schema_json,
                    card.side_effect_level,
                    emb_blob,
                ],
            )?;
        }
        tx.commit()?;
        Ok(())
    }

    /// Atomically synchronizes the SQLite `tool_cards` registry with an authoritative
    /// MCP Gateway card snapshot, upserting all provided cards and deleting any stale
    /// unlisted rows (and their `tool_cards_fts` entries via delete triggers).
    /// Fails closed on empty snapshots to avoid accidentally wiping the registry.
    pub fn reconcile_gateway_tool_cards(&self, cards: &[ToolCard]) -> Result<usize, StoreError> {
        if cards.is_empty() {
            return Err(StoreError::Validation(
                "gateway reconciliation requires at least one ToolCard".to_string(),
            ));
        }
        let mut ids = HashSet::new();
        for card in cards {
            if !ALLOWED_SIDE_EFFECT_LEVELS.contains(&card.side_effect_level.as_str()) {
                return Err(StoreError::Validation(format!(
                    "invalid tool_cards.side_effect_level '{}'; expected one of {:?}",
                    card.side_effect_level, ALLOWED_SIDE_EFFECT_LEVELS
                )));
            }
            if card.id.trim().is_empty() || card.tool_name.trim().is_empty() {
                return Err(StoreError::Validation(
                    "tool_cards.id and tool_name must not be empty".to_string(),
                ));
            }
            if !ids.insert(card.id.as_str()) {
                return Err(StoreError::Validation(
                    "duplicate tool_cards.id in batch".to_string(),
                ));
            }
        }

        let mut conn = self.lock_conn();
        let tx = conncell::begin_write(&mut conn, TransactionBehavior::Immediate)?;
        for card in cards {
            let emb_vec = match &card.embedding {
                Some(v) if !v.is_empty() => v.clone(),
                _ => {
                    let combined = format!(
                        "{} {} {} {}",
                        card.server_name,
                        card.tool_name,
                        card.capability_tags,
                        card.one_line_purpose
                    );
                    compute_deterministic_embedding(&combined, DEFAULT_EMBEDDING_DIMS)
                }
            };
            let emb_blob = encode_embedding_blob(&emb_vec);
            tx.execute(
                "INSERT INTO tool_cards (id, server_name, tool_name, capability_tags, one_line_purpose, compact_signature, full_schema_json, side_effect_level, embedding)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)
                 ON CONFLICT(id) DO UPDATE SET
                     server_name = excluded.server_name,
                     tool_name = excluded.tool_name,
                     capability_tags = excluded.capability_tags,
                     one_line_purpose = excluded.one_line_purpose,
                     compact_signature = excluded.compact_signature,
                     full_schema_json = excluded.full_schema_json,
                     side_effect_level = excluded.side_effect_level,
                     embedding = excluded.embedding",
                params![
                    card.id,
                    card.server_name,
                    card.tool_name,
                    card.capability_tags,
                    card.one_line_purpose,
                    card.compact_signature,
                    card.full_schema_json,
                    card.side_effect_level,
                    emb_blob,
                ],
            )?;
        }

        let existing_ids: Vec<String> = {
            let mut stmt = tx.prepare("SELECT id FROM tool_cards")?;
            let rows = stmt.query_map([], |row| row.get::<_, String>(0))?;
            let mut list = Vec::new();
            for r in rows {
                list.push(r?);
            }
            list
        };
        let mut removed = 0usize;
        for existing_id in existing_ids {
            if !ids.contains(existing_id.as_str()) {
                removed +=
                    tx.execute("DELETE FROM tool_cards WHERE id = ?1", params![existing_id])?;
            }
        }
        tx.commit()?;
        Ok(removed)
    }

    /// Retrieves a single [`ToolCard`] by `id` (or by `tool_name` fallback).
    ///
    /// # Security
    /// Parameterized query (`?1`) prevents SQL injection (`CWE-89`).
    pub fn get_tool_card(&self, id_or_name: &str) -> Result<Option<ToolCard>, StoreError> {
        let conn = self.lock_conn();
        // SECURITY: Parameterized lookup prevents SQL injection (CWE-89).
        let card = conn
            .query_row(
                "SELECT id, server_name, tool_name, capability_tags, one_line_purpose, compact_signature, full_schema_json, side_effect_level, embedding
                 FROM tool_cards
                 WHERE id = ?1 OR tool_name = ?1
                 ORDER BY CASE WHEN id = ?1 THEN 0 ELSE 1 END
                 LIMIT 1",
                params![id_or_name],
                Self::map_tool_card_row,
            )
            .optional()?;
        Ok(card)
    }

    /// Lists all registered [`ToolCard`]s ordered deterministically by `id`.
    ///
    /// # Security
    /// Read-only query over `tool_cards`.
    pub fn list_tool_cards(&self) -> Result<Vec<ToolCard>, StoreError> {
        let conn = self.lock_conn();
        let mut stmt = conn.prepare(
            "SELECT id, server_name, tool_name, capability_tags, one_line_purpose, compact_signature, full_schema_json, side_effect_level, embedding
             FROM tool_cards
             ORDER BY id ASC",
        )?;
        let cards = stmt
            .query_map([], Self::map_tool_card_row)?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(cards)
    }

    /// Routes a task description or capability query to the top-k (`1..=top_k`)
    /// most relevant [`ToolCard`] engrams using hybrid FTS5 `bm25()`, float32
    /// vector cosine similarity, and capability tag matching (`F-12`, `EC-02`).
    ///
    /// # Parameters
    /// - `query`: Natural language intent, tool name, or `NEED_CAPABILITY` tag.
    /// - `query_embedding`: Optional pre-computed query embedding vector; falls
    ///   back to [`compute_deterministic_embedding`] if `None`.
    /// - `top_k`: Maximum number of [`ScoredToolCard`] items to return.
    ///
    /// # Security
    /// - Sanitizes FTS5 queries via [`sanitize_fts5_query`] and binds parameters (`CWE-89`).
    /// - Marks `low_confidence: true` when fused score `< LOW_ROUTING_CONFIDENCE_THRESHOLD` (`EC-02`), and when the
    ///   card shares neither a tag, nor its name, nor [`MIN_WORD_COVERAGE`] of the request's words.
    pub fn route_tools(
        &self,
        query: &str,
        query_embedding: Option<&[f32]>,
        top_k: usize,
    ) -> Result<Vec<ScoredToolCard>, StoreError> {
        if top_k == 0 {
            return Ok(Vec::new());
        }

        let q_vec: Vec<f32> = match query_embedding {
            Some(slice) if !slice.is_empty() => slice.to_vec(),
            _ => compute_deterministic_embedding(query, DEFAULT_EMBEDDING_DIMS),
        };

        let conn = self.lock_conn();

        // Step 1: FTS5 BM25 search over `tool_cards_fts` (weighting tool_name=2.5, capability_tags=2.0, one_line_purpose=1.0).
        let mut bm25_map: HashMap<String, f64> = HashMap::new();
        let mut max_bm25: f64 = 0.0;

        if let Some(fts_query) = sanitize_fts5_query(query) {
            // SECURITY: Parameterized FTS5 MATCH prevents SQL/FTS5 injection (CWE-89).
            let mut stmt = conn.prepare(
                "SELECT id, -bm25(tool_cards_fts, 2.5, 2.0, 1.0) AS raw_bm25
                 FROM tool_cards_fts
                 WHERE tool_cards_fts MATCH ?1",
            )?;
            let rows = stmt.query_map(params![fts_query], |r| {
                Ok((r.get::<_, String>(0)?, r.get::<_, f64>(1)?))
            })?;
            for row in rows {
                let (id, raw) = row?;
                let pos = raw.max(0.0);
                if pos > max_bm25 {
                    max_bm25 = pos;
                }
                bm25_map.insert(id, pos);
            }
        }

        // Step 2: Load all candidate `tool_cards` and compute vector similarity + capability tag boost.
        let mut stmt = conn.prepare(
            "SELECT id, server_name, tool_name, capability_tags, one_line_purpose, compact_signature, full_schema_json, side_effect_level, embedding
             FROM tool_cards",
        )?;
        let candidates = stmt
            .query_map([], Self::map_tool_card_row)?
            .collect::<Result<Vec<_>, _>>()?;

        let query_lower = query.to_lowercase();
        let query_words = content_words(query);
        let mut scored: Vec<ScoredToolCard> = Vec::with_capacity(candidates.len());

        for card in candidates {
            let bm25_norm = if max_bm25 > 1e-12 {
                bm25_map.get(&card.id).copied().unwrap_or(0.0) / max_bm25
            } else {
                0.0
            };

            let combined_text = format!(
                "{} {} {} {}",
                card.server_name, card.tool_name, card.capability_tags, card.one_line_purpose
            );
            let cand_vec = match &card.embedding {
                Some(v) if v.len() == q_vec.len() => v.clone(),
                _ => compute_deterministic_embedding(&combined_text, q_vec.len()),
            };
            let vec_sim = cosine_similarity(&q_vec, &cand_vec).max(0.0);

            // Compute capability_tags and tool_name substring/token boost in [0.0, 1.0].
            let mut tag_hits = 0usize;
            for tag in card
                .capability_tags
                .split(',')
                .map(|t| t.trim().to_lowercase())
                .filter(|t| !t.is_empty())
            {
                if query_lower.contains(&tag) {
                    tag_hits += 1;
                }
            }
            if query_lower.contains(&card.tool_name.to_lowercase()) {
                tag_hits += 2;
            }
            let tag_boost = ((tag_hits as f64) * 0.5).min(1.0);

            let fused_score = 0.50 * bm25_norm + 0.35 * vec_sim + 0.15 * tag_boost;
            // The word score is relative to the best hit, so the best card always gets 0.5 however little it has in
            // common with the request. Confidence therefore also needs a named tag or tool, or a fair share of the
            // request's own words.
            let covered = word_coverage(&query_words, &combined_text);
            let low_confidence = fused_score < LOW_ROUTING_CONFIDENCE_THRESHOLD
                || (tag_hits == 0 && covered < MIN_WORD_COVERAGE);

            scored.push(ScoredToolCard {
                card,
                score: fused_score,
                bm25_score: bm25_norm,
                vector_score: vec_sim,
                low_confidence,
            });
        }

        // Sort deterministically by score DESC, then card.id ASC.
        scored.sort_by(|a, b| {
            b.score
                .partial_cmp(&a.score)
                .unwrap_or(std::cmp::Ordering::Equal)
                .then_with(|| a.card.id.cmp(&b.card.id))
        });

        scored.truncate(top_k);
        Ok(scored)
    }

    /// Helper to map a `rusqlite::Row` into a [`ToolCard`].
    fn map_tool_card_row(row: &rusqlite::Row<'_>) -> Result<ToolCard, rusqlite::Error> {
        let emb_bytes: Option<Vec<u8>> = row.get(8)?;
        let embedding = match emb_bytes {
            Some(b) if !b.is_empty() => decode_embedding_blob(&b).ok(),
            _ => None,
        };
        Ok(ToolCard {
            id: row.get(0)?,
            server_name: row.get(1)?,
            tool_name: row.get(2)?,
            capability_tags: row.get(3)?,
            one_line_purpose: row.get(4)?,
            compact_signature: row.get(5)?,
            full_schema_json: row.get(6)?,
            side_effect_level: row.get(7)?,
            embedding,
        })
    }

    /// Returns aggregate row counts across all 5 core tables (`artifacts`,
    /// `episodic_memories`, `task_nodes`, `task_edges`, `tool_cards`).
    ///
    /// # Security
    /// Executes static `COUNT(*)` queries with zero user-supplied interpolation (`CWE-89`).
    pub fn state_summary(&self) -> Result<StateSummary, StoreError> {
        let conn = self.lock_conn();
        let artifacts_count: i64 =
            conn.query_row("SELECT COUNT(*) FROM artifacts", [], |r| r.get(0))?;
        let episodic_memories_count: i64 =
            conn.query_row("SELECT COUNT(*) FROM episodic_memories", [], |r| r.get(0))?;
        let task_nodes_count: i64 =
            conn.query_row("SELECT COUNT(*) FROM task_nodes", [], |r| r.get(0))?;
        let task_edges_count: i64 =
            conn.query_row("SELECT COUNT(*) FROM task_edges", [], |r| r.get(0))?;
        let tool_cards_count: i64 =
            conn.query_row("SELECT COUNT(*) FROM tool_cards", [], |r| r.get(0))?;

        Ok(StateSummary {
            artifacts_count: artifacts_count.max(0) as usize,
            episodic_memories_count: episodic_memories_count.max(0) as usize,
            task_nodes_count: task_nodes_count.max(0) as usize,
            task_edges_count: task_edges_count.max(0) as usize,
            tool_cards_count: tool_cards_count.max(0) as usize,
        })
    }

    /// Lists lightweight metadata rows for recent Airlock artifacts without reading `raw_payload` BLOBs (`CWE-400`).
    ///
    /// # Security
    /// Bounded via parameterized `LIMIT ?1` (`CWE-89`, `CWE-400`).
    pub fn list_artifacts_metadata(
        &self,
        limit: usize,
    ) -> Result<Vec<ArtifactSummary>, StoreError> {
        let clamped_limit = limit.clamp(1, 200) as i64;
        let conn = self.lock_conn();
        let mut stmt = conn.prepare(
            "SELECT id, tool_name, args_hash, byte_size, structure_map, created_at, ttl
             FROM artifacts
             ORDER BY created_at DESC, id ASC
             LIMIT ?1",
        )?;
        let rows = stmt
            .query_map(params![clamped_limit], |row| {
                let byte_size_i64: i64 = row.get(3)?;
                Ok(ArtifactSummary {
                    id: row.get(0)?,
                    tool_name: row.get(1)?,
                    args_hash: row.get(2)?,
                    byte_size: byte_size_i64.max(0) as usize,
                    structure_map: row.get(4)?,
                    created_at: row.get(5)?,
                    ttl: row.get(6)?,
                })
            })?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(rows)
    }

    /// Lists distinct active session identifiers across `task_nodes` and `episodic_memories`.
    pub fn list_sessions(&self) -> Result<Vec<String>, StoreError> {
        let conn = self.lock_conn();
        let mut stmt = conn.prepare(
            "SELECT session_id FROM task_nodes
             UNION
             SELECT session_id FROM episodic_memories
             ORDER BY session_id ASC
             LIMIT 256",
        )?;
        let sessions = stmt
            .query_map([], |row| row.get::<_, String>(0))?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(sessions)
    }

    /// Collects SQLite engine page, WAL mode, and payload byte statistics without scanning BLOB bytes.
    pub fn database_stats(&self) -> Result<DatabaseStats, StoreError> {
        let conn = self.lock_conn();
        let page_count: i64 = conn.query_row("PRAGMA page_count;", [], |r| r.get(0))?;
        let page_size: i64 = conn.query_row("PRAGMA page_size;", [], |r| r.get(0))?;
        let freelist_count: i64 = conn.query_row("PRAGMA freelist_count;", [], |r| r.get(0))?;
        let journal_mode: String = conn.query_row("PRAGMA journal_mode;", [], |r| r.get(0))?;
        let total_artifact_bytes: i64 = conn.query_row(
            "SELECT COALESCE(SUM(byte_size), 0) FROM artifacts",
            [],
            |r| r.get(0),
        )?;
        let active_sessions_count: i64 = conn.query_row(
            "SELECT COUNT(*) FROM (SELECT session_id FROM task_nodes UNION SELECT session_id FROM episodic_memories)",
            [],
            |r| r.get(0),
        )?;
        Ok(DatabaseStats {
            page_count: page_count.max(0) as u64,
            page_size: page_size.max(0) as u64,
            freelist_count: freelist_count.max(0) as u64,
            journal_mode,
            total_artifact_bytes: total_artifact_bytes.max(0) as u64,
            active_sessions_count: active_sessions_count.max(0) as usize,
        })
    }

    /// Prunes expired `artifacts` entries atomically at `now_ms`, clearing dependent `episodic_memories.source_artifact_id`
    /// foreign keys cleanly before deletion and triggering a passive WAL checkpoint (`CWE-89`, `CWE-400`).
    pub fn prune_expired_artifacts(&self, now_ms: i64) -> Result<usize, StoreError> {
        if now_ms <= 0 {
            return Ok(0);
        }
        let mut conn = self.lock_conn();
        let tx = conncell::begin_write(&mut conn, TransactionBehavior::Immediate)?;
        tx.execute(
            "UPDATE episodic_memories
             SET source_artifact_id = NULL
             WHERE source_artifact_id IN (
                 SELECT id FROM artifacts
                 WHERE ttl IS NOT NULL AND (
                     ttl <= 0
                     OR (created_at >= 1000000000000 AND ttl < 100000000000 AND ?1 >= created_at AND ?1 >= created_at + ttl)
                     OR (NOT (created_at >= 1000000000000 AND ttl < 100000000000 AND ?1 >= created_at) AND ?1 >= ttl)
                 )
             )",
            params![now_ms],
        )?;
        let deleted = tx.execute(
            "DELETE FROM artifacts
             WHERE ttl IS NOT NULL AND (
                 ttl <= 0
                 OR (created_at >= 1000000000000 AND ttl < 100000000000 AND ?1 >= created_at AND ?1 >= created_at + ttl)
                 OR (NOT (created_at >= 1000000000000 AND ttl < 100000000000 AND ?1 >= created_at) AND ?1 >= ttl)
             )",
            params![now_ms],
        )?;
        tx.commit()?;
        let _ = conn.execute_batch("PRAGMA wal_checkpoint(PASSIVE);");
        Ok(deleted)
    }

    /// Incremental TTL garbage collection (fourth mode CAP-251): deletes at most `max_rows`
    /// expired artifacts per call (same expiry rule as [`Self::prune_expired_artifacts`]) so a
    /// sweep between turns never holds the write lock for a long time. Returns rows deleted;
    /// call again until it returns 0.
    ///
    /// # Security
    /// Bounded work per call (`CWE-400`); bound parameters only (`CWE-89`); dependent memory
    /// links are cleared in the same transaction so no dangling foreign key remains.
    pub fn prune_expired_artifacts_batch(
        &self,
        now_ms: i64,
        max_rows: usize,
    ) -> Result<usize, StoreError> {
        if now_ms <= 0 {
            return Ok(0);
        }
        let limit = max_rows.clamp(1, 10_000) as i64;
        let mut conn = self.lock_conn();
        let tx = conncell::begin_write(&mut conn, TransactionBehavior::Immediate)?;
        tx.execute_batch("CREATE TEMP TABLE IF NOT EXISTS temp.nx_gc_batch(id TEXT PRIMARY KEY); DELETE FROM temp.nx_gc_batch;")?;
        tx.execute(
            "INSERT INTO temp.nx_gc_batch(id)
             SELECT id FROM artifacts
             WHERE ttl IS NOT NULL AND (
                 ttl <= 0
                 OR (created_at >= 1000000000000 AND ttl < 100000000000 AND ?1 >= created_at AND ?1 >= created_at + ttl)
                 OR (NOT (created_at >= 1000000000000 AND ttl < 100000000000 AND ?1 >= created_at) AND ?1 >= ttl)
             )
             LIMIT ?2",
            params![now_ms, limit],
        )?;
        tx.execute(
            "UPDATE episodic_memories SET source_artifact_id = NULL
             WHERE source_artifact_id IN (SELECT id FROM temp.nx_gc_batch)",
            [],
        )?;
        let deleted = tx.execute(
            "DELETE FROM artifacts WHERE id IN (SELECT id FROM temp.nx_gc_batch)",
            [],
        )?;
        tx.execute("DELETE FROM temp.nx_gc_batch", [])?;
        tx.commit()?;
        Ok(deleted)
    }

    /// Number of stored artifacts (any TTL state). Diagnostics / dedup checks (CAP-251).
    pub fn artifact_count(&self) -> Result<i64, StoreError> {
        let conn = self.lock_conn();
        Ok(conn.query_row("SELECT COUNT(*) FROM artifacts", [], |r| r.get(0))?)
    }

    /// Longest settings key accepted by [`Self::put_setting`].
    pub const MAX_SETTING_KEY: usize = 64;
    /// Largest settings value accepted by [`Self::put_setting`] (64 KiB of JSON text).
    pub const MAX_SETTING_VALUE: usize = 64 * 1024;

    /// Checks a settings key: 1 to 64 characters of `a-z`, `0-9`, `.`, `_`, `-`.
    /// SECURITY: allow-list key format (CWE-20); keys are always code constants, never request input.
    fn valid_setting_key(key: &str) -> bool {
        (1..=Self::MAX_SETTING_KEY).contains(&key.len())
            && key.bytes().all(|b| {
                b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-')
            })
    }

    /// Stores (or replaces) one setting (backend idea 57).
    ///
    /// # Errors
    /// [`StoreError::Validation`] for a malformed key or a value over [`Self::MAX_SETTING_VALUE`] bytes;
    /// [`StoreError::Sqlite`] on database failure.
    ///
    /// # Security
    /// Parameterized statement (CWE-89); size cap (CWE-400).
    pub fn put_setting(&self, key: &str, value: &str, now_ms: i64) -> Result<(), StoreError> {
        if !Self::valid_setting_key(key) {
            return Err(StoreError::Validation("invalid settings key".into()));
        }
        if value.len() > Self::MAX_SETTING_VALUE {
            return Err(StoreError::Validation("settings value too large".into()));
        }
        let conn = self.lock_conn();
        conn.execute(
            "INSERT INTO settings (key, value, updated_at) VALUES (?1, ?2, ?3)
             ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at",
            params![key, value, now_ms],
        )?;
        Ok(())
    }

    /// Reads one setting, or `None` when it was never stored.
    ///
    /// # Security
    /// Parameterized statement (CWE-89). The caller must validate the value again: the file can be edited outside
    /// the program.
    pub fn get_setting(&self, key: &str) -> Result<Option<String>, StoreError> {
        if !Self::valid_setting_key(key) {
            return Err(StoreError::Validation("invalid settings key".into()));
        }
        let conn = self.lock_conn();
        let mut stmt = conn.prepare("SELECT value FROM settings WHERE key = ?1")?;
        let mut rows = stmt.query(params![key])?;
        match rows.next()? {
            Some(row) => Ok(Some(row.get(0)?)),
            None => Ok(None),
        }
    }

    /// Removes one setting; returns whether it existed.
    pub fn delete_setting(&self, key: &str) -> Result<bool, StoreError> {
        if !Self::valid_setting_key(key) {
            return Err(StoreError::Validation("invalid settings key".into()));
        }
        let conn = self.lock_conn();
        Ok(conn.execute("DELETE FROM settings WHERE key = ?1", params![key])? > 0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn settings_round_trip_and_reject_bad_keys_and_sizes() {
        let store = NexusStore::open_in_memory().unwrap();
        assert_eq!(store.get_setting("proxy.tuning").unwrap(), None);
        store.put_setting("proxy.tuning", "{\"a\":1}", 1).unwrap();
        store.put_setting("proxy.tuning", "{\"a\":2}", 2).unwrap();
        assert_eq!(
            store.get_setting("proxy.tuning").unwrap().as_deref(),
            Some("{\"a\":2}")
        );
        assert!(store.delete_setting("proxy.tuning").unwrap());
        assert!(!store.delete_setting("proxy.tuning").unwrap());
        for bad in ["", "Proxy", "a b", "x';--", &"k".repeat(65)] {
            assert!(store.put_setting(bad, "1", 1).is_err(), "{bad}");
            assert!(store.get_setting(bad).is_err(), "{bad}");
        }
        assert!(store
            .put_setting("big", &"x".repeat(NexusStore::MAX_SETTING_VALUE + 1), 1)
            .is_err());
    }

    fn batch_card(id: &str, purpose: &str) -> ToolCard {
        ToolCard {
            id: id.to_string(),
            server_name: "server".into(),
            tool_name: id.into(),
            capability_tags: "batch".into(),
            one_line_purpose: purpose.into(),
            compact_signature: "()".into(),
            full_schema_json: "{}".into(),
            side_effect_level: "readonly".into(),
            embedding: None,
        }
    }

    #[test]
    fn tool_card_batch_is_atomic_and_preserves_fts_on_failure() {
        let store = NexusStore::open_in_memory().unwrap();
        store
            .upsert_tool_card(&batch_card("first", "oldword"))
            .unwrap();
        {
            let conn = store.lock_conn();
            conn.execute_batch("CREATE TRIGGER fail_batch BEFORE INSERT ON tool_cards WHEN new.id = 'second' BEGIN SELECT RAISE(ABORT, 'fixture'); END;").unwrap();
        }
        let cards = vec![
            batch_card("first", "newword"),
            batch_card("second", "otherword"),
        ];
        assert!(store.upsert_tool_cards(&cards).is_err());
        assert_eq!(
            store
                .get_tool_card("first")
                .unwrap()
                .unwrap()
                .one_line_purpose,
            "oldword"
        );
        assert!(store.get_tool_card("second").unwrap().is_none());
        {
            let conn = store.lock_conn();
            let old: i64 = conn
                .query_row(
                    "SELECT count(*) FROM tool_cards_fts WHERE tool_cards_fts MATCH 'oldword'",
                    [],
                    |r| r.get(0),
                )
                .unwrap();
            let new: i64 = conn
                .query_row(
                    "SELECT count(*) FROM tool_cards_fts WHERE tool_cards_fts MATCH 'newword'",
                    [],
                    |r| r.get(0),
                )
                .unwrap();
            assert_eq!((old, new), (1, 0));
            conn.execute_batch("DROP TRIGGER fail_batch;").unwrap();
        }
        store.upsert_tool_cards(&cards).unwrap();
        assert_eq!(
            store
                .get_tool_card("first")
                .unwrap()
                .unwrap()
                .one_line_purpose,
            "newword"
        );
        assert!(store.get_tool_card("second").unwrap().is_some());
        let conn = store.lock_conn();
        let new: i64 = conn
            .query_row(
                "SELECT count(*) FROM tool_cards_fts WHERE tool_cards_fts MATCH 'newword'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(new, 1);
    }

    #[test]
    fn tool_card_batch_rejects_invalid_or_duplicate_before_writes() {
        let store = NexusStore::open_in_memory().unwrap();
        let good = batch_card("first", "firstword");
        let mut bad = batch_card("second", "secondword");
        bad.side_effect_level = "unknown".into();
        assert!(store.upsert_tool_cards(&[good.clone(), bad]).is_err());
        assert!(store.upsert_tool_cards(&[good.clone(), good]).is_err());
        assert_eq!(store.state_summary().unwrap().tool_cards_count, 0);
    }

    #[test]
    fn test_open_and_schema_initialization() {
        let store = NexusStore::open_in_memory().expect("open in-memory store");
        let summary = store.state_summary().expect("state_summary");
        assert_eq!(summary.artifacts_count, 0);
        assert_eq!(summary.episodic_memories_count, 0);
        assert_eq!(summary.task_nodes_count, 0);
        assert_eq!(summary.task_edges_count, 0);
        assert_eq!(summary.tool_cards_count, 0);
    }

    #[test]
    fn test_artifact_crud_and_ttl_expiration() {
        let store = NexusStore::open_in_memory().expect("open in-memory store");

        let expiring_art = Artifact {
            id: "art-expiring".to_string(),
            tool_name: "fs.read_file".to_string(),
            args_hash: "0123456789abcdef".to_string(),
            raw_payload: b"hello world payload".to_vec(),
            byte_size: 19,
            structure_map: r#"{"kind":"text","line_count":1}"#.to_string(),
            created_at: 1000,
            ttl: Some(5000),
        };
        store
            .insert_artifact(&expiring_art)
            .expect("insert expiring");

        // Before TTL (now_ms = 2000 < 5000) -> returns Some.
        let got_before = store
            .get_artifact("art-expiring", 2000)
            .expect("get before ttl");
        assert_eq!(got_before.as_ref(), Some(&expiring_art));

        // At or after TTL (now_ms = 5000 and 6000) -> returns None.
        assert!(store
            .get_artifact("art-expiring", 5000)
            .expect("at ttl")
            .is_none());
        assert!(store
            .get_artifact("art-expiring", 6000)
            .expect("after ttl")
            .is_none());

        // Probing with now_ms = 0 bypasses TTL check for existence disambiguation.
        assert!(store
            .get_artifact("art-expiring", 0)
            .expect("probe 0")
            .is_some());

        // Persistent artifact (ttl: None) never expires.
        let persistent_art = Artifact {
            id: "art-persistent".to_string(),
            ttl: None,
            ..expiring_art
        };
        store
            .insert_artifact(&persistent_art)
            .expect("insert persistent");
        assert_eq!(
            store
                .get_artifact("art-persistent", 999_999_999)
                .expect("get persistent"),
            Some(persistent_art)
        );
    }

    #[test]
    fn memory_id_cannot_be_reassigned_to_another_session() {
        let store = NexusStore::open_in_memory().unwrap();
        let mut memory = EpisodicMemory {
            id: "shared-id".to_string(),
            session_id: "a".to_string(),
            entry_type: "fact".to_string(),
            content: "original kiwi".to_string(),
            source_artifact_id: None,
            confidence: 0.8,
            embedding: None,
            created_at: 1,
        };
        store.insert_memory(&memory).unwrap();
        memory.session_id = "b".to_string();
        memory.content = "replacement kiwi".to_string();
        assert!(matches!(
            store.insert_memory(&memory),
            Err(StoreError::Validation(_))
        ));
        assert!(store
            .recall_memories(Some("b"), "kiwi", None, 100)
            .unwrap()
            .is_empty());
        let original = store.recall_memories(Some("a"), "kiwi", None, 100).unwrap();
        assert_eq!(original[0].memory.content, "original kiwi");
        memory.session_id = "a".to_string();
        store.insert_memory(&memory).unwrap();
        let updated = store.recall_memories(Some("a"), "kiwi", None, 100).unwrap();
        assert_eq!(updated[0].memory.content, "replacement kiwi");
    }

    #[test]
    fn test_episodic_memory_hybrid_recall_and_token_budget() {
        let store = NexusStore::open_in_memory().expect("open in-memory store");

        let memories = vec![
            EpisodicMemory {
                id: "mem-1".to_string(),
                session_id: "sess-a".to_string(),
                entry_type: "fact".to_string(),
                content: "PostgreSQL database connection pool uses port 5432 with TLS enabled"
                    .to_string(),
                source_artifact_id: None,
                confidence: 0.95,
                embedding: None,
                created_at: 100,
            },
            EpisodicMemory {
                id: "mem-2".to_string(),
                session_id: "sess-a".to_string(),
                entry_type: "observation".to_string(),
                content: "Frontend CSS stylesheet uses flexbox layout for navigation header"
                    .to_string(),
                source_artifact_id: None,
                confidence: 0.80,
                embedding: None,
                created_at: 200,
            },
            EpisodicMemory {
                id: "mem-3".to_string(),
                session_id: "sess-b".to_string(),
                entry_type: "fact".to_string(),
                content: "PostgreSQL database replica in other session".to_string(),
                source_artifact_id: None,
                confidence: 0.99,
                embedding: None,
                created_at: 300,
            },
        ];

        for m in &memories {
            store.insert_memory(m).expect("insert memory");
        }

        // Recall scoped to `sess-a` for PostgreSQL database query.
        let recalled = store
            .recall_memories(Some("sess-a"), "PostgreSQL database port", None, 256)
            .expect("recall_memories");
        assert!(!recalled.is_empty());
        assert_eq!(recalled[0].memory.id, "mem-1");
        assert!(recalled.iter().all(|r| r.memory.session_id == "sess-a"));

        // Enforce tight token budget (EC-07): budget of 12 tokens fits only the top memory (~10 tokens).
        let tight = store
            .recall_memories(Some("sess-a"), "PostgreSQL database port", None, 12)
            .expect("tight budget recall");
        assert_eq!(tight.len(), 1);
        assert_eq!(tight[0].memory.id, "mem-1");
        assert!(tight[0].token_estimate <= 12);
    }

    #[test]
    fn test_task_graph_nodes_edges_and_upsert() {
        let store = NexusStore::open_in_memory().expect("open in-memory store");

        let goal = TaskNode {
            id: "goal-1".to_string(),
            session_id: "sess-1".to_string(),
            node_type: "Goal".to_string(),
            status: "active".to_string(),
            summary: "Audit repository dependencies".to_string(),
            provenance_id: None,
        };
        let subgoal = TaskNode {
            id: "sub-1".to_string(),
            session_id: "sess-1".to_string(),
            node_type: "Subgoal".to_string(),
            status: "active".to_string(),
            summary: "Inspect Cargo.toml".to_string(),
            provenance_id: None,
        };

        store.upsert_task_node(&goal).expect("upsert goal");
        store.upsert_task_node(&subgoal).expect("upsert subgoal");

        let edge = TaskEdge {
            source_id: "sub-1".to_string(),
            target_id: "goal-1".to_string(),
            relation: "depends_on".to_string(),
        };
        store.insert_task_edge(&edge).expect("insert edge");

        // Update subgoal status to completed.
        let mut updated_sub = subgoal.clone();
        updated_sub.status = "completed".to_string();
        updated_sub.provenance_id = Some("art-1".to_string());
        store
            .upsert_task_node(&updated_sub)
            .expect("update subgoal");

        let (nodes, edges) = store
            .get_session_task_graph("sess-1")
            .expect("get_session_task_graph");
        assert_eq!(nodes.len(), 2);
        assert_eq!(edges.len(), 1);
        let fetched_sub = nodes.iter().find(|n| n.id == "sub-1").expect("sub-1");
        assert_eq!(fetched_sub.status, "completed");
        assert_eq!(fetched_sub.provenance_id.as_deref(), Some("art-1"));
    }

    fn graph_node(id: &str, session: &str, kind: &str) -> TaskNode {
        TaskNode {
            id: id.to_string(),
            session_id: session.to_string(),
            node_type: kind.to_string(),
            status: "active".to_string(),
            summary: format!("original {id}"),
            provenance_id: None,
        }
    }

    #[test]
    fn task_ids_and_edges_cannot_cross_sessions_or_change_type() {
        let store = NexusStore::open_in_memory().unwrap();
        let original = graph_node("shared-id", "session-a", "Subgoal");
        let other = graph_node("other", "session-b", "Subgoal");
        store.upsert_task_node(&original).unwrap();
        store.upsert_task_node(&other).unwrap();
        let mut collision = original.clone();
        collision.session_id = "session-b".to_string();
        collision.summary = "hijacked".to_string();
        assert!(matches!(
            store.upsert_task_node(&collision),
            Err(StoreError::Validation(_))
        ));
        collision.session_id = "session-a".to_string();
        collision.node_type = "Goal".to_string();
        assert!(matches!(
            store.upsert_task_node(&collision),
            Err(StoreError::Validation(_))
        ));
        assert_eq!(
            store.get_task_node("shared-id").unwrap(),
            Some(original.clone())
        );
        let edge = TaskEdge {
            source_id: "shared-id".into(),
            target_id: "other".into(),
            relation: "depends_on".into(),
        };
        assert!(matches!(
            store.insert_task_edge(&edge),
            Err(StoreError::Validation(_))
        ));
        // Legacy/direct SQL may contain cross-session edges. Never include them in session graphs.
        {
            let conn = store.lock_conn();
            conn.execute(
                "INSERT INTO task_edges VALUES (?1, ?2, ?3)",
                params![edge.source_id, edge.target_id, edge.relation],
            )
            .unwrap();
        }
        assert!(store
            .get_session_task_graph("session-a")
            .unwrap()
            .1
            .is_empty());
        assert!(store
            .get_session_task_graph("session-b")
            .unwrap()
            .1
            .is_empty());
        let mut changed = original;
        changed.summary = "legitimate update".to_string();
        store.upsert_task_node(&changed).unwrap();
        assert_eq!(store.get_task_node("shared-id").unwrap(), Some(changed));
    }

    #[test]
    fn subgoal_completion_rolls_back_collisions_and_database_failures() {
        let store = NexusStore::open_in_memory().unwrap();
        let subgoal = graph_node("sub", "session-a", "Subgoal");
        let tool = graph_node("tool", "session-a", "ToolCall");
        let reserved = graph_node("fact:sub", "session-b", "Fact");
        store.upsert_task_node(&subgoal).unwrap();
        store.upsert_task_node(&tool).unwrap();
        store.upsert_task_node(&reserved).unwrap();
        store
            .insert_task_edge(&TaskEdge {
                source_id: "tool".into(),
                target_id: "sub".into(),
                relation: "depends_on".into(),
            })
            .unwrap();
        assert!(matches!(
            store.complete_subgoal("session-a", "sub", "done", "evidence"),
            Err(StoreError::Validation(_))
        ));
        assert_eq!(store.get_task_node("sub").unwrap(), Some(subgoal.clone()));
        assert_eq!(store.get_task_node("tool").unwrap(), Some(tool.clone()));
        assert_eq!(store.get_task_node("fact:sub").unwrap(), Some(reserved));
        {
            let conn = store.lock_conn();
            conn.execute("DELETE FROM task_nodes WHERE id = ?1", params!["fact:sub"])
                .unwrap();
            conn.execute_batch("CREATE TRIGGER fail_fact BEFORE INSERT ON task_nodes WHEN new.id = 'fact:sub' BEGIN SELECT RAISE(ABORT, 'fixture failure'); END;").unwrap();
        }
        assert!(matches!(
            store.complete_subgoal("session-a", "sub", "done", "evidence"),
            Err(StoreError::Sqlite(_))
        ));
        assert_eq!(store.get_task_node("sub").unwrap(), Some(subgoal));
        assert_eq!(store.get_task_node("tool").unwrap(), Some(tool));
        assert_eq!(store.get_task_node("fact:sub").unwrap(), None);
        {
            let conn = store.lock_conn();
            conn.execute_batch("DROP TRIGGER fail_fact").unwrap();
        }
        assert_eq!(
            store
                .complete_subgoal("session-a", "sub", "done", "evidence")
                .unwrap(),
            "fact:sub"
        );
        assert_eq!(
            store
                .complete_subgoal("session-a", "sub", "done again", "evidence")
                .unwrap(),
            "fact:sub"
        );
        assert_eq!(
            store.get_task_node("tool").unwrap().unwrap().status,
            "pruned"
        );
        assert_eq!(
            store.get_task_node("fact:sub").unwrap().unwrap().summary,
            "done again"
        );
    }

    #[test]
    fn unrelated_fact_in_same_session_is_not_overwritten() {
        let store = NexusStore::open_in_memory().unwrap();
        let subgoal = graph_node("unrelated", "session-a", "Subgoal");
        let fact = graph_node("fact:unrelated", "session-a", "Fact");
        store.upsert_task_node(&subgoal).unwrap();
        store.upsert_task_node(&fact).unwrap();
        assert!(matches!(
            store.complete_subgoal("session-a", "unrelated", "new", "evidence"),
            Err(StoreError::Validation(_))
        ));
        assert_eq!(store.get_task_node("unrelated").unwrap(), Some(subgoal));
        assert_eq!(store.get_task_node("fact:unrelated").unwrap(), Some(fact));
    }

    #[test]
    fn test_hybrid_tool_routing_top_k_and_low_confidence() {
        let store = NexusStore::open_in_memory().expect("open in-memory store");

        let tools = [
            (
                "fs",
                "read_file",
                "fs.read,file,disk",
                "Read UTF-8 file contents from local disk",
            ),
            (
                "fs",
                "write_file",
                "fs.write,file,disk",
                "Write string content to a local file",
            ),
            (
                "db",
                "execute_sql",
                "db.sql,postgres,sqlite,query",
                "Execute parameterized SQL query against database",
            ),
            (
                "git",
                "git_status",
                "git,vcs,repo",
                "Show working tree status of git repository",
            ),
            (
                "git",
                "git_diff",
                "git,vcs,diff",
                "Show line diffs between commits or working tree",
            ),
            (
                "http",
                "fetch_url",
                "http,network,rest,web",
                "Send HTTP GET request to remote endpoint",
            ),
            (
                "docker",
                "list_containers",
                "docker,containers,ops",
                "List running container instances",
            ),
            (
                "k8s",
                "get_pods",
                "kubernetes,k8s,pods",
                "List pods in Kubernetes namespace",
            ),
        ];

        for (srv, name, tags, purpose) in tools {
            let card = ToolCard {
                id: format!("{srv}:{name}"),
                server_name: srv.to_string(),
                tool_name: name.to_string(),
                capability_tags: tags.to_string(),
                one_line_purpose: purpose.to_string(),
                compact_signature: format!("{name}(args) -> json"),
                full_schema_json: format!(r#"{{"name":"{name}","type":"object"}}"#),
                side_effect_level: if name.contains("write") {
                    "write".to_string()
                } else {
                    "readonly".to_string()
                },
                embedding: None,
            };
            store.upsert_tool_card(&card).expect("upsert_tool_card");
        }

        let routed = store
            .route_tools("execute parameterized SQL database query", None, 3)
            .expect("route_tools");
        assert_eq!(routed.len(), 3);
        assert_eq!(routed[0].card.id, "db:execute_sql");
        assert!(!routed[0].low_confidence);

        // One filler word in common ("with", "a") is not a match, whatever the ranking says.
        for off_topic in ["bake a cake with the oven", "a", "book me a table to eat"] {
            let r = store.route_tools(off_topic, None, 3).expect("route_tools");
            assert!(r.iter().all(|c| c.low_confidence), "{off_topic}: {r:?}");
        }
        for on_topic in [
            "read a file from disk",
            "show the git status",
            "list running containers",
        ] {
            let r = store.route_tools(on_topic, None, 3).expect("route_tools");
            assert!(!r[0].low_confidence, "{on_topic}: {r:?}");
        }
    }

    #[test]
    fn test_deterministic_embedding_properties() {
        let e1 =
            compute_deterministic_embedding("read local file from disk", DEFAULT_EMBEDDING_DIMS);
        let e2 =
            compute_deterministic_embedding("read local file from disk", DEFAULT_EMBEDDING_DIMS);
        let e_related =
            compute_deterministic_embedding("reading local files on disk", DEFAULT_EMBEDDING_DIMS);
        let e_unrelated = compute_deterministic_embedding(
            "kubernetes pod cluster autoscaler",
            DEFAULT_EMBEDDING_DIMS,
        );

        assert_eq!(e1.len(), DEFAULT_EMBEDDING_DIMS);
        assert_eq!(e1, e2);

        let norm: f32 = e1.iter().map(|v| v * v).sum::<f32>().sqrt();
        assert!(
            (norm - 1.0).abs() < 1e-5,
            "expected unit L2 norm, got {norm}"
        );

        let sim_related = cosine_similarity(&e1, &e_related);
        let sim_unrelated = cosine_similarity(&e1, &e_unrelated);
        assert!(
            sim_related > sim_unrelated,
            "expected sim_related ({sim_related}) > sim_unrelated ({sim_unrelated})"
        );
    }

    #[test]
    fn test_sql_injection_and_malicious_fts5_inputs() {
        let store = NexusStore::open_in_memory().expect("open in-memory store");

        let sqli =
            "'; DROP TABLE artifacts; DROP TABLE episodic_memories; -- \" OR 1=1 NEAR/2 * : ^ ( )";

        let art = Artifact {
            id: sqli.to_string(),
            tool_name: sqli.to_string(),
            args_hash: "deadbeef".to_string(),
            raw_payload: sqli.as_bytes().to_vec(),
            byte_size: sqli.len(),
            structure_map: "{}".to_string(),
            created_at: 100,
            ttl: None,
        };
        store.insert_artifact(&art).expect("insert sqli artifact");
        let fetched = store
            .get_artifact(sqli, 200)
            .expect("get sqli artifact")
            .expect("artifact exists");
        assert_eq!(fetched.id, sqli);

        let mem = EpisodicMemory {
            id: "mem-sqli".to_string(),
            session_id: sqli.to_string(),
            entry_type: "fact".to_string(),
            content: sqli.to_string(),
            source_artifact_id: Some(sqli.to_string()),
            confidence: 0.9,
            embedding: None,
            created_at: 100,
        };
        store.insert_memory(&mem).expect("insert sqli memory");

        let recalled = store
            .recall_memories(Some(sqli), sqli, None, 256)
            .expect("recall sqli query");
        assert_eq!(recalled.len(), 1);

        let routed = store.route_tools(sqli, None, 5).expect("route sqli query");
        assert!(routed.is_empty());

        // Verify all tables remain intact.
        let summary = store.state_summary().expect("state_summary after sqli");
        assert_eq!(summary.artifacts_count, 1);
        assert_eq!(summary.episodic_memories_count, 1);
    }

    #[test]
    fn test_allowlist_constraint_validation() {
        let store = NexusStore::open_in_memory().expect("open in-memory store");

        // Invalid entry_type
        let bad_mem = EpisodicMemory {
            id: "m1".to_string(),
            session_id: "s1".to_string(),
            entry_type: "invalid_type".to_string(),
            content: "text".to_string(),
            source_artifact_id: None,
            confidence: 0.5,
            embedding: None,
            created_at: 1,
        };
        assert!(matches!(
            store.insert_memory(&bad_mem),
            Err(StoreError::Validation(_))
        ));

        // Out-of-range confidence
        let bad_conf = EpisodicMemory {
            entry_type: "fact".to_string(),
            confidence: 1.5,
            ..bad_mem
        };
        assert!(matches!(
            store.insert_memory(&bad_conf),
            Err(StoreError::Validation(_))
        ));

        // Invalid TaskNode status
        let bad_node = TaskNode {
            id: "n1".to_string(),
            session_id: "s1".to_string(),
            node_type: "Goal".to_string(),
            status: "unknown_status".to_string(),
            summary: "summary".to_string(),
            provenance_id: None,
        };
        assert!(matches!(
            store.upsert_task_node(&bad_node),
            Err(StoreError::Validation(_))
        ));

        // Invalid ToolCard side_effect_level
        let bad_card = ToolCard {
            id: "srv:tool".to_string(),
            server_name: "srv".to_string(),
            tool_name: "tool".to_string(),
            capability_tags: "tag".to_string(),
            one_line_purpose: "purpose".to_string(),
            compact_signature: "tool()".to_string(),
            full_schema_json: "{}".to_string(),
            side_effect_level: "sudo_root".to_string(),
            embedding: None,
        };
        assert!(matches!(
            store.upsert_tool_card(&bad_card),
            Err(StoreError::Validation(_))
        ));
    }

    #[test]
    fn test_artifact_metadata_sessions_stats_and_prune() {
        let store = NexusStore::open_in_memory().expect("open in-memory store");

        let expired_art = Artifact {
            id: "art-expired-1".to_string(),
            tool_name: "fs.read_file".to_string(),
            args_hash: "aaaa1111bbbb2222".to_string(),
            raw_payload: vec![b'x'; 256],
            byte_size: 256,
            structure_map: r#"{"kind":"text","lines":10}"#.to_string(),
            created_at: 100,
            ttl: Some(500),
        };
        let relative_expired = Artifact {
            id: "art-rel-expired".to_string(),
            tool_name: "shell.exec".to_string(),
            args_hash: "cccc3333dddd4444".to_string(),
            raw_payload: vec![b'y'; 128],
            byte_size: 128,
            structure_map: r#"{"kind":"json"}"#.to_string(),
            created_at: 1_700_000_000_000,
            ttl: Some(60_000),
        };
        let persistent_art = Artifact {
            id: "art-keep".to_string(),
            tool_name: "git.status".to_string(),
            args_hash: "eeee5555ffff6666".to_string(),
            raw_payload: vec![b'z'; 64],
            byte_size: 64,
            structure_map: r#"{"kind":"status"}"#.to_string(),
            created_at: 200,
            ttl: None,
        };
        store.insert_artifact(&expired_art).expect("insert expired");
        store
            .insert_artifact(&relative_expired)
            .expect("insert rel expired");
        store
            .insert_artifact(&persistent_art)
            .expect("insert persistent");

        // Tie episodic memory FK to an expired artifact and verify prune clears FK safely.
        store
            .insert_memory(&EpisodicMemory {
                id: "mem-fk-1".to_string(),
                session_id: "sess-alpha".to_string(),
                entry_type: "fact".to_string(),
                content: "Observed build log".to_string(),
                source_artifact_id: Some("art-expired-1".to_string()),
                confidence: 0.9,
                embedding: None,
                created_at: 150,
            })
            .expect("insert memory with FK");
        store
            .upsert_task_node(&TaskNode {
                id: "node-1".to_string(),
                session_id: "sess-beta".to_string(),
                node_type: "Goal".to_string(),
                status: "active".to_string(),
                summary: "Verify store diagnostics".to_string(),
                provenance_id: None,
            })
            .expect("insert task node");

        let meta = store.list_artifacts_metadata(10).expect("list metadata");
        assert_eq!(meta.len(), 3);
        assert_eq!(meta[0].id, "art-rel-expired");
        assert_eq!(meta[0].byte_size, 128);

        let sessions = store.list_sessions().expect("list sessions");
        assert_eq!(
            sessions,
            vec!["sess-alpha".to_string(), "sess-beta".to_string()]
        );

        let stats_before = store.database_stats().expect("stats before");
        assert!(stats_before.page_count > 0);
        assert!(stats_before.page_size > 0);
        assert_eq!(stats_before.total_artifact_bytes, 448);
        assert_eq!(stats_before.active_sessions_count, 2);

        // Guard against non-positive timestamps.
        assert_eq!(store.prune_expired_artifacts(0).expect("prune 0"), 0);

        // Prune expired artifacts (both absolute 500 <= now and relative 1_700_000_060_000 <= now).
        let pruned = store
            .prune_expired_artifacts(1_700_000_100_000)
            .expect("prune expired");
        assert_eq!(pruned, 2);

        let meta_after = store.list_artifacts_metadata(10).expect("list after prune");
        assert_eq!(meta_after.len(), 1);
        assert_eq!(meta_after[0].id, "art-keep");

        let stats_after = store.database_stats().expect("stats after");
        assert_eq!(stats_after.total_artifact_bytes, 64);
        assert_eq!(
            store
                .state_summary()
                .expect("summary after prune")
                .episodic_memories_count,
            1
        );
    }

    #[test]
    fn test_reconcile_gateway_tool_cards_removes_stale_rows_and_fts() {
        let store = NexusStore::open_in_memory().expect("in-memory store");
        let stale = ToolCard {
            id: "legacy:obsolete_tool".to_string(),
            server_name: "legacy".to_string(),
            tool_name: "obsolete_tool".to_string(),
            capability_tags: "legacy,deprecated".to_string(),
            one_line_purpose: "Stale tool from older gateway config".to_string(),
            compact_signature: "obsolete_tool()".to_string(),
            full_schema_json: "{}".to_string(),
            side_effect_level: "readonly".to_string(),
            embedding: None,
        };
        let keep = ToolCard {
            id: "math:calculate".to_string(),
            server_name: "math".to_string(),
            tool_name: "calculate".to_string(),
            capability_tags: "math,arithmetic".to_string(),
            one_line_purpose: "Evaluate arithmetic expression".to_string(),
            compact_signature: "calculate(expression)".to_string(),
            full_schema_json: "{}".to_string(),
            side_effect_level: "readonly".to_string(),
            embedding: None,
        };
        store
            .upsert_tool_cards(&[stale.clone(), keep.clone()])
            .expect("seed cards");

        let removed = store
            .reconcile_gateway_tool_cards(std::slice::from_ref(&keep))
            .expect("reconcile cards");
        assert_eq!(removed, 1);
        assert!(store
            .get_tool_card("legacy:obsolete_tool")
            .expect("lookup")
            .is_none());
        let listed = store.list_tool_cards().expect("list cards");
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].id, "math:calculate");
    }

    #[test]
    fn test_memory_crud_and_session_scoping() {
        let store = NexusStore::open_in_memory().expect("in-memory store");
        let mem = EpisodicMemory {
            id: "mem-crud-1".to_string(),
            session_id: "sess-a".to_string(),
            entry_type: "fact".to_string(),
            content: "Initial workspace finding".to_string(),
            source_artifact_id: None,
            confidence: 0.9,
            embedding: None,
            created_at: 1_700_000_000_000,
        };
        store.insert_memory(&mem).expect("insert memory");

        assert!(store
            .get_memory("mem-crud-1", Some("sess-a"))
            .expect("get sess-a")
            .is_some());
        assert!(store
            .get_memory("mem-crud-1", Some("sess-b"))
            .expect("get sess-b")
            .is_none());

        assert!(store
            .update_memory(
                "mem-crud-1",
                "sess-a",
                "decision",
                "Updated verified decision",
                0.98
            )
            .expect("update memory"));
        let listed = store
            .list_memories(Some("sess-a"), 10)
            .expect("list sess-a");
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].entry_type, "decision");
        assert_eq!(listed[0].content, "Updated verified decision");

        assert!(!store
            .delete_memory("mem-crud-1", Some("sess-b"))
            .expect("wrong session delete"));
        assert!(store
            .delete_memory("mem-crud-1", Some("sess-a"))
            .expect("owner session delete"));
        assert!(store
            .list_memories(Some("sess-a"), 10)
            .expect("list empty")
            .is_empty());
    }
}
