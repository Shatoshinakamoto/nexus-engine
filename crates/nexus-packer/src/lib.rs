// =============================================================================
// File: crates/nexus-packer/src/lib.rs
// Purpose: Token-Budgeted Context Packer (`F-06`), KV-Prefix Stabilizer (`EC-08`),
//          Working Memory Scrubber (`F-10`, `EC-05`), and Built-In Virtual Tool
//          Dispatcher (`capability.find` `F-07`, `artifact.query` `F-08`,
//          `memory.recall` `F-09`, `task.update` `F-10`) for NEXUS Engine Track 1.
// Inputs:
//   - Conversational/tool-execution turns (`WorkingMemoryTurn`), session Task
//     State Graphs and Episodic Memories from `nexus-store`, and virtual tool
//     JSON invocation arguments from LLM output.
// Outputs:
//   - Deterministically ordered 6-section `PackedPrompt` with SHA-256
//     `prefix_hash` over Sections 1–3 (`EC-08`), and `VirtualToolResponse`
//     objects from executing the 4 built-in virtual tools.
// Trust Boundaries:
//   - Untrusted conversational history and LLM-generated virtual tool call
//     arguments (`capability.find`, `artifact.query`, `memory.recall`,
//     `task.update`).
// Security Controls:
//   - FIPS 140-3 / NIST SP 800-53 SC-13: Computes deterministic SHA-256
//     `prefix_hash` (`sha2::Sha256`) over Sections 1–3 to verify KV-cache prefix
//     invariance across turns (`EC-08`).
//   - CWE-345 (Insufficient Verification of Data Authenticity) & NIST AU-10:
//     Rejects any completed subgoal or distilled `Fact` node lacking a non-empty
//     `provenance_id` (`PackerError::MissingProvenance`, `EC-05`).
//   - CWE-20 (Improper Input Validation) & OWASP ASVS L2 V5.1: Enforces strict
//     allow-list validation on task status values (`active`, `completed`,
//     `pruned`, `failed`) and virtual tool names/parameters.
//   - CWE-400 (Uncontrolled Resource Consumption): Enforces the ~500-word /
//     ~650-token active Working Memory budget while preserving high-signal
//     identifiers, file paths, numbers, code blocks, and latest errors.
// Dependencies:
//   - `nexus-store`: SQLite Task Graph, Episodic Memory recall, and ToolCard routing.
//   - `nexus-airlock`: Token estimation and structural `artifact.query` execution.
//   - `sha2` / `hex`: SHA-256 `prefix_hash` digest generation.
//   - `serde` / `serde_json`: Virtual tool schema and response serialization.
//   - `thiserror`: Structured error types without stack-trace leakage.
// =============================================================================

use std::collections::BTreeSet;

use nexus_airlock::{estimate_tokens, Airlock, AirlockError};
use nexus_store::{compute_deterministic_embedding, NexusStore, StoreError, TaskNode};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use thiserror::Error;

pub mod rtk;
// Fourth mode CAP-425 (2026-12-08): self-tuning Working Memory budget.
pub mod budget;
pub use rtk::*;

/// Default embedding dimensionality matching `nexus-store`.
pub const DEFAULT_EMBEDDING_DIMS: usize = 64;

/// Default active Working Memory word budget (~500 words per `00_NEXUS` §3 and `PROJECT.md`).
pub const DEFAULT_WORKING_MEMORY_WORD_BUDGET: usize = 500;

/// Default active Working Memory token budget (~650 tokens corresponding to ~500 words).
pub const DEFAULT_WORKING_MEMORY_TOKEN_BUDGET: usize = 650;

/// Default token budget for episodic memory recall (`memory.recall`).
pub const DEFAULT_EPISODIC_RECALL_BUDGET_TOKENS: usize = 256;

/// Default number of compact `ToolCard` engrams routed per turn (`1..=5`).
pub const DEFAULT_TOP_K_TOOLS: usize = 5;

/// Allow-listed task node status values accepted by `task.update` (`CWE-20`).
const ALLOWED_TASK_STATUSES: &[&str] = &["active", "completed", "pruned", "failed"];

/// ID of the synthetic Working Memory turn holding high-signal tokens preserved
/// from pruned older narrative turns.
const PRESERVED_SIGNALS_TURN_ID: &str = "wm-preserved-signals";

/// Errors returned by [`ContextPacker`] operations.
///
/// # Security
/// Fails closed without leaking internal system paths or sensitive state (`CLAUDE.md` §3).
#[derive(Debug, Error)]
pub enum PackerError {
    /// Returned when a completed subgoal or distilled fact lacks a valid non-empty `provenance_id` (`EC-05`, `CWE-345`).
    #[error("missing or empty provenance_id for completed subgoal '{0}' (EC-05)")]
    MissingProvenance(String),

    /// Returned when `task.update` receives a status outside the allow-list (`active`, `completed`, `pruned`, `failed`).
    #[error("invalid task status '{0}': expected one of active, completed, pruned, failed")]
    InvalidTaskStatus(String),

    /// Returned when an unrecognized virtual tool name is dispatched.
    #[error("unknown virtual tool '{0}'")]
    UnknownVirtualTool(String),

    /// Returned when required virtual tool arguments are missing or malformed.
    #[error("invalid virtual tool arguments: {0}")]
    InvalidToolArguments(String),

    /// Underlying storage error from `nexus-store`.
    #[error("store error: {0}")]
    Store(#[from] StoreError),

    /// Underlying airlock error from `nexus-airlock`.
    #[error("airlock error: {0}")]
    Airlock(#[from] AirlockError),
}

/// Configuration for [`ContextPacker`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PackerConfig {
    /// Maximum words allowed in `[DYNAMIC_WORKING_MEMORY]` (default: `500`).
    pub working_memory_word_budget: usize,
    /// Maximum estimated tokens allowed in `[DYNAMIC_WORKING_MEMORY]` (default: `650`).
    pub working_memory_token_budget: usize,
    /// Maximum tokens allocated to `[EPISODIC_CONCEPTS]` recall (default: `256`).
    pub episodic_recall_budget_tokens: usize,
    /// Number of top-ranked `ToolCard` summaries to inject in `[AVAILABLE_TOOL_ENGRAMS]` (default: `5`).
    pub top_k_tools: usize,
    /// Static system instructions placed in Section 1 (`[SYSTEM_INSTRUCTIONS]`).
    pub system_instructions: String,
    /// Embedding vector dimensions used for deterministic fallback embeddings (default: `64`).
    pub embedding_dims: usize,
}

impl Default for PackerConfig {
    fn default() -> Self {
        Self {
            working_memory_word_budget: DEFAULT_WORKING_MEMORY_WORD_BUDGET,
            working_memory_token_budget: DEFAULT_WORKING_MEMORY_TOKEN_BUDGET,
            episodic_recall_budget_tokens: DEFAULT_EPISODIC_RECALL_BUDGET_TOKENS,
            top_k_tools: DEFAULT_TOP_K_TOOLS,
            system_instructions: concat!(
                "You are operating inside the NEXUS-CT runtime. ",
                "Use the 4 built-in virtual tools (capability.find, artifact.query, memory.recall, task.update) ",
                "to discover tool schemas on demand, inspect Airlock artifacts by slice, recall episodic memories, ",
                "and record completed subgoals with mandatory provenance_id."
            )
            .to_string(),
            embedding_dims: DEFAULT_EMBEDDING_DIMS,
        }
    }
}

/// A single conversational or tool-execution turn inside active Working Memory.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkingMemoryTurn {
    /// Unique turn identifier within the session.
    pub id: String,
    /// Role of the speaker (`"user"`, `"assistant"`, `"tool"`, `"system"`).
    pub role: String,
    /// Text content of the turn.
    pub content: String,
    /// Optional subgoal identifier associating this turn with an active `Subgoal` node.
    pub subgoal_id: Option<String>,
}

/// Result of [`ContextPacker::pack_prompt`] containing all 6 deterministic
/// sections and KV-cache prefix stability telemetry (`EC-08`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PackedPrompt {
    /// Section 1: `[SYSTEM_INSTRUCTIONS]`
    pub system_instructions: String,
    /// Section 2: `[GOAL_AND_CONSTRAINTS]`
    pub goal_and_constraints: String,
    /// Section 3: `[STABLE_TASK_GRAPH_SLICE]`
    pub stable_task_graph_slice: String,
    /// Section 4: `[EPISODIC_CONCEPTS]`
    pub episodic_concepts: String,
    /// Section 5: `[AVAILABLE_TOOL_ENGRAMS]`
    pub available_tool_engrams: String,
    /// Section 6: `[DYNAMIC_WORKING_MEMORY]`
    pub dynamic_working_memory: String,
    /// Complete assembled prompt concatenating Sections 1 through 6 in strict order.
    pub full_prompt: String,
    /// Lowercase hex SHA-256 hash of Sections 1–3 (`[SYSTEM_INSTRUCTIONS]`, `[GOAL_AND_CONSTRAINTS]`, `[STABLE_TASK_GRAPH_SLICE]`).
    pub prefix_hash: String,
    /// Total word count in `[DYNAMIC_WORKING_MEMORY]`.
    pub working_memory_words: usize,
    /// Total estimated token count in `[DYNAMIC_WORKING_MEMORY]`.
    pub working_memory_tokens: usize,
    /// Full JSON schemas mounted in this prompt (via `capability.find` or `NEED_CAPABILITY`).
    pub mounted_tool_schemas: Vec<String>,
    /// JSON schema array of the 4 built-in virtual tools.
    pub virtual_tool_definitions: Value,
}

/// Structured return value from [`ContextPacker::execute_virtual_tool`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct VirtualToolResponse {
    /// Name of the executed virtual tool.
    pub tool_name: String,
    /// Whether execution succeeded.
    pub success: bool,
    /// Structured JSON result payload.
    pub output_json: Value,
    /// Any full MCP tool JSON schemas mounted during `capability.find`.
    pub mounted_schemas: Vec<String>,
    /// Count of Working Memory turns scrubbed (non-zero when a subgoal is completed/pruned).
    pub scrubbed_turns_count: usize,
    /// ID of the verified `Fact` node created in `task_nodes` when `task.update` completes a subgoal.
    pub created_fact_node_id: Option<String>,
}

/// Returns the JSON schema definitions for the 4 built-in NEXUS virtual tools
/// (`capability.find`, `artifact.query`, `memory.recall`, `task.update`).
///
/// # Security
/// Declares strict JSON Schema parameter types and required fields (`OWASP ASVS V5.1`).
pub fn builtin_virtual_tools_schema() -> Value {
    json!([
        {
            "name": "capability.find",
            "description": "Search pre-compiled ToolCard engrams and lazily mount full MCP JSON schemas for matching capabilities.",
            "parameters": {
                "type": "object",
                "required": ["description"],
                "properties": {
                    "description": {
                        "type": "string",
                        "description": "Natural language capability description or NEED_CAPABILITY tag."
                    },
                    "top_k": {
                        "type": "integer",
                        "description": "Optional maximum number of tool schemas to mount (default 5)."
                    }
                }
            }
        },
        {
            "name": "artifact.query",
            "description": "Extract targeted slices from a large tool output archived in the Data Airlock.",
            "parameters": {
                "type": "object",
                "required": ["artifact_id", "query"],
                "properties": {
                    "artifact_id": {
                        "type": "string",
                        "description": "SHA-256 identifier of the stored artifact."
                    },
                    "query": {
                        "type": "string",
                        "description": "Selector: lines:<start>-<end>, jsonpath:<$.path>, section:<header>, or regex:<pattern>."
                    }
                }
            }
        },
        {
            "name": "memory.recall",
            "description": "Search session episodic memories via hybrid FTS5 BM25 and float32 vector cosine similarity within a token budget.",
            "parameters": {
                "type": "object",
                "required": ["query"],
                "properties": {
                    "query": {
                        "type": "string",
                        "description": "Keyword or semantic query to search episodic memories."
                    },
                    "budget_tokens": {
                        "type": "integer",
                        "description": "Maximum token budget for recalled memories (default 256)."
                    }
                }
            }
        },
        {
            "name": "task.update",
            "description": "Update a Task State Graph subgoal status and scrub completed subgoal turns into a single verified Fact node.",
            "parameters": {
                "type": "object",
                "required": ["subgoal_id", "status", "distilled_summary"],
                "properties": {
                    "subgoal_id": {
                        "type": "string",
                        "description": "Identifier of the Subgoal node in task_nodes."
                    },
                    "status": {
                        "type": "string",
                        "enum": ["active", "completed", "pruned", "failed"],
                        "description": "New execution status for the subgoal."
                    },
                    "distilled_summary": {
                        "type": "string",
                        "description": "Concise verified summary of the subgoal outcome."
                    },
                    "provenance_id": {
                        "type": "string",
                        "description": "Mandatory source artifact_id or memory_id when status == 'completed'."
                    }
                }
            }
        }
    ])
}

/// Extracts capability tags or descriptions from `NEED_CAPABILITY: <tag>`
/// directives emitted in model output (`F-07`).
///
/// # Security
/// Bounded line-by-line scan without backtracking regexes (`CWE-400`).
pub fn parse_need_capability_intents(text: &str) -> Vec<String> {
    let mut intents = Vec::new();
    for line in text.lines() {
        if let Some(idx) = line.find("NEED_CAPABILITY:") {
            let tag = line[idx + "NEED_CAPABILITY:".len()..].trim();
            if !tag.is_empty() {
                intents.push(tag.to_string());
            }
        }
    }
    intents
}

/// Preserves at least the first 256 UTF-8 bytes of a tool description verbatim
/// (`NX-P6`), truncating only on a clean UTF-8 boundary beyond 256 bytes.
pub fn preserve_tool_purpose_256(desc: &str) -> String {
    if desc.len() <= 256 {
        return desc.to_string();
    }
    let mut cut = 256;
    while cut < desc.len() && !desc.is_char_boundary(cut) {
        cut += 1;
    }
    let mut out = String::with_capacity(cut + 3);
    out.push_str(&desc[..cut]);
    if cut < desc.len() {
        out.push('…');
    }
    out
}

/// Token-budgeted Context Packer, KV-Prefix Stabilizer, Working Memory Scrubber,
/// and Built-In Virtual Tool Dispatcher (`F-06`, `F-07`, `F-08`, `F-09`, `F-10`).
#[derive(Debug, Clone)]
pub struct ContextPacker {
    config: PackerConfig,
    working_memory: Vec<WorkingMemoryTurn>,
    preserved_signals: Vec<String>,
    mounted_tool_ids: BTreeSet<String>,
    ephemeral_tool_lines: Vec<String>,
    stage_allowed_copies: Option<Vec<String>>,
}

impl Default for ContextPacker {
    fn default() -> Self {
        Self::new(PackerConfig::default())
    }
}

impl ContextPacker {
    /// Creates a new [`ContextPacker`] with the given [`PackerConfig`].
    ///
    /// # Security
    /// Enforces configured Working Memory word/token budgets (`CWE-400`).
    pub fn new(config: PackerConfig) -> Self {
        Self {
            config,
            working_memory: Vec::new(),
            preserved_signals: Vec::new(),
            mounted_tool_ids: BTreeSet::new(),
            ephemeral_tool_lines: Vec::new(),
            stage_allowed_copies: None,
        }
    }

    /// Attaches ephemeral request-scoped ToolCard lines and an optional P2P-AI
    /// stage copy allow-list (`NX-P4`) without persisting caller tools to SQLite (`CWE-639`).
    pub fn set_ephemeral_stage_tools(
        &mut self,
        engram_lines: Vec<String>,
        allowed_copies: Option<Vec<String>>,
    ) {
        self.ephemeral_tool_lines = engram_lines;
        self.stage_allowed_copies = allowed_copies;
    }

    /// Returns a reference to the active [`PackerConfig`].
    pub fn config(&self) -> &PackerConfig {
        &self.config
    }

    /// Returns the current slice of active [`WorkingMemoryTurn`]s.
    pub fn working_memory(&self) -> &[WorkingMemoryTurn] {
        &self.working_memory
    }

    /// Returns the set of explicitly mounted `ToolCard` IDs (`server:tool`).
    pub fn mounted_tool_ids(&self) -> &BTreeSet<String> {
        &self.mounted_tool_ids
    }

    /// Explicitly mounts a `ToolCard` ID so its `full_schema_json` will be
    /// included in `[AVAILABLE_TOOL_ENGRAMS]`.
    pub fn mount_tool_id(&mut self, tool_id: impl Into<String>) {
        self.mounted_tool_ids.insert(tool_id.into());
    }

    /// Appends a [`WorkingMemoryTurn`] to active Working Memory and enforces the
    /// configured word/token budget (`F-06`).
    ///
    /// # Security
    /// Bounds active Working Memory size while preserving high-signal tokens (`CWE-400`).
    pub fn push_turn(&mut self, turn: WorkingMemoryTurn) {
        self.working_memory.push(turn);
        self.enforce_working_memory_budget();
    }

    /// Convenience helper to construct and push a [`WorkingMemoryTurn`].
    pub fn push_message(
        &mut self,
        id: impl Into<String>,
        role: impl Into<String>,
        content: impl Into<String>,
        subgoal_id: Option<String>,
    ) {
        self.push_turn(WorkingMemoryTurn {
            id: id.into(),
            role: role.into(),
            content: content.into(),
            subgoal_id,
        });
    }

    /// Pushes a turn and keeps the working-memory budget strict even for one huge turn
    /// (fourth mode `CAP-414`).
    ///
    /// A turn that alone would take more than half of the word or token budget is stored whole
    /// as an Airlock artifact in `store` (content-addressed SHA-256 id); the turn keeps its first 40 words plus a
    /// pointer line, so the raw payload stays recoverable with `artifact.query` while the
    /// working memory stays within ~500 words / ~650 tokens. Returns the artifact id when the
    /// turn was offloaded.
    ///
    /// # Errors
    /// [`PackerError::Airlock`] when the artifact cannot be stored.
    ///
    /// # Security
    /// Bounds the prompt the model sees regardless of tool output size (`CWE-400`); the payload
    /// goes through the Airlock path (content-addressed id, invisible-control stripping on
    /// read-back) instead of entering the prompt raw.
    pub fn push_turn_offloading(
        &mut self,
        mut turn: WorkingMemoryTurn,
        store: &NexusStore,
    ) -> Result<Option<String>, PackerError> {
        let words = turn.content.split_whitespace().count();
        let tokens = estimate_tokens(&turn.content);
        let word_cap = (self.config.working_memory_word_budget.max(2)) / 2;
        let token_cap = (self.config.working_memory_token_budget.max(2)) / 2;
        let mut offloaded = None;
        if words > word_cap || tokens > token_cap {
            let args = serde_json::json!({ "turn_id": turn.id, "role": turn.role }).to_string();
            // Threshold 0: always intercept; the caller already decided this turn is too large.
            let outcome = Airlock::with_threshold(0).intercept(
                "working_memory_offload",
                &args,
                turn.content.as_bytes(),
                None,
                store,
            )?;
            if let nexus_airlock::AirlockOutcome::Intercepted {
                artifact_id,
                byte_size,
                ..
            } = outcome
            {
                let head: Vec<&str> = turn.content.split_whitespace().take(40).collect();
                turn.content = format!(
                    "{} ...\n[OFFLOADED {artifact_id}: {words} words, {byte_size} bytes; read slices with artifact.query]",
                    head.join(" ")
                );
                offloaded = Some(artifact_id);
            }
        }
        self.push_turn(turn);
        Ok(offloaded)
    }

    /// Completes a subgoal like [`Self::scrub_subgoal`] and also stores the distilled summary as an
    /// episodic memory (`entry_type = "summary"`) so later sessions can recall it (`CAP-414`,
    /// `CAP-417`). Returns `(fact_id, memory_id)`.
    ///
    /// # Errors
    /// The errors of [`Self::scrub_subgoal`], plus store validation errors.
    ///
    /// # Security
    /// Provenance is still mandatory (`CWE-345`, `NIST AU-10`); the memory links the provenance
    /// artifact when it names a stored Airlock artifact.
    pub fn scrub_subgoal_to_memory(
        &mut self,
        session_id: &str,
        subgoal_id: &str,
        distilled_summary: &str,
        provenance_id: &str,
        store: &NexusStore,
    ) -> Result<(String, String), PackerError> {
        let fact_id = self.scrub_subgoal(
            session_id,
            subgoal_id,
            distilled_summary,
            provenance_id,
            store,
        )?;
        let memory_id = format!("mem_{fact_id}");
        let prov = provenance_id.trim();
        let now = current_unix_ms_i64();
        // Link only an Airlock artifact that exists (the column is a foreign key).
        let linked = if store.artifact_exists(prov, now)? {
            Some(prov.to_string())
        } else {
            None
        };
        store.insert_memory(&nexus_store::EpisodicMemory {
            id: memory_id.clone(),
            session_id: session_id.to_string(),
            entry_type: "summary".to_string(),
            content: distilled_summary.to_string(),
            source_artifact_id: linked,
            confidence: 1.0,
            embedding: Some(compute_deterministic_embedding(
                distilled_summary,
                self.config.embedding_dims,
            )),
            created_at: now,
        })?;
        Ok((fact_id, memory_id))
    }

    /// Word cap of the verified episodic summary fact a scrubbed subgoal leaves behind (`CAP-260`).
    pub const SUBGOAL_SUMMARY_WORDS: usize = 25;

    /// Sub-goal working-memory scrubber with episodic compaction (fourth mode `CAP-260`).
    ///
    /// When a sub-goal is done and its result is backed by provenance (`EC-05`), this marks its
    /// task node completed with one `Fact` node, removes every intermediate working-memory turn
    /// tagged with the sub-goal, and stores ONE episodic summary of at most
    /// [`Self::SUBGOAL_SUMMARY_WORDS`] words in SQLite (longer summaries are cut at the word
    /// cap; the full text never enters the store). Returns `(fact_id, memory_id, summary)`.
    ///
    /// # Errors
    /// The errors of [`Self::scrub_subgoal_to_memory`]; an empty summary is refused.
    ///
    /// # Security
    /// Provenance stays mandatory (`CWE-345`, `NIST AU-10`); the word cap bounds what one
    /// sub-goal can leave in long-term memory (`CWE-400`).
    pub fn scrub_subgoal_compact(
        &mut self,
        session_id: &str,
        subgoal_id: &str,
        summary: &str,
        provenance_id: &str,
        store: &NexusStore,
    ) -> Result<(String, String, String), PackerError> {
        let words: Vec<&str> = summary
            .split_whitespace()
            .take(Self::SUBGOAL_SUMMARY_WORDS)
            .collect();
        if words.is_empty() {
            return Err(PackerError::InvalidToolArguments(
                "summary must not be empty".to_string(),
            ));
        }
        let compact = words.join(" ");
        let (fact_id, memory_id) =
            self.scrub_subgoal_to_memory(session_id, subgoal_id, &compact, provenance_id, store)?;
        Ok((fact_id, memory_id, compact))
    }

    /// Most episodes one task start brings over from earlier sessions (`CAP-417`).
    pub const MAX_TRANSFERRED_SKILLS: usize = 3;

    /// Cross-session episodic skill transfer at task start (fourth mode `CAP-417`).
    ///
    /// Recalls, from OTHER sessions, verified `summary` / `decision` episodes whose text matches
    /// `signature` (an error signature or module name) by keyword, and pushes them as one
    /// `memory` turn so the new task starts from how a similar problem was solved before.
    /// "Verified" means the episode links a stored Airlock artifact as provenance (as written by
    /// [`Self::scrub_subgoal_to_memory`]). Returns the transferred memory ids (best first).
    ///
    /// # Errors
    /// Store errors.
    ///
    /// # Security
    /// Opt-in: the ordinary [`Self::pack_prompt`] never mixes sessions. Only provenance-backed
    /// episodes cross over, at most [`Self::MAX_TRANSFERRED_SKILLS`], and they go through the same
    /// working-memory budget as any turn (`CWE-400`). Use a store that belongs to one user: the
    /// transfer crosses sessions, not users (`CWE-200`).
    pub fn start_task_with_skill_transfer(
        &mut self,
        session_id: &str,
        signature: &str,
        store: &NexusStore,
    ) -> Result<Vec<String>, PackerError> {
        let recalled = store.recall_memories(
            None,
            signature,
            None,
            self.config.episodic_recall_budget_tokens.max(64),
        )?;
        let mut picked: Vec<&nexus_store::ScoredMemory> = recalled
            .iter()
            .filter(|m| {
                m.memory.session_id != session_id
                    && (m.memory.entry_type == "summary" || m.memory.entry_type == "decision")
                    && m.memory.source_artifact_id.is_some()
                    && m.bm25_score > 0.0
            })
            .collect();
        picked.sort_by(|a, b| {
            b.score
                .partial_cmp(&a.score)
                .unwrap_or(std::cmp::Ordering::Equal)
        });
        picked.truncate(Self::MAX_TRANSFERRED_SKILLS);
        if picked.is_empty() {
            return Ok(Vec::new());
        }
        let lines: Vec<String> = picked
            .iter()
            .map(|m| {
                format!(
                    "- [from session {} memory {}] {}",
                    m.memory.session_id, m.memory.id, m.memory.content
                )
            })
            .collect();
        self.push_turn(WorkingMemoryTurn {
            id: format!("skill-transfer:{session_id}"),
            role: "memory".to_string(),
            content: format!(
                "[SKILL_TRANSFER] earlier verified solutions for: {signature}\n{}",
                lines.join("\n")
            ),
            subgoal_id: None,
        });
        Ok(picked.iter().map(|m| m.memory.id.clone()).collect())
    }

    /// Clears all turns and preserved signals from active Working Memory.
    pub fn clear_working_memory(&mut self) {
        self.working_memory.clear();
        self.preserved_signals.clear();
    }

    /// Enforces `working_memory_word_budget` (~500 words) and
    /// `working_memory_token_budget` (~650 tokens) over `self.working_memory`.
    ///
    /// When the budget is exceeded, the oldest narrative turns are pruned first
    /// (never pruning `system` copy-list turns (`NX-P6`), the latest turn, or the
    /// latest error turn), while extracting and preserving exact variable
    /// names/identifiers, numbers, file paths, inline/fenced code snippets, and
    /// error markers in a compact `[PRESERVED_SIGNALS]` turn at index `0`.
    fn enforce_working_memory_budget(&mut self) {
        let word_budget = self.config.working_memory_word_budget.max(1);
        let token_budget = self.config.working_memory_token_budget.max(1);

        // Remove existing synthetic preserved-signals turn before recalculating.
        self.working_memory
            .retain(|t| t.id != PRESERVED_SIGNALS_TURN_ID);

        let latest_error_idx = self
            .working_memory
            .iter()
            .rposition(|t| is_error_turn(&t.content));

        while self.working_memory.len() > 1 {
            let current_words = self.total_words_with_signals();
            let current_tokens = self.total_tokens_with_signals();
            if current_words <= word_budget && current_tokens <= token_budget {
                break;
            }

            // Pick the oldest prunable non-system turn (`NX-P6`: never rewrite or drop caller
            // system copy lines such as `linux: Debian 12, /work` or `windows: Windows 11, C:\work`),
            // preferring non-error turns and never pruning the last turn.
            let last_idx = self.working_memory.len() - 1;
            let candidate_idx = (0..last_idx)
                .find(|&idx| {
                    Some(idx) != latest_error_idx
                        && !self.working_memory[idx].role.eq_ignore_ascii_case("system")
                })
                .or_else(|| {
                    (0..last_idx)
                        .find(|&idx| !self.working_memory[idx].role.eq_ignore_ascii_case("system"))
                });

            let Some(candidate_idx) = candidate_idx else {
                break;
            };

            let removed = self.working_memory.remove(candidate_idx);
            let extracted = extract_high_signal_tokens(&removed.content);
            for sig in extracted {
                if !self.preserved_signals.contains(&sig) {
                    self.preserved_signals.push(sig);
                }
            }

            // Cap preserved signals so the residue itself cannot exceed 40% of the word budget.
            let max_signal_words = (word_budget * 2 / 5).max(16);
            while self.preserved_signals_word_count() > max_signal_words
                && self.preserved_signals.len() > 1
            {
                self.preserved_signals.remove(0);
            }
        }

        // If a single remaining non-system turn is still oversized, compact its prose while keeping its high-signal tokens.
        if self.working_memory.len() == 1
            && !self.working_memory[0].role.eq_ignore_ascii_case("system")
        {
            let current_words = self.total_words_with_signals();
            let current_tokens = self.total_tokens_with_signals();
            if current_words > word_budget || current_tokens > token_budget {
                let signals = extract_high_signal_tokens(&self.working_memory[0].content);
                for sig in signals {
                    if !self.preserved_signals.contains(&sig) {
                        self.preserved_signals.push(sig);
                    }
                }
                let signal_words = self.preserved_signals_word_count();
                let allowed_turn_words = word_budget.saturating_sub(signal_words).max(10);
                let raw = self.working_memory[0].content.as_str();
                let mut words_seen = 0usize;
                let mut in_word = false;
                let mut cut_idx = raw.len();
                for (idx, ch) in raw.char_indices() {
                    if ch.is_whitespace() {
                        if in_word {
                            in_word = false;
                            if words_seen >= allowed_turn_words {
                                cut_idx = idx;
                                break;
                            }
                        }
                    } else if !in_word {
                        in_word = true;
                        words_seen += 1;
                    }
                }
                self.working_memory[0].content = raw[..cut_idx].trim_end().to_string();
            }
        }

        if !self.preserved_signals.is_empty() {
            let content = format!("[PRESERVED_SIGNALS] {}", self.preserved_signals.join(" | "));
            self.working_memory.insert(
                0,
                WorkingMemoryTurn {
                    id: PRESERVED_SIGNALS_TURN_ID.to_string(),
                    role: "system".to_string(),
                    content,
                    subgoal_id: None,
                },
            );
        }
    }

    fn preserved_signals_word_count(&self) -> usize {
        if self.preserved_signals.is_empty() {
            0
        } else {
            let s = format!("[PRESERVED_SIGNALS] {}", self.preserved_signals.join(" | "));
            s.split_whitespace().count()
        }
    }

    fn total_words_with_signals(&self) -> usize {
        let turn_words: usize = self
            .working_memory
            .iter()
            .filter(|t| !t.role.eq_ignore_ascii_case("system"))
            .map(|t| t.content.split_whitespace().count())
            .sum();
        turn_words + self.preserved_signals_word_count()
    }

    fn total_tokens_with_signals(&self) -> usize {
        let turn_tokens: usize = self
            .working_memory
            .iter()
            .filter(|t| !t.role.eq_ignore_ascii_case("system"))
            .map(|t| estimate_tokens(&t.content))
            .sum();
        let sig_tokens = if self.preserved_signals.is_empty() {
            0
        } else {
            let s = format!("[PRESERVED_SIGNALS] {}", self.preserved_signals.join(" | "));
            estimate_tokens(&s)
        };
        turn_tokens + sig_tokens
    }

    /// Assembles the 6 deterministic prompt sections and computes the SHA-256
    /// `prefix_hash` over Sections 1–3 (`F-06`, `EC-08`).
    ///
    /// Section order:
    /// 1. `[SYSTEM_INSTRUCTIONS]`
    /// 2. `[GOAL_AND_CONSTRAINTS]`
    /// 3. `[STABLE_TASK_GRAPH_SLICE]`
    /// 4. `[EPISODIC_CONCEPTS]`
    /// 5. `[AVAILABLE_TOOL_ENGRAMS]`
    /// 6. `[DYNAMIC_WORKING_MEMORY]`
    ///
    /// # Security
    /// - Uses SHA-256 (`sha2::Sha256`) for `prefix_hash` (`FIPS 140-3`, `NIST SC-13`).
    /// - Enforces active Working Memory and Episodic Recall budgets (`CWE-400`).
    pub fn pack_prompt(
        &mut self,
        session_id: &str,
        active_query: &str,
        store: &NexusStore,
    ) -> Result<PackedPrompt, PackerError> {
        // Ensure active Working Memory is within budget before formatting.
        self.enforce_working_memory_budget();

        // Auto-detect any `NEED_CAPABILITY: <tag>` directives in active_query or working memory.
        let mut capability_intents = parse_need_capability_intents(active_query);
        for turn in &self.working_memory {
            capability_intents.extend(parse_need_capability_intents(&turn.content));
        }
        for intent in capability_intents {
            let emb = compute_deterministic_embedding(&intent, self.config.embedding_dims);
            if let Ok(matched) = store.route_tools(&intent, Some(&emb), self.config.top_k_tools) {
                for m in matched {
                    self.mounted_tool_ids.insert(m.card.id);
                }
            }
        }

        // Fetch session Task State Graph once for Sections 2 and 3.
        let (mut nodes, mut edges) = store.get_session_task_graph(session_id)?;
        nodes.sort_by(|a, b| a.id.cmp(&b.id));
        edges.sort_by(|a, b| {
            a.source_id
                .cmp(&b.source_id)
                .then_with(|| a.target_id.cmp(&b.target_id))
                .then_with(|| a.relation.cmp(&b.relation))
        });

        // 1. [SYSTEM_INSTRUCTIONS]
        let system_instructions = format!(
            "[SYSTEM_INSTRUCTIONS]\n{}",
            self.config.system_instructions.trim()
        );

        // 2. [GOAL_AND_CONSTRAINTS]
        let mut goal_lines = Vec::new();
        for n in &nodes {
            if (n.node_type == "Goal" || n.node_type == "Constraint") && n.status != "pruned" {
                goal_lines.push(format!(
                    "- [{}] (id={}, status={}): {}",
                    n.node_type, n.id, n.status, n.summary
                ));
            }
        }
        if goal_lines.is_empty() {
            goal_lines.push(
                "- [Goal] (id=default, status=active): Follow user instructions within hard safety constraints."
                    .to_string(),
            );
        }
        let goal_and_constraints = format!("[GOAL_AND_CONSTRAINTS]\n{}", goal_lines.join("\n"));

        // 3. [STABLE_TASK_GRAPH_SLICE]
        let mut graph_lines = Vec::new();
        for n in &nodes {
            let include = (n.node_type == "Fact" && n.status == "completed")
                || ((n.node_type == "Subgoal" || n.node_type == "Decision")
                    && (n.status == "active" || n.status == "completed"));
            if include {
                let prov = n.provenance_id.as_deref().unwrap_or("none");
                graph_lines.push(format!(
                    "- [{}] id={} status={} provenance={}: {}",
                    n.node_type, n.id, n.status, prov, n.summary
                ));
            }
        }
        for e in &edges {
            graph_lines.push(format!(
                "- [Edge] {} --({})--> {}",
                e.source_id, e.relation, e.target_id
            ));
        }
        if graph_lines.is_empty() {
            graph_lines.push("- (no task graph nodes recorded yet)".to_string());
        }
        let stable_task_graph_slice =
            format!("[STABLE_TASK_GRAPH_SLICE]\n{}", graph_lines.join("\n"));

        // Compute deterministic SHA-256 prefix_hash over Sections 1–3 (EC-08).
        let canonical_prefix = format!(
            "{}\n{}\n{}",
            system_instructions, goal_and_constraints, stable_task_graph_slice
        );
        // SECURITY: SHA-256 digest over Sections 1–3 verifies KV-cache prefix invariance (FIPS 140-3, NIST SC-13).
        let mut hasher = Sha256::new();
        hasher.update(canonical_prefix.as_bytes());
        let prefix_hash = hex::encode(hasher.finalize());

        // 4. [EPISODIC_CONCEPTS]
        let query_emb = compute_deterministic_embedding(active_query, self.config.embedding_dims);
        // An empty session must not silently fall back to another session's memories.
        let recalled_memories = store.recall_memories(
            Some(session_id),
            active_query,
            Some(&query_emb),
            self.config.episodic_recall_budget_tokens,
        )?;
        let mut memory_lines = Vec::new();
        for m in &recalled_memories {
            let art_ref = m.memory.source_artifact_id.as_deref().unwrap_or("none");
            memory_lines.push(format!(
                "- [Memory id={} type={} conf={:.2} artifact={}]: {}",
                m.memory.id, m.memory.entry_type, m.memory.confidence, art_ref, m.memory.content
            ));
        }
        if memory_lines.is_empty() {
            memory_lines.push("- (no relevant episodic memories recalled)".to_string());
        }
        let episodic_concepts = format!("[EPISODIC_CONCEPTS]\n{}", memory_lines.join("\n"));

        // 5. [AVAILABLE_TOOL_ENGRAMS]
        let mut tool_lines = vec![
            "- [VirtualTool] capability.find(description: string, top_k?: int) -> mounts matching MCP tool schemas".to_string(),
            "- [VirtualTool] artifact.query(artifact_id: string, query: string) -> extracts line/jsonpath/section/regex slice".to_string(),
            "- [VirtualTool] memory.recall(query: string, budget_tokens?: int) -> hybrid BM25+vector memory search".to_string(),
            "- [VirtualTool] task.update(subgoal_id: string, status: string, distilled_summary: string, provenance_id?: string) -> updates Task Graph & scrubs Working Memory".to_string(),
        ];

        let top_tools =
            store.route_tools(active_query, Some(&query_emb), self.config.top_k_tools)?;
        for t in &top_tools {
            if let Some(ref copies) = self.stage_allowed_copies {
                let server_copy = t.card.server_name.split('.').next().unwrap_or("");
                if !copies.iter().any(|c| c == server_copy) {
                    continue;
                }
            }
            tool_lines.push(format!(
                "- [ToolCard id={} effect={} tags={}]: {} — {}",
                t.card.id,
                t.card.side_effect_level,
                t.card.capability_tags,
                t.card.compact_signature,
                preserve_tool_purpose_256(&t.card.one_line_purpose)
            ));
        }
        for req_line in &self.ephemeral_tool_lines {
            tool_lines.push(req_line.clone());
        }

        let mut mounted_tool_schemas = Vec::new();
        for mounted_id in &self.mounted_tool_ids {
            if let Some(card) = store.get_tool_card(mounted_id)? {
                mounted_tool_schemas.push(card.full_schema_json.clone());
                tool_lines.push(format!(
                    "- [MountedSchema id={}]: {}",
                    card.id, card.full_schema_json
                ));
            }
        }
        let available_tool_engrams = format!("[AVAILABLE_TOOL_ENGRAMS]\n{}", tool_lines.join("\n"));

        // 6. [DYNAMIC_WORKING_MEMORY]
        let mut wm_lines = Vec::new();
        let mut working_memory_words = 0usize;
        let mut working_memory_tokens = 0usize;
        for turn in &self.working_memory {
            working_memory_words += turn.content.split_whitespace().count();
            working_memory_tokens += estimate_tokens(&turn.content);
            let sub = turn.subgoal_id.as_deref().unwrap_or("none");
            wm_lines.push(format!(
                "- [{} id={} subgoal={}]: {}",
                turn.role, turn.id, sub, turn.content
            ));
        }
        if wm_lines.is_empty() {
            wm_lines.push("- (working memory is empty)".to_string());
        }
        let dynamic_working_memory = format!("[DYNAMIC_WORKING_MEMORY]\n{}", wm_lines.join("\n"));

        let full_prompt = format!(
            "{}\n\n{}\n\n{}\n\n{}\n\n{}\n\n{}",
            system_instructions,
            goal_and_constraints,
            stable_task_graph_slice,
            episodic_concepts,
            available_tool_engrams,
            dynamic_working_memory
        );

        Ok(PackedPrompt {
            system_instructions,
            goal_and_constraints,
            stable_task_graph_slice,
            episodic_concepts,
            available_tool_engrams,
            dynamic_working_memory,
            full_prompt,
            prefix_hash,
            working_memory_words,
            working_memory_tokens,
            mounted_tool_schemas,
            virtual_tool_definitions: builtin_virtual_tools_schema(),
        })
    }

    /// Collapses a completed subgoal into a single verified `Fact` node in the
    /// Task State Graph (`derived_from` edge to `subgoal_id`), marks intermediate
    /// `ToolCall`/`Observation` nodes as `pruned`, and removes raw intermediate
    /// turns tagged with `subgoal_id` from active Working Memory (`F-10`, `EC-05`).
    ///
    /// # Errors
    /// Returns [`PackerError::MissingProvenance`] if `provenance_id` is empty
    /// or whitespace-only (`EC-05`, `CWE-345`).
    ///
    /// # Security
    /// Enforces mandatory source provenance (`provenance_id`) before committing
    /// distilled facts to the persistent Task State Graph (`CWE-345`, `NIST AU-10`).
    pub fn scrub_subgoal(
        &mut self,
        session_id: &str,
        subgoal_id: &str,
        distilled_summary: &str,
        provenance_id: &str,
        store: &NexusStore,
    ) -> Result<String, PackerError> {
        // SECURITY: Reject unverified subgoal summaries lacking source provenance (CWE-345, NIST AU-10, EC-05).
        let trimmed_prov = provenance_id.trim();
        if trimmed_prov.is_empty() {
            return Err(PackerError::MissingProvenance(subgoal_id.to_string()));
        }

        let trimmed_subgoal = subgoal_id.trim();
        if trimmed_subgoal.is_empty() {
            return Err(PackerError::InvalidToolArguments(
                "subgoal_id must not be empty".to_string(),
            ));
        }

        // Persist the entire graph transition in one SQLite transaction. The
        // working-memory turns are removed only after that transaction commits.
        let fact_id =
            store.complete_subgoal(session_id, trimmed_subgoal, distilled_summary, trimmed_prov)?;

        // 4. Flush intermediate turns tagged with `subgoal_id` from active Working Memory.
        self.working_memory
            .retain(|turn| turn.subgoal_id.as_deref() != Some(trimmed_subgoal));

        Ok(fact_id)
    }

    /// Executes one of the 4 built-in NEXUS virtual tools (`capability.find`,
    /// `artifact.query`, `memory.recall`, `task.update`).
    ///
    /// # Security
    /// - Validates virtual tool names and JSON arguments against allow-lists (`CWE-20`).
    /// - Enforces mandatory `provenance_id` on `task.update(status == "completed")` (`CWE-345`, `EC-05`).
    pub fn execute_virtual_tool(
        &mut self,
        session_id: &str,
        tool_name: &str,
        args: &Value,
        store: &NexusStore,
        airlock: &Airlock,
        now_ms: i64,
    ) -> Result<VirtualToolResponse, PackerError> {
        let normalized_name = tool_name
            .trim()
            .strip_prefix("virtual:")
            .unwrap_or(tool_name.trim());

        match normalized_name {
            "capability.find" => {
                let raw_desc = args
                    .get("description")
                    .or_else(|| args.get("query"))
                    .or_else(|| args.get("tag"))
                    .and_then(|v| v.as_str())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| {
                        PackerError::InvalidToolArguments(
                            "capability.find requires a non-empty 'description' string".to_string(),
                        )
                    })?;

                let clean_desc = raw_desc
                    .strip_prefix("NEED_CAPABILITY:")
                    .map(str::trim)
                    .unwrap_or(raw_desc);

                let top_k = args
                    .get("top_k")
                    .and_then(|v| v.as_u64())
                    .map(|n| (n as usize).clamp(1, 20))
                    .unwrap_or(self.config.top_k_tools);

                let emb = compute_deterministic_embedding(clean_desc, self.config.embedding_dims);
                let matched = store.route_tools(clean_desc, Some(&emb), top_k)?;

                let mut mounted_schemas = Vec::new();
                for m in &matched {
                    self.mounted_tool_ids.insert(m.card.id.clone());
                    mounted_schemas.push(m.card.full_schema_json.clone());
                }

                Ok(VirtualToolResponse {
                    tool_name: "capability.find".to_string(),
                    success: true,
                    output_json: json!({
                        "description": clean_desc,
                        "matched_count": matched.len(),
                        "tools": matched,
                    }),
                    mounted_schemas,
                    scrubbed_turns_count: 0,
                    created_fact_node_id: None,
                })
            }

            "artifact.query" => {
                let artifact_id = args
                    .get("artifact_id")
                    .and_then(|v| v.as_str())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| {
                        PackerError::InvalidToolArguments(
                            "artifact.query requires a non-empty 'artifact_id'".to_string(),
                        )
                    })?;

                let query = args
                    .get("query")
                    .and_then(|v| v.as_str())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| {
                        PackerError::InvalidToolArguments(
                            "artifact.query requires a non-empty 'query'".to_string(),
                        )
                    })?;

                let result = airlock.query(store, artifact_id, query, now_ms)?;
                Ok(VirtualToolResponse {
                    tool_name: "artifact.query".to_string(),
                    success: true,
                    output_json: serde_json::to_value(&result).unwrap_or_default(),
                    mounted_schemas: Vec::new(),
                    scrubbed_turns_count: 0,
                    created_fact_node_id: None,
                })
            }

            "memory.recall" => {
                let query = args
                    .get("query")
                    .and_then(|v| v.as_str())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| {
                        PackerError::InvalidToolArguments(
                            "memory.recall requires a non-empty 'query'".to_string(),
                        )
                    })?;

                let budget_tokens = args
                    .get("budget_tokens")
                    .and_then(|v| v.as_u64())
                    .map(|n| n.min(4096) as usize)
                    .unwrap_or(self.config.episodic_recall_budget_tokens);

                let emb = compute_deterministic_embedding(query, self.config.embedding_dims);
                let memories =
                    store.recall_memories(Some(session_id), query, Some(&emb), budget_tokens)?;
                let total_tokens: usize = memories.iter().map(|m| m.token_estimate).sum();

                Ok(VirtualToolResponse {
                    tool_name: "memory.recall".to_string(),
                    success: true,
                    output_json: json!({
                        "query": query,
                        "budget_tokens": budget_tokens,
                        "used_tokens": total_tokens,
                        "memories": memories,
                    }),
                    mounted_schemas: Vec::new(),
                    scrubbed_turns_count: 0,
                    created_fact_node_id: None,
                })
            }

            "task.update" => {
                let subgoal_id = args
                    .get("subgoal_id")
                    .and_then(|v| v.as_str())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| {
                        PackerError::InvalidToolArguments(
                            "task.update requires a non-empty 'subgoal_id'".to_string(),
                        )
                    })?;

                let status = args
                    .get("status")
                    .and_then(|v| v.as_str())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| {
                        PackerError::InvalidToolArguments(
                            "task.update requires a non-empty 'status'".to_string(),
                        )
                    })?;

                // SECURITY: Validate status against allow-list (CWE-20).
                if !ALLOWED_TASK_STATUSES.contains(&status) {
                    return Err(PackerError::InvalidTaskStatus(status.to_string()));
                }

                let distilled_summary = args
                    .get("distilled_summary")
                    .or_else(|| args.get("summary"))
                    .and_then(|v| v.as_str())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| {
                        PackerError::InvalidToolArguments(
                            "task.update requires a non-empty 'distilled_summary'".to_string(),
                        )
                    })?;

                let provenance_id = args
                    .get("provenance_id")
                    .and_then(|v| v.as_str())
                    .map(str::trim)
                    .unwrap_or("");

                if status == "completed" {
                    let before_count = self
                        .working_memory
                        .iter()
                        .filter(|t| t.subgoal_id.as_deref() == Some(subgoal_id))
                        .count();

                    let fact_id = self.scrub_subgoal(
                        session_id,
                        subgoal_id,
                        distilled_summary,
                        provenance_id,
                        store,
                    )?;

                    Ok(VirtualToolResponse {
                        tool_name: "task.update".to_string(),
                        success: true,
                        output_json: json!({
                            "subgoal_id": subgoal_id,
                            "status": "completed",
                            "fact_node_id": fact_id,
                            "provenance_id": provenance_id,
                            "scrubbed_turns": before_count,
                        }),
                        mounted_schemas: Vec::new(),
                        scrubbed_turns_count: before_count,
                        created_fact_node_id: Some(fact_id),
                    })
                } else {
                    let node = TaskNode {
                        id: subgoal_id.to_string(),
                        session_id: session_id.to_string(),
                        node_type: "Subgoal".to_string(),
                        status: status.to_string(),
                        summary: distilled_summary.to_string(),
                        provenance_id: if provenance_id.is_empty() {
                            None
                        } else {
                            Some(provenance_id.to_string())
                        },
                    };
                    store.upsert_task_node(&node)?;

                    let mut scrubbed = 0usize;
                    if status == "pruned" || status == "failed" {
                        let before = self.working_memory.len();
                        self.working_memory
                            .retain(|t| t.subgoal_id.as_deref() != Some(subgoal_id));
                        scrubbed = before.saturating_sub(self.working_memory.len());
                    }

                    Ok(VirtualToolResponse {
                        tool_name: "task.update".to_string(),
                        success: true,
                        output_json: json!({
                            "subgoal_id": subgoal_id,
                            "status": status,
                            "scrubbed_turns": scrubbed,
                        }),
                        mounted_schemas: Vec::new(),
                        scrubbed_turns_count: scrubbed,
                        created_fact_node_id: None,
                    })
                }
            }

            other => Err(PackerError::UnknownVirtualTool(other.to_string())),
        }
    }
}

/// Checks whether a turn's text contains error/failure markers that should be
/// prioritized for retention in Working Memory.
fn is_error_turn(text: &str) -> bool {
    let lower = text.to_lowercase();
    lower.contains("error")
        || lower.contains("failed")
        || lower.contains("panic")
        || lower.contains("exception")
        || lower.contains("econnrefused")
}

/// Extracts high-signal tokens (inline/fenced code snippets, file paths,
/// identifiers with `_` or `::` or camelCase, numbers/ports/versions, and error
/// lines) from a turn before it is pruned from Working Memory.
fn extract_high_signal_tokens(text: &str) -> Vec<String> {
    let mut signals = Vec::new();
    let mut seen = BTreeSet::new();

    let mut push_sig = |s: String| -> usize {
        let trimmed = s.trim();
        if !trimmed.is_empty() && seen.insert(trimmed.to_string()) {
            signals.push(trimmed.to_string());
        }
        signals.len()
    };

    // 1. Extract inline backtick code spans (`...`).
    let mut rest = text;
    while let Some(start) = rest.find('`') {
        let after_start = &rest[start + 1..];
        if let Some(end) = after_start.find('`') {
            let snippet = &after_start[..end];
            if !snippet.is_empty() && snippet.len() <= 120 {
                let _ = push_sig(format!("`{snippet}`"));
            }
            rest = &after_start[end + 1..];
        } else {
            break;
        }
    }

    // 2. Scan whitespace tokens for file paths, identifiers, numbers, and error codes.
    for raw_tok in text.split_whitespace() {
        let tok = raw_tok.trim_matches(|c: char| {
            matches!(
                c,
                ',' | ';' | '(' | ')' | '[' | ']' | '{' | '}' | '"' | '\''
            )
        });
        if tok.is_empty() || tok.len() > 100 {
            continue;
        }

        let is_path = (tok.contains('/') || tok.contains('\\'))
            && tok.len() >= 3
            && tok.chars().any(|c| c.is_alphanumeric());
        let is_identifier = tok.contains('_')
            || tok.contains("::")
            || (tok.chars().any(|c| c.is_ascii_lowercase())
                && tok.chars().any(|c| c.is_ascii_uppercase())
                && tok.chars().all(|c| c.is_ascii_alphanumeric()));
        let is_number_or_addr = tok.chars().any(|c| c.is_ascii_digit());
        let is_error_code = tok.starts_with("ECONN")
            || tok.starts_with("ERR_")
            || tok.starts_with("CWE-")
            || tok.eq_ignore_ascii_case("error:");

        if (is_path || is_identifier || is_number_or_addr || is_error_code)
            && push_sig(tok.to_string()) >= 48
        {
            break;
        }
    }

    signals
}

#[cfg(test)]
mod tests {
    use super::*;
    use nexus_store::{EpisodicMemory, ToolCard};

    #[test]
    fn test_kv_prefix_stability_across_working_memory_changes_ec08() {
        let store = NexusStore::open_in_memory().expect("open in-memory store");

        store
            .upsert_task_node(&TaskNode {
                id: "goal-main".to_string(),
                session_id: "sess-kv".to_string(),
                node_type: "Goal".to_string(),
                status: "active".to_string(),
                summary: "Maintain KV-cache prefix invariance across turns".to_string(),
                provenance_id: None,
            })
            .expect("insert goal");

        store
            .upsert_task_node(&TaskNode {
                id: "const-1".to_string(),
                session_id: "sess-kv".to_string(),
                node_type: "Constraint".to_string(),
                status: "active".to_string(),
                summary: "Never invalidate prefix sections 1-3 on tail updates".to_string(),
                provenance_id: None,
            })
            .expect("insert constraint");

        store
            .upsert_task_node(&TaskNode {
                id: "sub-1".to_string(),
                session_id: "sess-kv".to_string(),
                node_type: "Subgoal".to_string(),
                status: "active".to_string(),
                summary: "Inspect configuration files".to_string(),
                provenance_id: None,
            })
            .expect("insert subgoal");

        let mut packer = ContextPacker::default();
        let p1 = packer
            .pack_prompt("sess-kv", "initial query", &store)
            .expect("pack_prompt 1");

        // Push multiple turns into dynamic working memory.
        packer.push_message(
            "t1",
            "user",
            "Please check the configuration in /etc/nexus/config.toml",
            Some("sub-1".to_string()),
        );
        packer.push_message(
            "t2",
            "assistant",
            "Reading /etc/nexus/config.toml now.",
            Some("sub-1".to_string()),
        );

        let p2 = packer
            .pack_prompt("sess-kv", "different query for tools and memories", &store)
            .expect("pack_prompt 2");

        // EC-08: Sections 1, 2, and 3 and `prefix_hash` must remain 100% byte-identical!
        assert_eq!(p1.prefix_hash, p2.prefix_hash);
        assert_eq!(p1.system_instructions, p2.system_instructions);
        assert_eq!(p1.goal_and_constraints, p2.goal_and_constraints);
        assert_eq!(p1.stable_task_graph_slice, p2.stable_task_graph_slice);

        // Verify deterministic 6-section ordering inside full_prompt.
        let idx1 = p2.full_prompt.find("[SYSTEM_INSTRUCTIONS]").expect("s1");
        let idx2 = p2.full_prompt.find("[GOAL_AND_CONSTRAINTS]").expect("s2");
        let idx3 = p2
            .full_prompt
            .find("[STABLE_TASK_GRAPH_SLICE]")
            .expect("s3");
        let idx4 = p2.full_prompt.find("[EPISODIC_CONCEPTS]").expect("s4");
        let idx5 = p2.full_prompt.find("[AVAILABLE_TOOL_ENGRAMS]").expect("s5");
        let idx6 = p2.full_prompt.find("[DYNAMIC_WORKING_MEMORY]").expect("s6");
        assert!(idx1 < idx2 && idx2 < idx3 && idx3 < idx4 && idx4 < idx5 && idx5 < idx6);
    }

    #[test]
    fn test_prefix_hash_tracks_only_the_correct_session_graph() {
        let store = NexusStore::open_in_memory().expect("open in-memory store");
        let node = |id: &str, session: &str, summary: &str| TaskNode {
            id: id.to_string(),
            session_id: session.to_string(),
            node_type: "Subgoal".to_string(),
            status: "active".to_string(),
            summary: summary.to_string(),
            provenance_id: None,
        };
        store
            .upsert_task_node(&node("a", "session-a", "original"))
            .unwrap();
        store
            .upsert_task_node(&node("b", "session-b", "private other session"))
            .unwrap();
        let mut packer = ContextPacker::default();
        let first = packer.pack_prompt("session-a", "first", &store).unwrap();
        let canonical = format!(
            "{}\n{}\n{}",
            first.system_instructions, first.goal_and_constraints, first.stable_task_graph_slice
        );
        let mut digest = Sha256::new();
        digest.update(canonical.as_bytes());
        assert_eq!(first.prefix_hash, hex::encode(digest.finalize()));
        assert!(!first
            .stable_task_graph_slice
            .contains("private other session"));

        store
            .upsert_task_node(&node("b", "session-b", "changed other session"))
            .unwrap();
        let other_changed = packer.pack_prompt("session-a", "second", &store).unwrap();
        assert_eq!(first.prefix_hash, other_changed.prefix_hash);
        store
            .upsert_task_node(&node("a", "session-a", "updated"))
            .unwrap();
        let changed = packer.pack_prompt("session-a", "third", &store).unwrap();
        assert_ne!(first.prefix_hash, changed.prefix_hash);
        assert!(changed.stable_task_graph_slice.contains("updated"));
        let stable = packer.pack_prompt("session-a", "fourth", &store).unwrap();
        assert_eq!(changed.prefix_hash, stable.prefix_hash);
    }

    #[test]
    fn test_working_memory_budgeter_preserves_identifiers_paths_code_and_errors() {
        let store = NexusStore::open_in_memory().expect("open in-memory store");
        let mut packer = ContextPacker::default(); // 500-word budget

        // Turn 1: Contains high-signal identifiers, file path, number, and code snippet.
        packer.push_message(
            "turn-signal",
            "assistant",
            "Located bug in /home/app/src/config.rs where max_retry_limit_v2 was set to 11435 instead of `let max_retry = 3;`.",
            None,
        );

        // Push 600 words of low-signal filler across old turns to exceed the 500-word budget.
        for i in 0..6 {
            let filler =
                "verbose narrative discussion about general background context ".repeat(15);
            packer.push_message(format!("filler-{i}"), "user", filler, None);
        }

        // Push latest error turn.
        packer.push_message(
            "turn-err",
            "tool",
            "Error: ECONNREFUSED 127.0.0.1:11434 during upstream connection",
            None,
        );

        let packed = packer
            .pack_prompt("sess-budget", "check status", &store)
            .expect("pack_prompt");

        assert!(
            packed.working_memory_words <= DEFAULT_WORKING_MEMORY_WORD_BUDGET,
            "expected <= 500 words, got {}",
            packed.working_memory_words
        );

        // High-signal tokens from pruned turn-signal and latest error must be preserved!
        assert!(packed
            .dynamic_working_memory
            .contains("/home/app/src/config.rs"));
        assert!(packed.dynamic_working_memory.contains("max_retry_limit_v2"));
        assert!(packed.dynamic_working_memory.contains("11435"));
        assert!(packed
            .dynamic_working_memory
            .contains("`let max_retry = 3;`"));
        assert!(packed.dynamic_working_memory.contains("ECONNREFUSED"));
    }

    #[test]
    fn test_scrub_subgoal_enforces_provenance_ec05() {
        let store = NexusStore::open_in_memory().expect("open in-memory store");
        let airlock = Airlock::new();
        let mut packer = ContextPacker::default();

        packer.push_message(
            "t1",
            "tool",
            "Intermediate tool output",
            Some("sub-auth".to_string()),
        );

        // Attempting to complete subgoal with empty provenance_id must fail with MissingProvenance (EC-05).
        let res = packer.execute_virtual_tool(
            "sess-1",
            "task.update",
            &json!({
                "subgoal_id": "sub-auth",
                "status": "completed",
                "distilled_summary": "Authentication verified",
                "provenance_id": "   "
            }),
            &store,
            &airlock,
            1000,
        );

        assert!(matches!(res, Err(PackerError::MissingProvenance(_))));
        // Intermediate turn must NOT be scrubbed when provenance verification fails.
        assert_eq!(packer.working_memory().len(), 1);
    }

    #[test]
    fn test_scrub_preserves_memory_and_graph_when_fact_id_conflicts() {
        let store = NexusStore::open_in_memory().unwrap();
        let subgoal = TaskNode {
            id: "sub".into(),
            session_id: "session-a".into(),
            node_type: "Subgoal".into(),
            status: "active".into(),
            summary: "before".into(),
            provenance_id: None,
        };
        let existing_fact = TaskNode {
            id: "fact:sub".into(),
            session_id: "session-b".into(),
            node_type: "Fact".into(),
            status: "active".into(),
            summary: "other session".into(),
            provenance_id: None,
        };
        store.upsert_task_node(&subgoal).unwrap();
        store.upsert_task_node(&existing_fact).unwrap();
        let mut packer = ContextPacker::default();
        packer.push_message("turn", "tool", "retain this", Some("sub".into()));
        assert!(matches!(
            packer.scrub_subgoal("session-a", "sub", "new summary", "evidence", &store),
            Err(PackerError::Store(StoreError::Validation(_)))
        ));
        assert_eq!(packer.working_memory().len(), 1);
        assert_eq!(store.get_task_node("sub").unwrap(), Some(subgoal));
        assert_eq!(
            store.get_task_node("fact:sub").unwrap(),
            Some(existing_fact)
        );
    }

    #[test]
    fn test_scrub_subgoal_creates_fact_node_and_flushes_turns() {
        let store = NexusStore::open_in_memory().expect("open in-memory store");
        let airlock = Airlock::new();
        let mut packer = ContextPacker::default();

        store
            .upsert_task_node(&TaskNode {
                id: "sub-auth".to_string(),
                session_id: "sess-1".to_string(),
                node_type: "Subgoal".to_string(),
                status: "active".to_string(),
                summary: "Verify JWT signature config".to_string(),
                provenance_id: None,
            })
            .expect("insert subgoal");

        packer.push_message(
            "t1",
            "assistant",
            "Step 1 for sub-auth",
            Some("sub-auth".to_string()),
        );
        packer.push_message(
            "t2",
            "tool",
            "Step 2 tool observation for sub-auth",
            Some("sub-auth".to_string()),
        );
        packer.push_message(
            "t3",
            "user",
            "Unrelated turn for sub-other",
            Some("sub-other".to_string()),
        );

        let resp = packer
            .execute_virtual_tool(
                "sess-1",
                "task.update",
                &json!({
                    "subgoal_id": "sub-auth",
                    "status": "completed",
                    "distilled_summary": "JWT uses RS256 with key rotation every 24h",
                    "provenance_id": "artifact:sha256-abc123"
                }),
                &store,
                &airlock,
                2000,
            )
            .expect("task.update completed");

        assert!(resp.success);
        assert_eq!(resp.scrubbed_turns_count, 2);
        assert_eq!(resp.created_fact_node_id.as_deref(), Some("fact:sub-auth"));

        // Only `sub-other` turn remains in active working memory.
        assert_eq!(packer.working_memory().len(), 1);
        assert_eq!(packer.working_memory()[0].id, "t3");

        // Verify `fact:sub-auth` node and `derived_from` edge exist in NexusStore.
        let (nodes, edges) = store
            .get_session_task_graph("sess-1")
            .expect("get_session_task_graph");
        let fact_node = nodes
            .iter()
            .find(|n| n.id == "fact:sub-auth")
            .expect("fact:sub-auth exists");
        assert_eq!(fact_node.node_type, "Fact");
        assert_eq!(fact_node.status, "completed");
        assert_eq!(
            fact_node.provenance_id.as_deref(),
            Some("artifact:sha256-abc123")
        );
        assert!(edges.iter().any(|e| {
            e.source_id == "fact:sub-auth"
                && e.target_id == "sub-auth"
                && e.relation == "derived_from"
        }));
    }

    #[test]
    fn test_virtual_tools_capability_find_and_need_capability() {
        let store = NexusStore::open_in_memory().expect("open in-memory store");
        let airlock = Airlock::new();
        let mut packer = ContextPacker::default();

        store
            .upsert_tool_card(&ToolCard {
                id: "db:sql_query".to_string(),
                server_name: "db".to_string(),
                tool_name: "sql_query".to_string(),
                capability_tags: "database.sql,postgres,query".to_string(),
                one_line_purpose: "Run parameterized SQL query on Postgres".to_string(),
                compact_signature: "sql_query(sql: string) -> rows".to_string(),
                full_schema_json: r#"{"name":"sql_query","parameters":{"sql":{"type":"string"}}}"#
                    .to_string(),
                side_effect_level: "readonly".to_string(),
                embedding: None,
            })
            .expect("upsert tool card");

        let intents =
            parse_need_capability_intents("Thinking...\nNEED_CAPABILITY: database.sql\nDone.");
        assert_eq!(intents, vec!["database.sql".to_string()]);

        let resp = packer
            .execute_virtual_tool(
                "sess-cap",
                "capability.find",
                &json!({ "description": "database.sql query", "top_k": 2 }),
                &store,
                &airlock,
                1000,
            )
            .expect("capability.find");

        assert!(resp.success);
        assert_eq!(resp.mounted_schemas.len(), 1);
        assert!(resp.mounted_schemas[0].contains("sql_query"));

        let packed = packer
            .pack_prompt("sess-cap", "run sql query", &store)
            .expect("pack_prompt");
        assert_eq!(packed.mounted_tool_schemas.len(), 1);
        assert!(packed
            .available_tool_engrams
            .contains("[MountedSchema id=db:sql_query]"));
    }

    #[test]
    fn recall_and_packed_prompt_do_not_fall_back_to_other_sessions() {
        let store = NexusStore::open_in_memory().unwrap();
        let airlock = Airlock::new();
        let mut packer = ContextPacker::default();
        let memory = EpisodicMemory {
            id: "private-memory".to_string(),
            session_id: "session-a".to_string(),
            entry_type: "fact".to_string(),
            content: "privateuniquemarker orchard".to_string(),
            source_artifact_id: None,
            confidence: 1.0,
            embedding: None,
            created_at: 1000,
        };
        store.insert_memory(&memory).unwrap();
        let packed_empty = packer
            .pack_prompt("session-b", "privateuniquemarker orchard", &store)
            .unwrap();
        assert!(!packed_empty.full_prompt.contains("privateuniquemarker"));
        let empty = packer
            .execute_virtual_tool(
                "session-b",
                "memory.recall",
                &json!({"query": "privateuniquemarker orchard"}),
                &store,
                &airlock,
                1000,
            )
            .unwrap();
        assert!(empty.output_json["memories"].as_array().unwrap().is_empty());
        let own = packer
            .execute_virtual_tool(
                "session-a",
                "memory.recall",
                &json!({"query": "privateuniquemarker orchard"}),
                &store,
                &airlock,
                1000,
            )
            .unwrap();
        assert_eq!(
            own.output_json["memories"][0]["memory"]["id"],
            "private-memory"
        );
        let short_memory = EpisodicMemory {
            id: "empty-content".to_string(),
            content: "".to_string(),
            ..memory.clone()
        };
        store.insert_memory(&short_memory).unwrap();
        let zero = packer
            .execute_virtual_tool(
                "session-a",
                "memory.recall",
                &json!({"query": "privateuniquemarker orchard", "budget_tokens": 0}),
                &store,
                &airlock,
                1000,
            )
            .unwrap();
        assert!(zero.output_json["memories"].as_array().unwrap().is_empty());
        assert_eq!(zero.output_json["used_tokens"], 0);
        assert!(packer
            .pack_prompt("session-a", "privateuniquemarker orchard", &store)
            .unwrap()
            .episodic_concepts
            .contains("privateuniquemarker"));
    }

    #[test]
    fn test_virtual_tools_artifact_query_and_memory_recall() {
        let store = NexusStore::open_in_memory().expect("open in-memory store");
        let airlock = Airlock::with_threshold(10);
        let mut packer = ContextPacker::default();

        let big_json = serde_json::json!({
            "service": "nexus-proxy",
            "port": 11435,
            "notes": "word ".repeat(50)
        })
        .to_string();

        let nexus_airlock::AirlockOutcome::Intercepted { artifact_id, .. } = airlock
            .intercept("cfg.read", "{}", big_json.as_bytes(), None, &store)
            .expect("intercept")
        else {
            panic!("expected Intercepted");
        };

        let q_resp = packer
            .execute_virtual_tool(
                "sess-q",
                "artifact.query",
                &json!({
                    "artifact_id": artifact_id,
                    "query": "$.service"
                }),
                &store,
                &airlock,
                1000,
            )
            .expect("artifact.query");
        assert!(q_resp.success);
        assert_eq!(q_resp.output_json["matched_content"], "nexus-proxy");

        store
            .insert_memory(&EpisodicMemory {
                id: "m-port".to_string(),
                session_id: "sess-q".to_string(),
                entry_type: "fact".to_string(),
                content: "nexus-proxy listens on loopback port 11435".to_string(),
                source_artifact_id: Some(artifact_id),
                confidence: 0.98,
                embedding: None,
                created_at: 1000,
            })
            .expect("insert memory");

        let m_resp = packer
            .execute_virtual_tool(
                "sess-q",
                "memory.recall",
                &json!({
                    "query": "loopback port 11435",
                    "budget_tokens": 64
                }),
                &store,
                &airlock,
                1000,
            )
            .expect("memory.recall");
        assert!(m_resp.success);
        assert_eq!(m_resp.output_json["memories"][0]["memory"]["id"], "m-port");
    }
}

/// Milliseconds since the Unix epoch (0 if the clock is before 1970).
fn current_unix_ms_i64() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}
