# Feature Documentation: Unified State & Hybrid Retrieval Store (`crates/nexus-store`)

- **Feature IDs**: `F-03` (Unified Transactional SQLite State DB), `F-09` (Built-In Virtual Tool: `memory.recall`), `F-12` (Hybrid Tool Router)
- **Milestone**: M1 (`sub_orch_m1_r1`)
- **Crate Path**: `crates/nexus-store`

---

## 1. Overview

`crates/nexus-store` is the embedded, transactional SQLite state and hybrid retrieval engine powering **NEXUS Engine Track 1**. In standard LLM + MCP integrations, every session turn re-injects all external tool JSON schemas (`15,000+` tokens) and accumulates raw conversational/tool history in volatile prompt context, causing severe context pollution and reasoning drift (`00_NEXUS` §2).

`nexus-store` replaces unbounded in-context state with a single embedded SQLite database (`nexus_state.db`) that unifies:
1. **Lossless Artifact Storage (`artifacts`)** for the Data Airlock (`F-05`).
2. **Episodic Memory Recall (`episodic_memories` + `episodic_memories_fts`)** combining SQLite FTS5 `bm25()` keyword ranking with float32 vector cosine similarity within a strict `budget_tokens` cap (`F-09`, `EC-07`).
3. **Structured Task State Graph (`task_nodes` + `task_edges`)** tracking goals, constraints, subgoals, verified facts, and provenance edges (`F-10`, `F-14`).
4. **Hybrid Tool Router (`tool_cards` + `tool_cards_fts`)** selecting only the top-k (`1–5`) compact `ToolCard` engrams per turn for `>= 90%` schema token reduction (`F-12`, `EC-02`).

---

## 2. How It Works

### Architecture & Data Flow

```mermaid
flowchart TD
    A["Caller (nexus-airlock / nexus-packer / nexus-proxy)"] --> B["NexusStore (Mutex<rusqlite::Connection>)"]
    B --> C["SQLite WAL Engine (PRAGMA foreign_keys = ON)"]
    C --> D["artifacts (Raw Payloads & Structure Maps)"]
    C --> E["episodic_memories + episodic_memories_fts (BM25 + Float32 Vector)"]
    C --> F["task_nodes + task_edges (Task State Graph)"]
    C --> G["tool_cards + tool_cards_fts (Hybrid Tool Router)"]
    C --> H["settings (small key/value settings, e.g. proxy.tuning)"]
```

### Settings (since 2026-11-24)

`put_setting(key, value, now_ms)`, `get_setting(key)` and `delete_setting(key)` keep small settings that must
survive a restart, such as the proxy's live tuning (`proxy.tuning`, backend idea 57). Keys are 1 to 64 characters of
`a-z`, `0-9`, `.`, `_` and `-`; values are at most 64 KiB. A bad key or an oversized value is refused before SQL
runs. The store does not interpret the value: the caller validates it again when reading it back, because anyone
with write access to the database file can change it.

### Owner-Held OS Failure Memory (`NX-P10`, since 2026-11-25)

`os_failure_memories` (`record_os_failure_memory`, `recall_owner_os_failure_memories`, `list_os_failure_memories`,
`delete_os_failure_memory`, and `delete_project_os_failure_memories`) stores project- and OS-scoped anti-degradation
notes (`universal`, `linux`, `windows`, `macos`) strictly on the owner's machine. Every record requires
`owner_local_only = true`, refuses cross-project ID reassignment, refuses writes under `is_p2p_profile == true`, and
returns an empty list whenever `recall_owner_os_failure_memories(..., is_p2p_profile = true, ...)` is called so
owner failure memory never leaves the owner's machine.

### Task graph consistency

Task-node IDs remain **globally unique** in the current schema, not unique per session. An upsert of an existing ID with a different session or node type fails instead of reassigning or reinterpreting the node. Choose distinct IDs for different sessions. New edges inserted through the Rust store require both endpoints to belong to the same session; scoped Rust and TypeScript graph reads exclude legacy cross-session edges, which remain in the database for operator review. An unscoped TypeScript graph inspection still returns all edges.

Subgoal completion, linked intermediate-node pruning, fact creation and the derived edge are committed in one SQLite transaction. A conflicting fact ID or database error rolls back the graph changes, and working-memory turns are retained. Recompletion of the same derived fact remains supported. These are storage consistency checks, **not** client authentication, tenant isolation, or proof that provenance is trustworthy. Direct SQL writers can bypass Rust API checks, session IDs are caller-supplied, and existing cross-session records are not repaired automatically. Back up and inspect older databases before migration or cleanup.

### Memory scoping and ID conflicts

Memory IDs are globally unique. Rust `insert_memory` rejects attempts to reuse
an ID from a different session; updates within the original session still work.
The packer and virtual recall request only the selected session and do not
implicitly retry globally. This removes previous cross-session continuity: use
the same session or implement an authorized sharing policy before sharing data.
The lower-level `recall_memories(None, ...)` remains an explicit store-wide API,
and direct SQL can bypass the upsert guard. Caller-supplied session IDs are not
identity or access control, and artifact retrieval still has no ownership checks.
The Rust changes and their integration tests require a Cargo build to validate.

### Hybrid Rank Fusion
- **Deterministic Local Embeddings (`compute_deterministic_embedding`)**: Generates L2-normalized `f32` vectors (`DEFAULT_EMBEDDING_DIMS = 64`) using multi-granular signed FNV-1a feature hashing over word unigrams, 4/5-char morphological stems, word bigrams, and character 3-grams.
- **`recall_memories` Rank Fusion (`F-09`, `EC-07`)**:
  $$\text{score} = 0.55 \cdot \text{BM25}_{\text{norm}} + 0.35 \cdot \cos(\vec{q}, \vec{m}) + 0.10 \cdot \text{confidence}$$
  Candidates are sorted deterministically by `(score DESC, created_at DESC, id ASC)` and accumulated greedily until `budget_tokens` is reached.
- **`route_tools` Rank Fusion (`F-12`, `EC-02`)**:
  $$\text{score} = 0.50 \cdot \text{BM25}_{\text{norm}} + 0.35 \cdot \cos(\vec{q}, \vec{t}) + 0.15 \cdot \text{tag\_boost}$$
  Returns up to `top_k` `ScoredToolCard` items and sets `low_confidence = true` if `score < 0.15` (`LOW_ROUTING_CONFIDENCE_THRESHOLD`).
  Since 2026-12-26 a card is also low-confidence when it shares neither a tag nor its name with the request and holds less than
  40 % of the request's words (`MIN_WORD_COVERAGE`; words such as "a" or "with" do not count). The BM25 part is relative to the
  best card, so one shared word used to be enough.

---

## 3. How It Is Secure

| Threat / Weakness | Security Control Applied | Governing Standard |
|---|---|---|
| **SQL & FTS5 Injection** via malicious tool outputs, prompts, or search queries | 100% of SQL statements use `rusqlite::params!` (`?1, ?2, ...`) bindings. FTS5 `MATCH` queries are sanitized through `sanitize_fts5_query`, stripping operators (`"`, `'`, `;`, `--`, `*`, `:`, `(`, `)`, `^`) and quoting alphanumeric tokens. | `CWE-89`, `OWASP ASVS L2 V5.3.4`, `DISA STIG APSC-DV-002510` |
| **Improper Input Validation** on node types, statuses, or confidence scores | Enforces strict allow-list validation in Rust (`ALLOWED_ENTRY_TYPES`, `ALLOWED_NODE_TYPES`, `ALLOWED_TASK_STATUSES`, `ALLOWED_EDGE_RELATIONS`, `ALLOWED_SIDE_EFFECT_LEVELS`, `ALLOWED_FAILURE_OS_TARGETS`) and SQLite `CHECK(...)` constraints. | `CWE-20`, `NIST SP 800-53 SI-10`, `DISA STIG APSC-DV-002540` |
| **Leakage of Owner OS Failure Memory Across Volunteer Peers (`NX-P10`)** | `record_os_failure_memory_for_profile` refuses writes under `is_p2p_profile == true`, `recall_owner_os_failure_memories` returns empty under `is_p2p_profile == true`, and explicit single/project delete methods erase stored entries on demand. | `CWE-359`, `CWE-639`, `NIST SP 800-53 AC-4` |
| **Corrupted / Unaligned Vector BLOBs** or `NaN` poisoning | `decode_embedding_blob` validates `bytes.len().is_multiple_of(4)` and rejects non-finite (`NaN`/`Inf`) floats; `cosine_similarity` guards against zero-norm division. | `CWE-125`, `CWE-369` |
| **Prompt Context Exhaustion** from unbounded memory recall | `recall_memories` strictly enforces `budget_tokens` and `route_tools` enforces `top_k`. | `CWE-400` |
| **Oversized or crafted settings** | `put_setting` allow-lists the key characters and caps key (64) and value (64 KiB) sizes; the proxy re-validates the tuning it reads back. | `CWE-20`, `CWE-400` |
| **Relational Corruption / Crash State Loss** | Enables `PRAGMA foreign_keys = ON;`, `PRAGMA journal_mode = WAL;`, and `PRAGMA busy_timeout = 5000;` on every connection. | `NIST SP 800-53 SC-28` |

---

## 4. How to Use It

### Build & Run Unit Tests
```bash
cargo test -p nexus-store
```

### Rust Example
```rust
use nexus_store::{EpisodicMemory, NexusStore, ToolCard, DEFAULT_EMBEDDING_DIMS};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let store = NexusStore::open_in_memory()?;

    // 1. Insert an episodic memory
    store.insert_memory(&EpisodicMemory {
        id: "mem-01".to_string(),
        session_id: "sess-1".to_string(),
        entry_type: "fact".to_string(),
        content: "PostgreSQL pool listens on 127.0.0.1:5432".to_string(),
        source_artifact_id: None,
        confidence: 0.95,
        embedding: None,
        created_at: 1_700_000_000_000,
    })?;

    // 2. Hybrid recall within a 128-token budget
    let recalled = store.recall_memories(Some("sess-1"), "PostgreSQL port", None, 128)?;
    assert_eq!(recalled[0].id, "mem-01");

    // 3. Register and route a ToolCard
    store.upsert_tool_card(&ToolCard {
        id: "db:query".to_string(),
        server_name: "db".to_string(),
        tool_name: "query".to_string(),
        capability_tags: "sql,postgres,database".to_string(),
        one_line_purpose: "Run read-only SQL query".to_string(),
        compact_signature: "query(sql: string) -> rows".to_string(),
        full_schema_json: r#"{"name":"query"}"#.to_string(),
        side_effect_level: "readonly".to_string(),
        embedding: Some(NexusStore::compute_deterministic_embedding("sql postgres query", DEFAULT_EMBEDDING_DIMS)),
    })?;

    let tools = store.route_tools("postgres sql query", None, 3)?;
    assert_eq!(tools[0].id, "db:query");
    Ok(())
}
```

---

## 5. Dependencies

| Crate | Pinned Version | Purpose | CVE Check Status & Date |
|---|---|---|---|
| `rusqlite` | `0.32.1` (`bundled`) | Embedded SQLite 3.46+ C amalgamation with FTS5 and memory-safe parameterized bindings | Checked 2026-11-18 via Cargo lockfile audit; 0 known CVEs |
| `serde` | `1.0.229` | Structured data serialization/deserialization | Checked 2026-11-18; 0 known CVEs |
| `serde_json` | `1.0.154` | JSON metadata serialization | Checked 2026-11-18; 0 known CVEs |
| `sha2` | `0.10.9` | FIPS 180-4 / 140-3 SHA-256 hashing | Checked 2026-11-18; 0 known CVEs |
| `hex` | `0.4.3` | Hexadecimal digest encoding | Checked 2026-11-18; 0 known CVEs |
| `thiserror` | `1.0.69` | Structured `StoreError` derivation | Checked 2026-11-18; 0 known CVEs |

---

## 6. Limitations & Known Risks

1. **Single-Writer SQLite Concurrency**: SQLite in WAL mode supports concurrent readers and serialized writers (`busy_timeout = 5000ms`). `NexusStore` serializes in-process access via an internal `std::sync::Mutex<Connection>`.
2. **In-Memory Cosine Scan**: Vector similarity is computed in-process over candidate rows. For up to `~50,000` session memories or `~1,000` tool cards, this executes in sub-millisecond time; larger deployments should partition by `session_id` or configure artifact TTLs.

---

## 7. Troubleshooting

- **`StoreError::Validation("invalid episodic_memories.entry_type ...")`**: Ensure `entry_type` is one of `'fact'`, `'observation'`, `'summary'`, `'decision'`, or `'artifact'`.
- **`StoreError::Sqlite(FOREIGN KEY constraint failed)`**: Ensure referenced `source_artifact_id` exists in `artifacts` before inserting an `EpisodicMemory`, and both `source_id` and `target_id` exist in `task_nodes` before calling `insert_task_edge`.
- **`StoreError::InvalidEmbedding`**: Ensure any manually supplied `embedding` byte buffer has length divisible by 4 and contains only finite IEEE-754 `f32` values.

## 8. Test evidence

- The store crate's unit tests (19 `#[test]` cases in `crates/nexus-store/src/`) pin the transactional SQLite state DB: the `artifacts`, `episodic_memories`, `task_nodes`, `task_edges` and `tool_cards` tables, parameterized queries (`CWE-89`), FTS5 BM25 + float32 vector cosine ranking, the hybrid tool router and the `memory.recall` virtual tool (F-03/F-09/F-12, `M1`).
- Run with `cargo test -p nexus-store`; the full workspace suite is the release gate.
