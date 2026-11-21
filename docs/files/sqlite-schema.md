# Supporting File Specification: SQLite State Schema (`nexus_state.db`)

- **Document Path**: `docs/files/sqlite-schema.md`
- **Database Path**: Configured via `NEXUS_DB_PATH` (default `./nexus_state.db`, or `:memory:` in unit tests)
- **Governing Standard**: [`CLAUDE.md`](../../CLAUDE.md) §5 (Supporting Files & Schemas)

---

## 1. Purpose, Location & Consumers

`nexus_state.db` is the unified, embedded SQLite 3 database file that stores all persistent runtime state for **NEXUS Engine Track 1**.

- **Location**: Defaults to `./nexus_state.db` in the working directory (overridable via `NEXUS_DB_PATH` or `--db-path`). Excluded from Git via `.gitignore` (`*.db`, `*.db-shm`, `*.db-wal`) to prevent accidental disclosure of session data (`CWE-200`).
- **PRAGMA Hardening**:
  - `PRAGMA foreign_keys = ON;` (enforces relational integrity across artifacts, memories, and task graph edges).
  - `PRAGMA journal_mode = WAL;` (Write-Ahead Logging for crash resilience and concurrent read access).
  - `PRAGMA synchronous = NORMAL;` and `PRAGMA busy_timeout = 5000;`.
- **Consumers**:
  - `crates/nexus-store` (schema owner and parameterized query layer)
  - `crates/nexus-airlock` (reads/writes `artifacts`)
  - `crates/nexus-packer` (reads/writes `task_nodes`, `task_edges`, `episodic_memories`, `tool_cards`)
  - `crates/nexus-proxy` (HTTP/SSE proxy state, caching, failure memory, verifier)
  - `packages/mcp-gateway` & `packages/nexus-cli` (registers MCP `tool_cards` and inspects state)

---

## 2. Format, Syntax & Complete DDL

```sql
PRAGMA foreign_keys = ON;
PRAGMA journal_mode = WAL;
PRAGMA synchronous = NORMAL;
PRAGMA busy_timeout = 5000;

-- 1. Raw Tool Output Artifacts (Data Airlock)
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

-- 2. Episodic Memories + FTS5 Virtual Table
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

-- 3. Task State Graph Nodes
CREATE TABLE IF NOT EXISTS task_nodes (
    id TEXT PRIMARY KEY,
    session_id TEXT NOT NULL,
    node_type TEXT NOT NULL CHECK(node_type IN ('Goal','Subgoal','Constraint','Fact','Artifact','ToolCall','Observation','Decision','Error')),
    status TEXT NOT NULL CHECK(status IN ('active','completed','pruned','failed')),
    summary TEXT NOT NULL,
    provenance_id TEXT
);
CREATE INDEX IF NOT EXISTS idx_task_nodes_session ON task_nodes(session_id, status);

-- 4. Task State Graph Directed Edges
CREATE TABLE IF NOT EXISTS task_edges (
    source_id TEXT NOT NULL REFERENCES task_nodes(id),
    target_id TEXT NOT NULL REFERENCES task_nodes(id),
    relation TEXT NOT NULL CHECK(relation IN ('depends_on','derived_from','produced_by','contradicts','supports','supersedes')),
    PRIMARY KEY (source_id, target_id, relation)
);

-- 5. Pre-Compiled MCP Tool Cards + FTS5 Virtual Table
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

CREATE VIRTUAL TABLE IF NOT EXISTS tool_cards_fts USING fts5(
    id UNINDEXED,
    tool_name,
    capability_tags,
    one_line_purpose
);
```

---

## 3. Complete Table & Column Registry

| Table & Column | Type & Constraints | Why It Is There | Requested By | Date Added |
|---|---|---|---|---|
| `artifacts.id` | `TEXT PRIMARY KEY` | Deterministic SHA-256 hex ID of intercepted tool output | `01_NEXUS` §3.1 (`F-03`, `F-05`) | 2026-11-18 |
| `artifacts.tool_name` | `TEXT NOT NULL` | Identifies the MCP or virtual tool that produced the payload | `01_NEXUS` §3.1 (`F-05`) | 2026-11-18 |
| `artifacts.args_hash` | `TEXT NOT NULL` | SHA-256 digest of normalized JSON arguments for cache/dedup | `01_NEXUS` §3.1 (`F-05`, `F-13`) | 2026-11-18 |
| `artifacts.raw_payload` | `BLOB NOT NULL` | Lossless uncompressed raw bytes of the tool output | `01_NEXUS` §3.1 (`F-05`) | 2026-11-18 |
| `artifacts.byte_size` | `INTEGER NOT NULL CHECK(>=0)` | Exact byte length for telemetry and Concept Map header | `01_NEXUS` §3.1 (`F-05`) | 2026-11-18 |
| `artifacts.structure_map` | `TEXT NOT NULL` | JSON structural outline (`kind`, `line_count`, `json_keys`, `headers`) | `01_NEXUS` §3.1 (`F-05`) | 2026-11-18 |
| `artifacts.created_at` | `INTEGER NOT NULL` | Creation epoch timestamp in milliseconds | `01_NEXUS` §3.1 (`F-05`) | 2026-11-18 |
| `artifacts.ttl` | `INTEGER` (nullable) | Optional expiration timestamp/duration in milliseconds (`EC-06`) | `01_NEXUS` §3.1 (`F-05`) | 2026-11-18 |
| `episodic_memories.id` | `TEXT PRIMARY KEY` | Unique identifier for historical memory record | `01_NEXUS` §3.1 (`F-03`, `F-09`) | 2026-11-18 |
| `episodic_memories.session_id` | `TEXT NOT NULL` | Logical recall filter, not an authenticated access boundary; explicit store-wide recall and direct SQL remain possible | `01_NEXUS` §3.1 (`F-09`) | 2026-11-18 |
| `episodic_memories.entry_type` | `TEXT NOT NULL CHECK(...)` | Allow-list: `'fact'`, `'observation'`, `'summary'`, `'decision'`, `'artifact'` | `01_NEXUS` §3.1 (`F-03`) | 2026-11-18 |
| `episodic_memories.content` | `TEXT NOT NULL` | Cleaned textual memory indexed by `episodic_memories_fts` | `01_NEXUS` §3.1 (`F-09`) | 2026-11-18 |
| `episodic_memories.source_artifact_id` | `TEXT REFERENCES artifacts(id)` | Foreign-key provenance link to source artifact | `01_NEXUS` §3.1 (`F-09`) | 2026-11-18 |
| `episodic_memories.confidence` | `REAL NOT NULL CHECK(0.0..1.0)` | Epistemic confidence weight used in hybrid rank fusion | `01_NEXUS` §3.1 (`F-09`) | 2026-11-18 |
| `episodic_memories.embedding` | `BLOB` | Little-endian IEEE-754 `f32` vector for cosine similarity | `01_NEXUS` §3.1 (`F-09`) | 2026-11-18 |
| `episodic_memories.created_at` | `INTEGER NOT NULL` | Creation epoch timestamp in milliseconds | `01_NEXUS` §3.1 (`F-09`) | 2026-11-18 |
| `task_nodes.id` | `TEXT PRIMARY KEY` | Unique identifier of node in session Task State Graph | `01_NEXUS` §3.2 (`F-03`, `F-10`) | 2026-11-18 |
| `task_nodes.session_id` | `TEXT NOT NULL` | Session scoping identifier | `01_NEXUS` §3.2 (`F-10`) | 2026-11-18 |
| `task_nodes.node_type` | `TEXT NOT NULL CHECK(...)` | Allow-list: `'Goal'`, `'Subgoal'`, `'Constraint'`, `'Fact'`, `'Artifact'`, `'ToolCall'`, `'Observation'`, `'Decision'`, `'Error'` | `01_NEXUS` §3.2 (`F-10`) | 2026-11-18 |
| `task_nodes.status` | `TEXT NOT NULL CHECK(...)` | Allow-list: `'active'`, `'completed'`, `'pruned'`, `'failed'` | `01_NEXUS` §3.2 (`F-10`) | 2026-11-18 |
| `task_nodes.summary` | `TEXT NOT NULL` | Distilled summary injected into `[STABLE_TASK_GRAPH_SLICE]` | `01_NEXUS` §3.2 (`F-06`, `F-10`) | 2026-11-18 |
| `task_nodes.provenance_id` | `TEXT` | Mandatory provenance pointer for verified `Fact` nodes (`EC-05`) | `01_NEXUS` §3.2 (`F-10`, `F-14`) | 2026-11-18 |
| `task_edges.source_id` | `TEXT NOT NULL REFERENCES task_nodes(id)` | Origin node of directed Task State Graph edge | `01_NEXUS` §3.2 (`F-10`, `F-14`) | 2026-11-18 |
| `task_edges.target_id` | `TEXT NOT NULL REFERENCES task_nodes(id)` | Destination node of directed Task State Graph edge | `01_NEXUS` §3.2 (`F-10`, `F-14`) | 2026-11-18 |
| `task_edges.relation` | `TEXT NOT NULL CHECK(...)` | Allow-list: `'depends_on'`, `'derived_from'`, `'produced_by'`, `'contradicts'`, `'supports'`, `'supersedes'` | `01_NEXUS` §3.2 (`F-14`) | 2026-11-18 |
| `tool_cards.id` | `TEXT PRIMARY KEY` | Unique tool identifier (`"<server_name>:<tool_name>"`) | `01_NEXUS` §3.3 (`F-03`, `F-12`) | 2026-11-18 |
| `tool_cards.server_name` | `TEXT NOT NULL` | Originating MCP server identifier | `01_NEXUS` §3.3 (`F-11`, `F-12`) | 2026-11-18 |
| `tool_cards.tool_name` | `TEXT NOT NULL` | Executable MCP tool name | `01_NEXUS` §3.3 (`F-12`) | 2026-11-18 |
| `tool_cards.capability_tags` | `TEXT NOT NULL` | Comma-separated domain capability tags indexed by FTS5 | `01_NEXUS` §3.3 (`F-07`, `F-12`) | 2026-11-18 |
| `tool_cards.one_line_purpose` | `TEXT NOT NULL` | Compact (`<= 15` words) purpose summary | `01_NEXUS` §3.3 (`F-12`) | 2026-11-18 |
| `tool_cards.compact_signature` | `TEXT NOT NULL` | Minified signature injected into `[AVAILABLE_TOOL_ENGRAMS]` | `01_NEXUS` §3.3 (`F-12`) | 2026-11-18 |
| `tool_cards.full_schema_json` | `TEXT NOT NULL` | Complete MCP JSON Schema loaded lazily on demand (`F-07`) | `01_NEXUS` §3.3 (`F-07`, `F-12`) | 2026-11-18 |
| `tool_cards.side_effect_level` | `TEXT NOT NULL CHECK(...)` | Allow-list: `'readonly'`, `'write'`, `'destructive'` | `01_NEXUS` §3.3 (`F-12`, `F-13`) | 2026-11-18 |
| `tool_cards.embedding` | `BLOB` | Little-endian `f32` vector embedding for hybrid tool routing | `01_NEXUS` §3.3 (`F-12`) | 2026-11-18 |

---

## 4. Change Management & Approval Procedure

1. **Centralized DDL Ownership**: All schema changes MUST be made in `NexusStore::initialize_schema` inside `crates/nexus-store/src/lib.rs`. External crates or TypeScript packages must never alter tables ad-hoc.
2. **Mandatory Allow-List & Check Parity**: Any new categorical column must define both a SQLite `CHECK(col IN (...))` constraint and a matching Rust allow-list constant in `crates/nexus-store/src/lib.rs`.
3. **Documentation & Test Sync**: Every schema modification requires updating this file (`docs/files/sqlite-schema.md`), `docs/CHANGELOG.md`, `docs/SECURITY-LOG.md`, and the SQL injection / constraint test suite in `crates/nexus-store`.

---

## 5. Security Risks of Misconfiguration

1. **Disabling `PRAGMA foreign_keys = ON;`**: Allows orphaned `task_edges` or `episodic_memories` pointing to non-existent `artifacts`, breaking provenance verification (`CWE-345`).
2. **Removing `CHECK` Constraints on `side_effect_level`**: Could allow a `write` or `destructive` tool to be misclassified and cached or auto-executed without side-effect gating (`CWE-284`).
3. **Bypassing `sanitize_fts5_query` on FTS5 `MATCH`**: Passing raw user or LLM strings directly into `MATCH` causes FTS5 query syntax errors or boolean logic manipulation (`CWE-89`).
