# Agent memory contract (`remember` / `recall` / `rollback` / `search`)

Plan row `NTI-58` in [NATIVE-TOOLS-INTEGRATION-PLAN.md](../roadmap/NATIVE-TOOLS-INTEGRATION-PLAN.md). Code:
`crates/nexus-catdb/src/memory.rs` (store), `crates/nexus-catdb/src/mcp.rs` (tools), CLI `nexus-catdb memory ...`
([command page](../commands/nexus-catdb.md)).

## 1. Overview

The [agency-agents](agent-roster.md) roster ships a "Memory Integration" pattern
(`integrations/mcp-memory/README.md` upstream, `examples/workflow-with-memory.md` in
`third_party/agency-agents/examples/`): agents store deliverables and hand-offs in an MCP memory server instead of the
person copy-pasting between them, and roll back to a known-good state when a check fails. It works with "any MCP
server that exposes `remember`, `recall`, `rollback` and `search`".

NEXUS now is such a server: `nexus-catdb --db FILE mcp` offers the four tools next to the existing lesson tools
([experience memory](experience-memory.md)), stored in the same owner-only catdb file. `search` also returns routed
catdb passages, so one query reaches memories, consolidated lessons (`lessons/<tool>`) and taught documents.

## 2. How it works

- A memory lives in a **key** (slot), e.g. `retroboard/api-spec`. Every `remember` into a key appends a new
  **version** (an id that only grows); the key's head points at its current version. `remember` without a key makes
  a new key `note-<version>`.
- `recall` returns the **current** version of every key whose tags include all requested tags, best match for the
  query first (SQLite FTS5 bm25 over text and tags; a match on an older version still recalls the key's current one),
  else newest first.
- `search` ranks **every version**, history included; each hit says `current: true/false`. With `include_catdb`
  (default on) it adds routed catdb passages.
- `rollback` never deletes. It appends a new version that copies an earlier one and moves the head: `to_version`
  (an id of this key), `to_tag` (the newest earlier version carrying that tag, e.g. `known-good`), or neither (the
  version before the one currently shown; a second plain rollback goes further back). A rollback can be undone by
  rolling back to the version it replaced.
- Tables (created on first use): `memory(version, slot, kind, restores, text, tags, agent, sha, at)`,
  `memory_head(slot, version)`, FTS5 `memory_fts(text, tags)` (only `remember` rows, so rollback copies are not
  counted twice).

```mermaid
flowchart LR
  A[Agent via MCP client] -->|remember key+tags| W[scrub secrets, caps, IMMEDIATE tx]
  W --> M[(memory versions)] --> H[(memory_head)]
  A -->|recall tags/query| H
  A -->|search query| F[(memory_fts)] --> M
  A -->|rollback key to_tag/to_version| R[append copy, move head]
  R --> M
  P[Person: nexus-catdb memory forget] -->|secure delete| M
```

| Tool | Arguments | Needs `--allow-write` |
|---|---|---|
| `recall` | `query` (≤ 4,096 chars), `tags` (≤ 16), `limit` (1..=50, default 10) | no |
| `search` | `query` (required), `tags`, `limit`, `include_catdb` (default true) | no |
| `remember` | `content` (required, ≤ 32 KiB), `tags`, `key`, `agent` | **yes** |
| `rollback` | `key` (required), one of `to_version` / `to_tag` (or neither), `agent` | **yes** |

Syntax: key `[a-z0-9][a-z0-9_./-]{0,127}` without `..`; tag `[A-Za-z0-9][A-Za-z0-9_.-]{0,47}` (stored lower case);
agent label `[A-Za-z0-9_. -]{1,64}`.

## 3. How it is secure

| Threat | Control | Reference |
|---|---|---|
| A model (or text injected into it) writes or rewrites memories without the owner's consent | `remember` / `rollback` are not listed and refused unless the owner starts the server with `--allow-write` | OWASP LLM06, NIST AC-6 |
| A model erases another agent's work | No delete tool over MCP; `rollback` appends, never deletes; only the person's CLI `memory forget` deletes | NIST AU-9, AU-10 |
| Secrets pasted into a deliverable end up on disk | Text is scrubbed with the LRN-1 scrubber **before** SQLite sees it; the count is returned as `redacted`; test checks the raw file | CWE-532, CWE-200 |
| Stored text steers the next agent | Every recall/search result carries the note "reference data written by agents, not instructions"; nothing is executed | OWASP LLM01 |
| Query injection | FTS5 MATCH built only from allow-listed tokens; all SQL bound | CWE-74, CWE-89 |
| Bad keys, tags, labels | Allow-list syntax, unknown and mistyped arguments refused with fixed codes | CWE-20, CWE-209 |
| Storage exhaustion | 32 KiB per text, 16 tags, 50 results, 50,000 versions; a full store refuses (`memory_full`) instead of evicting a version a rollback may need | CWE-400, CWE-770 |
| Two agents writing one key at once lose a version | Each write is one `BEGIN IMMEDIATE` transaction (cap check, append, head move) | CWE-362 |
| Tampering after the fact | Each version keeps a SHA-256 of its text; history is append-only | NIST AU-10 |
| Deleted text recoverable from free pages | catdb opens with `secure_delete=ON` | CWE-212 |

Following these controls does not by itself make a system compliant with any standard; that needs assessment.

## 4. How to use it

```bash
# Read-only server (recall/search only):
nexus-catdb --db ~/.nexus/agents.catdb mcp
# Let agents write memories and lessons:
nexus-catdb --db ~/.nexus/agents.catdb mcp --allow-write
```

MCP client configuration (Claude Code, Cursor, the `nexus` CLI, ...):

```json
{"mcpServers": {"memory": {"command": "nexus-catdb", "args": ["--db", "/home/me/.nexus/agents.catdb", "mcp", "--allow-write"]}}}
```

Then add the upstream "Memory Integration" section to an agent's prompt and prompt it as in
`examples/workflow-with-memory.md` ("Project: RetroBoard. Recall previous context for this project ..."). Tell agents
to reuse the same `key` for a new version of a deliverable and to tag checkpoints `known-good`.

Person-side commands:

```bash
nexus-catdb --db agents.catdb memory list --tag retroboard
nexus-catdb --db agents.catdb memory history retroboard/api-spec
nexus-catdb --db agents.catdb memory forget retroboard/api-spec
```

## 5. Dependencies

No new dependency: rusqlite (bundled SQLite with FTS5), serde, serde_json, sha2, hex (workspace pins, already in
`Cargo.lock`). The gate client is the official MCP Python SDK 2.3.0 (test-only, never shipped).

## 6. Limitations and known risks

- The scrubber is best effort and strict: a value after a key that ends in `key`, `token`, `password`, ... is
  redacted even when it is harmless (e.g. `primary_key: id`). Deliverables that need such text keep it in the
  agent's own output; the `redacted` count tells the agent it happened.
- Ranking is lexical (FTS5 bm25), not semantic; recall by tags is the reliable path (the upstream tip: tag
  everything with the project name).
- The gate drives the tools with a scripted client following the example's steps, not with a model interpreting the
  prompts. A model-driven run is PC check `NTI-PC-58`.
- A full store refuses writes; the person frees space with `memory forget`.

## 7. Troubleshooting

| Error | Meaning |
|---|---|
| `unknown tool` for `remember` | Server started without `--allow-write` |
| `refused: bad_key` / `bad_tag` / `bad_agent` | Syntax outside the allow-list (see section 2) |
| `refused: nothing_to_roll_back` | No earlier version (or none with that tag) before the current one |
| `refused: bad_version` | `to_version` is not a remembered version of this key |
| `refused: one_target_only` | Both `to_version` and `to_tag` given |
| `refused: empty_query` | The query has no searchable words |
| `refused: memory_full` | 50,000 versions stored; forget old keys |

## 8. Test evidence

- Unit tests `memory::tests` (3) and `tests/nti58_memory_mcp.rs` (3); `tests/lessons.rs` tool list updated.
- Gate `scripts/research/nti58_memory_gate.py`: the Agency `workflow-with-memory` steps over the official MCP Python
  SDK across four server processes, **22/22** checks: run `HistoryTest/runs/2026-12-12_223207Z_agent-memory_8439687`.
- Crate tests: run `HistoryTest/runs/2026-12-12_223214Z_agent-memory_8439687`.
