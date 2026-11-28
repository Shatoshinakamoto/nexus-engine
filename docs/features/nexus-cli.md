# Feature Specification: Developer CLI (`packages/nexus-cli`)

- **Document Path**: `docs/features/nexus-cli.md`
- **Feature ID**: `F-16` (Developer CLI)
- **Governing Standard**: [`CLAUDE.md`](../../CLAUDE.md) §5 (Feature Specification)

---

## 1. Overview

The **NEXUS Developer CLI** (`packages/nexus-cli`, executable as `nexus-cli` or `node packages/nexus-cli/dist/index.js`) provides operational command-line facilities for engineers and AI orchestrators to inspect runtime state, manage and test MCP `ToolCard` routing, inspect the Task State Graph, query archived Data Airlock artifacts, and launch comparative benchmarks.

---

## 2. How It Works

### Architecture

```
                    ┌─────────────────┐
                    │    nexus-cli    │
                    └────────┬────────┘
                             │
     ┌───────────────┬───────┴───────┬───────────────┬──────────────┐
     ▼               ▼               ▼               ▼              ▼
  status           tools           graph          airlock       benchmark
 (DB / Proxy)  (register/route)  (inspect)        (query)        (runner)
     │               │               │               │              │
     └───────────────┼───────────────┴───────────────┴──────────────┘
                     ▼
          [Embedded SQLite Store]
```

### Command Registry

- **`status`**: Queries table row counts across `artifacts`, `episodic_memories`, `task_nodes`, `task_edges`, and `tool_cards`. Pings the proxy health endpoint (`http://127.0.0.1:11435/health`).
- **`tools register`**: Loads tool definitions from JSON files, runs them through the MCP Gateway compiler, and upserts them into `tool_cards` and `tool_cards_fts`.
- **`tools route`**: Simulates the hybrid tool router (BM25 FTS5 + vector cosine similarity) against a natural language query, outputting top-k ranked tool engrams.
- **`graph inspect`**: Renders task nodes (Goals, Subgoals, Facts) and relational directed edges for a session.
- **`airlock query`**: Executes structural slice queries (`lines:A-B`, `jsonpath:$.path`, `section:header`, `regex:pattern`) directly against archived raw artifacts with provenance citations.
- **`benchmark`**: Measures sequential HTTP requests to existing local Ollama-compatible endpoints by default; `--mode mock` explicitly launches the synthetic 20-tool comparative demonstration. The HTTP path does not implement a live MCP/tool comparison or verify model execution, identity, equivalence, quality or GPU usage.

---

## 3. How It Is Secure

- **CWE-89 (SQL Injection)**: All database interactions use parameterized SQL statements through `SqliteStore`.
- **CWE-22 (Path Traversal)**: File resolution paths for tool schemas and database locations are sanitized with `path.resolve`.
- **CWE-1333 (ReDoS)**: Airlock regex queries enforce a strict 256-character pattern ceiling and bounded iteration limit.
- **CWE-918 (SSRF)**: Proxy health check bounds requests strictly to loopback (`127.0.0.1`) with short 2-second timeouts.
- **NIST SP 800-53 SI-10 & OWASP ASVS L2**: Input validation for all command arguments and database paths.

---

## 4. How to Use It

```bash
# Check runtime status
node packages/nexus-cli/dist/index.js status --db ./nexus_state.db

# Register tools from a JSON specification
node packages/nexus-cli/dist/index.js tools register --file tools.json --server filesystem

# Test hybrid routing
node packages/nexus-cli/dist/index.js tools route --query "read file contents" --top-k 3

# Inspect task graph
node packages/nexus-cli/dist/index.js graph inspect --session main-session

# Query an airlock artifact slice
node packages/nexus-cli/dist/index.js airlock query --artifact-id art-12345 --query "lines:1-25"

# Measure a running local endpoint (Python 3 and the repository script required)
printf 'Explain the sky.' | node packages/nexus-cli/dist/index.js benchmark \
  --endpoint local,http://127.0.0.1:11434,my-model --prompt-stdin --output local-report.json

# Explicit synthetic demonstration, not a live measurement
node packages/nexus-cli/dist/index.js benchmark --mode mock --output mock-report.json
```

---

## 5. Dependencies

- `@nexus-engine/mcp-gateway` (Internal workspace package)
- `commander` (`^12.1.0`): Command-line argument parsing and help generator.
- Python 3 and `scripts/benchmark-http.py` in the checkout for live HTTP measurements; the separately built baseline runner for the explicit mock demonstration.

---

## 6. Limitations & Known Risks

- The CLI connects directly to the local SQLite database file; avoid concurrent process write locks by ensuring `PRAGMA journal_mode = WAL;` is enabled.

---

## 7. Troubleshooting

- **Error: `Fatal CLI Error: File not found`**:
  - Verify the path to `--file <path>` exists and is readable.
- **Error: `SQLITE_BUSY: database is locked`**:
  - Ensure other processes are using SQLite WAL mode (`PRAGMA journal_mode=WAL`).

## 8. Test evidence

- The CLI suite `packages/nexus-cli/tests/nexus-cli.test.ts` (9 cases) pins the developer-facing surface: `status`, `tools register`, `tools route`, `graph inspect`, `airlock query` and `benchmark`, against the SQLite state and the tool-card index (F-16, `M4`).
- The commands run over the same `nexus-store` / `nexus-proxy` / `nexus-airlock` crates the runtime uses, so the CLI exercises the production read paths end to end rather than a parallel implementation.
