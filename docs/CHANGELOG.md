# Changelog

All notable changes to the **NEXUS Engine (`nexus-engine`)** project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

---

## [0.1.0-m1] - 2026-11-18

### Added
- **Cross-Platform Monorepo Layout & Workspace Manifests (`F-01`)**:
  - Created root `Cargo.toml` workspace uniting Track 1 (`crates/nexus-store`, `crates/nexus-airlock`, `crates/nexus-packer`, `crates/nexus-proxy`) and Track 2 (`crates/nexus-ir`, `crates/nexus-ternary-kernels`).
  - Created root `package.json` and `tsconfig.json` configuring strict TypeScript workspaces (`packages/*`, `benchmarks/*`).
  - Added `.gitignore` excluding `.agents/`, `target/`, `node_modules/`, `dist/`, `.venv/`, `*.db*`, `.env*`, `*.pem`, and `*.key`.
- **Unified Transactional SQLite State & Hybrid Retrieval Store (`crates/nexus-store`, `F-03`, `F-09`, `F-12`)**:
  - Implemented `NexusStore` backed by `rusqlite` (`bundled` with FTS5) with `PRAGMA foreign_keys = ON;` and `PRAGMA journal_mode = WAL;`.
  - Created the 5 core tables (`artifacts`, `episodic_memories`, `task_nodes`, `task_edges`, `tool_cards`) and 2 synchronized FTS5 virtual tables (`episodic_memories_fts`, `tool_cards_fts`).
  - Implemented little-endian float32 `BLOB` vector serialization (`encode_embedding_blob`, `decode_embedding_blob`), `cosine_similarity`, and multi-granular signed feature-hashing `compute_deterministic_embedding`.
  - Implemented hybrid FTS5 `bm25()` + cosine similarity rank fusion for `recall_memories` (strictly respecting `budget_tokens`, `EC-07`) and `route_tools` (top-k `ToolCard` routing with `low_confidence` detection, `EC-02`).
- **Data Airlock Tool Output Interceptor & Structural Query Engine (`crates/nexus-airlock`, `F-05`, `F-08`)**:
  - Implemented `Airlock::intercept` passing tool outputs `<= 250` tokens through (`AirlockOutcome::PassThrough`) and intercepting outputs `> 250` tokens (or binary payloads) into `NexusStore` (`AirlockOutcome::Intercepted`, `EC-01`).
  - Implemented deterministic SHA-256 hashing (`compute_args_hash`, `compute_artifact_id`) and `~30-token` structural Concept Map generation across JSON, Markdown, plain text/logs, and binary payloads.
  - Implemented `Airlock::query_artifact` supporting `lines:<start>-<end>` (1-indexed inclusive), `jsonpath:<$.path>` / `$.path`, `section:<header>`, and ReDoS-safe `regex:<pattern>` with `NotFound` vs. `Expired` TTL disambiguation (`EC-06`).
- **Token-Budgeted Context Packer, KV-Prefix Stabilizer & Working Memory Scrubber (`crates/nexus-packer`, `F-06`, `F-07`, `F-08`, `F-09`, `F-10`)**:
  - Implemented `ContextPacker::pack_prompt` enforcing a ~500-word active Working Memory budget while preserving high-signal identifiers, file paths, numbers, code snippets, and latest errors (`[PRESERVED_SIGNALS]`).
  - Implemented deterministic 6-section KV-Prefix ordering (`[SYSTEM_INSTRUCTIONS]`, `[GOAL_AND_CONSTRAINTS]`, `[STABLE_TASK_GRAPH_SLICE]`, `[EPISODIC_CONCEPTS]`, `[AVAILABLE_TOOL_ENGRAMS]`, `[DYNAMIC_WORKING_MEMORY]`) with SHA-256 `prefix_hash` computed over Sections 1–3 (`EC-08`).
  - Implemented `ContextPacker::scrub_subgoal` collapsing completed subgoals into verified `Fact` nodes with mandatory non-empty `provenance_id` (`EC-05`) and flushing intermediate turns from Working Memory.
  - Implemented the 4 built-in virtual tool handlers (`capability.find`, `artifact.query`, `memory.recall`, `task.update`) and `NEED_CAPABILITY: <tag>` parser.
- **Living Documentation & Security Suite (`docs/`, `F-20`)**:
  - Added `docs/README.md`, `docs/CHANGELOG.md`, `docs/SECURITY-LOG.md`, `docs/specs/*`, `docs/features/{nexus-store,nexus-airlock,nexus-packer}.md`, and `docs/files/sqlite-schema.md`.

### Security
- Enforced 100% parameterized SQLite queries (`?1, ?2, ...`) and allow-listed FTS5 `MATCH` token sanitization in `crates/nexus-store` (`CWE-89`, `OWASP ASVS V5.3.4`, `DISA STIG APSC-DV-002510`).
- Enforced allow-list validation on `entry_type`, `node_type`, `status`, `relation`, `side_effect_level`, and `confidence` (`CWE-20`, `NIST SP 800-53 SI-10`).
- Enforced FIPS 140-3 / NIST SP 800-53 SC-13 approved SHA-256 hashing (`sha2`) for `args_hash`, `artifact_id`, and KV-cache `prefix_hash`.
- Enforced linear-time finite automaton regex execution with `256 KiB` DFA/NFA size limits and `<= 32` AST nesting in `crates/nexus-airlock` (`CWE-1333`).
- Enforced mandatory non-empty `provenance_id` verification on completed subgoals and distilled `Fact` nodes in `crates/nexus-packer` (`CWE-345`, `NIST AU-10`, `EC-05`).
