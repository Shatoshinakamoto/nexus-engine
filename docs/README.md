# NEXUS Engine Documentation Index (`docs/README.md`)

Welcome to the living documentation and security compliance suite for **NEXUS Engine (`nexus-engine`)**, maintained in strict accordance with [`CLAUDE.md`](../CLAUDE.md) §5 (NIST SP 800-218 SSDF, NIST SP 800-53 Rev. 5, DISA Application Security & Development STIG, OWASP ASVS L2, FIPS 140-3, and MITRE CWE Top 25).

---

## 1. Core Project Logs

| Document | One-Line Description |
|---|---|
| [`docs/CHANGELOG.md`](./CHANGELOG.md) | Chronological record of all additions, changes, fixes, and security hardening across milestones ([Keep a Changelog](https://keepachangelog.com) format). |
| [`docs/SECURITY-LOG.md`](./SECURITY-LOG.md) | Audit log of every security control, hardening measure, CWE mitigation, and dependency CVE check. |

---

## 2. Exported Architecture & Roadmap Specifications (`docs/specs/`)

| Document | One-Line Description |
|---|---|
| [`docs/specs/00_NEXUS_Master_Context_and_Handoff_Guide.md`](./specs/00_NEXUS_Master_Context_and_Handoff_Guide.md) | Executive thesis, core bottlenecks (Tool Bloat, Data Dump Overload, Reasoning Drift), 5-pillar architecture, and non-negotiable engineering invariants. |
| [`docs/specs/01_NEXUS_Architecture_and_Tech_Stack_Spec.md`](./specs/01_NEXUS_Architecture_and_Tech_Stack_Spec.md) | End-to-end data flow, monorepo directory layout, SQLite DDL schemas, built-in virtual tool JSON contracts, and Track 2 IR/Ternary specifications. |
| [`docs/specs/02_NEXUS_Roadmap_and_Task_Backlog.md`](./specs/02_NEXUS_Roadmap_and_Task_Backlog.md) | Phased engineering backlog (`Phase 0` through `Phase 5`) with Definition-of-Done verification criteria. |

---

## 3. Feature Documentation (`docs/features/`)

| Document | One-Line Description |
|---|---|
| [`docs/features/nexus-store.md`](./features/nexus-store.md) | Unified transactional SQLite state engine, FTS5 `bm25()` keyword indexing, float32 vector cosine similarity, `memory.recall`, and hybrid `ToolCard` routing (`F-03`, `F-09`, `F-12`). |
| [`docs/features/nexus-airlock.md`](./features/nexus-airlock.md) | `> 250`-token MCP tool output interceptor, SHA-256 artifact archival, `~30-token` structural Concept Map generator, and 4-mode `artifact.query` engine (`F-05`, `F-08`). |
| [`docs/features/nexus-packer.md`](./features/nexus-packer.md) | ~500-word active Working Memory budgeter, deterministic 6-section KV-Prefix Stabilizer (`prefix_hash`), Working Memory Scrubber (`scrub_subgoal`), and 4 built-in virtual tools (`F-06`, `F-07`, `F-08`, `F-09`, `F-10`). |

---

## 4. Supporting Files & Schemas (`docs/files/`)

| Document | One-Line Description |
|---|---|
| [`docs/files/sqlite-schema.md`](./files/sqlite-schema.md) | Complete SQLite schema specification (`nexus_state.db`), FTS5 virtual table triggers, column registry, change-approval policy, and misconfiguration risks. |
