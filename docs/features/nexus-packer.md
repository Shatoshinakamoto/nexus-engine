# Feature Documentation: Context Packer, KV-Prefix Stabilizer & Working Memory Scrubber (`crates/nexus-packer`)

- **Feature IDs**: `F-06` (Token-Budgeted Context Packer & KV-Prefix Stabilizer), `F-07` (`capability.find`), `F-08` (`artifact.query`), `F-09` (`memory.recall`), `F-10` (`task.update` & Working Memory Scrubber)
- **Milestone**: M1 (`sub_orch_m1_r1`)
- **Crate Path**: `crates/nexus-packer`

---

## 1. Overview

`crates/nexus-packer` solves **Unstructured History & Reasoning Drift** (`00_NEXUS` §2–3, `01_NEXUS` §2, §4.1–4.4). In conventional agent loops, every intermediate tool call, failed attempt, and verbose observation remains in the rolling message array, invalidating the LLM's KV cache whenever early turns are truncated and burying critical variables, file paths, and constraints.

`nexus-packer` enforces three architectural guarantees:
1. **Deterministic 6-Section KV-Prefix Stabilizer (`EC-08`)**: Locks static and slowly changing sections (`[SYSTEM_INSTRUCTIONS]`, `[GOAL_AND_CONSTRAINTS]`, `[STABLE_TASK_GRAPH_SLICE]`) at the top of every prompt and verifies byte-level prefix stability via a SHA-256 `prefix_hash`.
2. **Active Working Memory Budgeter (~500 Words)**: Caps `[DYNAMIC_WORKING_MEMORY]` to `~500` words (`~650` tokens) while extracting and pinning high-signal identifiers, file paths, numbers, inline code blocks, and latest errors in `[PRESERVED_SIGNALS]`.
3. **Working Memory Scrubber (`scrub_subgoal`, `EC-05`) & 4 Built-In Virtual Tools**: Collapses completed subgoals into a `Fact` node in `task_nodes` (requiring a non-empty `provenance_id`) and flushes intermediate turns after the graph transaction commits. A non-empty provenance pointer is not proof of fact accuracy or authorization.

---

## 2. How It Works

### 6-Section Prompt Layout & Scrubber Data Flow

```mermaid
flowchart TD
    subgraph Prefix["Locked KV-Cache Prefix (Hashed via SHA-256 prefix_hash)"]
        S1["1. [SYSTEM_INSTRUCTIONS]"] --> S2["2. [GOAL_AND_CONSTRAINTS]"]
        S2 --> S3["3. [STABLE_TASK_GRAPH_SLICE] (Verified Facts & Subgoals)"]
    end
    subgraph Dynamic["Dynamic Tail Sections"]
        S3 --> S4["4. [EPISODIC_CONCEPTS] (Hybrid BM25 + Vector Recall)"]
        S4 --> S5["5. [AVAILABLE_TOOL_ENGRAMS] (4 Virtual Tools + Top-k ToolCards)"]
        S5 --> S6["6. [DYNAMIC_WORKING_MEMORY] (<= 500 words + [PRESERVED_SIGNALS])"]
    end
    S6 -- "task.update(completed, provenance_id)" --> Scrub["ContextPacker::scrub_subgoal"]
    Scrub -- "Upsert Fact + derived_from Edge" --> S3
    Scrub -- "Flush subgoal_id turns" --> S6
```

### Built-In Virtual Tools (`ContextPacker::execute_virtual_tool`)
1. **`capability.find({ "description": "...", "top_k": 5 })`**: Routes query against `tool_cards` in `NexusStore` and mounts matching `full_schema_json` schemas for subsequent turns (also triggered automatically by `NEED_CAPABILITY: <tag>`).
2. **`artifact.query({ "artifact_id": "...", "query": "..." })`**: Delegates to `Airlock::query_artifact` to extract lines, JSONPath values, sections, or regex matches.
3. **`memory.recall({ "query": "...", "budget_tokens": 256 })`**: Delegates to session-filtered `NexusStore::recall_memories` for hybrid BM25 + vector recall within token budget. Zero budget returns no memories. Prompt packing uses the same session filter. Neither path falls back to store-wide memory; reuse the same session for continuity. Cross-session recall exists only through the opt-in `start_task_with_skill_transfer` (below).
4. **`task.update({ "subgoal_id": "...", "status": "completed", "distilled_summary": "...", "provenance_id": "..." })`**: Updates `task_nodes` and triggers `scrub_subgoal` when `status == "completed"`. The subgoal, linked-node pruning, fact and edge are committed together; a collision or storage failure rolls back and preserves working-memory turns. Node IDs are global and cannot change session or type. Session IDs are not authentication.

### Fourth mode additions (2026-12-07, CAP-413, CAP-414, CAP-417)

- **KV prefix stabilizer** (CAP-413, existing behaviour now contract-tested): sections 1-3 are a byte-identical literal
  prefix of `full_prompt` across turns (timestamps, working memory, recalled memories and tools all sit after them),
  and `prefix_hash` is their SHA-256. Unlike the encyclopedia's sketch, episodic memory and tool cards are not in the
  invariant part, because they follow the query.
- **`push_turn_offloading(turn, store)`** (CAP-414): a turn that alone would take more than half of the word or token
  budget is stored whole as an Airlock artifact (content-addressed SHA-256 id) and replaced by its first 40 words plus
  `[OFFLOADED <id>: N words, B bytes; read slices with artifact.query]`. The budget stays strict and nothing is lost.
  The plain `push_turn` still compacts a lone oversized turn (its tail is dropped), so callers with a store should
  use the offloading variant.
- **`scrub_subgoal_to_memory(...)`** (CAP-414): `scrub_subgoal` plus an episodic memory (`entry_type = "summary"`)
  holding the distilled summary, linked to the provenance artifact when it exists.
- **`start_task_with_skill_transfer(session, signature, store)`** (CAP-417): at task start, recalls up to 3
  `summary`/`decision` episodes from OTHER sessions that keyword-match the error signature or module name and link a
  stored artifact as provenance, and pushes them as one `memory` turn (`[SKILL_TRANSFER] ...`).

---

## 3. How It Is Secure

| Threat / Weakness | Security Control Applied | Governing Standard |
|---|---|---|
| **Missing provenance pointer** on a completed fact | `scrub_subgoal` requires a non-empty `provenance_id`, failing with `PackerError::MissingProvenance`. The proxy separately checks whether an artifact or task node exists; neither check establishes ownership or truth. | `CWE-345`, `NIST SP 800-53 AU-10` |
| **KV-Cache Prefix Tampering / Drift** | Computes FIPS 140-3 SHA-256 `prefix_hash` (`sha2::Sha256`) over Sections 1–3 (`EC-08`). | `FIPS 140-3`, `NIST SP 800-53 SC-13` |
| **Invalid Task Status / Tool Dispatch** | Validates `status` against `ALLOWED_TASK_STATUSES` (`active`, `completed`, `pruned`, `failed`) and rejects unknown virtual tool names with `PackerError::UnknownVirtualTool`. | `CWE-20`, `OWASP ASVS L2 V5.1` |
| **Context Window Exhaustion** | Enforces `working_memory_word_budget` (`500` words) and `working_memory_token_budget` (`650` tokens) on every `push_turn` and `pack_prompt`. | `CWE-400` |
| **Oversized tool output** | `push_turn_offloading` moves it into the Airlock store instead of the prompt; the budget holds without losing bytes. | `CWE-400` |
| **Cross-session leakage** | Skill transfer is opt-in, takes only provenance-backed `summary`/`decision` episodes, at most 3, through the normal budget; `pack_prompt` stays session-filtered. Sessions are not users: use one store per user. | `CWE-200`, `NIST SP 800-53 AC-4` |

---

## 4. How to Use It

### Build & Run Unit Tests
```bash
cargo test -p nexus-packer
```

### Rust Example
```rust
use nexus_airlock::Airlock;
use nexus_packer::ContextPacker;
use nexus_store::{NexusStore, TaskNode};
use serde_json::json;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let store = NexusStore::open_in_memory()?;
    let airlock = Airlock::new();
    let mut packer = ContextPacker::default();

    store.upsert_task_node(&TaskNode {
        id: "goal-1".to_string(),
        session_id: "sess-1".to_string(),
        node_type: "Goal".to_string(),
        status: "active".to_string(),
        summary: "Inspect service port configuration".to_string(),
        provenance_id: None,
    })?;

    packer.push_message("t1", "assistant", "Checking port in config.toml", Some("sub-1".into()));
    let packed1 = packer.pack_prompt("sess-1", "check config", &store)?;

    // Complete sub-1 with mandatory provenance_id
    packer.execute_virtual_tool(
        "sess-1",
        "task.update",
        &json!({
            "subgoal_id": "sub-1",
            "status": "completed",
            "distilled_summary": "Service listens on 127.0.0.1:11435",
            "provenance_id": "artifact:sha256-01"
        }),
        &store,
        &airlock,
        1000,
    )?;

    let packed2 = packer.pack_prompt("sess-1", "next step", &store)?;
    assert!(!packed1.prefix_hash.is_empty());
    assert!(packed2.stable_task_graph_slice.contains("fact:sub-1"));
    Ok(())
}
```

---

## 5. Dependencies

| Crate | Pinned Version | Purpose | CVE Check Status & Date |
|---|---|---|---|
| `nexus-store` | `0.1.0` (workspace) | Task State Graph, Episodic Memory recall, and ToolCard routing | Internal crate |
| `nexus-airlock` | `0.1.0` (workspace) | Token estimation and `artifact.query` delegation | Internal crate |
| `sha2` / `hex` | `0.10.9` / `0.4.3` | SHA-256 `prefix_hash` computation | Checked 2026-11-18; 0 known CVEs |
| `serde` / `serde_json` | `1.0.229` / `1.0.154` | Virtual tool schema and response serialization | Checked 2026-11-18; 0 known CVEs |
| `regex` | `1.13.2` | Linear-time token pattern utilities | Checked 2026-11-18; 0 known CVEs |
| `thiserror` | `1.0.69` | Structured `PackerError` derivation | Checked 2026-11-18; 0 known CVEs |

---

## 6. Limitations & Known Risks

1. **Preserved Signals Capacity**: When many turns are pruned from Working Memory, `[PRESERVED_SIGNALS]` retains up to 40% of the word budget in high-signal identifiers/paths/numbers, trimming the oldest signals first if exceeded. Long-term facts should be promoted to the Task State Graph via `task.update`.

---

2. **Skill transfer scope**: transfer crosses sessions inside one store. A store shared by several people would share
   their lessons too; keep one store per user.

---

## 7. Troubleshooting

- **`PackerError::MissingProvenance(subgoal_id)`**: `task.update` with `status == "completed"` or `scrub_subgoal` was called with an empty `provenance_id`. Supply a valid `artifact_id` or `memory_id`.
- **`PackerError::InvalidTaskStatus(status)`**: `status` must be one of `"active"`, `"completed"`, `"pruned"`, or `"failed"`.
- **`PackerError::UnknownVirtualTool(name)`**: Only `"capability.find"`, `"artifact.query"`, `"memory.recall"`, and `"task.update"` are handled by `execute_virtual_tool`.

## 8. Test evidence

- The packer crate's unit tests (11 `#[test]` cases in `crates/nexus-packer/src/`) pin the token-budgeted context packer and KV-prefix stabilizer: the ~500-word active Working Memory budget, the deterministic prefix order (`System Instructions -> Goal/Constraints -> Stable Task Graph Slice -> Episodic Concepts -> Top-k Tool Cards -> Working Memory`), the `capability.find` virtual tool and the `task.update` working-memory scrubber (F-06/F-07/F-10, `M1`).
- Run with `cargo test -p nexus-packer`; the full workspace suite is the release gate.
- Fourth mode contract tests `crates/nexus-packer/tests/fourth_mode_cap_contracts.rs` (CAP-413, CAP-414, CAP-417); evidence run listed in
  [`fourth-mode-verification.md`](./fourth-mode-verification.md).
