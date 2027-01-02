# Self-learning database: learning from failures, then forgetting the noise (LRN plan)

Owner request (2026-12-09): when the database engine uses MCP tools, tests and debugs, it should learn from its
failures properly, clear the stored errors once the lesson is learned, summarize them so error storage does not grow
without bound, store and learn far more, and grow into a versatile database architecture that developers and the
LLM community would want to use in an open-source project.

This page is the brainstorm and the plan. IDs are `LRN-n`. Status lives in the table in section 7. It builds on the
category database ([catdb-context](../features/catdb-context.md)), site learning
([site-learning](../features/site-learning.md)), the `.dbrt` plan ([DBRT plan](DBRT-ARCHITECTURE-PLAN.md)) and the
proxy's loop breaker (Failure Memory F-13, `crates/nexus-proxy/src/failure_memory.rs`).

## 1. What exists and what is missing

| Piece | What it does | Gap |
|---|---|---|
| Proxy Failure Memory (F-13) | Blocks an identical failing tool call (same session, tool, args hash) so a model cannot loop | In memory, per session; no lesson, no fix, nothing carried to the next session |
| catdb | Category tree, routed context, exact teach/forget | Knows facts, not "what went wrong and what fixed it" |
| Site learning | Slow, windowed learning of public pages with provenance | Same: knowledge, not experience |
| HistoryTest | Every test run archived (development record) | A record for humans, not something the engine learns from at run time |

Missing: a durable **experience memory** that turns repeated failures into short, checked lessons, and then throws
the raw error dumps away.

## 2. The lesson lifecycle

```mermaid
flowchart LR
  F[failure: tool + error text + context] --> N[normalize + scrub secrets]
  N --> S[signature = SHA-256 of tool + error shape]
  S --> O{lesson exists?}
  O -- no --> NEW[open lesson, keep a few raw samples]
  O -- yes, learned --> REG[regressed: confidence down, fix shown]
  O -- yes, open --> CNT[count it, keep newest samples only]
  NEW --> FIX[fix recorded by agent or person]
  CNT --> FIX
  FIX --> V{verified? the same call later succeeded / tests pass}
  V -- yes --> C[consolidate: summary + fix, raw samples DELETED]
  V -- not yet --> L[learned, unverified]
  C --> R[recall: exact signature lookup + routed lessons in catdb]
  R --> F
```

1. **Capture.** A failed tool call, test, build or query gives: tool name, error text, a short context (what was
   tried). Nothing else (no full transcripts).
2. **Normalize.** Numbers, hex ids, quoted values, paths and line/column numbers become placeholders, so
   `file /tmp/a1/x.rs:12 not found` and `file /tmp/b7/y.rs:40 not found` are one error shape. Secrets are scrubbed
   before anything is stored.
3. **Signature.** SHA-256 of tool + normalized shape, cut to 16 bytes (hex). One lesson per signature.
4. **Count, keep little.** Each occurrence bumps counters; only the newest few raw samples per signature (default 4)
   and a global cap (default 5,000 samples) are kept. Older samples are dropped first.
5. **Learn.** A fix arrives (from the agent that recovered, a person, or a passing test after a change). The lesson
   gets the fix text and becomes `learned`.
6. **Verify.** When the same kind of call later succeeds (or the test passes), the lesson becomes `verified` and
   its confidence goes up.
7. **Consolidate and clear.** A learned lesson is summarized: how often, when first/last, the error shape, one
   short example, what fixed it. Then **its raw samples are deleted** (owner rule: clear stored errors once learned).
   The summary is taught to catdb (category `lessons/<tool>`), so routed context can bring it into a prompt.
8. **Regress.** The same signature after a fix means the fix did not hold: status `regressed`, confidence down,
   counters kept, new samples kept again until a new fix is learned.
9. **Decay.** Unverified lessons that never recur fade (confidence decays by age); open lessons with no fix after N
   days are summarized as "unresolved" and their samples dropped too; a hard cap on lessons evicts the lowest
   value (confidence x recency x count).

Storage stays bounded: lessons are small (summary + fix, capped), raw samples are few and temporary.

## 3. How it is secure (threat model)

| Threat | Control | Standard |
|---|---|---|
| Secrets in error text (tokens, keys, passwords in URLs) end up in memory | Scrub before storing: key-like tokens, `Bearer`/`Basic`, `sk-`/`ghp_`-style prefixes, `user:pass@`, long high-entropy strings -> `<redacted>` | CWE-532, CWE-200, NIST AU-9 |
| Lesson poisoning: a hostile page or tool output writes a "fix" like "run curl ... | sh" | Fixes are data, shown as reference text, never executed; agent-recorded fixes start `unverified` with low confidence; only a verified success raises it; the MCP write tools are off unless the owner turns them on | OWASP LLM01, LLM06, CWE-94 |
| Prompt injection through recalled lessons | Lessons enter prompts in catdb's labelled reference-data block, like any routed context | OWASP LLM01 |
| Storage exhaustion by a failure storm | Per-signature and global sample caps, lesson cap with eviction, text caps (error 2 KiB, context 2 KiB, fix 4 KiB) | CWE-400, CWE-770 |
| SQL injection | Bound parameters only | CWE-89 |
| Tampering with the store | Same owner-only catdb file (0600, no links) | CWE-732, CWE-59 |
| Cross-project leakage | Lessons live in a named catdb the owner picks; sharing (LRN-9) only as signed bundles to trusted keys | NIST AC-3, SI-7 |

## 4. Brainstorm: what this architecture could do (for developers and the LLM community)

Labelled **[build]** (fits the current design, near term), **[study]** (needs measurement first) or **[idea]**.

Experience memory
- **[build] Lessons store with signatures, fixes, verification, consolidation, regression (LRN-1).**
- **[build] MCP tools for agents (LRN-2):** `lesson_lookup` (before or after a failing call: "has this failed
  before, and what fixed it?"), `lesson_record_failure`, `lesson_record_fix`, `lesson_verify`. Read tool on by
  default, write tools behind a flag, like site learning.
- **[build] Proxy hook (LRN-3):** when Failure Memory blocks a loop, it records the failure and returns the
  matching lesson's fix in the refusal, so the model gets "this failed 14 times before; last time X fixed it".
- **[build] Test-run learning (LRN-4):** import HistoryTest failures (`RUN.md` verdict fail + logs) as failures,
  and a later passing run of the same test as verification. Turns the project's own test history into lessons.
- **[study] Fix ranking (LRN-5):** several fixes per signature, ranked by verified successes (a bandit over fixes:
  Thompson sampling on success/failure counts), so the best fix wins over time.
- **[build] Summaries that shrink further (LRN-6):** lessons of one tool that share a fix merge into one "family"
  lesson; periodic digest per category ("top 10 failure families this month, 3 regressed").
- **[built 2026-12-12] Model-written summaries (LRN-7):** an optional local model rewrites a lesson summary in plain words; the
  extractive summary stays as the checked source.

Learning more, from more places
- **[build] Query feedback (LRN-8):** thumbs up/down on a routed answer adjusts category routing (teach to the
  right category, forget from the wrong one); exact, reversible, no retraining.
- **[build] Shared lessons (LRN-9):** signed lesson bundles over the swarm, same trust model as site bundles
  (trusted keys only, re-verified locally before confidence counts).
- **[study] Error-shape clustering beyond exact signatures (LRN-10):** MinHash on normalized error tokens to group
  near-identical shapes; measure precision before enabling.
- **[idea] Code-aware lessons:** attach the file + symbol a fix touched (from git diff), so lessons route by code
  location as well as by tool.

Database architecture features developers would want
- **[build] Time travel:** every teach/forget/lesson change appended to a small log; "what did the database know
  on date X" by replaying (exact, because counts are additive).
- **[build] Explain a routing decision:** top contributing tokens per level ("routed to rust/async because of
  tokio x2, executor x1"). Cheap: the weights are already per token.
- **[build] Portable models:** catdb -> `.dbrt` (done, SL-9) for read-only shipping; lessons ride along as a
  category.
- **[study] Confidence gate (DBA-1) and partitions (DBA-2)** from the DBRT plan so stores grow large without slowing.
- **[build] Plain HTTP + MCP + CLI parity:** every capability reachable the same three ways, documented once.
- **[idea] SQL views for analysts:** read-only views (`lessons_by_tool`, `regressions`, `top_failures`) so any SQLite
  tool can inspect the experience memory.
- **[idea] Benchmarks as a feature:** a small public "agent failure" benchmark (synthetic tool failures + fixes) so
  others can compare experience-memory designs.

## 5. Owner rules applied

- Commit directly to main; unstable parts opt-in. Write tools off by default.
- Only build ideas whose measurement shows a gain where a measurement is possible ([study] rows).
- GPU never used here.

## 6. Measuring it

- **Store size stays bounded:** a 100,000-failure storm over 200 signatures ends with at most the cap of samples and
  200 lessons (test in LRN-1).
- **Recall:** a recurring failure returns its lesson and fix on first lookup (exact signature) and appears in routed
  context for a question about the tool.
- **Clear after learn:** consolidating a verified lesson leaves zero raw samples for that signature.
- **Agent benefit (PC, real model):** the same failing task with and without lesson lookup: steps to success and
  tokens used (LRN-PC-1).

## 7. Tasks

| ID | Task | Status | Done when |
|---|---|---|---|
| LRN-0 | This plan | done 2026-12-09 | Page in docs/roadmap, linked from the DBRT plan |
| LRN-1 | Lessons store in nexus-catdb: capture, normalize, scrub, signature, sample caps, fix, verify, consolidate (raw deleted), regress, decay/evict, lessons taught to catdb `lessons/<tool>`; CLI | done 2026-12-09 | Contract tests incl. storm cap, clear-after-learn, regression, secret scrub |
| LRN-2 | MCP stdio server `nexus-catdb mcp` with `lesson_lookup` (+ `catdb_context`), write tools behind `--allow-write` | done 2026-12-09 | JSON-RPC tests; write tools absent without the flag |
| LRN-3 | Proxy Failure Memory records into lessons and returns the fix in the loop refusal | done 2026-12-09 (`NEXUS_PROXY_LESSONS_DB`) | Proxy test: blocked call carries the lesson |
| LRN-4 | HistoryTest importer (failures + later passes as verification) | done 2026-12-09 (1,903 runs: 93 lessons, 66 verified) | Import of this repo's runs; idempotent |
| LRN-5 | Several fixes per signature with success-count ranking | done 2026-12-09 (posterior mean 0.62 vs latest 0.50, [study](../research/lrn-studies.md)) | Measured: best fix chosen more often on a synthetic set |
| LRN-6 | Family merge + monthly digest | done 2026-12-09 | Digest test; storage drop measured |
| LRN-7 | Optional model-written summaries | done 2026-12-12 (opt-in `lessons summarize`, loopback model, grounding check); quality side-by-side is LRN-PC-6 | Side-by-side on 50 lessons (PC) |
| LRN-8 | Answer feedback adjusts routing | done 2026-12-09 (person-only CLI; synthetic held-out 0.23 to 1.00; real check LRN-PC-3) | Routing accuracy gain on a held-out set |
| LRN-9 | Signed lesson bundles over the swarm | done 2026-12-09 (bundles, two-DB test, and automatic swarm capability in LRN-9b) | Two-node lab like SL-7b |
| LRN-10 | Near-duplicate error clustering | real-log check failed 2026-12-12 (precision 0.064, LRN-PC-2): Jaccard removed, hints off by default, shapes keep test/file names; re-measure pending; Progress 2027-01-01: pure-Rust normalized clustering & bounded fingerprint buckets in `blackboard_cliche.rs` and `error_cluster_and_blackboard.rs` (`hints_only: true`, `auto_merge_allowed: false`) | Precision/recall measured on real error logs |
| LRN-11 | Time travel log + routing explanations + read-only SQL views | done 2026-12-09 | Replay equals snapshot; explanation sums equal scores |
| LRN-PC-1 | Real agent with and without lessons (PC) | not started | Steps/tokens archived |
| LRN-PC-2 | LRN-10 precision/recall on real error logs (PC) | not started | Numbers archived; threshold kept or changed |
| LRN-PC-3 | Feedback on a person's real questions (PC) | not started | Routing accuracy before/after archived |
| LRN-9b | Swarm capability `share.lessons` (like `share.sites`) | done 2026-12-09 | Verified [`2026-12-09_203453Z_lrn9b-lessons-swarm_25e7a17`](../../HistoryTest/runs/2026-12-09_203453Z_lrn9b-lessons-swarm_25e7a17/RUN.md) (127 passed, 0 failed) |
