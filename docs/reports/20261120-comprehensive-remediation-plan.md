# Comprehensive remediation plan and further source review

> Historical audit: subsequent Gateway changes add bounded input-schema validation for live Gateway calls; the Rust verifier and local/virtual paths remain partial. See the current [Gateway validation profile](../MCP-GATEWAY.md#gateway-input-schema-validation) and test status rather than treating the D2 source observations below as current Gateway behavior. Other findings remain subject to their individual follow-up and validation.

This is a **consolidated work plan**, not certification that every possible defect has been discovered. It integrates the [37-gate and 156-check audit](20261120-validation-audit.md), [source follow-up B1–B14](20261120-deep-source-followup.md), [tool-path review C1–C6](20261120-tool-path-evidence-addendum.md), and new source findings D1–D4 below. See the later [GPU and timing addendum](20261120-gpu-timing-source-addendum.md) for full-tensor device-limit and telemetry findings E1–E3. The source tree here differs from the heavily modified Windows checkout that produced the bundle; source reasoning is not a claim that a specific incident occurred in the logs. Preserve the untracked ZIP privately; it includes paths, prompts and other potentially sensitive diagnostic data.

## Bottom line and priority

- **Captured result:** 33/37 root gates passed; four live-model lanes failed, while synthetic/mocked four-tier E2E reports 234/234. Do not hide the four failures behind the aggregate or treat all E2E cases as real agents/models/devices. All four conversions in the bundle were Q8_0, not ternary.
- **Stop shared/privileged deployment:** proxy/runtime client authentication and workspace ownership are not established (B2, B4, C1–C3, D3). Operator grants are not per-action user consent. The Node Gateway bearer token authenticates proxy-to-Gateway, not end users.
- **Stop trusting results or side effects without status:** proxy OpenAI chat is synthetic (B1); embedding fallback can change vector origin (B5); mock arithmetic may return wrong successful answers (D1); live side effects do not have enforced idempotency (C5); Airlock can report success without archival (C6).
- **Treat readiness as conditional:** Gemma native generation is explicitly unsupported (A2); other model lanes failed strict checks, and three only match direct text on a tiny test set (A3–A5). No real-model GPU forward was recorded in the bundle (A6). Dual-device generation is not implemented.
- **Source and test findings** below require clean-revision regression tests. Scope/priority is suggested, not proof of exploitability in every deployment. Never enable extra authority or overwrite model files just to reproduce an issue.

## New findings from this continuation

### D1 — Mock calculator can silently return incorrect results (P1 correctness)

The only inspected built-in `math:calculate` adapter is in [`execute_builtin_or_mcp_tool` / `eval_simple_math`](../../crates/nexus-proxy/src/executor.rs); this path requires explicit mock mode outside Rust tests and is bypassed for registered live Gateway tools. It uses one `split_once` in `+`, `*`, `-`, `/` order, parsing each side as `f64` with default zero/one on failure. Examples inferred directly from this implementation:

| Request | Current mock logic | Correct behavior for a real calculator |
|---|---|---|
| `1 + 2 * 3` | `1 + parse("2 * 3").unwrap_or(0)` = `1` | `7`, or explicitly reject unsupported syntax |
| `1 / 0` | returns `0` | division-by-zero error |
| `hello` | returns `0` | invalid-expression error |
| `1 +` | returns `1` | syntax error |

`math:divide` emits an error object for zero denominator, but the enclosing pipeline treats its returned string as a successful tool result; malformed/missing numerical inputs may default if not rejected by a registered schema. Several other mock fixture responses do not themselves carry `simulation_only`. These observations are about the **mock adapter**, not the accuracy of a separate real MCP math server. Existing [workflow tests](../../tests/e2e/tier1_f11_f20.py) check completion on simple expressions rather than checking a broad calculator result corpus; the bundle does not demonstrate model-initiated calculator use.

**Resolve:** do not use mock math as a production calculator. Build the bounded AST-based exact integer/rational/decimal calculator in the [roadmap](../track2/agent-capability-roadmap.md#calculator-first), return typed success/error with explicit execution origin, and ensure error status propagates through workflow and model. Test precedence, nested parentheses, signed numbers, decimals, malformed inputs, divide-by-zero, precision and resource limits; compare to an independent exact reference and test model selection/argument use. Until then label mock output clearly and do not grade it as real tool correctness.

### D2 — Proxy argument validation is a JSON Schema subset (P1 security/correctness)

[`Verifier::validate_args_against_schema`](../../crates/nexus-proxy/src/verifier.rs) checks top-level `required` and selected top-level property `type` values. It does not implement full JSON Schema constraints such as nested requirements, enum/const, numeric bounds, patterns, `additionalProperties`, `oneOf` or references; unknown types pass its type switch. It can also accept non-object arguments if the schema has no `required` array. The [Gateway host](../../packages/mcp-gateway/src/host/mcp-host-pool.ts) checks registered tool, allow-list and rate limit, then forwards arguments to the MCP SDK; the upstream server may validate independently, but this inspection does **not** establish a complete independent argument validator at the proxy. Zod validates the shape of incoming tool definitions, which is different from validating every invocation against its complete input schema. Existing [proxy unit tests](../../crates/nexus-proxy/src/lib.rs) and [T3-12](../../tests/e2e/tier3_combinations.py) demonstrate missing/top-level type checks, not comprehensive schema compliance.

**Resolve:** use a maintained, explicitly pinned JSON Schema dialect/validator on every live and mock call; reject invalid or unsupported schemas and remote references, set schema/recursion/time limits, compile/cache schemas by trusted content digest, pin discovered schema/version and handle drift with reapproval. Defense-in-depth server validation and authorization remain required. Test nested objects/arrays, enums, bounds, forbidden extras, alternation, invalid regex, schema bombs, remote references and non-object inputs; assert rejected invalid calls never reach a counting live fixture. Update documentation that implies full schema enforcement.

### D3 — Task update can reassign existing node IDs across sessions; completion is not atomic (P0 shared use)

[`trusted_tool_grant`](../../crates/nexus-proxy/src/verifier.rs) grants the built-in `task.update` write classification, and the verifier checks fields and, for completion, that a provenance ID exists; it does not receive a session/principal to check ownership of the target node or provenance. [`execute_virtual_tool`](../../crates/nexus-packer/src/lib.rs) accepts a supplied `subgoal_id` and calls `upsert_task_node`. [`task_nodes`](../../crates/nexus-store/src/lib.rs) uses globally unique `id` as its primary key, and its `ON CONFLICT(id) DO UPDATE` replaces `session_id`, type, status and summary. Thus a reachable `task.update` for session B using a known existing session A node ID can replace/reassign that record, including on the non-completed path, without a provenance check. Completed updates additionally create a predictable `fact:<subgoal>` node. IDs and proxy sessions are not authenticated authority (B2/B4). This is a source-level path; we did not run an HTTP exploit or test on a real user database.

A **limited, isolated SQLite reproduction** used Python's in-memory database and the actual SQL string extracted from `upsert_task_node`: inserting `victim-node` in A and upserting that ID in B yielded `('victim-node', 'session-B', 'Subgoal', 'failed', 'overwritten')`. This verifies the SQL conflict behavior only, not a built Rust server or whole-system exploit.

The completion path `scrub_subgoal` performs multiple separate node updates, fact insertion and edge insertion, without an enclosing transaction in the inspected path; a mid-operation store failure can leave partial graph changes. Provenance existence is not proof that a fact is true, relevant or authorized. Existing happy-path tests cover a matching session and source, not a forged owner/ID or crash at each step.

**Resolve:** establish authenticated principal/workspace, scoped composite identifiers or server-generated opaque IDs, enforce owner and expected existing node type/state in the same transaction, scope and validate provenance, and write node updates, fact and edges atomically. Reject ID collisions instead of reassigning owners. Adversarial tests: A/B target and provenance, arbitrary type overwrite, nonexistent goal, concurrent updates, repeated completion, foreign-key relationships, failure at every write, restart/recovery, and authorization revocation.

### D4 — Workflow graph records overwrite per-session step slots and write failures are ignored (P1 reliability/audit)

Both [mock/virtual workflow](../../crates/nexus-proxy/src/workflows.rs) and [live Gateway workflow](../../crates/nexus-proxy/src/routes/workflows.rs) construct a node ID from session and step index, not a unique workflow-run ID, and discard the return value of `upsert_task_node`. Re-running a workflow in the same session updates existing slots rather than preserving a distinct attempt; a database failure can leave a successful workflow response without the expected graph record. These records are therefore not an append-only or complete audit trail. A completed live action cannot be safely replayed simply because recording failed (C5/C6). The [T1-F15-03](../../tests/e2e/tier1_f11_f20.py) assertion checks that at least one node exists, not every step across attempts or failed persistence.

**Resolve:** allocate unique workflow/run/attempt IDs, maintain scoped append-only state transitions and checksummed event provenance, make persistence failures explicit without concealing whether the tool may have executed, and design safe recovery/unknown outcomes. Test same-session repeated workflows, simultaneous runs, database failure before/after dispatch and restart; verify every attempted step and result appears with correct scope and no accidental duplicate execution. Whether the audit must be tamper-evident or immutable is a separate threat-model requirement.

## Captured model and device status

Strict smoke scores below are six questions per path: direct Ollama / middleware / native raw / native chat / native HTTP. Full outputs, gate ledger and limitations are in the [audit](20261120-validation-audit.md#model-results-and-issue-analysis).

| Model | Lane pass/fail of 39 | Strict scores | Device-specific status |
|---|---:|---|---|
| Llama 3.2 1B | 16 / 23 | 1 / 4 / 0 / 1 / 1 | CPU native ran; RX 7900 XT and RX 580 native compute unknown. Matching direct/native chat text included wrong answers. |
| Gemma 4 12B | 9 / 30 | 1 / 1 / 0 / 0 / 0 | Native execution unsupported on CPU and therefore GPU forward blocked too; direct placement unknown. Five direct non-arithmetic answers had empty content after the reasoning budget. |
| Codestral 22B | 17 / 22 | 2 / 2 / 1 / 2 / 2 | CPU native ran; per-device GPU compute unknown. Several non-exact answers contain plausible answers mixed with explanations. |
| Qwen3-Coder 30B | 36 / 3 | 6 / 5 / 4 / 6 / 6 | CPU native MoE ran with counters; per-device GPU compute unknown. Six matching chat outputs are not broad parity. |

Windows display enumeration showed RX 7900 XT and RX 580 2048SP, not verified usable compute or authoritative VRAM. Successful native generation reported **zero GPU Q8 matvecs**. Source supports experimental explicit single-Q8-tensor, single-adapter offload with all other operations on CPU; this is hybrid CPU/GPU, not all-model GPU inference. Separate diagnostics can compare selected tensor row shards on multiple adapters against CPU but do not execute multi-GPU generation or prove distinct physical GPUs. The [device table](20261120-deep-source-followup.md#device-by-device-status-on-the-captured-machine) includes driver details and next steps. Record failed or unavailable adapters rather than treating CPU fallback as GPU success.

## Long-context KV memory: analytical sizing, not benchmark results

For the inspected supported attention execution, each layer's [`KvLayerCache`](../../crates/nexus-runtime/src/engine.rs) stores growing `f32` K and V arrays with stride `num_kv_heads × head_dim`. The logical payload estimate at sequence length `S` is `S × attention_layers × 2 × kv_heads × head_dim × 4 bytes`; it excludes vector spare capacity, weights, activations, allocator overhead, other layers, model state and concurrency. The values below assume every reported layer is an attention layer of the stated uniform dimensions. They are derived from captured architecture metadata and code, **not observed allocations or proof a context length succeeds**. Gemma is omitted because its native heterogeneous geometry is unsupported.

| Model | Logical bytes per cached token | At 4,096 tokens | At reported max sequence |
|---|---:|---:|---:|
| Llama 3.2 1B: 16 layers, 8 KV heads × 64 | 65,536 | 256 MiB | 8 GiB at 131,072 |
| Codestral 22B: 56 layers, 8 × 128 | 458,752 | 1.75 GiB | 14 GiB at 32,768 |
| Qwen3-Coder 30B: 48 layers, 4 × 128 | 196,608 | 768 MiB | 48 GiB at 262,144 |

Actual length is prompt tokens plus forwarded generation tokens, not the maximum reservation; each concurrent generation has independent state. The bundle requested Ollama `num_ctx=4096`, not a matching native allocation setting. Measure RSS/commit, KV bytes/capacity, concurrency and time-to-first-token under long prompts; introduce explicit admission/reservation, bounded context, paging or KV quantization only with accuracy, security and latency validation. Mmap and planning budgets are not hard resident-memory caps.

## Three named format tracks and an alternative

| Track | Current evidence | Required next proof |
|---|---|---|
| Nexus Safetensors | Research [unified-container prototype](../../research/weight-compiler/prototype_unified_container.py) stores toy tensor/graph representations in a safetensors-compatible container; native v1 `.nexus` is a separate format. | Versioned package specification, true full-checkpoint import/export, ecosystem interoperability, architecture and tokenizer execution, integrity/authenticity and task-quality tests. |
| Nexus Safetensors ternary | Same bounded prototype includes packed U8 ternary codes and grouped F32 scales; not full real-model ternary inference. | Real diverse checkpoint quantization, independent numerical kernel references, accuracy/non-inferiority and portable runtime support. |
| Nexus ternary | Native v1 storage and ternary kernels/primitives exist; standalone backend may fall back to CPU; the captured four model conversions had **zero** ternary tensors. | Actual model-level ternary conversions, CPU and explicitly attributed GPU forward parity, per-layer/task quality and measured resource/latency tradeoffs. |
| Evidence Engine alternative | [Research concept](../track2/agent-capability-roadmap.md#11-concrete-experimental-alternative-evidence-engine): unchanged model(s), authorized evidence index, deterministic tools and a permissioned coordinator. | Compare same model with and without tools/retrieval and against independent model experts; report end-to-end cost, accuracy, citation and security outcomes. Superiority is a hypothesis, not a current result. |

Weights are learned parameters, not a readily recoverable complete training dataset. Converting storage does not automatically create abilities, and mixing unrelated model weights does not automatically merge competencies. A searchable corpus must come from authorized documents with provenance, licenses, privacy and deletion controls. Distillation or learned routing is a separate opt-in training experiment; an ensemble/retrieval baseline requires no new model training.

## Resolution sequence and acceptance evidence

1. **Contain now:** trusted single-user/separate stores, external authenticated access control, no untrusted code execution or host Docker socket; avoid deploying mock/synthetic endpoints as real services. Use external side-effect controls and backups.
2. **Release reproducibility (A1, A12, A15, A16):** clean revision, binary hashes, full commands, dependencies/driver/backend, model digests, opt-in/redacted evidence and cross-platform subprocess tests. Keep expected failures, skipped tests and blocked cases separate.
3. **Trust and durability (A8, A10; B2–B4; C1–C6; D2–D4):** authenticated scoped storage, tenant-safe caches and artifact policies, atomic task updates, unique run records, schema enforcement, artifact failure handling, controlled idempotency/reconciliation and adversarial fixtures. No unbounded promises of exactly-once or secure erasure.
4. **Model correctness (A2–A5, A9, A13; B6–B8, B11, B13):** supported-architecture contract, independent tokenizer IDs and logits/layer tests where available, explicit unsupported-field rejection, matched stopping, held-out semantic and format grading. Continue rejecting Gemma until its real semantics are implemented and validated.
5. **Hardware and performance (A6–A7, A11; B9–B10, B12, B14):** first CPU baseline, strict adapter diagnostic, real-Q8 tensor reference check, single-tensor hybrid forward counts, then two-adapter **diagnostics only**; build actual multi-GPU inference later. Capture reproducible repeated cold/warm results, device identity, TTFT, prefill/decode, total time, peak RAM/VRAM, transfer and failures. No GPU claim based solely on display listing, tier plan, synthetic runner or fallback.
6. **Agent foundation (A14; D1):** implement calculator as a trusted bounded service, structured model-to-tool coordinator, least-privilege file workspaces and persistent chats, then sandboxed execution, browser/search, MCP and version-specific OpenClaw/Hermes adapters. Benchmark tool call precision, task completion, provenance, injection resistance and real end-to-end latency. Detailed interface, sandbox, experiment and database options are in the [roadmap](../track2/agent-capability-roadmap.md).

## Evidence and verification limits

This continuation re-scanned 37 root logs and checked the intentionally caught Rust test panic against source: both Cargo gate logs show its test as `ok`; it is not an observed production crash. Scratch command exit codes and negative-test examples are summarized in the [tool-path addendum](20261120-tool-path-evidence-addendum.md#what-the-passing-suite-and-scratch-logs-doand-do-notshow). The isolated SQLite exercise above does not replace Rust integration, hardware or real-model tests. Cargo/rustc, real model weights and GPUs were unavailable in this workspace. No new model/GPU performance numbers were generated. The earlier reports contain all named captured failures; no finite inspection can establish that every defect or unrecorded event has been found.
