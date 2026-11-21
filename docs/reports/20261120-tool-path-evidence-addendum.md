# Validation addendum: tool execution, persistence and evidence gaps

This continues the [validation audit](20261120-validation-audit.md) and [deep source follow-up](20261120-deep-source-followup.md). It reviews current branch source against the same captured `20261120-154538.zip`; the Windows run used a dirty worktree, so source findings are **not proof that an incident occurred in that run**. Prior B2/B4 already establish that session IDs are not authorization and proxy endpoints need an authenticated boundary; the findings below give additional mechanisms and test gaps, not evidence of an exploited deployment. No runtime code has been changed for these findings. Prioritize before using shared stores or enabling real side-effecting tools.

## Execution-path map

| Path | What source actually does | Important limitation |
|---|---|---|
| `/nexus/tools/execute`, registered live Gateway tool | [`tools_execute_handler`](../../crates/nexus-proxy/src/routes/tools.rs) requires exact registry ID and calls `execute_gateway_tool`; that checks trusted risk/grant and verifier, bounds arguments to 256 KiB and Gateway response body to 1 MiB, consults failure memory, and invokes the authenticated Gateway. | It **does not** call `execute_tool_pipeline`; `idempotency_key`, readonly result cache and active-subgoal deduplication are not used. Some errors are recorded in failure memory, but send/timeout, stream and invalid-JSON errors do not all take the recording path. |
| Workflow, live non-virtual step | [`execute_workflow`](../../crates/nexus-proxy/src/routes/workflows.rs) checks exact card and operator grant, then calls the same live Gateway function. | The workflow accepts an idempotency key but the live dispatch does not use it. Re-running a workflow can repeat an already completed side effect; failure does not roll back earlier steps. |
| Virtual tools and mock/local domain adapters | [`execute_tool_pipeline`](../../crates/nexus-proxy/src/executor.rs) applies verifier, failure memory, subgoal deduplication and readonly/idempotency caches, then virtual dispatch or explicitly enabled mock adapters. | The caches are process-local and have the correctness and isolation issues below. Local write/delete adapters are simulations; do not equate these tests with live side effects. |
| Direct `/nexus/airlock/ingest` | [`airlock_ingest_handler`](../../crates/nexus-proxy/src/routes/airlock.rs) calls the Airlock directly and propagates errors. | No session/principal parameter in its artifact record or query authorization. |

## Additional findings and proposed regression tests

### C1 — Session-specific virtual recall can return another session's cached result (P0 for shared use)

[`ReadonlyCacheKey`](../../crates/nexus-proxy/src/cache.rs) contains only tool name, canonical args hash and caller-supplied server version; it omits session and principal. The [pipeline](../../crates/nexus-proxy/src/executor.rs) applies this cache to virtual `memory.recall` as well as other readonly tools, and stores a result with `ttl_ms: req.ttl`; when omitted it has no cache expiry. Yet [`memory.recall`](../../crates/nexus-packer/src/lib.rs) uses the current session before its existing global fallback (B2). Thus if session A's same-name/same-args recall populates the cache, session B may get A's cached output without even executing B's own session-specific search. This is a separate concrete path from B2's global fallback. Exact exposure depends on access to the same proxy/cache and inputs; no authenticated multi-tenant isolation is claimed.

**Fix/test:** authenticate the caller, bind workspace/principal and authorized data scope to each cache key, disable caching for personalized recall until safe, and invalidate on memory changes and permission revocation. Seed matching but distinct A/B memories, query identical arguments in both orders (including prefix aliases and different users), verify no cross-scope hit even when both have matching entries, then mutate/delete and assert freshness. Eliminate or explicitly authorize the cross-session fallback as in B2.

### C2 — Cached artifact queries can outlive expiration (P1; potentially P0 where TTL is a security boundary)

`artifact.query` is also classified readonly and cached by the pipeline; on a cache hit it returns the previously serialized slice before [`Airlock::query_artifact`](../../crates/nexus-airlock/src/lib.rs) rechecks the underlying artifact's TTL. With no request cache TTL, a slice can remain accessible from the in-memory cache after artifact expiration; with a supplied request TTL it may still outlive the artifact TTL. The query cache is also not scoped to an owner (C3). This is a source-level consequence, not an observed leak in the bundle.

**Fix/test:** disable caching for artifact queries or reauthorize and recheck artifact expiry and revocation on every hit, with an expiry no later than the underlying artifact's. Create short-lived artifact, query before expiry, wait or inject a clock past expiry, query identical arguments and assert refusal, including after policy changes. Separate cache eviction from physical data retention.

### C3 — Artifact IDs and TTL are not an ownership or deletion mechanism (P0 for shared use)

[Airlock interception](../../crates/nexus-airlock/src/lib.rs) derives the deterministic ID from tool, arguments hash and payload, with no session or principal. [`artifacts`](../../crates/nexus-store/src/lib.rs) has no owner column; store insertion upserts on the ID and overwrites timestamp/TTL; virtual `artifact.query` supplies only the ID and expression to Airlock, whose lookup is by ID. Identical tool/args/payload ingestions share an ID, so a later ingestion can alter retention metadata for the existing row. Knowing an ID does not by itself prove unauthorized network access: an attacker must reach the currently unauthenticated proxy (B4) or another exposed querying surface. Nevertheless the code supplies no per-workspace artifact authorization. Store TTL filters normal reads, not physical deletion; SQLite/WAL/backups need separate retention and deletion treatment. Do not promise secure erasure.

**Fix/test:** design authenticated owner/workspace ACLs and opaque capability references, scoped deduplication, explicit retention policy and audit trail; use encrypted storage and a documented cleanup/backup lifecycle where appropriate. Test two owners with identical payloads and different TTLs, forbidden queries, metadata independence, expiry, revocation, restart and deletion/backups. Validate any cryptographic-erasure claims separately.

### C4 — Active-subgoal deduplication ignores arguments and risk (P1 on pipeline path)

For non-virtual tools, the [pipeline](../../crates/nexus-proxy/src/executor.rs) selects the first active subgoal and looks up [`(session_id, subgoal_id, tool_name)`](../../crates/nexus-proxy/src/cache.rs) before readonly or idempotency checks. It stores successful calls under that same key regardless of side-effect level, without checking argument equality or cache TTL. Two different calls to the same tool under an active subgoal can therefore produce the first result rather than executing the second; multiple active subgoals also have no explicit caller-selected association. This affects mock/local pipeline domain execution, not live Gateway dispatch, which bypasses it. Do not assume it prevents duplicate real writes.

**Fix/test:** bind the explicitly authorized subgoal and canonical arguments, tool/version and policy to safe readonly cache keys; never deduplicate writes without a deliberately defined idempotency contract. Test changed file paths/arguments, two active subgoals, TTL expiry, write calls, and identical calls. Existing [T2-F13-04](../../tests/e2e/tier2_f11_f20.py) sends identical arguments and accepts either a normal cache hit or deduplication, so does not isolate this behavior.

### C5 — Idempotency is not a durable, scoped exactly-once guarantee (P1)

The live Gateway function never reads the requested key. In the pipeline, a write/destructive key indexes an in-memory map by the key string alone, with no principal, tool, argument fingerprint, expiry or persistence; lookup, execution and insertion are separate operations. Key reuse for a different operation can return a previous success; concurrent identical requests can both execute, and restart loses records. Some pipeline operations are virtual or simulated, but these properties matter if expanded. A timeout after a live side effect also leaves outcome ambiguous. The tests [T3-10](../../tests/e2e/tier3_combinations.py) merely assert two successes, while the [unit test](../../crates/nexus-proxy/src/lib.rs) tests map insertion/lookup; neither proves one actual side effect.

**Fix/test:** define an idempotency contract per authenticated principal/workspace/tool, bind key to canonical input hash and reject conflicting reuse; durable transactional reservation with in-progress/completed/unknown states and downstream idempotency or reconciliation are needed. Do not claim exactly-once across a remote MCP server that cannot participate. Use a real counting side-effect fixture for duplicate, changed-input, cross-tool/principal, concurrent, timeout-after-commit, retry, restart, and workflow replay cases.

### C6 — Airlock archival errors silently fall back to raw success (P1)

On a domain output, the [pipeline](../../crates/nexus-proxy/src/executor.rs) converts any `intercept` error to raw pass-through; the [live Gateway route](../../crates/nexus-proxy/src/routes/tools.rs) does likewise and returns success with no artifact ID. A failed database write may therefore bypass the intended context-size reduction and artifact/audit provenance. For live Gateway calls, the earlier **1 MiB Gateway response body cap still applies**; this is not a claim that this path exceeds that inbound cap. The direct ingest endpoint instead propagates the error. For already completed side effects, returning a generic retryable error is also unsafe because a retry can repeat the operation.

**Fix/test:** use an explicit partial/unknown outcome that distinguishes successful tool execution from archival failure; provide bounded, redacted output and alerting, and do not auto-retry side effects. Fault-inject read-only/full/locked SQLite or a controlled store failure for both live and mock paths, assert no unbounded raw fallback or false archival success, and reconcile side-effect completion.

## What the passing suite and scratch logs do—and do not—show

- The ZIP contains 233 `scratch/` log files. Across recorded `commands.log` entries, 137 exit codes were zero, 36 were 1 and one was 2. These are **command invocations, not failed gates or failed tests**. Some deliberate negative cases expect failure: `T2-F17-01` exercises empty/truncated models; `T3-22` checks rejection of a catastrophic regex; `T4-10` expects rejection of a truncated GGUF. Do not add these numbers to the four failed live-model gates. We have not independently adjudicated every nonzero command; use its test assertion and full log before classifying it.
- The captured suite reports 234/234 E2E cases, but many use generated fixtures, explicit mocks or negative assertions. A pass demonstrates the assertions that ran, not full production security, real write idempotency, tenant isolation, live agent/browser orchestration, or end-to-end GPU inference. See the prior audit's gate ledger and Tier 5 limitations.
- GPU diagnostics are not merely device discovery: the [Q8 checker](../../crates/nexus-runtime/src/gpu_model_check.rs) and [diagnostic](../../crates/nexus-runtime/src/gpu_diagnostic.rs) compare GPU results with CPU using `1e-4 * (1 + abs(expected))` and reject nonfinite results. The model checker tests selected tensor rows with deterministic synthetic input and per-shard workers; it does not prove full autoregressive quality or multi-GPU model inference. The captured real-model suite still recorded zero native GPU Q8 matvecs; ignored GPU tests and platform attribution limitations remain as documented in B14.

## Source-model conversion detail from the captured inspection

These counts are **source GGUF tensor entries**, not layer operation counts or target tensor counts. Source bytes below are tensor payload totals reported in compile output, not total GGUF file sizes. The target-file sizes and layer counts are in the [previous follow-up](20261120-deep-source-followup.md).

| Model | Source tensor entries by dtype | Source payload bytes | Reported target tensor payload bytes | Reported source/target payload ratio | Mean cosine / mean MSE |
|---|---|---:|---:|---:|---|
| Llama 3.2 1B | 113 Q8_0, 34 F32 | 1,313,251,456 | 1,313,251,456 | 1.0000 | 1.0 / 0.0 |
| Gemma 4 12B | 284 Q4_K, 45 Q6_K, 338 F32 | 7,365,558,464 | 12,653,822,144 | 0.5821 | 0.99999247 / 1.01e-8 |
| Codestral 22B | 393 Q4_0, 1 Q6_K, 113 F32 | 12,568,387,584 | 23,639,777,280 | 0.5317 | 0.99998980 / 7.43e-10 |
| Qwen3 Coder 30B | 289 Q4_K, 49 Q6_K, 241 F32 | 18,550,716,416 | 32,440,999,936 | 0.5718 | 0.99998560 / 1.39e-8 |

Each of the four compile logs reports zero ternary tensors. Qwen's 579 source entries versus 18,867 reported target entries reflect packed expert splitting; counts are not directly interchangeable. Ratios below one are expansion when interpreted as source/target, not compression savings. File size additionally includes container metadata/alignment. These compiler-reported averages are tensor reconstruction summaries, not task accuracy or parity with the original model. Inspect files and compile logs are under `live-model/01` through `04` in the ZIP; no real weights are included in this repository report.

## Ordered work before enabling an agent

1. **Contain:** local trusted single-user deployment only, separate stores and process boundaries; do not expose proxy or Docker daemon to untrusted clients. Disable unsafe caching and side-effecting live tools unless controlled externally; direct artifact IDs are not access controls.
2. **Correctness/security:** implement scoped authorization, fresh virtual-tool results and artifact TTL checks, durable side-effect protocol and explicit error states (C1–C6); test using real observable side-effect fixtures and injected failures.
3. **Device and model evidence:** capture immutable revision/config, per-device identity, explicit backend and per-tensor execution counts; run ignored GPU tests and CPU/GPU parity before measuring one-GPU or hybrid. Actual multi-GPU model inference remains planned. See the [GPU table](20261120-deep-source-followup.md#device-by-device-status-on-the-captured-machine) and [benchmark matrix](../track2/agent-capability-roadmap.md).
4. **Product experiments:** calculator, sandboxed filesystem/Playwright, MCP, durable workspaces, retrieval and optional model-knowledge comparisons belong behind least-privilege host controls and measured quality/security gates. Weight storage conversion alone creates no new abilities; heterogeneous model weights do not automatically combine knowledge, and datasets cannot generally be reconstructed from weights. Respect provenance, privacy and licensing. See the [agent roadmap](../track2/agent-capability-roadmap.md).

Rust/Cargo, real models and GPU hardware were unavailable in this review environment. Findings above are source reasoning and bundle inspection, not new Rust integration tests, hardware measurements or exploit demonstrations.
