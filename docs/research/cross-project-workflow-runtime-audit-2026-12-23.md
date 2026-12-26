# NEXUS Cross-Project Workflow Runtime Audit — 2026-12-23

**Status:** source inspection complete for the current NEXUS workflow proxy and local job registry; automated contract tests have been added but have not yet been observed passing in a completed CI or local run. This is an implementation audit, not a release-readiness claim.

## Scope inspected

- `crates/nexus-proxy/src/workflows.rs`
- `crates/nexus-proxy/src/routes/workflows.rs`
- `crates/nexus-runtime/src/jobs.rs`
- `registry/schemas/workflow-v1.schema.json`
- `registry/examples/workflow-v1/job.read-only.example.json`
- `packages/mcp-gateway/package.json`
- `crates/nexus-store/src/workflow.rs`
- `P2P-AI-Gateways/Go/internal/nexusworkflow/contract.go` (sibling repository)

## What exists today

| Area | Verified source behavior | Boundary |
|---|---|---|
| Tool workflow execution | `POST /nexus/workflows/execute` executes an ordered list of tool steps; it checks ambiguity, server-owned side-effect classification, grants, schema arguments, failure memory and approval holds. | Sequential tool pipeline, not a dependency DAG scheduler. |
| Gateway tool calls | The gateway-backed route requires exact registered tool IDs, ignores caller-supplied risk/approval/mock fields, and forwards scoped approval IDs for gateway-side validation. | A held step pauses the request; this is not a durable job/lease lifecycle. |
| Workflow persistence | Gateway-backed steps are written as `TaskNode` records with persistence warnings surfaced in the response. | Step records are not the full immutable job/event/attempt/lease contract. |
| Runtime jobs | `nexus-runtime/src/jobs.rs` provides a bounded local job registry (256 records), a bounded monotonic event ring (2,048), cooperative cancellation, and atomic owner-only snapshots. | This queue serves local model/runtime jobs; it is not a multi-tenant, cross-project, authenticated worker scheduler. |
| Contract | The JSON Schema defines job, task, event, lease, approval, artifact and verification envelopes; the read-only fixture exercises a job. | The schema is structural and does not enforce cross-record authorization or runtime state transitions. |

## Contract validation added

The `@nexus-engine/mcp-gateway` workspace now contains `tests/workflow-contract.test.ts`. Its tests compile the Draft 2020-12 schema with the already-pinned Ajv 2020 implementation and cover:

- The checked-in read-only fixture.
- Unknown top-level fields, including credential-shaped fields.
- Invalid identifiers, schema versions, egress labels and timestamps (including impossible calendar dates).
- Missing, zero and excessive resource budgets.
- Duplicate capability declarations.
- Valid and invalid event envelopes.
- Lease, approval and verification envelope shapes and digest/status rejection.

The package's existing `tests/*.test.ts` command discovers this test, and the root npm workspace test command includes packages with a test script. The latest CI run for the test changes is pending/queued; no passing run is claimed here.

## Gaps that remain

1. **Cross-language parity evidence:** typed Rust and Go validators now exist, but their shared positive/negative fixture suites still need a completed passing CI run and explicit parity confirmation.
2. **Authenticated tenant principal:** the new HTTP ingress uses a cluster-wide operator token. Tenant/owner fields are operator-selected; a verified principal-to-tenant mapper is still required before untrusted clients can submit or read jobs.
3. **Durable attempts and leases:** run/task/event persistence exists, but task attempts, claim/renew/expiry, replay prevention and lease recovery are not implemented.
4. **Atomic lifecycle audit:** state transitions and event appends are separate store calls. Each lifecycle transition and its audit event must become one transaction before dispatch is enabled.
5. **Approval binding:** approval must be checked against the exact operation, canonical arguments, target/diff digest, actor and expiry at the execution boundary; changed inputs invalidate it.
6. **Worker execution:** P2P gateway/node integration must authenticate peers and enforce the lease's task scope, capability grants, budget, egress and local policy on the worker.
7. **Artifact handling:** tenant-isolated storage, digest verification, provenance, retention and bounded transfer are not supplied by the current API.
8. **Independent verification:** acceptance must distinguish passed, failed, skipped and not-run checks and must not equate model completion with verified completion.

## Next implementation order

1. Complete the pending Rust/Go/schema test runs and fix every parity failure before adding consumers.
2. Add authenticated tenant principal mapping; keep the current ingress operator-only until then.
3. Implement task attempts and atomic lease claim/renew/expire plus state-transition-and-event transactions.
4. Add capability-aware scheduling and worker-local lease enforcement in the Go gateway/node.
5. Add tenant-isolated artifact transfer and approval/verification binding.
6. Add external adapters one at a time (9router, TandemForge, ARTEX, optional database) behind their existing trust boundaries.
7. Run adversarial cross-repository Docker tests on Windows and Linux and record named-environment evidence before closing roadmap items.

## Security invariants for the next stages

- No arbitrary remote shell or model-controlled executable path.
- Fail closed on missing identity, policy, budget, verifier, schema or audit persistence.
- Do not trust prompts, model output, files, web content, tool output or worker reports as policy.
- Reject cross-tenant artifact references and replayed/stale leases.
- Keep secrets out of events, artifacts, prompts and test logs.
- Keep local application authorization authoritative: ARTEX target scope and TandemForge patch approval cannot be widened by a NEXUS lease.


## Implementation update — 2026-12-23

A first Rust contract-validation layer now exists in `crates/nexus-proxy/src/workflow_contract.rs`, exported from the crate as `workflow_contract`. It defines typed job, task, resource-budget and artifact records; rejects unknown/duplicate struct fields through strict Serde structs; validates tenant/owner/project/policy identifiers, timestamps, digests, egress, scalar metadata, artifact bounds, capability syntax and task retry/side-effect classes; and performs bounded O(V+E) DAG validation for duplicate IDs, missing dependencies, self-edges and cycles. Unit tests cover valid DAGs and the principal malformed graph/JSON cases.

**Important boundary:** this is validation code only. It is not yet wired into the HTTP dispatch route, durable job tables, worker leases, gateway-to-node transport or worker executor. The existing sequential tool workflow remains unchanged. No end-to-end DAG execution capability is claimed. Next implementation must add transactional durable job/task/attempt/event persistence and crash-safe state transitions before exposing dispatch.


## Durable persistence update — 2026-12-23

The workflow-v1 contract validator is now exported by nexus-proxy and has a validated-job persistence bridge. nexus-store adds a separate durable workflow ledger with:
- atomic IMMEDIATE-transaction creation of a run and its bounded task DAG;
- DAG validation at persistence time (missing/self/duplicate dependencies, readiness mismatch and cycles refused);
- tenant-scoped compare-and-swap run-state transitions;
- tenant-scoped, append-only event insertion with gap-free per-job sequence allocation and bounded replay pages;
- bounded JSON payloads, fixed event/state allow-lists, foreign keys and immutable event triggers.

The store creates the ledger schema lazily and does not replace the existing task_nodes/task_edges system. The new APIs are not yet wired to HTTP routes or the Go gateway/node. The workflow_attempts table is provisioned but lease/claim/renew/expiry operations are not yet implemented. State transitions and event appends are currently separate calls; the next hardening step must make each lifecycle transition and its audit event atomic before dispatch is exposed.


## Operator ingress update — 2026-12-23

The workflow-v1 contract is now reachable through a separate operator-only API; the existing sequential `/nexus/workflows/execute` route remains unchanged.

- `POST /v1/nexus/workflows` requires `NEXUS_MANAGEMENT_TOKEN`, rejects foreign browser origins, requires JSON, caps the body at 16 MiB, validates the strict workflow-v1 contract and persists it. The response is HTTP 202 with `execution: persisted_only`; it does not claim dispatch.
- `GET /v1/nexus/workflows/:job_id` returns the tenant-scoped run status and version.
- `GET /v1/nexus/workflows/:job_id/events` returns a bounded replay page after a sequence cursor.
- Run creation, task DAG rows and the initial `job.queued` event now share one IMMEDIATE SQLite transaction. The event is append-only and starts at sequence 1.

**Security limitation:** the management token is global operator authority, not an end-user or tenant credential. The contract's tenant and owner fields are operator-selected until a verified principal mapper exists. These routes must not be exposed to untrusted clients. Lease/attempt operations, scheduling, artifact transfer and worker execution remain unimplemented. The current Go and Rust test runs are pending; do not mark WFR-1..WFR-3 complete until CI passes.


## Atomic transition primitive — 2026-12-23

Added `NexusStore::transition_workflow_run_with_event` in commit [b075786](https://github.com/Shatoshinakamoto/nexus-engine/commit/b075786965672b7dfcf89851b30140f7615b13bb). It performs the run compare-and-swap and appends the matching `job.<status>` audit event in one SQLite IMMEDIATE transaction. A stale CAS returns no transition and emits no event; invalid event IDs/actors, unsupported transitions, non-object payloads and oversized payloads are rejected before mutation. A unit test covers the successful sequence and stale-CAS no-event behavior.

**Verification boundary:** the commit is present on `main`, but no GitHub Actions run or local Cargo test result was available at the time of this update. Existing callers still use the legacy transition and append APIs separately; dispatch must not use them as a substitute for the atomic primitive. The next change must migrate lifecycle callers, then add rollback/duplicate-event and concurrent-CAS tests before the runtime is considered dispatch-safe.

Follow-up test coverage was added in commit [4684521](https://github.com/Shatoshinakamoto/nexus-engine/commit/4684521407b30cd0b710f35aad0620227b522578): a duplicate globally unique event ID forces the audit insert to fail, and the test asserts the preceding state update rolls back (status/version remain unchanged and no transition event appears). GitHub Actions status/workflow-run lookup returned no run for the earlier atomic-primitive commit; these tests remain unverified until a real Cargo run completes.


## Duplicate ingress race hardening — 2026-12-23

The workflow contract persistence function now classifies SQLite constraint violations as a typed conflict rather than collapsing every database error into a generic string. The HTTP ingress maps a job-ID uniqueness collision to 409 Conflict, including the race where two authorized operator submissions pass the preliminary existence check concurrently. Other storage errors remain generic 500 responses; validation errors remain 400. The database uniqueness constraint is still authoritative, and the response does not disclose the tenant or owner of a colliding job ID. Commits: `774fa5e`, `d1fdfb7`, `5007fb2`.

The persisted-only API still does not have tenant principal authentication. Operator-selected tenant/owner values remain untrusted scope selectors, not proof of identity. WFR-4 remains a release blocker. No Cargo/CI run was returned for these commits, so tests are committed but not verified.
