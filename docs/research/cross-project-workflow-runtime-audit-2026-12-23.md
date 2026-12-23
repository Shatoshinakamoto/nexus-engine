# NEXUS Cross-Project Workflow Runtime Audit — 2026-12-23

**Status:** source inspection complete for the current NEXUS workflow proxy and local job registry; automated contract tests have been added but have not yet been observed passing in a completed CI or local run. This is an implementation audit, not a release-readiness claim.

## Scope inspected

- `crates/nexus-proxy/src/workflows.rs`
- `crates/nexus-proxy/src/routes/workflows.rs`
- `crates/nexus-runtime/src/jobs.rs`
- `registry/schemas/workflow-v1.schema.json`
- `registry/examples/workflow-v1/job.read-only.example.json`
- `packages/mcp-gateway/package.json`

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

1. **Typed Rust contract:** no shared Rust types currently model the complete cross-project job/task/event/lease/approval/artifact/verification contract.
2. **Semantic DAG validation:** duplicate task IDs, missing dependencies, self-dependencies and cycles need deterministic validation before scheduling.
3. **Immutable authorization context:** tenant, owner, project, scope and policy snapshot must be checked against authenticated server identity, never accepted as authority from a client payload.
4. **Durable orchestration:** job state, task attempts, ordered events, lease claims/renewals/expiry, cancellation and recovery need a durable store and replay semantics.
5. **Approval binding:** approval must be checked against the exact operation, canonical arguments, target/diff digest, actor and expiry at the execution boundary; changed inputs invalidate it.
6. **Worker execution:** P2P gateway/node integration must authenticate peers and enforce the lease's task scope, capability grants, budget, egress and local policy on the worker.
7. **Artifact handling:** tenant-isolated storage, digest verification, provenance, retention and bounded transfer are not supplied by the schema.
8. **Independent verification:** acceptance must distinguish passed, failed, skipped and not-run checks and must not equate model completion with verified completion.

## Next implementation order

1. Obtain a completed run of the new schema tests; fix any failures before expanding consumers.
2. Add shared Rust contract types and semantic validation, with parity fixtures against the JSON Schema.
3. Add a durable orchestration store and replayable event sequence without replacing the existing local runtime job registry.
4. Add a P2P Go gateway/node adapter with lease-bound, worker-local enforcement.
5. Add external adapters one at a time (9router, TandemForge, ARTEX, optional database) behind their existing trust boundaries.
6. Run adversarial cross-repository tests and record named-environment evidence before closing roadmap items.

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
