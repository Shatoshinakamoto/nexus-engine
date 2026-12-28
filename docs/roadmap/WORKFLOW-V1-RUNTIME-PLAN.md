# Workflow-v1 distributed runtime plan (`WFR-*`)

**Status:** staged implementation. The proxy stores jobs and checks who takes, approves, finishes and judges their tasks. No NEXUS program works on the tasks and nothing hands them out to workers yet; a worker is somebody's own program that calls the routes. This plan is separate from the existing local sequential tool workflow and the Claude coordinator board (`CWF-*`).

## Goal

Make one versioned workflow contract portable across NEXUS Engine, P2P gateway/nodes, IDE clients and approved external adapters. The gateway owns orchestration and policy; workers independently enforce lease scope, capability grants, budgets, egress and local policy. No model output or client-supplied risk label is an authorization decision.

## Tasks

| ID | Task | Done when | Status |
|---|---|---|---|
| `WFR-1` | Canonical workflow-v1 JSON Schema, typed Rust/Go validators and shared positive/negative fixtures. | Schema, Rust and Go accept/reject the same fixture corpus; duplicate keys, unknown fields, nulls, invalid timestamps, invalid digests and malformed DAGs are rejected. CI passes in both repositories. | done (shared corpus `registry/examples/workflow-v1/{job.read-only.example.json,invalid/*.json}` in `nexus-engine`; `crates/nexus-proxy/src/workflow_contract.rs` strict-parses and DAG-validates it — 16/16 unit tests pass, incl. duplicate keys at every depth, null handling, RFC3339 timestamps/offsets/fractions, digest/timestamp bounds, cycle detection; the same six invalid fixtures are mirrored in `nexus-p2p-network/P2P-AI-Nodes/Go/workflowcontract/testdata/invalid/` and the Go validator passes 9/9 tests. `registry/schemas/workflow-v1.schema.json` is the shared wire schema.) |
| `WFR-2` | Durable job/task/event ledger in `nexus-store`. | Job plus DAG plus initial `job.queued` event commit atomically; state changes use compare-and-swap; events are append-only, bounded and replayable; crash/reopen tests prove durability. | done (`crates/nexus-store/src/workflow.rs`: atomic CAS + audit-event append — a failed/stale CAS produces no event and an insert failure rolls back the state change (transactional, CWE-362/639); append-only, bounded/replayable events; `workflow_run_and_event_ledger_survive_store_reopen` proves durability across a store reopen. Persisted-ingress hardening (2026-12-23) adds duplicate-key 409 on concurrent races, tested.) |
| `WFR-3` | Workflow ingress, status and event replay API (operator-only at first, since `WFR-4` also for listed principals). | `POST /v1/nexus/workflows`, `GET /v1/nexus/workflows/:job_id` and `GET /v1/nexus/workflows/:job_id/events` enforce the management-token gate, origin policy, bounded JSON, tenant-scoped store reads and truthful persisted-only responses. Integration tests pass. | done (`routes/workflows.rs`: management-token constant-time exact compare → 401, cross-origin refused → 403 (CWE-346), principal token with revocation/expiry/scope → 401/403, bounded JSON (`MAX_WORKFLOW_ARTIFACT_BYTES`), tenant-scoped store reads, truthful persisted-only responses; `workflow_v1_e2e.rs` covers ingress/status/events incl. replay after cursor and cross-tenant 403) |
| `WFR-4` | Authenticated principal and tenant authorization. | Replace operator-selected tenant/owner fields with a verified principal mapping; bind tenant, owner, project and policy snapshot server-side; test cross-tenant reads/writes and token revocation. | done (control plane: `NEXUS_WORKFLOW_PRINCIPALS` + `authorize_workflow_scope` across ingress/status/events/lease/artifact/approval/verify routes, checked against the stored job; tested in `workflow_v1_e2e`. `/leases/expire` and `/artifacts/purge` stay operator-only) |
| `WFR-5` | Durable task attempts and signed worker leases. | Atomic claim/renew/expire/revoke, lease epoch and replay protection, worker identity binding, capability grants and bounded lease TTLs survive process restart and concurrent claim races. | partial (gateway store + `/claim`, `/renew`, `/revoke`, `/leases/expire` routes tested in `workflow_v1_e2e`; a lease ends by itself and the next claim in the job gives the task back; a lease belongs to the authenticated caller and is not signed. Not built: capability grants. Worker-signed mTLS/peer lease verification stays with `WFR-8` / `nexus-p2p-network`) |
| `WFR-6` | Gateway scheduler and dispatch lifecycle. | Capability-aware placement, queue fairness/backpressure, resource budgets, quotas, idempotent retries, cancellation and terminal-state transitions work without running inference in the control plane. | partial (`MAX_ACTIVE_RUNS_PER_TENANT` quota, atomic `/cancel` with `409` on terminal state, and `/claim`/`/renew`/`/complete` lifecycle tested in `workflow_v1_e2e`. Not built: a scheduler, placement, retries, and enforcing the budgets, egress, capabilities and timeouts written in a job; they are only stored. Placement waits on `WFR-8`) |
| `WFR-7` | Tenant-isolated artifact service. | Chunked upload/download, digest verification, provenance, retention, size limits, safe filenames and path confinement work across gateway and workers; Redis remains coordination-only. | partial (gateway `/artifacts` upload/download, SHA-256 verification, traversal guard, size/quota caps, `/artifacts/purge` & tenant isolation tested in `workflow_v1_e2e`; worker-side artifact fetch waits on `WFR-8`) |
| `WFR-8` | Worker-local execution enforcement and P2P adapter. | mTLS/peer identity and signed protocol messages are checked; every task lease is independently checked against worker policy, model allowlist, resource limits and egress; no arbitrary remote shell exists. | partial (live Go gateway/node dispatch, protocol matrix, wire capture & policy helpers merged in `nexus-p2p-network` PR `#778` `2f9c6f82f`; cross-node Docker E2E with `nexus-engine` ongoing) |
| `WFR-9` | Approval binding, independent verification and adversarial end-to-end coverage. | Approval is bound to exact operation/args/target/digest/actor/expiry; verification distinguishes passed/failed/skipped/not-run; Docker tests prove Ollama → P2P node → gateway → frontend on Windows and Linux, including replay, cross-tenant, crash, cancellation and worker-loss cases. | partial (single-use approvals bound to one task, and verdicts that a worker cannot give on its own work, are checked by the ledger and tested in `workflow_v1_e2e`; cross-node Docker E2E waits on `WFR-8`) |

## Current implementation boundary

- `registry/schemas/workflow-v1.schema.json` is the shared wire schema.
- `crates/nexus-proxy/src/workflow_contract.rs` parses strict JSON, validates identifiers, timestamps, digests, budgets, artifacts, capabilities and the dependency DAG.
- `crates/nexus-store/src/workflow.rs` stores the immutable contract, DAG, active-run quota, worker lease claims/renewals/revocations, tenant-isolated artifacts, single-use bound approvals, and independent verification verdicts (`passed`, `failed`, `skipped`, `not_run`), with atomic audit event appends.
- Workflow persistence distinguishes unique/constraint conflicts from storage failures (`409 Conflict` vs `429` active quota).
- `crates/nexus-proxy/src/routes/workflows.rs` mounts `/v1/nexus/workflows` ingress/status/events, `/claim`, `/renew`, `/complete`, `/cancel`, `/revoke`, `/leases/expire`, `/artifacts` upload/download/purge, `/approvals`, and `/verify`, enforcing `NEXUS_WORKFLOW_PRINCIPALS` (`token_sha256`, revocation, expiry, project/policy-snapshot bindings) or the management token. `crates/nexus-proxy/tests/workflow_v1_e2e.rs` tests WFR-4..WFR-9 end to end through the router.
- The shared Go contract validator lives in `nexus-p2p-network/P2P-AI-Nodes/Go/workflowcontract` (with gateway worker policy helpers in `P2P-AI-Gateways/Go/internal/gateway/workflow_worker.go`), but cross-node P2P Docker worker dispatch (`WFR-8` / Docker E2E) is not yet connected.

The existing `POST /nexus/workflows/execute` route remains a separate sequential tool workflow. Do not silently route it through this DAG API or claim that the DAG is executing.

## Security and performance gates

1. Fail closed when identity, tenant binding, policy snapshot, lease, budget, artifact digest, approval or audit persistence is missing.
2. The management token is cluster-wide operator authority, not a tenant credential, and it passes every check. Give workers and tenants their own entry in `NEXUS_WORKFLOW_PRINCIPALS` (`WFR-4`), never the management token.
3. Treat model prompts/output, tool output, files, network data and worker reports as untrusted. Never let them widen scope or grant capabilities.
4. Use bounded request bodies, DAG sizes, event pages, artifact chunks, queues and retry counts. Apply backpressure rather than unbounded buffering.
5. Keep control-plane scheduling separate from inference. Measure p50/p95 queue wait, dispatch latency, transfer throughput, memory/VRAM and failure recovery before tuning.
6. No arbitrary remote shell. A worker's local policy remains authoritative even when the gateway has signed a lease.

## References

- [Workflow-v1 schema](../../registry/schemas/workflow-v1.schema.json)
- [Read-only job fixture](../../registry/examples/workflow-v1/job.read-only.example.json)
- [Runtime feature/API notes](../features/workflow-v1-runtime.md)
- [Cross-project workflow runtime audit](../research/cross-project-workflow-runtime-audit-2026-12-23.md)
- [P2P shared worker contract validator](https://github.com/Shatoshinakamoto/nexus-p2p-network/blob/main/P2P-AI-Nodes/Go/workflowcontract/contract.go)
