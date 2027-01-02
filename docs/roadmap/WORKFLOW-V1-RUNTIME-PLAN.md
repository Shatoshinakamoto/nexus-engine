# Workflow-v1 distributed runtime plan (`WFR-*`)

**Status:** staged implementation. The proxy stores jobs and checks who takes, approves, finishes and judges their tasks. No NEXUS program works on the tasks and nothing hands them out to workers yet; a worker is somebody's own program that calls the routes. This plan is separate from the existing local sequential tool workflow and the Claude coordinator board (`CWF-*`).

## Goal

Make one versioned workflow contract portable across NEXUS Engine, P2P gateway/nodes, IDE clients and approved external adapters. The gateway owns orchestration and policy; workers independently enforce lease scope, capability grants, budgets, egress and local policy. No model output or client-supplied risk label is an authorization decision.

## Tasks

| ID | Task | Done when | Status |
|---|---|---|---|
| `WFR-1` | Canonical workflow-v1 JSON Schema, typed Rust/Go validators and shared positive/negative fixtures. | Schema, Rust and Go accept/reject the same fixture corpus; duplicate keys, unknown fields, nulls, invalid timestamps, invalid digests and malformed DAGs are rejected. CI passes in both repositories. | partial (Rust schema `registry/schemas/workflow-v1.schema.json`, `crates/nexus-proxy/src/workflow_contract.rs` tests `accepts_shared_read_only_workflow_fixture`/`rejects_shared_invalid_workflow_fixtures`, and `crates/nexus-runtime/src/workflow_v1_runtime.rs` ID/digest/timestamp/DAG validators pass; Go validator lives in `nexus-p2p-network/P2P-AI-Nodes/Go/workflowcontract` — cross-repo Go CI + shared-corpus parity check stays `(BUILD)/(PC)`) |
| `WFR-2` | Durable job/task/event ledger in `nexus-store`. | Job plus DAG plus initial `job.queued` event commit atomically; state changes use compare-and-swap; events are append-only, bounded and replayable; crash/reopen tests prove durability. | done (local ledger: `crates/nexus-store/src/workflow.rs` atomic create, CAS transitions, `workflow_events_no_update`/`no_delete` triggers, bounded `MAX_EVENT_PAYLOAD_BYTES`/`MAX_EVENT_PAGE` replay, rollback test `audit_insert_failure_rolls_back_state_transition`, and `workflow_run_and_event_ledger_survive_store_reopen`; OS power-loss fault injection not run. `crates/nexus-runtime/src/workflow_v1_runtime.rs` adds an in-memory CAS/DAG/event verifier) |
| `WFR-3` | Workflow ingress, status and event replay API (operator-only at first, since `WFR-4` also for listed principals). | `POST /v1/nexus/workflows`, `GET /v1/nexus/workflows/:job_id` and `GET /v1/nexus/workflows/:job_id/events` enforce the management-token gate, origin policy, bounded JSON, tenant-scoped store reads and truthful persisted-only responses. Integration tests pass. | done (control plane: `crates/nexus-proxy/src/routes/workflows.rs` + `server.rs:528-538` 16 MiB body cap, strict JSON + `execution: "persisted_only"`, token/origin/scope gate, bounded replay `limit <= 1000`; tested in `workflow_ingress_auth_tests` and `crates/nexus-proxy/tests/workflow_v1_e2e.rs`) |
| `WFR-4` | Authenticated principal and tenant authorization. | Replace operator-selected tenant/owner fields with a verified principal mapping; bind tenant, owner, project and policy snapshot server-side; test cross-tenant reads/writes and token revocation. | done (control plane: `NEXUS_WORKFLOW_PRINCIPALS` + `authorize_workflow_scope` across ingress/status/events/lease/artifact/approval/verify routes, checked against the stored job; tested in `workflow_v1_e2e`. `/leases/expire` and `/artifacts/purge` stay operator-only) |
| `WFR-5` | Durable task attempts and signed worker leases. | Atomic claim/renew/expire/revoke, lease epoch and replay protection, worker identity binding, capability grants and bounded lease TTLs survive process restart and concurrent claim races. | partial (gateway store + `/claim`, `/renew`, `/revoke`, `/leases/expire` routes tested in `workflow_v1_e2e`; a lease ends by itself and belongs to the authenticated caller. Pure-Rust HMAC-SHA256 signed lease, epoch monotonicity, nonce replay protection, revocation, and capability subset checks exist in `crates/nexus-runtime/src/workflow_v1_runtime.rs` (`signed_lease_checks_sig_replay_epoch_expiry_and_caps`), not yet wired into `nexus-store`/`nexus-proxy` `(BUILD)`; worker mTLS/peer lease verification stays with `WFR-8` `(PC)`) |
| `WFR-6` | Gateway scheduler and dispatch lifecycle. | Capability-aware placement, queue fairness/backpressure, resource budgets, quotas, idempotent retries, cancellation and terminal-state transitions work without running inference in the control plane. | partial (`MAX_ACTIVE_RUNS_PER_TENANT` quota, atomic `/cancel` with `409` on terminal state, and `/claim`/`/renew`/`/complete` lifecycle tested in `workflow_v1_e2e`. Not built: scheduler, placement, retries, and enforcing job budgets, egress, capabilities and timeouts `(BUILD)`; placement waits on `WFR-8` `(PC)`) |
| `WFR-7` | Tenant-isolated artifact service. | Chunked upload/download, digest verification, provenance, retention, size limits, safe filenames and path confinement work across gateway and workers; Redis remains coordination-only. | partial (gateway `/artifacts` upload/download, SHA-256 verification, traversal guard, size/quota caps, `/artifacts/purge` & tenant isolation tested in `workflow_v1_e2e`, plus pure-Rust verifier in `crates/nexus-runtime/src/workflow_v1_runtime.rs::ArtifactLedger`; chunked streaming upload/download `(BUILD)` and worker-side fetch wait on `WFR-8` `(PC)`) |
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
