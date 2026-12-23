# Workflow-v1 distributed runtime plan (`WFR-*`)

**Status:** staged implementation; no worker dispatch is complete. This plan is separate from the existing local sequential tool workflow and the Claude coordinator board (`CWF-*`).

## Goal

Make one versioned workflow contract portable across NEXUS Engine, P2P gateway/nodes, IDE clients and approved external adapters. The gateway owns orchestration and policy; workers independently enforce lease scope, capability grants, budgets, egress and local policy. No model output or client-supplied risk label is an authorization decision.

## Tasks

| ID | Task | Done when | Status |
|---|---|---|---|
| `WFR-1` | Canonical workflow-v1 JSON Schema, typed Rust/Go validators and shared positive/negative fixtures. | Schema, Rust and Go accept/reject the same fixture corpus; duplicate keys, unknown fields, nulls, invalid timestamps, invalid digests and malformed DAGs are rejected. CI passes in both repositories. | partial |
| `WFR-2` | Durable job/task/event ledger in `nexus-store`. | Job plus DAG plus initial `job.queued` event commit atomically; state changes use compare-and-swap; events are append-only, bounded and replayable; crash/reopen tests prove durability. | partial |
| `WFR-3` | Operator-only workflow ingress, status and event replay API. | `POST /v1/nexus/workflows`, `GET /v1/nexus/workflows/:job_id` and `GET /v1/nexus/workflows/:job_id/events` enforce the management-token gate, origin policy, bounded JSON, tenant-scoped store reads and truthful persisted-only responses. Integration tests pass. | partial |
| `WFR-4` | Authenticated principal and tenant authorization. | Replace operator-selected tenant/owner fields with a verified principal mapping; bind tenant, owner, project and policy snapshot server-side; test cross-tenant reads/writes and token revocation. | todo |
| `WFR-5` | Durable task attempts and signed worker leases. | Atomic claim/renew/expire/revoke, lease epoch and replay protection, worker identity binding, capability grants and bounded lease TTLs survive process restart and concurrent claim races. | todo |
| `WFR-6` | Gateway scheduler and dispatch lifecycle. | Capability-aware placement, queue fairness/backpressure, resource budgets, quotas, idempotent retries, cancellation and terminal-state transitions work without running inference in the control plane. | todo |
| `WFR-7` | Tenant-isolated artifact service. | Chunked upload/download, digest verification, provenance, retention, size limits, safe filenames and path confinement work across gateway and workers; Redis remains coordination-only. | todo |
| `WFR-8` | Worker-local execution enforcement and P2P adapter. | mTLS/peer identity and signed protocol messages are checked; every task lease is independently checked against worker policy, model allowlist, resource limits and egress; no arbitrary remote shell exists. | todo |
| `WFR-9` | Approval binding, independent verification and adversarial end-to-end coverage. | Approval is bound to exact operation/args/target/digest/actor/expiry; verification distinguishes passed/failed/skipped/not-run; Docker tests prove Ollama → P2P node → gateway → frontend on Windows and Linux, including replay, cross-tenant, crash, cancellation and worker-loss cases. | todo |

## Current implementation boundary

- `registry/schemas/workflow-v1.schema.json` is the shared wire schema.
- `crates/nexus-proxy/src/workflow_contract.rs` parses strict JSON, validates identifiers, timestamps, digests, budgets, artifacts, capabilities and the dependency DAG.
- `crates/nexus-store/src/workflow.rs` stores the immutable contract and DAG transactionally, adds the initial queued event in that same transaction, supports compare-and-swap state transitions and bounded event replay. The `transition_workflow_run_with_event` primitive also couples a run CAS with its audit event in one IMMEDIATE transaction; stale CAS emits no event and audit insert failure rolls back the state update. Lifecycle callers have not yet been migrated to this primitive.
- Workflow persistence now distinguishes unique/constraint conflicts from storage failures. Concurrent duplicate submissions return HTTP 409 rather than incorrectly reporting HTTP 500; the database unique constraint remains the final race-safe authority, including cross-tenant job-ID collisions.
- `POST /v1/nexus/workflows` is an operator-only, bounded ingress endpoint. The status and event routes are operator-only too. The current response explicitly says `execution: persisted_only`.
- The shared Go contract validator now lives in `nexus-p2p-network/P2P-AI-Nodes/Go/workflowcontract`; the gateway's `internal/nexusworkflow` package delegates to it. Both Rust and Go consume mirrored positive/negative fixtures from this repository's `registry/examples/workflow-v1`. The validator is not yet connected to a live lease scheduler or node executor.

The existing `POST /nexus/workflows/execute` route remains a separate sequential tool workflow. Do not silently route it through this DAG API or claim that the DAG is executing.

## Security and performance gates

1. Fail closed when identity, tenant binding, policy snapshot, lease, budget, artifact digest, approval or audit persistence is missing.
2. The management token is cluster-wide operator authority, not a tenant credential. Do not expose the current ingress directly to untrusted clients; WFR-4 must replace this with a principal mapper first.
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
