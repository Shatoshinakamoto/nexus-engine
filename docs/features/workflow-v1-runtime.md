# Workflow-v1 runtime (operator preview)

## 1. Overview

This is the durable DAG contract, lease-managed task attempt ledger, and gateway dispatch surface for `workflow-v1` jobs. It provides strict JSON contract validation, transactional SQLite persistence, and operator/principal-authenticated control routes.

## 2. How It Works

All endpoints require either the cluster-wide `NEXUS_MANAGEMENT_TOKEN` (`Authorization: Bearer …` or `x-nexus-management-token`) or a configured authenticated principal (`WFR-4`), and reject foreign browser origins.

| Method | Route | Behavior |
|---|---|---|
| POST | `/v1/nexus/workflows` | Accepts a strict workflow-v1 JSON contract, validates it, and atomically stores the immutable job, task DAG and initial `job.queued` event. Body limit: 16 MiB. Returns HTTP 202. |
| GET | `/v1/nexus/workflows/:job_id?tenant_id=…` | Returns tenant-scoped status and compare-and-swap version. |
| GET | `/v1/nexus/workflows/:job_id/events?tenant_id=…&after_sequence=0&limit=100` | Replays a bounded event page after the supplied sequence cursor. |
| POST | `/v1/nexus/workflows/:job_id/tasks/:task_id/claim` | Claims a queued workflow task with a worker lease and durable attempt record (`WFR-5`/`WFR-6`). |
| POST | `/v1/nexus/workflows/:job_id/tasks/:task_id/renew` | Renews an active worker lease for a claimed workflow task attempt. |
| POST | `/v1/nexus/workflows/:job_id/tasks/:task_id/complete` | Completes a claimed workflow task attempt with status, result, or error. |
| POST | `/v1/nexus/workflows/leases/expire` | Sweeps and expires stale workflow task leases so timed-out tasks can be reclaimed. |
| POST | `/v1/nexus/workflows/:job_id/cancel` | Atomically cancels a non-terminal run and pending/active tasks and attempts (`WFR-6`). |
| POST | `/v1/nexus/workflows/:job_id/tasks/:task_id/revoke` | Explicitly revokes an active lease and returns its task to `ready` (`WFR-5`). |
| POST | `/v1/nexus/workflows/:job_id/artifacts` | Stores a tenant-isolated workflow artifact with filename safety, SHA-256 verification, TTL, and per-tenant quota (`WFR-7`). |
| GET | `/v1/nexus/workflows/:job_id/artifacts/:artifact_id?tenant_id=…` | Retrieves an unexpired tenant-owned workflow artifact (`WFR-7`). |
| POST | `/v1/nexus/workflows/artifacts/purge` | Purges expired workflow artifacts across tenants (`WFR-7`). |
| POST | `/v1/nexus/workflows/:job_id/approvals` | Records a single-use approval bound to operation, args SHA-256, target, actor, and expiry (`WFR-9`). |
| POST | `/v1/nexus/workflows/:job_id/verify` | Records an independent verification outcome (`passed`, `failed`, `skipped`, `not_run`) with evidence digest (`WFR-9`). |

The wire format is defined in [workflow-v1.schema.json](../../registry/schemas/workflow-v1.schema.json), with a [read-only example](../../registry/examples/workflow-v1/job.read-only.example.json). The SQLite ledger stores the immutable contract, task records, attempts, leases, and `job.queued` event transactionally (`workflow_runs`, `workflow_tasks`, `workflow_attempts`, `workflow_events`).

## 3. How It Is Secure

- **NIST SP 800-53 AC-3 / AC-6 & OWASP ASVS V4:** Operator and principal authorization is enforced before accessing or mutating tenant-scoped workflow runs; caller-supplied `tenant_id` / `owner_id` fields are never treated as authentication.
- **NIST SP 800-53 AU-9 & DISA STIG APSC-DV-002400:** `workflow_events` is append-only with per-job sequence allocation and transactional `transition_workflow_run_with_event`.
- **CWE-20 (Improper Input Validation) & CWE-362 (Race Condition):** Rejects unknown fields, unbounded collections (`MAX_WORKFLOW_TASKS = 1024`), and uses compare-and-swap (`version`) and SQLite `Immediate` transactions for task claims, lease renewals, and completions.
- **CWE-346 (Origin Validation Error):** Foreign `Origin` headers on workflow ingress return HTTP 403.

## 4. How to Use It

Set `NEXUS_MANAGEMENT_TOKEN` on the `nexus-proxy` host (default loopback-bound), submit validated `workflow-v1` contracts to `POST /v1/nexus/workflows`, and drive worker execution through the claim/renew/complete/expire routes. The legacy `/nexus/workflows/execute` sequential tool executor remains unchanged.

## 5. Dependencies

- `nexus-store` (`crates/nexus-store/src/workflow.rs`): SQLite durable DAG, lease, and event ledger.
- `nexus-proxy` (`crates/nexus-proxy/src/routes/workflows.rs`): Axum HTTP ingress and dispatch routes.
- `registry/schemas/workflow-v1.schema.json`: Canonical JSON Schema contract.

## 6. Limitations & Known Risks

- Tenant-scoped artifact upload/download service (`WFR-7`), approval/verification execution gates (`WFR-8`), and end-to-end replay tests (`WFR-9`) are tracked in [WORKFLOW-V1-RUNTIME-PLAN.md](../roadmap/WORKFLOW-V1-RUNTIME-PLAN.md).
- Do not expose `NEXUS_MANAGEMENT_TOKEN` to browsers, workers, or model prompts.

## 7. Troubleshooting

- **HTTP 401/403 on ingress:** Verify `Authorization: Bearer $NEXUS_MANAGEMENT_TOKEN` (or configured principal token) and ensure no non-localhost `Origin` header is sent.
- **HTTP 409 on submit:** `job_id` already exists (enforced by SQLite uniqueness constraint); inspect status via `GET /v1/nexus/workflows/:job_id`.
- **Lease expired before completion:** Call `POST /v1/nexus/workflows/leases/expire` and re-claim the task.
