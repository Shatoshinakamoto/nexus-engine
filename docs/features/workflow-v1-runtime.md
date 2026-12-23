# Workflow-v1 runtime (operator preview)

This is the durable DAG contract and ingress surface. It is **not yet a worker scheduler** and must not be described as end-to-end distributed execution.

## API

All endpoints require the cluster-wide `NEXUS_MANAGEMENT_TOKEN` as `Authorization: Bearer …` (or the local management-token header), and reject foreign browser origins. The default proxy remains loopback-bound. This is operator authority, not a per-tenant user credential.

| Method | Route | Behavior |
|---|---|---|
| POST | `/v1/nexus/workflows` | Accepts a strict workflow-v1 JSON contract, validates it, and atomically stores the immutable job, task DAG and initial `job.queued` event. Body limit: 16 MiB. Returns HTTP 202 and `execution: persisted_only`. |
| GET | `/v1/nexus/workflows/:job_id?tenant_id=…` | Returns tenant-scoped status and compare-and-swap version. |
| GET | `/v1/nexus/workflows/:job_id/events?tenant_id=…&after_sequence=0&limit=100` | Replays a bounded event page after the supplied sequence cursor. |

The `tenant_id` and `owner_id` fields in a submitted contract are currently selected by the trusted operator. They are not authenticated end-user claims. Do not expose this API directly to untrusted clients until WFR-4 adds a verified principal-to-tenant mapping.

## Contract and persistence

The wire format is defined in [workflow-v1.schema.json](../../registry/schemas/workflow-v1.schema.json), with a [read-only example](../../registry/examples/workflow-v1/job.read-only.example.json). The Rust validator rejects unknown fields, duplicate/invalid identities, invalid timestamps and digests, unbounded budgets/collections, invalid capabilities and malformed dependency graphs.

The SQLite ledger stores the immutable contract and task records in one immediate transaction. The initial `job.queued` event is inserted in the same transaction, so a visible job cannot be created without its first audit event. Run-state transitions use expected status plus version; event insertion is append-only with per-job sequence allocation and bounded replay.

## Explicit non-capabilities

- No task lease claim, renewal, expiry or worker identity verification yet.
- No scheduler, peer placement, retries, quota accounting or remote execution.
- No tenant-specific authentication; the management token is global operator authority.
- No artifact upload/download service or remote file storage.
- No approval execution gate or independent task verification pipeline.
- No claim that `workflow_attempts` is operational merely because its schema exists.

The existing `/nexus/workflows/execute` route is a separate sequential tool executor and is unchanged.

## Next gate

Follow [WFR-1 through WFR-9](../roadmap/WORKFLOW-V1-RUNTIME-PLAN.md). The next safe milestone is authenticated principal mapping and transactional attempt/lease operations, not dispatching tasks from a client-supplied contract.


### Submission conflict semantics

The submit endpoint returns HTTP 409 when the globally unique `job_id` already exists. This is enforced by the SQLite uniqueness constraint inside the creation transaction, not only by the preliminary lookup, so concurrent submissions cannot both create the same job. The response does not reveal the tenant or owner associated with the existing ID. Validation failures return 400; unexpected persistence failures remain 500.

The store also exposes `transition_workflow_run_with_event`, which atomically couples a state/version CAS with its matching audit event. Existing lifecycle callers have not yet migrated to it; do not treat this primitive as evidence that the full state machine is already audited atomically.
