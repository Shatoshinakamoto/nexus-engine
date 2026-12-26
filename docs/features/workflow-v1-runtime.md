# Workflow-v1 job ledger (operator preview)

## 1. Overview

`nexus-proxy` can keep the records of a job that consists of several tasks (`workflow-v1`): the job itself, its tasks and
their order, who works on which task, files, approvals, verdicts and an event list.

**What it does not do.** NEXUS does not run these jobs. No NEXUS program takes a task, and nothing hands tasks out. A
worker is a program of your own that asks the proxy for a task, does the work, and reports the result with the routes
below. A job that nobody works on stays `queued`.

## 2. How it works

1. Somebody submits a job. The proxy checks it strictly against the contract and stores the job, its tasks and the event
   `job.queued` in one step. The answer is HTTP 202 with `"status": "queued"` and `"execution": "persisted_only"`.
2. A worker claims a task that is `ready` and gets a lease: the right to work on this task for a limited time. The first
   claim turns the job from `queued` to `running`. A task becomes `ready` when every task it depends on has succeeded.
3. While it works, the worker renews the lease. At the end it completes the task as succeeded or failed.
4. When one task fails, the job is `failed` and its open tasks are cancelled. There are no automatic retries.
5. When the last task has succeeded, the job is `verifying`. A verdict for the whole job ends it as `succeeded` or `failed`.

**Leases end by themselves.** A worker whose lease has run out can no longer renew or complete the task. The next claim in
the same job gives such a task back first and writes the event `lease.expired`. Nobody has to call
`/v1/nexus/workflows/leases/expire`; that route only does the same clean-up for all jobs at once.

### Who may do what

Every call needs a token (`Authorization: Bearer ...` or the header `x-nexus-management-token`). There are three rights:

- **Operator:** the holder of the management token (`NEXUS_MANAGEMENT_TOKEN`). May do everything. Events name the
  operator as `operator:management`.
- **Owner:** the caller whose principal name is the `owner_id` of the job.
- **Member:** a caller in `NEXUS_WORKFLOW_PRINCIPALS` whose lists allow the tenant, the project and the policy snapshot
  *stored with the job*. What the request says about them is not trusted.

| Method and route | Who | What it does |
|---|---|---|
| `POST /v1/nexus/workflows` | operator, or a member who names itself as `owner_id` | Stores a job. Body at most 16 MiB. |
| `GET /v1/nexus/workflows/:job_id?tenant_id=...` | member | Status and `version` of the job, and for each task: `task_id`, `kind`, `status`, `side_effect_class`, `needs_approval`, `task_sha256`, `attempt_count`. |
| `GET /v1/nexus/workflows/:job_id/events?tenant_id=...&after_sequence=0&limit=100` | member | One page of events (`limit` 1 to 1000) and `next_after_sequence`. |
| `POST .../:job_id/tasks/:task_id/claim` | member | Takes a ready task. Body: `tenant_id`, `attempt_id`, `worker_id`, `lease_id`, `event_id`, optional `lease_ttl_ms` (1,000 to 3,600,000; default 60,000) and `approval_id`. |
| `POST .../:job_id/tasks/:task_id/renew` | the caller who claimed it | Extends a lease that has not run out. |
| `POST .../:job_id/tasks/:task_id/complete` | the caller who claimed it | Ends the attempt: `succeeded` true or false, optional `error_code`. |
| `POST .../:job_id/tasks/:task_id/revoke` | owner, operator | Takes a lease away; the task is `ready` again. |
| `POST .../:job_id/cancel` | owner, operator | Cancels a job that has not ended, with its open tasks. |
| `POST .../:job_id/approvals` | owner, operator | Approves one task once. Body: `approval_id`, `operation` (the task's `kind`), `args_digest_hex` (its `task_sha256`), `target` (its `task_id`), `ttl_ms`, `event_id`. |
| `POST .../:job_id/artifacts` | member | Stores a file for the job: `artifact_id`, `produced_by_task_id`, `filename`, `payload_hex`, `sha256_hex`, `ttl_ms`, `event_id`. |
| `GET .../:job_id/artifacts/:artifact_id?tenant_id=...` | member | Reads a file that has not expired (JSON with `payload_hex`). |
| `POST .../:job_id/verify` | member who did not work on it, operator | Records a verdict: `outcome` `passed`, `failed`, `skipped` or `not_run`, `summary`, optional `task_id` and `evidence_sha256`. |
| `POST /v1/nexus/workflows/leases/expire` | operator | Gives back all tasks whose lease has run out, in every job. |
| `POST /v1/nexus/workflows/artifacts/purge` | operator | Deletes expired files of every tenant. |

The wire format is [workflow-v1.schema.json](../../registry/schemas/workflow-v1.schema.json). Examples: a
[read-only job](../../registry/examples/workflow-v1/job.read-only.example.json) and the
[calls the desktop sends](../../registry/examples/workflow-v1/desktop-calls.example.json).

## 3. How it is secure

| Threat | Control | Reference |
|---|---|---|
| A stranger reads or changes jobs | A token is needed for every call. A wrong or missing token is refused (401), a right that is missing too (403). An unreadable principal list lets only the operator in. | NIST AC-3, OWASP ASVS V4 |
| A caller names somebody else's tenant | The rights are checked against the values stored with the job, never against the request | CWE-639, NIST AC-3 |
| A web page calls the proxy through the browser | Foreign `Origin` headers are refused (403) | CWE-346 |
| A worker changes something nobody allowed | A task that is not declared `read_only` cannot be claimed without an approval. An approval fits one exact task, is used up once, runs out, and may not come from the worker itself (the operator is exempt). | NIST AC-5 |
| A worker praises its own work | `passed` and `failed` are refused from a caller who worked on it (the operator is exempt). `passed` also needs finished work and a stored file whose SHA-256 is the evidence. | NIST AC-5, SI-7 |
| Two workers take the same task | Claims, renewals and completions run in one database transaction each | CWE-362 |
| A file with a dangerous name or wrong content | File names without path characters, SHA-256 checked, files bound to job and tenant, with an end date | CWE-22, CWE-345 |
| Somebody fills the disk | At most 1024 tasks per job, 1 MiB per task, 128 open jobs per tenant (HTTP 429), 16 MiB per file (hex text in a request of at most 32 MiB, so slightly less in practice), 128 MiB of files per tenant | CWE-400, CWE-770 |
| The history is changed later | Every change writes its event in the same transaction; events are only added | NIST AU-9 |

**What is stored but not enforced.** The proxy keeps `budget`, `requested_egress`, `required_capabilities`, `timeout_ms`
and `retry_policy` of a job, and holds nobody to them. `side_effect_class` is what the submitter wrote; the proxy cannot
check whether a task that says `read_only` really only reads. Your worker has to enforce all of this.

## 4. How to use it

Start the proxy with a management token, then submit the example job:

```bash
export NEXUS_MANAGEMENT_TOKEN="$(openssl rand -hex 32)"
nexus-proxy &
curl -s -X POST http://127.0.0.1:11435/v1/nexus/workflows \
  -H "Authorization: Bearer $NEXUS_MANAGEMENT_TOKEN" -H 'content-type: application/json' \
  --data @registry/examples/workflow-v1/job.read-only.example.json
curl -s -H "Authorization: Bearer $NEXUS_MANAGEMENT_TOKEN" \
  "http://127.0.0.1:11435/v1/nexus/workflows/job:demo-001?tenant_id=tenant:local"
```

**Give a worker its own token.** Do not give workers the management token. `NEXUS_WORKFLOW_PRINCIPALS` is a JSON list; the
proxy keeps the SHA-256 of the token, the worker keeps the token:

```bash
WORKER_TOKEN="$(openssl rand -hex 32)"
printf %s "$WORKER_TOKEN" | sha256sum          # put this digest below
export NEXUS_WORKFLOW_PRINCIPALS='[
  {"principal": "worker:build", "token_sha256": "<64 hex characters>",
   "tenants": ["tenant:local"], "projects": ["project:sample"], "expires_at_ms": 1830297600000}
]'
```

Every field is described in [environment variables](../configuration/environment-variables.md) (`NEXUS_WORKFLOW_PRINCIPALS`).

**From the desktop.** Workflows › Job records submits and shows jobs. The proxy that NEXUS Desktop starts has no
management token and refuses these calls. Start `nexus-proxy` by hand with `NEXUS_MANAGEMENT_TOKEN` and save the same
token in Settings › Keys as `nexus_workflow_token`.

`POST /nexus/workflows/execute` is something else: it runs a list of tool calls one after the other in the proxy itself.

## 5. Dependencies

- `nexus-store` (`crates/nexus-store/src/workflow.rs`): the SQLite records and their rules.
- `nexus-proxy` (`crates/nexus-proxy/src/routes/workflows.rs`): the routes and the access check.
- `registry/schemas/workflow-v1.schema.json`: the contract.

## 6. Limitations and known risks

- No NEXUS program works on the tasks, and nothing starts, places or watches workers (`WFR-6`, `WFR-8` in the
  [plan](../roadmap/WORKFLOW-V1-RUNTIME-PLAN.md)).
- Limits written in a job are not enforced (section 3).
- The status route shows neither approvals nor verdicts; they are in the event list.
- `NEXUS_MANAGEMENT_TOKEN` allows everything in every tenant. Do not give it to browsers, workers or model prompts.

## 7. Troubleshooting

| Answer | Cause and fix |
|---|---|
| 401 | The token is missing, wrong, revoked or expired, or the proxy was started without `NEXUS_MANAGEMENT_TOKEN` and without principals. |
| 403 with a valid token | Your entry does not list the tenant, project or policy snapshot of this job; or the call is for the owner or the operator only; or the task needs an approval; or a browser page from another address called. |
| 404 | No job with this id. |
| 409 on submit | The `job_id` is taken. Read the job or use a new id. |
| 409 on claim | The task is not `ready`: it waits for another task, somebody works on it, or the job has ended. |
| 409 on renew or complete | The lease has run out, was taken away, or belongs to another caller. Claim the task again; a lease that ran out needs no clean-up first. |
| 429 on submit | The tenant has 128 open jobs. End or cancel some. |
