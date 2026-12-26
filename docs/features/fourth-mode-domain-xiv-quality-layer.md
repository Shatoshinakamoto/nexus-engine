# Fourth mode Domain XIV: quality layer, convert/harvest/graft routes

Status 2026-12-08. Opt-in, off by default. Code: `crates/nexus-runtime/src/xiv_layer.rs`, `xiv_models.rs`,
`xiv_growth.rs` (harvest). Tests: `crates/nexus-runtime/tests/fourth_mode_xiv_layer.rs`,
`fourth_mode_cap_contracts.rs` (`cap534`, `cap535`, `cap536`).

## 1. Overview
Domain XIV's deep grid (CAP-14861..16860) crosses 80 `/v1/nexus/*` endpoints with 25 service qualities. Rather than
build each quality 80 times, one middleware gives every route the same qualities, chosen per request by headers.
A request without those headers is passed through untouched (nothing is buffered). Three new routes close CAP-534
(`POST /v1/nexus/convert/stream`, SSE), CAP-535 (`POST /v1/nexus/harvest/teacher`) and CAP-536
(`POST /v1/nexus/chimera/graft`, anchor-aligned graft with a provenance sidecar).

## 2. How it works
```mermaid
flowchart LR
  C[client] --> G[management guard] --> L[xiv_layer] --> S[sla_contract] --> H[route handler]
  L -->|dry run| P[preview, handler not run]
  L -->|idempotent replay| K[cached answer]
```
| Header or query | Grid column | Behaviour |
|---|---|---|
| `x-nexus-sla...` body key `sla_contract` | 3 | existing CAP-545 envelope |
| `x-nexus-receipt-request: 1` | 4 | `x-nexus-receipt: nxr1.<Ed25519 sig>` over method, path, status, SHA-256 of request and response; key in `x-nexus-receipt-key` |
| `idempotency-key` | 5 | replay of the first answer, `422` on a different body, `409` while in flight |
| `?dry_run=true` / `x-nexus-dry-run: 1` (POST) | 7 | preview only (`executed:false`) |
| `x-nexus-tenant`, `x-nexus-workspace` | 9 | HMAC-SHA-256 namespace for keys and budgets |
| `x-nexus-budget`, `x-nexus-cost` | 11 | token bucket (`NEXUS_XIV_BUDGET_CAP` default 600, `NEXUS_XIV_BUDGET_REFILL_PER_S` default 10) |
| `traceparent` / `x-nexus-trace: 1` | 18 | W3C trace propagation; `GET /v1/nexus/layer/spans` (OTLP-shaped JSON), `/layer/metrics` (Prometheus text), `/layer/stats` |

### Batch 2 endpoints (2026-12-08)
`POST /sweeps/{id}/steer` (re-rank the next slice), `GET /sweeps/{id}/certificate`, `export-checkpoint` / `import-checkpoint` (aliases of export/import),
`POST /state/registers` (read or write the 8 latent slots), `POST /state/suspend-idle`, `GET /models/manifest`, `POST /models/verify-merkle`,
`POST /growth/{mitosis,apoptosis,bisect}`, `GET /growth/certificate` (Ed25519-signed overlay chain head), `GET /convert/{job_id}/scorecard`,
`POST /datasets/export-eval`, `POST /datasets/compact`, `POST /chimera/align-vocab` (Sinkhorn OT), `POST /skills/compose`, `GET /slices/telemetry`.
All are management routes. Limits: `bisect` rebuilds generations only for cells still mounted; `apoptosis` needs at least 8 retained traces
before it collects anything and never empties the plane; `compact` removes ledger rows only after the canary gate swapped their cells in.

## 3. How it is secure
Management token still guards every route (the layer runs inside the guard; `/layer/*` reads are management reads,
CWE-306). Bounded buffers (16 MiB bodies, 256 cached answers, 4 MiB each, 10 min TTL, 4096 bucket names; CWE-400,
NIST SC-5). Header values are allow-listed before use as keys (CWE-20, CWE-117). Receipts are real Ed25519
signatures from a per-process CSPRNG key (NIST SC-13, AU-10); streaming answers are not buffered and are labelled
`x-nexus-layer: bypass-streaming`. Spans carry no body text (CWE-532). 5xx answers are never cached.

## 4. How to use it
```
curl -H "authorization: Bearer $TOKEN" -H "idempotency-key: job-1" -H 'content-type: application/json' \
  -d '{"branch_name":"try-a"}' http://127.0.0.1:11436/v1/nexus/state/fork
curl -H "authorization: Bearer $TOKEN" -H 'content-type: application/json' \
  -d '{}' "http://127.0.0.1:11436/v1/nexus/growth/consolidate?dry_run=true"
```

## 5. Dependencies
None new: axum, sha2, hex, ring (already in the workspace). CVE check: no new crates, so no new lookup needed.

## 6. Limitations
Streamed answers (SSE: `sweeps/{id}/heatmap`, `convert/stream` success path, `stream/state-patch`) bypass the layer's buffering, so the receipt, idempotency and tenant cells of those three endpoints are not ticked. Profile rows (CAP-1785..1860) are ticked only for API groups whose routes all exist and fit the quality: provenance 1801-1806 and 1808, SLA 1809/1811/1813/1814/1816, tenant 1833-1838 and 1840 (groups 1 and 4 excluded for streaming, group 6 because the db routes do not exist yet).

Grid columns that need other features stay open: 1 (schema validation), 2 (mutual-Ed25519), 6 (wire transport),
8 (savepoint), 10, 12-17, 19-25. 21 of the 80 grid endpoints are not routes yet (mesh consult/tombstone, db/*, airlock/ingest, artifacts/*, mcp/*, contracts/grammar, slices pin/resize-inflight, harvest/multi-teacher, convert export-legacy/linearize-ssm), so their cells stay open. Receipts
are per process (the key changes on restart). Replay cache and budgets are in memory.

## 7. Troubleshooting
`400 idempotency_key_invalid` / `tenant_invalid` / `traceparent_invalid`: the header failed the allow-list.
`429 budget_exhausted`: wait `retry-after` seconds or raise the cap env var.

## 8. Test evidence
`HistoryTest/runs/2026-12-08_092506Z_fourth-mode-caps_590bc9c/` (batch 1), `HistoryTest/runs/2026-12-08_094621Z_fourth-mode-caps_110ad5f/` (batch 2)

## Batch 3 additions (2026-12-08)
`slices/resize-inflight` (grid idx 2), `growth/compile-rules` (34) and `contracts/grammar` (66) are routes now and run
through the same per-quality loop (62 endpoints). The grammar matcher handles compact JSON for `type`, `enum`, `const`,
`minLength`/`maxLength`, `items`/`minItems`/`maxItems`, `properties` (sorted key order) and `required`; no whitespace,
`pattern`, `anyOf` or `$ref` yet. Test evidence: `HistoryTest/runs/2026-12-08_105703Z_fourth-mode-caps_89b36ce`.

## Quality 15: error envelope (2026-12-09)
Header `x-nexus-error-envelope: 1`. The layer runs inside the management guard, so a guard refusal (401) is not rewritten; handler
and extractor errors are. Routes without a deterministic error trigger in the test (for example `state/suspend-idle`) are not ticked.

## Quality 24: audit hash-chain in NexusStore (2026-12-09)
Send `x-nexus-audit: 1`. With `NEXUS_XIV_AUDIT_DB` (path) and `NEXUS_XIV_AUDIT_KEY` (hex, 16..64 bytes) set, the call is appended to the
`nx_audit_chain` table of a NexusStore database (HMAC-SHA256 chain, see `crates/nexus-store/src/audit_chain.rs`) and the answer carries
`x-nexus-audit-seq` and `x-nexus-audit-mac`. `GET /v1/nexus/layer/audit/verify` returns `{ok, rows, broken, head_rows, head_mac}`.
Not configured: 501 `audit_not_configured`. Streaming answers are not audited. Keep `head_mac` outside the database to detect tail truncation.
Evidence: HistoryTest/runs/2026-12-09_065053Z_fourth-mode-caps_b70368a.

## Quality 20: Merkle ETag and differential page answers (2026-12-12)
Send `x-nexus-delta: 1`. The layer cuts the answer body into 4 KiB pages, hashes each page (SHA-256 with a 0x00 leaf prefix),
builds a Merkle root (inner node SHA-256(0x01, left, right), odd node promoted) and returns `etag: "nxm1-<root>"`,
`x-nexus-merkle-root` and `x-nexus-pages`.
- `if-none-match: "nxm1-<root>"` equal to the current root on a 2xx answer gives `304 Not Modified` with no body.
- `x-nexus-delta-base: <64 lower-case hex root>` of an answer this server remembers for the same caller namespace, method, path and
  request body gives `application/vnd.nexus.delta+json`: `{delta, base, root, page_size, total_len, total_pages, changed:[{index, data_hex}]}`
  with only the pages whose hash changed. The client rebuilds the new body from its copy of the base and checks the root.
- Unknown or expired base: the full answer, labelled `x-nexus-delta: full-base-unknown`. 5xx and streaming answers are never transformed.
- Malformed `x-nexus-delta` or `x-nexus-delta-base` (also a base sent without `x-nexus-delta: 1`) is refused with 400 before the handler runs.

Security: leaf/node domain separation stops a page being passed off as an inner node (second-preimage style confusion, CWE-327 class);
remembered page lists are bounded (256 keys x 8 roots, CWE-400) and keyed by the tenant namespace, so one tenant cannot fetch a
delta against another tenant's answer (NIST AC-4). The root is an integrity hint for caching, not an authenticity proof; ask for
a signed receipt (quality 4) when the answer must be authenticated.
Limits: the page list is in memory only (restart forgets bases); a body over 16 MiB is refused by the layer as before.
Evidence: HistoryTest/runs/2026-12-12_122446Z_fourth-mode-caps_e3f10ef (63 ids, runtime 11/11 + proxy 9/9).

## Quality 22: WebAssembly policy pre-hooks and post-hooks (2026-12-12)
Operators install policy hooks; callers (or the operator, for every call) select them.
- Install: `NEXUS_XIV_HOOKS=name=/path/hook.wasm,other=/path/other.wasm` (read when the server starts; at most 16 hooks, 256 KiB each),
  or `LayerState::add_hook(name, bytes)` in code. `NEXUS_XIV_HOOKS_ALWAYS=name,...` runs those hooks on every `/v1/nexus/*` call.
- Select per request: `x-nexus-hook: name[,name]`. An unknown or malformed name is `400` before the handler runs.
- ABI: the module exports `memory` and `pre(len: i32) -> i32` and/or `post(status: i32, len: i32) -> i32`. The host writes
  `METHOD\nPATH\n<sha256(body) hex>\n<first 60 KiB of the body>` at offset 0 of `memory`. `0` allows; any other value denies.
- Pre-hook deny: `403 hook_denied`, headers `x-nexus-hook-denied` (hook name) and `x-nexus-hook-verdict` (the value or the trap
  reason, e.g. `hook_ran_out_of_fuel`); the handler never runs. Post-hook deny: the answer is replaced with `403 hook_denied_post`.
- `x-nexus-hook-micros` reports time spent in hooks. Measured: median 4 us per decision (debug build, 1 KiB request).

Security: a hook may not import anything, so it has no WASI or host function at all (no files, clock, network, environment);
"WASI-style" here means the WebAssembly sandbox with zero capabilities granted (NIST CM-7, AC-6). Each call gets a fresh store
(no state between requests), 200,000 instructions of fuel and a 1 MiB memory cap (CWE-400, CWE-835); a trap or out-of-fuel is a
deny (fail closed). Idempotent replays are keyed by the selected hooks, so a cached unfiltered answer is never replayed to a hooked call.
Limits: post-hooks cannot hold back SSE/octet streams (labelled `x-nexus-hook-post: skipped-streaming`); only the first 60 KiB of a body is shown.

## Profile rows: verifier gate and binary frames (2026-12-12)
- `x-nexus-verify: 1` runs `verify_request` before any handler work: GET must have no body; a POST body is empty or a JSON object/array (<= 1 MiB,
  no NUL, depth <= 32, <= 100,000 values). Refusals are 422 with `verifier_get_body`, `verifier_body_too_large`, `verifier_nul_byte`, `verifier_not_json`,
  `verifier_not_container`, `verifier_too_deep` or `verifier_too_many_values`. Rows CAP-1793..1800.
- `x-nexus-bin: 1` returns `application/x-nexus-bin`: bytes 0..4 `NXB1`, 4 version 1, 5 flags, 6..8 status (BE), 8..16 body length (BE u64), 16..48
  SHA-256 of the body, 48 content-type code (0 other, 1 json, 2 text, 3 octet-stream), 49..64 zero, then the body and zero padding to a multiple of 64.
  Streamed answers are not framed. Rows CAP-1785, 1787, 1788, 1790..1792.
- Evidence: HistoryTest/runs/2026-12-12_122645Z_fourth-mode-caps_8ba8583, 2026-12-12_124415Z_fourth-mode-caps_76b1814.
## Quality 10: pre-egress airlock scrubbing of answers (2026-12-12)
Send `x-nexus-scrub: 1`, or set `NEXUS_XIV_SCRUB_ALWAYS=1` (operator) to scrub every `/v1/nexus/*` answer.
The answer body passes `nexus_mesh::scrubber::scrub` (the mesh's pre-egress airlock, CAP-207): private-key blocks, cloud/Git/chat/model-hub
tokens, JWTs, URL credentials, password assignments, e-mail, phone, SSN, Luhn card numbers, IPv4, home paths, trojan Unicode and
high-entropy tokens are replaced with `[REDACTED:<kind>]`; the residue check re-runs every detector.
- `x-nexus-scrub` reports `clean` or counts per kind (`email=1;aws_key=1`), never the matched text.
- Scrubbing runs before receipts, idempotency caching and Merkle deltas, so signatures and cached replays cover what actually left.
  Idempotency keys include the scrub flag.
- Fail closed: a non-UTF-8 answer, a residue after redaction, or a streamed answer with scrubbing requested is `502 scrub_failed`.
- Egress only: request bodies are not changed (the handler sees what the caller sent).
Limits: high-entropy detection can also redact random-looking ids (hashes, tokens) inside answers; use scrubbing for answers that leave a
trust boundary, not for machine-to-machine calls that need those ids. Measured: the end-to-end test shows an AWS key id and an e-mail
stored in a dataset row are shown by the plain ledger and redacted by the scrubbed one (JSON stays valid).

## Quality 21: signed webhooks and the local sentinel event log (2026-12-12)
- Operator registers sinks: `NEXUS_XIV_WEBHOOKS=ops=https://hooks.example.internal/nexus,...` (or `LayerState::add_webhook`); only
  `http`/`https` URLs without user info; at most 16. Callers send `x-nexus-webhook: ops` and never a URL.
- When the call completes the layer records `{event_id, kind: "nexus.api.completed", sink, method, path, status, request_sha256,
  response_sha256, streamed, namespace, finished_unix_ms}` in the local log (`GET /v1/nexus/layer/events`, management, newest last,
  1,024 kept, with `delivery` pending/delivered/failed and `attempts`) and POSTs the exact JSON to the sink in the background with
  `x-nexus-event-sig: nxe1.<Ed25519 hex over the body>`, `x-nexus-event-key` (the receipt key, also at `/v1/nexus/layer/stats`) and
  `x-nexus-event-id`. The answer carries `x-nexus-event-id` and never waits for delivery.
- Delivery: 3 attempts (backoff 200/400 ms), 3 s timeout each, redirects never followed; a non-2xx answer counts as a failure.
- Unknown or malformed sink names: `400` before the handler runs.

Verify an event at the sink: check the signature over the raw body with the published key and pin that key; reject events whose
`finished_unix_ms` is outside your window and dedupe on `event_id` (replay defence). Security: no caller-supplied URL (CWE-918), no
redirects, bounded queue/timeouts (CWE-400), events hold hashes and metadata only, never bodies (CWE-532), signatures NIST AU-10.
Limits: the log and pending deliveries are in memory (a restart drops undelivered events); the key is per process (republish after restart).

## Quality 12: `as_of_utc` point-in-time reads of recorded answers (2026-12-12)
- Record: send `x-nexus-history: 1`, or set `NEXUS_XIV_HISTORY=1` (operator) to record every layer-covered answer. Each recorded answer
  gets a transaction time (unix ms, kept non-decreasing per key) returned as `x-nexus-history-tx`. Keyed by tenant namespace, method,
  path and SHA-256 of the request body; 512 keys x 64 versions, answers up to 1 MiB, never 5xx.
- Read: `?as_of_utc=<unix ms | YYYY-MM-DDTHH:MM:SS[.fff]Z>` or `x-nexus-as-of`. The layer returns the latest version whose transaction
  time is at or before that instant (same status, content type and bytes) with `x-nexus-history: hit` and `x-nexus-as-of-tx`; the
  handler does not run. Nothing recorded by then: `404 no_history_at_as_of`. Malformed time: `400 as_of_invalid`.
- Bitemporal meaning here: transaction time = when the layer served the answer; the answer itself is the endpoint's state as served.
  This is a history of API answers, not a rewind of the engine's internal stores (those have their own as-of APIs, e.g. `db/bitemporal`).

Security: tenant namespaces separate histories (one tenant cannot read another's past answers, NIST AC-4); bounded memory (SC-5);
point-in-time reads still pass the management guard and every other layer quality (receipts sign what is returned).
Limits: in memory only (restart forgets history); only recorded requests can be read back.

## Profile rows: live telemetry (2026-12-12)
`x-nexus-telemetry: 1` publishes one `progress` event per call (topic `api.<segment>`, id = span id, value = latency ms, done = true). The runtime
installs its telemetry bus (served at `/v1/nexus/telemetry/stream` and `/recent`, read by the desktop Live panel and `telemetry tail`); nexus-proxy
installs the nexus-store bus (`/v1/nexus/db/telemetry/stream` and `/recent`). No bus installed: 501 `telemetry_not_configured`. Rows CAP-1825..1832.
Evidence: HistoryTest/runs/2026-12-12_130410Z_fourth-mode-caps_6c3edaf.

## Quality 25: instant cancellation and preemptive QoS yield (2026-12-12)
- `x-nexus-priority: background` (optional `x-nexus-request-id: <id>`) registers the call as cancellable background work (at most 256 in flight;
  more get `429 background_full`). The layer + handler future runs under a cancellation signal.
- `x-nexus-priority: interactive`: every background call of the same tenant namespace is signalled, the interactive call yields once so the
  preempted calls answer first, then runs normally; its answer carries `x-nexus-preempted: <n>`.
- `POST /v1/nexus/layer/cancel {"request_id": "<id>"}` (management token) cancels background calls with that id in the caller's namespace.
- A preempted call answers `503 preempted` with `retry-after: 1`; a cancelled one `409 cancelled`; both carry `x-nexus-cancel-latency-us`
  (signal to answer). Measured on the grid endpoints: median 61 us, max 128 us (runtime), median 61-63 us (proxy), debug build.
- Any other priority value: `400`.

Security: preemption is scoped to the caller's tenant namespace, so one tenant cannot stall another's work (NIST AC-4, SC-6); the cancel route
needs the management token (CWE-306); the in-flight table is bounded and entries are removed however the call ends (client disconnect
included, CWE-400/CWE-401).
Limits: cancellation drops the async future, so work stops at its next await point; CPU-bound work already handed to a blocking thread
(`spawn_blocking`) finishes in the background and its result is discarded.

## Streamed answers: chunk frames and trailer receipts (2026-12-12)
Streams are never buffered. `x-nexus-bin: 1` turns each chunk into an `NXB1` frame (descriptor byte 5 = 1 chunk, 2 end; the end frame has no payload and
carries the SHA-256 of all chunk payloads). `x-nexus-receipt-request: 1` on an SSE answer appends `event: nexus-receipt` with
`{receipt: "nxr1.<sig hex>", key, stream_sha256, status}`; the signature covers `receipt_message(method, path, status, sha256(request), stream_sha256)`
where `stream_sha256` hashes every byte before the receipt event. A non-SSE stream gets no trailer (it would corrupt the format). Rows CAP-1786, 1789,
1802, 1805. Evidence: HistoryTest/runs/2026-12-12_132127Z_fourth-mode-caps_fc6e9b6.

## Tenant-scoped sweep ids (2026-12-12)
With `x-nexus-tenant` the layer maps sweep ids to `t-<16 hex>-<id>` (body ids of `sweeps/start`, `sweeps/step`, `slices/resize-inflight`; path ids
through the `TenantScope` extension read by the sweep lifecycle, certificate and heatmap handlers). Answers show the caller's id. Ids may be at most 109
characters with a tenant (400 `tenant_sweep_id_too_long`). Row CAP-1834. Evidence: HistoryTest/runs/2026-12-12_133818Z_fourth-mode-caps_6dca6ef.

## SLA header contract (2026-12-12)
`x-nexus-sla-contract` carries `{"max_latency_ms", "max_ram_mb", "max_response_bytes", "require_proof_receipt"}` (at least one clause, 1 KiB max,
unknown fields refused) and wraps the whole layer, so it covers GET routes, streamed answers and nexus-proxy, which the body `sla_contract` cannot.

| Clause | Buffered answer | Streamed (SSE) answer |
|---|---|---|
| `max_latency_ms` (1..=3,600,000) | 504 `sla_latency_exceeded` if the head or the body is late | cut at the deadline, trailer verdict `violated` |
| `max_ram_mb` (16..=1,048,576) | 503 `sla_ram_exceeded` before the handler; re-measured after | same before; re-measured at the trailer |
| `max_response_bytes` (1..=1 GiB) | 503 `sla_response_too_large` (buffering never exceeds 16 MiB) | cut at the bound, trailer verdict `violated` |
| `require_proof_receipt` | `x-nexus-sla-receipt: nxsla_<hex>` | `sla_receipt` + `stream_sha256` + `report_json` in the trailer |

Buffered answers get `x-nexus-sla-verdict: met|violated` and `x-nexus-sla-report` (latency_ms, response_bytes, ram_mb_after, violations, streamed).
Streams get `x-nexus-sla-verdict: trailer` and end with `event: nexus-sla`. Receipt: `nxsla_` + SHA-256(`NXSLA_HEADER_RECEIPT_V1:` || sha256(request body)
|| sha256(answer bytes) || u64le(len(report)) || report JSON). Memory comes from the runtime's sampler (Linux and Windows) or Linux `VmRSS` on the
proxy; where it cannot be measured a RAM clause is refused (`sla_ram_unmeasurable`). Limitation: the deadline cancels async work at its next await
point; a blocking task already running finishes in the background. Rows CAP-1810, 1812, 1815. Evidence: HistoryTest/runs/2026-12-12_135912Z_fourth-mode-caps_bdc614a.

## Cross-slice epistemic uncertainty (2026-12-12)
`x-nexus-epistemic: 1` puts an `EpistemicSlot` in the request; a route that can measure disagreement between its slices records one hop.
Answer headers: `x-nexus-uncertainty: mean=..;aleatoric=..;epistemic=..;sigma_aleatoric=..;sigma_epistemic=..;hops=N` and
`x-nexus-uncertainty-hop: ...;slices=K;model=<estimator>`, or `x-nexus-uncertainty: unavailable`. A pipeline passes the previous answer back as
`x-nexus-uncertainty-in: <mean>,<aleatoric>,<epistemic>` (+ `x-nexus-uncertainty-hops`); variances of independent hops add (unit gain), the mean is
the current hop's own estimate.

| Group | Routes | Estimator (`model`) |
|---|---|---|
| Sweeps | start, pause, resume, heatmap | `sweep-poisson-fpc`: rate = findings / visited; aleatoric = max(rate, 0.5/visited); epistemic = aleatoric / visited x (total - visited) / (total - 1) |
| Cognitive Git | fork, revert, diff, merge | `branch-divergence`: mean per-dimension population variance of the branches' SSM states; aleatoric from each branch's scratchpad rows |
| Evolution | consolidate, unlearn, stacktrace | `cell-bald`: BALD over the top-5 activated cells' answer votes (nats), averaged over up to 256 training rows after consolidate/unlearn |

The sweep estimator is calibrated: in 2,000 simulated repositories (400 slices, 100 visited, Poisson findings) the 95% interval of one hop and of a
two-hop pipeline held the true rate 92-98% of the time. Limitations: the additive rule assumes independent hops; the slicer group (row 1857:
`slices/configure`, `models/carve`) has no per-slice answers to compare yet and stays open. Rows CAP-1858, 1859, 1860. Evidence: HistoryTest/runs/2026-12-12_141934Z_fourth-mode-caps_edb3c64.

## Profile rows on the engine qualities (2026-12-12)
`tests/fourth_mode_xiv_profile_rows.rs` proves the canary gate (`x-nexus-canary: 1`, see the engine qualities in `xiv_engine.rs`) on each group's named
routes: parity commits, a regressed suite rolls every call back to the exact pre-call digest and turns a success into `409 canary_regression`
(rows CAP-1841, 1843, 1844, 1846, 1848). Since 2026-12-26 also the sweep (1842), convert (1845) and db (1847) groups: see
"Streams, cancel and the proxy canary" below. Rollback (rows 1817..1824) was exact on every group route
but first measured at a median of about 2.2 ms; see the next section for how it now meets the promised 1 ms. Evidence: HistoryTest/runs/2026-12-12_144139Z_fourth-mode-caps_5842af1.

## Proprioception rows for the slicer and sweep groups (2026-12-12)
With `x-nexus-backpressure: 1`, `slices/configure` and `sweeps/start` step `#B` down through the RAM-ceiling planner and `models/carve` grants
floor(budget_cells x factor) cells (`budget_cells_granted`). Rows CAP-1849, 1850. The other groups (state, growth, convert, mesh, db, SLA governor)
only get the layer-wide concurrency cap and shedding; their handlers have no cell width to scale yet, so rows 1851..1856 stay open.
Evidence: HistoryTest/runs/2026-12-12_144950Z_fourth-mode-caps_25858a0.



## Store-and-forward for streamed (SSE) answers (2026-12-12)

Before this change, SSE answers (grid endpoints 11 `GET /sweeps/{id}/heatmap` and 36 `POST /convert/stream`) were passed
through unbuffered (`x-nexus-layer: bypass-streaming`). That meant idempotent replay, scrubbing, Merkle ETags, history,
post-hooks and webhook answer hashes did not apply to them. Now, when a request asks for one of those qualities
(`idempotency-key`, `x-nexus-scrub`, `x-nexus-delta`, `x-nexus-history`, `x-nexus-webhook`, or a policy hook with a
post-hook), the layer collects the whole stream and sends it through the normal buffered path. The answer is still
`text/event-stream` and is marked `x-nexus-stream: store-and-forward`. A plain stream, and a stream with only a receipt
request, are unchanged: the receipt stays the signed trailer event.

- **Bounds** (CWE-400, NIST SC-5): 16 MiB (`MAX_LAYER_BUFFER_BYTES`) and `NEXUS_XIV_STREAM_BUFFER_MS` (default 30,000 ms,
  allowed 100 .. 300,000; other values are ignored, so the limit cannot be switched off). On timeout the call answers
  `504 stream_buffer_timeout` and nothing is cached.
- Endpoint 70 (`POST /stream/state-patch`) answers NDJSON, which the layer always buffered. Only its generic test body
  (`{}`) was the problem, and it now has a real success-path test.
- Test: `xiv_layer_streamed_endpoints_qualities` covers qualities 4, 5, 9, 10, 12, 20, 21 and 22 on endpoints 11, 36 and 70
  with real streams: a running sweep, a synthetic GGUF conversion, and a state-patch stream.

## Rollback rows: savepoint recovery under 1 ms (2026-12-12)
Measured split of a runtime restore: state-folder files ~20 us, growth plane ~25 us, in-memory fields ~60 us, and the final re-persist
of the Fourth Mode state file ~1.9 ms, of which 1.3 ms was serializing the whole state to pretty JSON again. Now the savepoint serializes
its own cloned fields once at snapshot time (`server::fourth_mode_state_json_parts`, same bytes as `persist_fourth_mode_state`) and the
restore writes those bytes atomically (temp file + rename, under the persist lock) with `RuntimeAppState::write_fourth_mode_state_bytes`,
skipping the write when the file already holds exactly those bytes. Crash safety is unchanged: the file on disk still equals the restored
memory after every rollback (the test compares the parsed file before and after). The binary latent bus mailboxes are now part of the
runtime savepoint and its digest, so a faulted `/v1/nexus/latent/exchange` leaves no queued packet.

Measured in a debug test build: median `restore_us` 0.17 ms over 24 faulted runtime calls, 0.46..0.79 ms for real mutations (a sweep
start, a consolidate), latent exchange median ~0.15 ms, proxy db group (twin index/impact, query, real twin sync) median ~0.35 ms. Tests
assert the median is under 1 ms; single outliers above 1 ms can happen on a loaded machine and are printed, not hidden.
Rows CAP-1817..1824 (1823 = runtime latent half `xiv_profile_rollback_latent_exchange` + proxy db half `xiv_proxy_profile_rollback_db_group`).
Evidence: HistoryTest/runs/2026-12-12_152258Z_fourth-mode-caps_4ae03ef.

## Tenant folders for convert, harvest and chimera (row CAP-1837, 2026-12-12)
With a tenant namespace (`x-nexus-tenant` / `x-nexus-workspace`), `convert/stream` (and its job scorecard), `harvest/teacher` and
`chimera/graft` work in the tenant's own folder `<models>/.tenants/t-<16 hex of the namespace>/` (mode 0700, `src/xiv_tenant_models.rs`):
sources, outputs, teachers, bases, donors, staging and sidecars are looked up and written only there (the usual name checks still apply,
and an unscoped caller cannot name `.tenants` because leading dots are refused). A tenant's harvest appends to the folder's own
`dataset_ledger.json` (temp file + rename under a lock) and trains the folder's own growth plane; its teacher is loaded from the folder and
never enters the shared engine cache. Convert job ids are registered under the tenant prefix, so another tenant or an unscoped caller gets
404 for the scorecard. The shared Ollama store is refused under a tenant (403). Without tenant headers nothing changes.
Limits: tenant folders are not yet in the savepoint image (rollback covers the shared state only) and there is no upload route: an operator
places a tenant's models in its folder.

## Slicer epistemic uncertainty (row CAP-1857, 2026-12-12)
With `x-nexus-epistemic: 1`, `slices/configure` reports the granted plan's one-cycle bound (`model=plan-fpc-bound`: n = M of
N = ceil((total - trunk) / #B) slices, epistemic = 0.25 / n x (N - n) / (N - 1), aleatoric 0.25, mean = coverage n / N), and `models/carve`
reports a Monte Carlo split over 32 seeded isotropic probes (`model=carve-truncation-mc`): epistemic = mean squared gap between the ternary
parent FFN and the carved cells, aleatoric = the parent's quantization residual against the float FFN, mean = output energy kept. The test
checks the plan bound against 4,000 simulated samples (coverage >= 95 %) and the carve estimate against 256 held-out probes (within 2x).
Assumption: isotropic probe inputs (the route has no in-domain activations).
Evidence: HistoryTest/runs/2026-12-12_160553Z_fourth-mode-caps_dc493b0.

## Profile rows that stay open
- CAP-1851..1856 (proprioception for the state, growth, convert, mesh, db and SLA groups): those handlers have no cell width or #B to step
  down; only the layer-wide concurrency cap and shedding apply, which the rows' width step-down promise does not cover.

## GET and proxy cells for columns 3, 7 and 15 (2026-12-19)
- **Column 3 (`sla_contract`) on every GET route and every proxy route.** The body form (`"sla_contract"`, CAP-545) only reaches POST
  routes of the runtime. The `x-nexus-sla-contract` header form (section "SLA header contract") also covers GET, streamed and proxy
  answers, so the grid cells of the 13 runtime GET routes and the 12 proxy routes are proven with it. The tests are
  `xiv_layer_sla_header_every_get_endpoint` and `xiv_proxy_layer_sla_header_every_endpoint`: met verdict + recomputed receipt, `503
  sla_response_too_large`, `503 sla_ram_exceeded` before the handler, `400 sla_contract_invalid`.
- **Column 7 (dry run) on GET.** `?dry_run=true` / `x-nexus-dry-run: 1` now also apply to GET under `/v1/nexus/` (not `/v1/nexus/layer/`).
  The caller gets the same preview as for POST (`executed: false`, method, path, request size and SHA-256) and the handler never runs.
  This tells a client that a call is authenticated, routed and within budget before an expensive read (heatmap, atlas map). Tests
  `xiv_layer_dry_run_every_get_endpoint` (13 routes) and `xiv_proxy_layer_dry_run_get_endpoints` (2 routes).
- **Column 15 (error envelope) on routes without an error trigger before.** With `x-nexus-schema: strict` an undeclared query key
  (GET) or field (POST) is refused with `400 schema_unknown_*`. Those refusals come from the API-shape middleware, which sits outside
  the layer, so before this change they bypassed the envelope and echoed the caller's key in `pointer`. The API-shape middleware now
  applies the same fixed four-field envelope when `x-nexus-error-envelope: 1` is set (refusal bodies read with a 64 KiB cap). Run `HistoryTest/runs/2026-12-19_124238Z_fourth-mode-caps_4801f87` (runtime 33/33, proxy 25/25, router_builds 1/1). Tests
  `xiv_layer_error_envelope_schema_triggered_endpoints` (7 runtime routes) and `xiv_proxy_layer_error_envelope_schema_triggered`
  (`artifacts/{id}/exists`).
- **Still open on purpose:** column 17 on `GET slices/telemetry` (CAP-14902): it reports live process memory, which no
  lock can make reproducible.

## Streams, cancel and the proxy canary (2026-12-26)

- **Whole-answer qualities on streams.** With `x-nexus-canary`, `x-nexus-wire: shm` or `x-nexus-deterministic`, a
  streamed answer (`heatmap`, `convert/stream`, `state-patch`) is now stored and forwarded like the replay/scrub cases:
  bounded in bytes (16 MiB) and time (`NEXUS_XIV_STREAM_BUFFER_MS`). The canary gate decides before the client sees a
  frame. A stream that does not end in time is refused and its savepoint rolled back.
- **Deterministic streams.** SSE and NDJSON documents are written canonically. Wall-clock and memory fields
  (`elapsed_ms`, `peak_rss_growth_bytes`, `within_ram_ceiling`), timer-driven hash progress and keep-alive comments are
  left out of a locked answer, and a locked conversion's `job_id` is derived from what it converts.
- **Files written under a savepoint.** `convert/stream` and `chimera/graft` write to a staging file that is renamed into
  place only when the call commits. The state-patch database is part of the savepoint. Other files written by other
  routes are still not rolled back.
- **Cancel and preempt (column 25) on GET and streams.** A background `GET` is received in full (64 KiB cap) inside the
  cancellable future, so it can be cancelled while it is still arriving, like a `POST`. A streamed background answer
  stays cancellable after its headers: it ends with `event: cancelled` (SSE) or one `{"reason": ...}` line (NDJSON);
  other media types are aborted. Most GETs finish in far under 2 ms, so in practice this matters for slow uploads of the
  request and for long streams. A cancelled background conversion stops at its next checkpoint and publishes nothing;
  a compile that already started runs to its end first.
- **Proxy canary (column 19, row 1847).** `NEXUS_XIV_CANARY_SUITE` also works on nexus-proxy
  ([engine qualities](fourth-mode-xiv-engine-qualities.md)).
- **Error envelope on `airlock/ingest`** is proven with its own triggers (bad label, bad `ttl_ms`, empty payload).

Security: a tenant can signal only its own namespace's calls (NIST AC-4); a cancelled stream carries no signed receipt;
the gate fails closed when the suite cannot run (NIST SI-7, SI-10; CWE-636).
