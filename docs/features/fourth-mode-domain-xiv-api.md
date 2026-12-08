# Fourth mode Domain XIV developer API services (2026-12-08)

Domain XIV covers the `/v1/nexus/*` developer endpoints of the fourth mode encyclopedia
(`docs/track2/fourth-mode-500-plus-capabilities-encyclopedia.md`). This page documents the endpoints the
lead thread closed on 2026-12-08. Earlier XIV endpoints have their own pages: `/v1/nexus/repro/pack`
(`nxrepro-capsule.md`), `/v1/nexus/context/pack`, `/v1/nexus/airlock/ingest`, `/v1/nexus/latent/exchange`
and the SLA envelope middleware.

All routes below are **management routes**: when a management token is configured they need
`Authorization: Bearer <token>`, and cross-origin browser calls are refused (CWE-306, CWE-352).

## CAP-530 `GET /v1/nexus/datasets/ledger` and `POST /v1/nexus/datasets/append`

- **Overview:** the `.nxdataset` self-training ledger. `append` adds a verified trajectory row (unverified rows and
  model hypotheses are refused, CAP-125/CAP-365); `ledger` lists rows with paging and filters.
- **Query parameters of `ledger`** (all optional):

| Name | Type | Default | Allowed | Meaning |
|---|---|---|---|---|
| `domain` | string | - | 1..=128 bytes | rows carrying this domain tag |
| `license` | string | - | 1..=128 bytes | rows with this SPDX id |
| `lineage` | string | - | 1..=128 bytes | rows with this Merkle lineage hash |
| `proof` | string | - | 1..=128 bytes | rows with this verifier proof hash |
| `min_surprise` | float | - | finite | rows with `surprise_score >= value` |
| `offset` | integer | 0 | 0..=10,000,000 | page start |
| `limit` | integer | 100 | 1..=500 | page size |

- **Answer:** `{merkle_root, total_rows, matching_rows, offset, limit, next_offset, rows}`; `next_offset` is null on
  the last page. Each row carries `domain_tags`, `verifier_proof_hash`, `surprise_score`, `spdx_license`,
  `merkle_lineage_hash`, `origin_trust` and the stored (secret-scrubbed) solution.
- **Security:** exact-match filters only (no patterns, CWE-1333); bounded pages (CWE-400); bad queries get 400.

## CAP-549 `GET /v1/nexus/epistemic/calibration` and `POST /v1/nexus/epistemic/observe`

- **Overview:** live calibration telemetry. Verifiers (or the desktop) post one observation per answer:
  `{"workspace": "default", "domain": "code", "confidence": 0.82, "verified": true, "abstained": false}`.
  `GET /v1/nexus/epistemic/calibration?workspace=default&bins=10` returns:
  `ece` (expected calibration error), `brier`, `reliability_curve` (per bin: count, mean confidence, accuracy),
  `abstention.precision` / `abstention.recall` (abstention as a detector of answers that would have been wrong),
  `per_domain.<domain>.verifier_pass_rate`, `fitted_temperature` and `ece_after_temperature`.
- **How it works:** in-memory ledgers per workspace (at most 64 workspaces x 100,000 observations, oldest dropped);
  the maths is the CAP-380 `CalibrationLedger` (Brier, binned ECE, temperature fit by golden-section search).
- **Security:** names `[a-z0-9_.-]{1,64}`, confidence in [0, 1] (CWE-20); bounded memory (CWE-400); answers carry
  numbers only (CWE-200). Each observation also goes to the telemetry bus (`epistemic.observe`).
- **Limits:** observations are not persisted across restarts.

## CAP-551 `POST /v1/nexus/eval/canary`

- **Overview:** runs a canary regression suite in-process on a model from the models folder.
- **Body:** `{"model": "m.nexus", "suite": [{"prompt": "...", "expect": "..."}], "sealed_sha256": "<optional>",
  "baseline_pass_rate": 0.9, "tolerance": 0.02, "max_tokens": 16, "seed": 0}` (1..=256 prompts of <= 4 KiB,
  max_tokens 1..=256).
- **How it works:** the suite is sealed with the CAP-133 `CanarySuite` hash; if `sealed_sha256` is given it must
  match (else 422). Every prompt runs twice greedily with the same seed: `bit_exact_reproducible` is true when both
  runs give identical token ids. The answer has `pass_rate`, `gate.passed` (when a baseline is given),
  `latency.ttft_ms_p50/p95`, `latency.tok_per_sec_p50/p95`, `peak_rss_kib` (Linux VmHWM), `peak_vram_bytes`
  (null: CPU runtime) and `watt_hours` from RAPL counters, or null with `energy_note` when they are not readable.
- **Security:** model resolved strictly inside the models folder (CWE-22); bounded suite and tokens (CWE-400);
  generation on a blocking thread; tamper evidence by hash (CWE-345).

## CAP-546 `POST /v1/nexus/workspaces/{create,put,get}`

- **Overview:** isolated multi-tenant workspaces. Each `(tenant_id, workspace)` gets its own NexusStore database
  (`<models>/.workspaces/<tenant>/<workspace>/state.db`), its own cognitive git repository, its own `overlay.nxdelta`
  and a `TenantVault` whose values are sealed with keys derived from one root key
  (`<models>/.workspaces/tenancy.key`, created 0600 on first use) and the tenant + workspace names.
- **Bodies:** `create {"tenant_id","workspace"}`; `put {"tenant_id","workspace","key","value"}`;
  `get {"tenant_id","workspace","key"}`. An isolation probe `get` with `from_tenant`/`from_workspace` tries to open
  another workspace's sealed value with this workspace's keys and must answer `403`.
- **Security:** names `[a-z0-9_.-]{1,64}` (CWE-22, CWE-20); per-workspace AEAD keys (CWE-639 cross-tenant reads
  fail closed, NIST SC-28); database keys are the keyed hash of the user key, so plain key names never reach disk
  (CWE-200); values capped at 64 KiB (CWE-400).
- **Limits:** the workspace table lives in memory; databases persist, so a restart needs `create` again.

## CAP-547 `POST /v1/nexus/daemon/subscribe` and `GET /v1/nexus/daemon/events`

- **Overview:** a reactive daemon. A subscription names a project folder, optional globs and rules
  `{"on": "anomaly|warning|git", "action": "wake_4x1b_quorum|wake_2b|wake_7b|notify"}`; the CAP-412 sentinel
  scores changed files and every matching rule emits an event, readable from `events?id=<sub>&after=<seq>`.
- **Configuration:** `NEXUS_DAEMON_ROOTS` (`:`-separated folders). Unset means every subscription is refused.
- **Security:** canonical root must sit under an allow-listed root and is read only, symlinks not followed
  (CWE-22, CWE-59, NIST AC-6); actions are an allow-list (CWE-20); cooldown and queue caps (CWE-400). The wake
  actions only record the request; starting models stays with the scheduler.

## CAP-558 `POST /v1/nexus/pipe/slices` and `POST /v1/nexus/pipe/execute`

- **Overview:** compositional slice piping over the latent bus. `slices` registers named ternary linear stages
  (`{"name","in_dim","out_dim","seed"}`); `execute` runs a pipe expression such as `"a | b | c"` on an input vector,
  every hop a checksummed `LatentBus` packet, then applies verifiers `finite`, `norm-max:<x>` and `argmax:<k>`.
- **Answer:** `{output, hops: [{slice, sha256}], verifiers: [{name, passed}], passed}`.
- **Security:** dimensions and pipe length capped (CWE-400); unknown slices or dimension mismatches are 400; each
  hop is integrity-checked (CWE-345).

## Test evidence

`crates/nexus-runtime/tests/fourth_mode_cap_contracts.rs`: `cap530_dataset_ledger_management_api`,
`cap549_epistemic_calibration_telemetry_api`, `cap551_eval_canary_regression_gate_api`,
`cap546_isolated_workspace_api`, `cap547_reactive_sentinel_subscription_api`, `cap558_pipe_execute_over_latent_bus_api`, archived in the FM-V
evidence runs listed in `docs/features/fourth-mode-verification.md`.

## Troubleshooting

- `403 root is not under NEXUS_DAEMON_ROOTS`: set the variable to the folder (or a parent) before starting.
- `404 no such workspace`: call `workspaces/create` first (the table is not persisted).

- `400 limit 1..=500 ...`: a ledger query parameter is out of range or not a number.
- `422 canary suite does not match its sealed hash`: the suite changed after it was sealed.
- `watt_hours: null`: RAPL counters are root-only on many Linux systems; on Windows see FM-PC-XI-15.
