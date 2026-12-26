# Fourth mode Domain XIV developer API services (2026-12-08)

Domain XIV covers the `/v1/nexus/*` developer endpoints of the fourth mode encyclopedia
(`docs/track2/fourth-mode-500-plus-capabilities-encyclopedia.md`). This page documents the endpoints the
lead thread closed on 2026-12-08. Earlier XIV endpoints have their own pages: `/v1/nexus/repro/pack`
(`nxrepro-capsule.md`), `/v1/nexus/context/pack`, `/v1/nexus/airlock/ingest`, `/v1/nexus/latent/exchange`
and the SLA envelope middleware. CAP-544, 550, 552, 554, 559 and 560 are on
[fourth-mode-domain-xiv-endpoints.md](fourth-mode-domain-xiv-endpoints.md).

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
  (`<models>/.workspaces/tenancy.key`, created on first use and readable by its owner only: mode 0600 on Unix, an
  access list with only the current user on Windows since 2026-12-26; a key that an older version made on Windows keeps
  the permissions of its folder) and the tenant + workspace names.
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

## Growth plane: CAP-531, CAP-532, CAP-533, CAP-557 (`xiv_growth.rs`)

The growth plane is NEXUS's own layer of 4 KiB micro-cells (32 x 32 f32 linear cells, the `dreaming.rs` cell shape)
plus mounted SEG 4 engram packs. **Scope:** the plane is not spliced into the transformer forward pass of a loaded
LLM; stack traces cover answers the plane produced, and the engram gate mixes into the hidden vector the caller sends.

```mermaid
flowchart LR
  L[.nxdataset verified rows] --> C[consolidate: train, mitosis, canary gate]
  C -->|gate passed| P[live plane cells]
  C --> D[.growth/plane.nxdelta hash chain]
  P --> R[respond] --> T[stack trace store]
  E[.engrams/*.nxengram + meta] -->|mount: verify + mmap| P
  U[unlearn] --> L & P & E & D
```

### CAP-531 `POST /v1/nexus/growth/consolidate`

| Field | Type | Default | Allowed | Meaning |
|---|---|---|---|---|
| `domain` | string | all rows | - | only rows with this domain tag |
| `inputs` | map row_id -> text | domain tags + problem hash | <= 16 KiB each | problem text per row (rows store only a hash) |
| `layer` | int | 0 | 0..=255 | layer number in the cell ids `cell_lLL_kNNN` |
| `epochs` | int | 400 | 1..=2000 | trainer epochs |
| `lr` | float | 0.5 | (0, 10] | trainer step |
| `mitosis_loss` | float | 0.02 | finite | parent loss above which the parent splits into two children (needs >= 4 rows) |
| `canary` | list of `{prompt, expect}` | the training rows | <= 4096 | sealed CAP-133 suite run on the candidate plane |
| `baseline_pass_rate` / `tolerance` | float | 0.9 / 0.0 | [0, 1] | gate: pass rate + tolerance >= baseline |
| `every_secs` | int | none | 1..=86400 | also run this pass in the background (max 4 schedules) |

The answer reports `rows_used`, `mitosis`, `parent_loss`, `child_losses`, `cells_added`, `canary`
(`passed`, `pass_rate`, `sealed_sha256`), `hot_swapped`, `peak_train_bytes`, `ram_budget_bytes` (64 MiB),
`cell_bytes` (4096), `overlay_records`, `elapsed_ms` and `schedule_id`. Cells are swapped in under one short lock
and appended to `<models>/.growth/plane.nxdelta` (written to a temp file, then renamed) only when the gate passes.
`GET /v1/nexus/growth/schedules` lists schedules (runs, last result); `POST /v1/nexus/growth/schedules/cancel
{"id"}` stops one.

### CAP-532 `POST /v1/nexus/growth/unlearn`

Body `{"merkle_lineage_hashes": [...], "source_doc_ids": [...], "peer_pubkeys": [...]}` (1..=4096 ids of <= 256
bytes; the older `{"lineage_or_peer": "..."}` still works). In one call it removes matching `.nxdataset` rows
(lineage, peer, row id or problem hash), unmounts every cell trained on them (appending a zeroing record to the
overlay chain), drops their answers, and tombstones engram keys whose fact came from a listed document or lineage
(tombstones survive unmount/mount). Answer: `removed_rows`, `merkle_root`, `unmounted_cells`,
`tombstoned_engrams`, `elapsed_ms`, `scope`, `removes_weights`. `/v1/nexus/datasets/unlearn` stays rows-only.

### CAP-533 `POST /v1/nexus/growth/respond` + `GET /v1/nexus/growth/stacktrace/{response_id}`

`respond {"prompt", "top_k"}` answers through the plane (route by centroid similarity, apply the cell, nearest
verified answer) and stores a trace (last 1024). The trace has `activated_cells` (`cell_id`, `activation`,
`centroid_similarity`, strongest first), `engram_citations` (`pack`, `key`, `key_text`, `doc_id`) and `tracin`
(`row_id`, `influence`): TracIn with the final checkpoint; for a linear cell the gradient dot product of training
row j and the response factorises into `(r_j . r_t) * (x_j . x_t)` with `r = W x - y`.

### CAP-557 `POST /v1/nexus/engrams/{build,mount,unmount,query}`

- `build {"name", "d" (1..=1024, default 64), "facts": [{"key" (1-3 words), "value", "doc_id", "lineage"}]}` writes
  `<models>/.engrams/<name>.nxengram` (SEG 4: `NXSEG4E1`, d, n, sorted keys, values) and `<name>.nxengram.meta.json`
  (SHA-256 of the SEG 4 bytes, per-key provenance).
- `mount {"name"}` maps the file read-only, checks the digest, magic, exact length and key order, and reports
  `mount_ms`; at most 16 packs. `unmount {"name"}` drops it.
- `query {"text", "pack"?, "hidden"?, "gate_bias"?}` looks up every 1-3 word n-gram of the text by binary search over
  the mapped key column. With `hidden` (length d) it returns `fused_hidden = h + g * sum_i softmax(h.v_i/sqrt d) v_i`
  with `g = sigmoid(mean logit + gate_bias)`.

## How it is secure

- Management routes (CWE-306, CWE-352, NIST SP 800-53 AC-3); names `[a-z0-9._-]{1,64}` without a leading dot and files only under
  `.growth/` and `.engrams/` (CWE-22); sizes, rows, epochs, cells (256), packs (16), traces and schedules capped
  (CWE-400); 64 MiB trainer budget fails closed.
- Packs are bound to their meta by SHA-256 and layout-checked before any lookup (CWE-345, CWE-125, NIST SI-7);
  overlay records are hash-chained.
- SECURITY-WARNING: a mounted pack is a read-only memory map; a process that rewrites the file while it is mounted
  could change bytes under the reader. Unmount before replacing a pack; packs are re-verified on every mount.

## How to use it

Start `nexus-runtime` on loopback (with `NEXUS_MANAGEMENT_TOKEN` set on shared hosts) and call the `/v1/nexus/*` routes documented in each `CAP-530`..`CAP-558` subsection above.

## Dependencies

Workspace-pinned `nexus-runtime`, `axum`, `serde_json`, `sha2`, and `memmap2` (no extra third-party crates added).

## Limitations & known risks

- Plane state (cells, answers, traces, schedules) is in memory; the overlay file is the durable record.
- Unmount `.nxengram` packs before replacing files on disk to avoid TOCTOU read hazards.

## Test evidence

`crates/nexus-runtime/tests/fourth_mode_cap_contracts.rs`: `cap530_dataset_ledger_management_api`,
`cap549_epistemic_calibration_telemetry_api`, `cap551_eval_canary_regression_gate_api`,
`cap546_isolated_workspace_api`, `cap547_reactive_sentinel_subscription_api`, `cap558_pipe_execute_over_latent_bus_api`,
`cap531_growth_consolidate_mitosis_canary_hot_swap`, `cap532_growth_unlearn_lineage_revocation`,
`cap533_growth_neural_stacktrace`, `cap557_engram_pack_hot_mount_query`, archived in the FM-V
evidence runs listed in `docs/features/fourth-mode-verification.md`.

## Troubleshooting

- `409 no micro-cells are mounted`: run `growth/consolidate` first (or the cells were unlearned).
- `422 pack digest does not match its meta`: the `.nxengram` changed after build; rebuild it.
- consolidate answers `hot_swapped: false`: the canary gate failed; see `canary.pass_rate`.

- `403 root is not under NEXUS_DAEMON_ROOTS`: set the variable to the folder (or a parent) before starting.
- `404 no such workspace`: call `workspaces/create` first (the table is not persisted).

- `400 limit 1..=500 ...`: a ledger query parameter is out of range or not a number.
- `422 canary suite does not match its sealed hash`: the suite changed after it was sealed.
- `watt_hours: null`: RAPL counters are root-only on many Linux systems; on Windows see FM-PC-XI-15.
