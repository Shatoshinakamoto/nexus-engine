# Parallel WaitBoard, Domain Starter Packs, and SPEC2PROJ HTTP Routes

## Overview

`wait_pack_routes` exposes three capabilities over management-token-gated loopback HTTP inside `nexus-runtime`:

- **Non-interrupting parallel wait timers (`U40`, `WAIT-01..05`)** — sessions can park up to 16 bounded waits (`1..=900 s`) while independent tasks keep running, waking reactively on timer expiry or matching events, with optional atomic JSON persistence beside `state_file`.
- **10-domain starter packs & verified model catalog (`U42`, `PACK-02/03`)** — serves declarative starter packs grounded in `default_native_mcp_catalog()` paired with `registry/starter-pack-models-v1.json` (live Hugging Face Hub commit SHAs, licenses, gated flags, and honest `HistoryTest/benchmarks/INDEX.csv` citations).
- **Markdown-only `SPEC2PROJ` DAG validator (`U42`, `PACK-04`)** — parses `- [ ] task | deps: ... | files: ...` Markdown task lists and verifies acyclicity, relative-path safety, and zero concurrent file-ownership overlaps.

## How it works

All seven endpoints are mounted in `crates/nexus-runtime/src/server.rs` behind the runtime's management-token and local-origin checks:

- `GET /v1/nexus/waits?session_id=...` — lists wait timers owned by `session_id`, expiring due timers lazily.
- `POST /v1/nexus/waits` — registers a bounded timer (`1..=900 s`, max 8 `wake_on` event IDs) and persists `wait-board.json` atomically when `state_file` is configured.
- `DELETE /v1/nexus/waits/:id?session_id=...` — cancels a session-owned timer and wakes async `Notify` waiters.
- `POST /v1/nexus/waits/event` — wakes every active timer in `session_id` subscribed to `event_id`.
- `POST /v1/nexus/waits/ready` — returns task IDs whose `blocked_by` wait IDs have all resolved inside `session_id`.
- `GET /v1/nexus/packs[?hw=...&vram_mb=...&headroom_pct=...]` — returns the 10 declarative starter packs, opt-in MCP IDs, and compiled-in verified Hugging Face model entries with optional `fits_budget` calculation.
- `POST /v1/nexus/spec2proj/plan` — validates Markdown task specifications (`<= 256 KiB`) and returns the topological order on success.

## How it is secure

- **Authentication & local origin (`CWE-306`, `NIST SP 800-53 AC-3`):** Read routes are listed in `MANAGEMENT_READ_EXACT` / `MANAGEMENT_READ_PREFIXES` and write routes inherit default-management enforcement in `MANAGEMENT_PREFIXES`.
- **Resource bounds (`CWE-400`, `NIST SP 800-53 SC-5`):** Individual waits are capped to `900 s`, concurrent active waits to `16` per session, total session wait budget to `7_200 s`, event subscriptions to `8`, ready-task queries to `256`, Markdown specs to `256 KiB`, and persisted snapshots to `1 MiB` / `2_048` entries.
- **Session isolation (`CWE-639`, `CWE-203`):** Cross-session reads, cancels, event wakes, and blocker lookups fail closed with uniform `404` (`NotFound`) or remain blocked without disclosing another session's timer existence.
- **Path & symlink protection (`CWE-22`, `CWE-59`, `OWASP ASVS L2 V5.1`):** `save_to_file` / `load_from_file` reject symlink or non-regular file targets before reading/renaming; `spec_to_project` rejects absolute paths, drive prefixes, NUL bytes, and `..` traversal segments.
- **Strict request parsing (`CWE-20`, `NIST SP 800-53 SI-10`):** All request/query DTOs use `#[serde(deny_unknown_fields)]`.
- **Deny-by-default packs (`CCR-2`):** Every domain pack declares `default_enabled = false` and `silent_download_allowed = false`; the runtime performs zero external network egress when serving `/v1/nexus/packs`.

## How to use it

Pass the runtime's loopback management bearer token when calling the endpoints:

```bash
curl -H "Authorization: Bearer $TOKEN" "http://127.0.0.1:11436/v1/nexus/packs?hw=nvidia-cuda&vram_mb=16384"
curl -X POST -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d '{"session_id":"demo-1","label":"compile","duration_secs":60,"wake_on":["build-done"]}' \
  http://127.0.0.1:11436/v1/nexus/waits
curl -X POST -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d '{"markdown":"- [ ] core | deps: none | files: src/lib.rs\n- [ ] cli | deps: core | files: src/main.rs"}' \
  http://127.0.0.1:11436/v1/nexus/spec2proj/plan
```

## Dependencies

- Internal modules: `crate::wait_board`, `crate::domain_packs`, `crate::spec_to_project`, `crate::native_mcp_registry`, `crate::server::RuntimeAppState`.
- Compiled-in registry snapshot: `registry/starter-pack-models-v1.json`.
- Existing workspace crates only: `axum`, `serde`, `serde_json`, `thiserror`, `tokio`.

## Limitations

- `starter-pack-models-v1.json` is a dated metadata snapshot (`2026-12-30`); only `Qwen/Qwen3-Coder-30B-A3B-Instruct` is currently flagged `measured_in_history_test: true` from `HistoryTest/benchmarks/INDEX.csv`. `est_memory_mb_hint` values are conservative Q4 planning hints, not measured peak footprints.
- Desktop Tauri UI panels binding these endpoints (`PACK-05/06`) remain open follow-up work.
- Persisted `wait-board.json` preserves snapshots and wake subscriptions across restarts, but in-process HTTP clients awaiting live `Notify` handles must re-poll after a restart.

## Troubleshooting

- **`401` / `403`:** Missing management bearer token or disallowed cross-origin header; supply the local runtime token from a loopback client.
- **`400` on `/v1/nexus/waits`:** `duration_secs` outside `1..=900`, invalid ASCII ID/label characters, or more than 8 `wake_on` entries.
- **`429` on `/v1/nexus/waits`:** Session reached 16 active waits or exhausted its `7_200 s` cumulative budget.
- **`422` on `/v1/nexus/spec2proj/plan`:** Dependency cycle, unknown dependency, unsafe relative path (`..`, drive letter, absolute path), or concurrent overlapping `owned_files`.
- **`persist_warning` present in wait responses:** The in-memory update succeeded, but writing `wait-board.json` beside `state_file` failed (check directory permissions or ensure no symlink occupies that path).
