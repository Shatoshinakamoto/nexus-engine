# Local diagnostics log (DIAG-1, DIAG-4, DIAG-5)

## 1. Overview

Benchmarks and the drive-safety work keep needing the same facts about real runs: how many tokens went in and out,
the time to the first token, tokens per second, cache sizes and peak RAM. The local diagnostics log keeps those
numbers for each finished generation, on this computer only, while the person has turned it on. It is the first part
of the opt-in diagnostics plan ([STORAGE-AND-DIAGNOSTICS-PLAN.md](../roadmap/STORAGE-AND-DIAGNOSTICS-PLAN.md),
section 4). Nothing is ever sent anywhere: there is no upload service (DIAG-6 is a design only).

## 2. How it works

```mermaid
flowchart LR
  G[non-streamed chat / completion / generate] -->|switch on| R[DiagRecord: numbers + model pseudonym]
  R --> M[memory: last 2,000 records]
  R --> F["diagnostics.jsonl next to the runtime state file"]
  M --> GET["GET /v1/nexus/diagnostics"]
  M --> EXP["POST /v1/nexus/diagnostics/export (redacted bundle)"]
  DEL["POST /v1/nexus/diagnostics/delete"] --> M
  DEL --> F
```

- Switch: Runtime › Safeguards › **Keep a Local Log of Run Facts (Diagnostics)** (`diagnostics_local_log`,
  category privacy, **off** by default).
- Recording: after each of the four non-streamed generation routes (`/v1/chat/completions`, `/v1/completions`,
  `/api/chat`, `/api/generate`) the runtime calls `diagnostics_store::record`, which does nothing while the switch is
  off. Streamed answers are not recorded yet.
- A record (`DiagRecord`, schema 1): `ts` (Unix seconds), `model` (first 16 hex digits of SHA-256 of the model name: a
  pseudonym, not the file's content hash), `prompt_tokens`, `generated_tokens`, `ttft_ms`, `total_ms`,
  `tokens_per_sec`, `active_param_ratio`, `kv_cache_bytes`, `ssm_state_bytes`, `peak_process_bytes`, `finish`
  (`stop` | `length` | `cancelled` | `other`).
- Storage: memory always; when the runtime runs with a state file (`NEXUS_STATE_FILE` or the desktop's), also
  `diagnostics.jsonl` in the same folder. The file is compacted back to 2,000 records (temporary file and atomic
  rename) when it reaches 4,000 lines.
- Routes (all management routes):

| Route | What it returns |
|---|---|
| `GET /v1/nexus/diagnostics` | `{enabled, switch, max_records, records}` |
| `POST /v1/nexus/diagnostics/export` | `{bundle, schema, created, hardware: {os, arch, logical_cores, total_ram_gib, simd}, summary: {records, median_ttft_ms, median_tokens_per_sec}, records}` |
| `POST /v1/nexus/diagnostics/delete` | `{deleted}`; removes memory and file |

## 3. How it is secure

- **Privacy (NIST SP 800-53 PT-2, PT-4; CWE-359, CWE-200):** off by default; numbers only. No prompt, answer, file
  name, path, user name, host name or address is recorded, and the model name is replaced by a hash pseudonym.
  Turning the switch off stops collection at once; one call deletes everything. The export holds only coarse
  hardware facts (OS, architecture, cores, RAM in GiB, SIMD level).
- **File rights (CWE-732, NIST AC-6):** `diagnostics.jsonl` can be read and written by its owner only (mode 0600 on
  Unix, one access entry on Windows). A file that an older version made readable to other accounts is tightened when
  the runtime starts. When that is not possible, new records stay in memory only.
- **Access control (CWE-306, CWE-346, NIST AC-3, SC-7):** the three routes are management routes: with a management
  token they need it (401 otherwise); cross-origin calls are refused (403); without a token only a local Host works.
- **Bounded (CWE-400):** 2,000 records in memory; file compacted at 4,000 lines; lines over 4 KiB skipped on load.
- **Input from disk (CWE-20, CWE-502):** the file is read back through a typed `deny_unknown_fields` struct and a
  plausibility check (schema, 16-hex pseudonym, allow-listed finish, finite non-negative numbers); anything else is
  skipped. Non-finite numbers are stored as 0.
- **Logging (CWE-532):** record contents are never written to the runtime log.
- Formal compliance with any of these standards requires an assessment; this page lists the controls only.

## 4. How to use it

In NEXUS Desktop: **Runtime › Diagnostics** (DIAG-5) shows what is collected, the on/off switch, the latest 50
records with medians, **Preview export** (the whole bundle, exactly as it would be saved), **Save to file** (the
browser save dialog; nothing is uploaded) and **Delete all** (asks for confirmation in a native dialog). The tab
reads the records through `diagnosticsGet` and drops any malformed record before showing it. It reads them again
every 5 seconds while the window is visible (2026-12-22, PRC-62). The switch's native confirmation says that timings
and counts are recorded and prompts and answers are not.

From a script or terminal:

1. Runtime › Safeguards: turn on **Keep a Local Log of Run Facts (Diagnostics)** (or
   `POST /v1/nexus/safeguards/toggle {"id":"diagnostics_local_log","enabled":true}`).
2. Chat as usual (non-streamed requests are recorded).
3. Read: `curl -H "Authorization: Bearer $NEXUS_MANAGEMENT_TOKEN" http://127.0.0.1:<port>/v1/nexus/diagnostics`.
4. Export for a benchmark: `curl -X POST -H "Authorization: Bearer $NEXUS_MANAGEMENT_TOKEN" http://127.0.0.1:<port>/v1/nexus/diagnostics/export > bundle.json`.
5. Delete: `curl -X POST -H "Authorization: Bearer $NEXUS_MANAGEMENT_TOKEN" http://127.0.0.1:<port>/v1/nexus/diagnostics/delete`.

### CPU energy per benchmark (DIAG-2, DIAG-3)

`nexus-ollama energy-measure [--out results/energy.json] [--tokens N] [--interval-ms 1000] -- <command> [args]`
runs a command directly (no shell) and reports the CPU package energy it used: `energy_j`, `avg_power_w`,
`joules_per_token` (with `--tokens`), `wall_s`, the zone names and the command's exit code. It reads Linux RAPL
(`/sys/class/powercap/intel-rapl:N/energy_uj`, top-level package zones only, wrap-aware). Since Linux 5.10 that
counter is root-only (the PLATYPUS side channel, CVE-2020-8694), so as a normal user the report says
`"energy_j": {"status": "not_permitted", ...}`; NEXUS never asks for more rights, and loosening the file's permissions
is not recommended because it re-opens the side channel for every program. Windows and macOS report `not_available`
for now: use a wall meter and pass the reading to `bench_archive.py add --energy "..."`. Recorded with
`history_test.py run`, a `results/energy.json` is picked up by `bench_archive.py` with units (J, W, J/token).

## 5. Dependencies

No new crates: `serde`/`serde_json` (records), `sha2`/`hex` (pseudonym), `axum` (routes), all already in the
workspace lock. No CVE lookup was needed for this change (no dependency added or changed).

## 6. Limitations and known risks

- CPU energy counts the CPU packages only (not RAM, GPU, drives or the power supply's losses), and only on Linux with
  a readable RAPL counter; a wall meter measures the whole machine.
- Streamed answers and desktop task runs are not recorded yet; the drive reports (`storage`) are not in the log yet.
- The pseudonym is stable for a model name, so two bundles from the same person can be linked by it; it is not
  meant to hide which model from someone who can guess names (hash a guessed name and compare).
- The Diagnostics tab has been checked in the browser preview and by unit tests; a check in the real desktop window waits for the full PC pass.

## 7. Troubleshooting

| Symptom | Cause and fix |
|---|---|
| `enabled: false`, no records | Turn the switch on; only non-streamed generations are recorded |
| 401 `unauthorized` | Send the management token (`Authorization: Bearer ...` or `X-Nexus-Management-Token`) |
| 403 `cross_origin_refused` | Call from the local desktop or a local tool, not a web page |
| Records gone after restart | The runtime ran without a state file, so the log was in memory only |

## 8. Test evidence

DIAG-5 (desktop tab): [`2026-12-07_074609Z_claude-ui_bb6e3b9`](../../HistoryTest/runs/2026-12-07_074609Z_claude-ui_bb6e3b9/RUN.md): claude-ui typecheck, i18n check and 343 unit
tests (incl. `tests/diagnostics.test.ts`: hostile records dropped, no body forwarded, delete is a confirmed action,
honest preview) and the desktop core's 333 tests (incl. regenerated parity fixtures) passed.

[`2026-12-07_073607Z_diagnostics_e64a958`](../../HistoryTest/runs/2026-12-07_073607Z_diagnostics_e64a958/RUN.md): runtime lib 963 passed (incl. 4 `diagnostics_store` unit tests and the
23-entry registry), `tests/diagnostics_routes.rs` 1 passed (off by default, numbers only, 401/403 on all routes,
export redaction, delete).

DIAG-2/3 (2026-12-07): `energy.rs` (4 tests: package sum with wrap, sub-zones skipped, hostile names, root-only and missing counters), `energy-measure` CLI smoke and the archive's energy keys in [`2026-12-07_081254Z_diagnostics_a37aedc`](../../HistoryTest/runs/2026-12-07_081254Z_diagnostics_a37aedc/RUN.md): nexus-ollama lib 146, bench_archive 19 passed; Windows type-check clean. This container has no RAPL, so a real reading waits for a Linux machine with a readable counter (or a wall meter on the PC).
