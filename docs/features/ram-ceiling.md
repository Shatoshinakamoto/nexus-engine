# RAM ceiling for slice plans (fourth mode CAP-423)

Added 2026-12-07. Code: `crates/nexus-runtime/src/ram_ceiling.rs`; used by `POST /v1/nexus/slices/configure`
and `POST /v1/nexus/sweeps/start` (`server.rs`).

## 1. Overview
A slice-swarm plan (`M` concurrent slices of `#B` billion parameters sharing one core trunk) can ask for more
RAM than the machine has. Before a plan is configured or a sweep starts, the runtime reads the RAM the OS
reports as available now and keeps the plan under 70% of it, scaling the plan down or refusing it, so the OS
never has to kill the process.

## 2. How it works
1. `available_ram_mb()` reads `avail_phys` from `nexus_ollama::big_model::mem_sample` (Linux
   `MemAvailable`, or what is left of [the container's own limit](memory-limits.md) when that is less; Windows
   `GlobalMemoryStatusEx`).
2. Ceiling = 0.70 x available. If the OS gives no reading, the ceiling is 0.70 x 1 GiB (fail closed).
3. While the plan's `total_active_ram_mb` (shared trunk + M arenas + M x 16 MB state, `fourth_mode.rs`) is
   above the ceiling: halve `#B` (core trunk never larger than the slice) down to 0.05B, then lower `M`.
4. If one 0.05B slice still does not fit, the request is refused with a message that names both numbers.
5. `slices/configure` returns the granted allocation and an `x-nexus-ram-ceiling` header
   (`scaled_down`, `ceiling_mb`, `requested_ram_mb`); `sweeps/start` starts the granted plan and returns
   `ram_ceiling` (requested, granted, numbers used).

Example from a development run of the contract test with `--nocapture` (about 14.7 GB available): a 64 x 8B plan over a 600B model was granted as
64 x 1B, needing 9,741 MiB under a ceiling of about 10,300 MiB.

## 3. How it is secure
| Threat | Control | Reference |
|---|---|---|
| Plan larger than memory -> OOM kill | plan bounded by 70% of measured free RAM | CWE-770, CWE-400, NIST SC-6 |
| Unknown free RAM treated as unlimited | 1 GiB fallback budget | NIST SC-24 (fail closed) |
| Arithmetic on hostile numbers | `compute_allocation` validates finiteness and `M <= 64`; the loop is bounded | CWE-20, CWE-190 |

## 4. How to use it
Nothing to configure. Read `x-nexus-ram-ceiling` (configure) or `ram_ceiling` (sweep start) to see whether
the plan was scaled.

## 5. Dependencies
None new.

## 6. Limitations & known risks
- The plan's RAM figure is the allocation formula, not a measurement of a running 600B swarm; the real run
  under memory pressure is PC check FM-PC-XI-7.
- Free RAM can drop after the check (another program starts); the check is per request, not continuous.

## 7. Troubleshooting
- `slice plan refused: even 1 x 0.05B needs ...`: free memory or use a smaller model.

## 8. Test evidence
`cap423_ram_ceiling_scales_slice_plans` in `crates/nexus-runtime/tests/fourth_mode_cap_contracts.rs`;
run [`2026-12-07_231521Z_fourth-mode-caps_ed27f62`](../../HistoryTest/runs/2026-12-07_231521Z_fourth-mode-caps_ed27f62/RUN.md).
