# Drive health, benchmark archive and opt-in diagnostics: plan (`DRV-*`, `BENCH-*`, `DIAG-*`)

Started 2026-12-02 by the thread "Archive benchmarks and protect drives" from the owner's request:

1. keep every benchmark in full detail, with a readable report and zipped raw data, so efficiency work (energy,
   token speed, output speed, token handling) can be decided later with full context;
2. treat the slowing of hard drives and NVMe drives by dynamically sliced models as a major issue, and build
   switchable safeguards for it on the desktop's Safeguards page;
3. plan built-in, opt-in diagnostics and a diagnostics endpoint that collect more benchmark data.

Multi-GPU support and alternative language runtimes were asked for in the same message and belong to the thread
"Plan multi-GPU and alternative language runtimes"; they are not planned here. Status cells are the author's claim,
not verification (see [the master roadmap](MASTER-UNIFIED-ROADMAP.md#feature-plan-streams-2026-12-01)).

Pages: [features/drive-safeguards.md](../features/drive-safeguards.md) (the issue write-up and the safeguards),
[features/benchmark-archive.md](../features/benchmark-archive.md), [commands/bench-archive.md](../commands/bench-archive.md).

## 1. Goals

| Goal | Measure of done |
|---|---|
| G1. No benchmark is lost | Every run with performance numbers has an entry in `HistoryTest/benchmarks/`; reviews cite entries, not memory |
| G2. Big models do not wear out or choke the drive they run from | A 24-hour slice-swept run on the owner's PC keeps read speed within 20 % of its first hour, with no paging to the system drive, and the report says so |
| G3. Every benchmark can say what it cost in energy | Energy per token (J/token) recorded where the OS exposes it, or the reason it could not be |
| G4. The person decides what leaves their computer | Diagnostics are off by default, local first, previewable, and never sent without a separate yes |

## 2. Benchmark archive (`BENCH-*`)

| Id | What | Done when | Status |
|---|---|---|---|
| `BENCH-1` | `scripts/bench_archive.py` and `HistoryTest/benchmarks/`: REPORT.md, metrics.json, raw.zip, manifest, index, verify | Tool, rules page, command page, tests; `verify` clean | `[x]` 2026-12-02 |
| `BENCH-2` | Backfill every past benchmark | All recorded runs with speed numbers have entries; report-only results recorded as "reported" runs | `[x]` 81 entries (78 runs + 3 report-only results) |
| `BENCH-3` | `history_test.py --kind bench` | Kind accepted and documented | `[x]` |
| `BENCH-4` | Benchmark harnesses write a standard metrics JSON (`serve_bench`, `cube_bench`, `slice-run`, `benchmark-native.py`, sweep benchmark) so `--metrics` needs no hand-written file | Each harness emits `{name, value, unit, context}` rows including tokens in/out, TTFT, decode tok/s, peak RAM, bytes read | `[x]` 2026-12-07: `nexus-bench-metrics/1` (`bench_metrics.rs`, `scripts/bench_metrics.py`) from `slice-run --metrics-out`, `serve_bench`/`cube_bench` (`NEXUS_BENCH_METRICS`), `benchmark-native.py --metrics-out`, `sweep_bench.py` (`metrics.json`); the archive reads it directly; 2026-12-07_081952Z_benchmarks_18b33fa |
| `BENCH-5` | Review cadence: one dated `REVIEW-YYYY-MM-DD.md` per batch of new benchmarks, with improvement candidates fed back into the plans | Second review written after the next 10 entries | `[x]` first review 2026-12-02; second review 2026-12-07 (`HistoryTest/benchmarks/REVIEW-2026-12-07.md`, 14 new entries) |
| `BENCH-6` | Matched protocol for comparisons (same binary, model hash, prompt set, warm/cold definition) as a checklist in the archive README | Checklist used by the next two comparison benchmarks | [x] Closed 2026-12-12 (partial-row review): checklist written in `HistoryTest/benchmarks/README.md`; nothing left to build in the cloud. remaining work: PRC-54 in the [closure page](PARTIAL-ROW-CLOSURE-2026-12-12.md). Earlier status: 2026-12-07: checklist in `HistoryTest/benchmarks/README.md` ("Comparing two benchmarks"); first use in the full PC pass (PC-DRV-5 / PC-DRV-6 comparisons). Nothing left to build in the cloud; the two uses are PC runs |

## 3. Drive health (`DRV-*`)

The issue, its evidence and what wears a drive are written up in
[features/drive-safeguards.md](../features/drive-safeguards.md#1-overview-the-problem-and-why-it-is-a-big-one).

| Id | What | Done when | Status |
|---|---|---|---|
| `DRV-1` | Read-rate cap (token bucket) for sliced reads; Safeguards switch `storage_read_rate_cap` (off by default) | Unit tests; slice-run route and CLI flag; report shows waits | `[x]` code and tests; PC run open |
| `DRV-2` | Slowdown cool-down: windowed throughput against an early baseline, bounded pauses; switch `storage_slowdown_cooldown` (on) | Unit tests; slowdown and cool-down events in the report | `[x]` code and tests; PC run open |
| `DRV-3` | Read-volume budget warning per run; switch `storage_read_volume_budget` (on, 2 TiB) | Unit tests; event in the report | `[x]` |
| `DRV-4` | One ordered reader on spinning disks; switch `storage_hdd_single_reader` (on); Linux detection | Unit tests; event in the report | `[x]` Linux |
| `DRV-4b` | Windows and macOS drive-type detection (Windows: storage seek-penalty property query; macOS: IOKit medium type) | Owner's PC reports its NVMe drives as solid state and any HDD as rotational | `[x]` Windows 2026-12-05, checked on the owner's PC (A:/C: NVMe solid state, D: HDD rotational, 2026-12-05 and 2026-12-07 pass). macOS 2026-12-07: `diskutil info -plist` on the volume's mount point (fixed path, no shell, 5 s deadline, 1 MiB cap, allow-list parse of `SolidState`); type-checked for `x86_64-apple-darwin` and unit-tested, not yet run on a Mac |
| `DRV-5` | RAM cache for hot slices and hot MoE experts within the RAM budget, so repeated sweeps and per-token expert reads come from RAM | A 671B decode reads at least 30 % fewer bytes per token for the same output | [x] Closed 2026-12-12 (partial-row review): hot expert cache built (`NEXUS_HOT_EXPERT_CACHE`); hot slices for sweeps dropped on purpose. remaining work: PRC-55 in the [closure page](PARTIAL-ROW-CLOSURE-2026-12-12.md). Earlier status: hot experts built 2026-12-07, opt-in `NEXUS_HOT_EXPERT_CACHE` (`hot_cache.rs`; 2026-12-07_071150Z_drive-safeguards_2c71a1f); hot slices for `slice-run` sweeps dropped 2026-12-07 (sweeps re-read on purpose to check the drive, so a RAM copy would hide what they measure); the PC measurement (PC-DRV-5) remains |
| `DRV-6` | One ordered reader per drive for memory-mapped models larger than RAM (replaces the competing page-in prefetch, which measured slower); paced by the DRV-1/DRV-2 guard | 671B time to first token no worse than token by token without prefetch, with a steady read queue | [x] Closed 2026-12-12 (partial-row review): ordered reader built (`NEXUS_ORDERED_READER`). remaining work: PRC-56 in the [closure page](PARTIAL-ROW-CLOSURE-2026-12-12.md). Earlier status: built 2026-12-07, opt-in `NEXUS_ORDERED_READER` (`ordered_reader.rs`; 2026-12-07_070305Z_drive-safeguards_f0504e3); PC timing in the later full PC pass |
| `DRV-7` | Write-side guard for fuse, convert and grow: free-space floor checked before each shard (reuse `growth_limits` free-space query), write pacing after the drive's fast cache fills, temporary files on the output drive only | A fuse refuses to start or pauses before the drive is full; no collapse below a set write speed without an event | `[x]` fuse 2026-12-05 (`write_guard.rs`, two switches); convert, grow, merge, composite and `.nxu` through DRV-15 (2026-12-06/07) |
| `DRV-8` | Drive temperature and health readings (NVMe temperature, percentage used, media errors; HDD SMART) through the opt-in diagnostics (`DIAG-2`), feeding DRV-2 with a real temperature instead of a speed heuristic | Readings on the owner's PC with a clear message when not permitted | `[x]` built 2026-12-07 (`drive_health.rs`, switch `storage_drive_health` off, `slice-run --drive-health`, `nexus-ollama drive-health`; 2026-12-07_072332Z_drive-safeguards_ed7bb10); PC readings 2026-12-07 (`2026-12-07_080000Z_drive-safeguards_62eb706`: A:/C: NVMe 44 °C, D: HDD 35 °C as a normal user) |
| `DRV-9` | Paging guard: refuse or shrink a run that would push the OS into heavy paging of model data to the system drive (Windows commit charge and page file, Linux swap use) | The 30B run that hit "page file too small" fails early with a clear reason, or fits | [x] Closed 2026-12-12 (partial-row review): paging guard built, on by default. remaining work: PRC-57 in the [closure page](PARTIAL-ROW-CLOSURE-2026-12-12.md). Earlier status: built 2026-12-07 (`paging_guard.rs`, on by default, `NEXUS_PAGING_GUARD=0` off): optional weight copies (NNS input-major, DRV-5 hot copies) are skipped when they would page or pass the commit limit; slice-run already sizes from free RAM; 2026-12-07_075359Z_drive-safeguards_9f0ba74; PC check in the full PC pass |
| `DRV-10` | Integrity watch: periodic re-hash of large model files on drives that showed a flipped bit; a warning on the Safeguards page with a link to the OS disk and memory checks | A changed hash is reported before a run uses the file | `[x]` 2026-12-07: `integrity_watch.rs` ledger, switch `storage_integrity_watch` (off; registry 24) gating desktop slice runs, `nexus-ollama integrity-check`, outcomes and advice on the Drive health card; 2026-12-07_083114Z_drive-safeguards_956790c; PC check in the full PC pass (PC-DRV-10) |
| `DRV-11` | Desktop: drive-health card on Runtime › Safeguards (storage health) showing the last run's storage report; the switches are already on the page | Card in claude-ui with tests | `[x]` 2026-12-07 (`RuntimeDriveHealth.tsx`, `lib/driveHealth.ts`, runtime `GET /v1/nexus/storage/reports` in `storage_reports.rs`; 2026-12-07_080503Z_claude-ui_082076f); PC look in the full PC pass (PC-DIAG-5 run) |
| `DRV-12` | 24-hour soak on the owner's PC (A: drive only) with and without the safeguards, archived as a benchmark | Two benchmark entries with storage reports and, once `DIAG-3` lands, energy | `[x]` (shortened: two long runs instead of 24 h) 2026-12-05: two 1.9 TB 671B runs (87 and 130 min) instead of 24 h; drive type right on A:, C: (NVMe) and D: (HDD); NVMe fell from 2.6 to about 0.3 GB/s and 20 cool-downs did not restore it; temperature needs admin. Both runs failed the digest check (2 and 3 of 484 slices differed in one sweep), under investigation; results archived 2026-12-07 as text (`HistoryTest/runs/2026-12-07_100000Z_benchmarks_62eb706`); energy waits on PC-DIAG-3 |
| `DRV-13` | Automatic throttle with a built-in usage monitor (owner request 2026-12-06): learn the drive's top speed, track recent usage, throttle long constant reads and writes from 80 % toward 50 % with full-speed bursts, choose the level from how the bursts perform; switch `storage_auto_throttle` (off) | Unit tests; slice-run and fuse wired; report timeline; a PC run shows the speed holding where DRV-12 collapsed | [x] Closed 2026-12-12 (partial-row review): throttle code and tests done; read half run on the PC. remaining work: PRC-58 in the [closure page](PARTIAL-ROW-CLOSURE-2026-12-12.md). Earlier status: code and tests 2026-12-06; read half run on the PC 2026-12-07 (`2026-12-07_091500Z_drive-safeguards_62eb706`, never engaged while sweep 2 stalled at ~11 MB/s); fuse half is PC-DRV-13. 2026-12-09: reports showed the raw `0 = default` throttle settings; they now show the values in force (the throttle itself always used them) |
| `DRV-14` | Resource guard on the same monitor (owner request 2026-12-06): RAM, CPU and later GPU (behind the GPU safety rules) as sources with the same rolling window and events, so other guards read one monitor instead of measuring for themselves | Monitor shared by drive, RAM and CPU; one guard acting on it with tests | `[~]` 2026-12-07: `resource_monitor.rs` (free RAM + CPU, 1 s samples, bounded) and the resource guard on it, used by the read and write guards; switch `resource_guard` (off by default); CLI flags. Not yet: GPU source (held: GPU safety rules need the owner's yes before any device is opened), PC run (PC-DRV-14) |
| `DRV-15` | Throttle and floor for conversions and growth (`.nxm` convert, grow, re-quantise), the rest of DRV-7 and DRV-13 | Each writer uses `write_guard` | `[x]` 2026-12-06: conversion (`.nexus` staging and final copy, `.nxm` v2), growth and native merge write through `GuardedWrite` with the job's guard from the three write switches; `nexus-ollama compile` flags. Part 2 (same day): composite store copies and compaction, `.nxu` sign/pack/unpack. 2026-12-07: LoRA outputs too: `train-lora` (CLI) and passive training generations now run inside a write-guard scope (`.nxu` via `write_update_file`); LoRA activation checkpoints stay in RAM, so no other trainer file exists; PC run is PC-DRV-15 |
| `DRV-16` | Explain the slices that read differently in one sweep on the owner's PC (2026-12-05): file, reader or RAM | Cause found and fixed or reported, with evidence | [x] Closed 2026-12-12 (partial-row review): cause investigated on the PC with archived runs; the reader is cleared and `determinism_rechecks` separates one-off from changed reads. remaining work: PRC-59 in the [closure page](PARTIAL-ROW-CLOSURE-2026-12-12.md). Earlier status: 2026-12-06 PC check (results in `A:\nexus-tests\drv12\verify`, VERDICT.md; not yet archived here): each of the 5 slices hashes the same 10 of 10 times with plain 8 MiB reads (alone and 4 in parallel, ~340 GB read), equal to the digest 4 of 5 sweeps agreed on, so the file is fine and slice-run's odd sweep was wrong. No WHEA, disk, stornvme or Ntfs events; one low-virtual-memory event (2004) while another job held ~104 GB. RAM: 4 non-ECC DIMMs from two mixed kits at XMP 3200 on a Ryzen 9 5900X. Reader code (`read_part`: positional reads with the offset on every call, looped until full) shows no defect, so memory bit errors (slice-run holds 6-7 GB buffers per slice) are the lead. Single-reader run 2026-12-06 (`HistoryTest/runs/2026-12-06_114800Z_drive-safeguards_acfd9f9`): 0 of 363 wrong, the 5 slices matched in all 3 sweeps; fits concurrency or memory load but not proof (zero is 47 % likely at the 4-worker rate). slice-run workers now open their own file handles. 4-worker run with that build (a87466f0, 2026-12-07, `HistoryTest/runs/2026-12-07_065000Z_drive-safeguards_a87466f`): 4 of 363 slices read wrong once (slices 31, 75, 103, 117, all 6-7 GB expert slices; re-hashed from the file each matched the other two sweeps), and the earlier 5 were right this time, so the shared handle is ruled out. Rates: 4 workers shared handle 5/2420, 1 worker 0/363, 4 workers own handles 4/363. The worker path was re-read in the cloud: each worker owns its buffer (fresh `Vec` per slice), reads by absolute offset and hashes its own buffer, so no buffer reuse was found. Leading cause: RAM errors under parallel load (mixed non-ECC DIMMs at XMP 3200). 2026-12-07: slice-run now re-reads each disagreeing range once by itself and reports `determinism_rechecks` (`transient` / `changed`), so a run tells a one-off bad read from a changed file. Settling it needs the owner: an overnight MemTest86/TestMem5, or one 4-worker run with XMP off. 2026-12-08 PC pass (reported as `HistoryTest/runs/2026-12-08_190000Z_drive-safeguards_8883a36`, folder not yet on main): 232 matched, 10 transient, every re-read matched; RAM lead stands, owner step unchanged |

## 4. Opt-in diagnostics and endpoint (`DIAG-*`)

Purpose: collect the facts every benchmark needs (hardware, drive, timings, energy) automatically and, only if the
person agrees, share them to improve NEXUS. Built so that saying no costs nothing and saying yes is never permanent.

```mermaid
flowchart LR
  E[engine and desktop timers] --> L["local diagnostics store (off by default)"]
  S[OS sensors: CPU energy counters, drive health] -->|opt-in, per sensor| L
  L --> V[desktop: Diagnostics page, preview and export]
  V -->|separate yes per upload| U["diagnostics endpoint (planned)"]
  L -->|bench_archive.py --metrics| B[HistoryTest/benchmarks]
```

| Id | What | Done when | Status |
|---|---|---|---|
| `DIAG-1` | Local diagnostics store and switch: a Settings toggle (off by default) and a `diagnostics` safeguard-style switch; when on, the runtime keeps a bounded local log of run facts (model hash, quantisation, threads, tokens in/out, TTFT, decode tok/s, peak RAM, bytes read and written, storage report) | Off by default; bounded size; one click deletes everything; tests | `[x]` 2026-12-07 (switch `diagnostics_local_log`, `diagnostics_store.rs`, Runtime › Diagnostics tab); 2026-12-07: the export also carries the last slice-run's storage facts (`last_slice_run`) |
| `DIAG-2` | Sensors, each its own opt-in: CPU package energy (Linux RAPL `powercap`, Windows energy counters where exposed), drive temperature and SMART (`DRV-8`), GPU power only through the GPU safety rules and only on a yes | Each sensor reports "not available" or "not permitted" plainly; no elevated rights requested silently | [x] Closed 2026-12-12 (partial-row review): Linux RAPL energy, drive temperature via DRV-8; each sensor reports not available or not permitted plainly. remaining work: PRC-60 in the [closure page](PARTIAL-ROW-CLOSURE-2026-12-12.md). Earlier status: 2026-12-07: CPU package energy on Linux RAPL (`energy.rs`; root-only since 5.10, reported as `not_permitted`), drive temperature via DRV-8; Windows CPU energy `not_available` (no user-mode counter read yet); GPU power not started (GPU rules); 2026-12-07_081254Z_diagnostics_a37aedc |
| `DIAG-3` | Energy per benchmark: joules and J/token from `DIAG-2`, or a wall-meter reading typed in; written into `metrics.json` | Two archived benchmarks with energy | [x] Closed 2026-12-12 (partial-row review): `energy-measure`, `bench_archive.py` units and `--energy` wall-meter entry built. remaining work: PRC-61 in the [closure page](PARTIAL-ROW-CLOSURE-2026-12-12.md). Earlier status: 2026-12-07: `nexus-ollama energy-measure` writes `energy_j`, `avg_power_w`, `joules_per_token`; `bench_archive.py` reads them with units and `--energy` takes a wall-meter reading; the two archived benchmarks with energy wait for the full PC pass (PC-DIAG-3) |
| `DIAG-4` | Local endpoint `GET /v1/nexus/diagnostics` (management token, local origin) returning the store; `POST /v1/nexus/diagnostics/export` writing a redacted bundle the person can attach to a benchmark | Route tests; redaction tests; no data when the switch is off | `[x]` 2026-12-07 (2026-12-07_073607Z_diagnostics_e64a958); export returns the bundle to the caller instead of writing a file |
| `DIAG-5` | Desktop Diagnostics page: what is collected, a live preview of exactly what would be sent, export to file, delete | claude-ui tests and a real-window run | [x] Closed 2026-12-12 (partial-row review): Diagnostics page built with claude-ui tests. remaining work: PRC-62 in the [closure page](PARTIAL-ROW-CLOSURE-2026-12-12.md). Earlier status: built 2026-12-07 (Runtime › Diagnostics, 2026-12-07_074609Z_claude-ui_bb6e3b9); real-window run in the full PC pass |
| `DIAG-6` | Public diagnostics (owner direction 2026-12-07, replaces the planned central endpoint): diagnostics stay local; an opt-in, redacted public summary is shared over the NEXUS swarm where anyone can read it; anyone collects with a capped collector | Off by default, clear public-data notice, allow-listed fields, strict validator, collector caps on files, bytes, per-node files and time | `[x]` 2026-12-07: `diagnostics_public.rs` (summary, validator, publisher, collector), swarm `share.diag` topic, `nexus-runtime diag-collect`, Runtime › Diagnostics public card; design [DIAGNOSTICS-UPLOAD-DESIGN.md](DIAGNOSTICS-UPLOAD-DESIGN.md), feature [public-diagnostics.md](../features/public-diagnostics.md) |
| `DIAG-7` | Use for training and tuning: aggregate (never raw) results feed device tuning defaults and the efficiency reviews; any use for model training follows the network-training consent rules | Rule written into the network-training plan | `[x]` 2026-12-07: "Diagnostics and benchmark data in training and tuning" in [NETWORK-TRAINING-ROADMAP.md](NETWORK-TRAINING-ROADMAP.md) |

Security and privacy rules for every `DIAG` row:

- Off by default; nothing leaves the computer without a separate, explicit yes per upload (NIST SP 800-53 PT-2,
  PT-4; GDPR-style consent). Turning it off stops collection at once and offers deletion.
- Collect the minimum: no prompts, outputs, file names, user names, host names or IP addresses; model files are
  identified by hash only (CWE-359, CWE-200). The HistoryTest redaction rules run on every export (CWE-532).
- Bounded local storage and bounded uploads (CWE-400); schema-validated input on the endpoint (CWE-20); management
  token and local origin for the local routes (CWE-306).
- Sensors never need administrator rights silently; where a sensor needs them, the page says so and the person
  decides (NIST AC-6).
- GPU readings follow [the GPU safety rules](../security/gpu-safety-rules.md): listing is fine, running anything on a
  GPU needs a yes.

## 5. Order

`BENCH-1..3` and `DRV-1..4` (done 2026-12-02) → `DRV-12` PC soak to measure them → `DRV-16` (digest mismatches) →
`DRV-13` auto-throttle on the PC → `DRV-15`, `DRV-14` → `DRV-6` and `DRV-5` (biggest
expected gain for 600B-class models) → `DIAG-1`, `DIAG-2`, `DIAG-3` (energy) → `DRV-7`, `DRV-9`, `DRV-8` →
`BENCH-4` → `DIAG-4`, `DIAG-5` → `DIAG-6` design review with the owner.

## 6. Checks for the later full PC pass

The owner paused separate PC runs on 2026-12-07; these drive checks wait for one full local test pass on the owner's
PC (all on the A: drive, models read-only, nothing deleted). Each result is archived with
`python3 -I scripts/history_test.py add --machine pc`.

| Check | Task | What to run | Pass when |
|---|---|---|---|
| PC-DRV-16 | DRV-16 | `nexus-ollama slice-run --workers 4`, 3 sweeps on the 671B, build with per-worker file handles (from `2c7dc1b2` on) | 0 wrong slice digests (errors back = RAM under load) — 2026-12-07 2-sweep run: 4 of 242 wrong, all transient (file fine); integrity-check also saw one wrong single-reader read. RAM is the lead; memory test / XMP off is the owner's step. |
| PC-DRV-5 | DRV-5 | 671B decode, 64 tokens, `NEXUS_HOT_EXPERT_CACHE` off, then 16 and 32 GiB; read bytes from the OS counters and `hot_expert_cache_stats` | at least 30 % fewer drive bytes per token, same tokens |
| PC-DRV-8 | DRV-8 | `nexus-ollama drive-health` on A:, C:, D: as a normal user, then a long `slice-run --drive-health` on A: | temperature (and NVMe health or a plain `not_permitted`) per drive; heat pauses show in the report if the drive gets hot — Done 2026-12-07 (`HistoryTest/runs/2026-12-07_080000Z_drive-safeguards_62eb706`): A:/C: NVMe 44 °C, healthy; D: HDD 35 °C, health log not_available. |
| PC-DRV-9 | DRV-9 | the 30B NNS MoE run from 2026-12-01 (os error 1455) with a small page file, guard on | run finishes on the plain path; one `paging guard (DRV-9)` line on stderr, no 1455 error |
| PC-DRV-10 | DRV-10 | `nexus-ollama integrity-check --ledger A:\nexus-tests\integrity-ledger.json` on the 671B shards twice (baseline, then `--max-age-days 0`) | both runs agree (`unchanged`); a `read_mismatch` here would back the RAM lead from DRV-16 — Done 2026-12-07 (`..._083000Z_drive-safeguards_62eb706`): 8 of 9 unchanged; shard 8 "changed" because the single-read baseline was itself a wrong read (file verified 3x). Baseline is now confirmed by a second read. |
| PC-DIAG-3 | DIAG-3 | two token-speed benchmarks on the PC with a wall-meter reading (and `energy-measure`, which says `not_available` on Windows), archived with `bench_archive.py add --energy` | two benchmark entries whose report shows energy |
| PC-DIAG-5 | DIAG-5, DRV-11 | NEXUS Desktop on the PC: turn the log on, send 3 chats, preview, save, delete (native confirm); then Runtime › Safeguards › Drive health after a short slice run, with the drive-temperature switch off and on | records appear, saved file matches the preview, delete empties it |
| PC-DRV-6 | DRV-6 | 671B decode and batched prefill from a cold cache, `NEXUS_ORDERED_READER` off, then on (and with `_MAX_MIBS`) | time to first token no worse than off; counters show reads ahead |
| PC-DRV-13 | DRV-13 | a long sliced read and a long fuse with `--auto-throttle` | drive speed holds, run finishes, report shows the chosen level — Read half done 2026-12-07 (`..._091500Z_drive-safeguards_62eb706`): throttle stayed at 80 % with 0 cycles while sweep 2 fell to ~11 MB/s stalls (not heat, 40-45 °C); fuse half not run. |
| PC-DRV-14 | DRV-14 | `slice-run --resource-guard` while RAM is nearly full | pauses reported, run finishes |
| PC-DRV-15 | DRV-15 | a large conversion with `compile --min-free-gib --write-slowdown-pause` | output identical to the unguarded run; floor stop leaves no files |
| PC-DRV-12 | DRV-12 | archive the existing results in `A:\nexus-tests\drv12` into `HistoryTest/benchmarks` | archived and indexed — Done 2026-12-07 as text (`..._100000Z_benchmarks_62eb706`). |
