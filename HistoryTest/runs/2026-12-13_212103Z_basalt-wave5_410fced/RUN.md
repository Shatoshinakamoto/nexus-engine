# 2026-12-13_212103Z_basalt-wave5_410fced — BSL-13 route tail skip: worst-case LCB + KL, memory-capped speed (Granite 4.0 H Tiny MoE)

- **Date (UTC) / duration:** 2026-12-13T21:21:03Z / not recorded
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 410fced8 / not recorded
- **Area / components under test:** basalt-wave5 (bench test)
- **Machine:** cloud container

## What was tested and why

Opt-in lossy MoE route tail skip (NEXUS_ROUTE_TAIL_SKIP). Gate: LCB paired delta + KL (worst case), tok/s under memory pressure.

## How it was run

LCB v6 smoke first 8 problems, native serve, temp 0, 768 tokens: off vs on/none vs R=4/none (lcb/). examples/bsl13_route_fidelity granite scripts/lcb/nexus_lcb.py 256 64 0,4,3 (fidelity.txt). Memory cgroup v1 limit 2500 MB, nexus-runtime run 48 tokens, off vs on vs 4 vs 3 with os residency (cg_2500*.txt). Lib tests 1422 pass.

Only a written report of this run is available here: the raw logs are not in this folder.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Worst case: KL on 0.016 (top-1 87.5%), R4 0.049 (87.5%), R3 0.130 (82.8%). LCB 62.5 -> 50.0% for on and R4 (1 of 8 problems lost). Memory cap 2.5 GB, os residency: on dropped 3.2% of entries, 2.52 vs 2.38-2.41 tok/s; R3 dropped 9.4%, 2.62 tok/s. Single runs.

passed 1422, failed 0, skipped not counted.

## Failures and analysis

Lossy as expected; speed gain small on this small-expert model; single runs (noise ~5%).

## Verdict: partial

No reason recorded.

## How to reproduce

see command and RUN; cgroup script needs root and cgroup v1 memory controller

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/archive/cg_2500.txt`: result file
- `results/archive/cg_2500b.txt`: result file
- `results/archive/fidelity.txt`: result file
- `results/archive/lcb/rt_none_k1.jsonl`: result file
- `results/archive/lcb/rt_none_k1.results.jsonl`: result file
- `results/archive/lcb/rt_none_r4.jsonl`: result file
- `results/archive/lcb/rt_none_r4.results.jsonl`: result file
- `results/archive/lcb/rt_off.jsonl`: result file
- `results/archive/lcb/rt_off.results.jsonl`: result file
- `results/archive/tests.log`: result file
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-13_212103Z_basalt-wave5_410fced`
