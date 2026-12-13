# 2026-12-13_132703Z_runtime-pool-osub_ba50ab8 — BSL-OSUB: spin pool on shared CPUs (two runtimes, busy loops, cargo build), yield fix

- **Date (UTC) / duration:** 2026-12-13T13:27:03Z / not recorded
- **Requested by / task or thread:** thread: Plan Basalt speed optimizations (coordinator finding from run 2026-12-13_100600Z_runtime_83884e5)
- **Commit / branch / PR:** ba50ab87 / not recorded
- **Area / components under test:** runtime-pool-osub (bench test)
- **Machine:** cloud container

## What was tested and why

The default spin worker pool was reported to collapse when the CPU was shared (eval crawled for over an hour; rayon fine). Reproduce, fix, and measure speed on an idle machine, with two/three runtimes at once, beside busy-loop processes and beside a cargo build.

## How it was run

Scripts in results/ (bench.sh, bench2.sh, bench3.sh). Old binary 3f5767ba vs fixed binary with NEXUS_POOL_YIELD all/idle/0 and NEXUS_POOL_YIELD_US sweep; one request per measurement; cloud single runs vary about 25%, so repeated where it mattered.

Only a written report of this run is available here: the raw logs are not in this folder.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Reproduced with two runtimes on 4 vCPU: pure spin 16-19 tok/s total vs rayon 26-32. Fix (yield after 50 us, default all): 33-38 tok/s; idle machine unchanged (~29 tok/s both). Beside 4 busy loops: pure spin 11-13, yield 7-9, rayon 5. A cargo build alone did not reproduce the collapse (spin 115 s vs rayon 140 s). Unit tests 19/19 and batch identity 3/3. Full numbers results/measurements.txt.

passed 2, failed 0, skipped not counted.

## Failures and analysis

Trade-off kept: beside plain busy non-NEXUS processes the yielding pool is slower than the old pure spin (those processes get the CPU). NEXUS_POOL_YIELD=0 restores the old behaviour.

## Verdict: pass

No reason recorded.

## How to reproduce

bash results/bench3.sh two 2 NEXUS_MATVEC_POOL=spin NEXUS_POOL_YIELD=0; then without NEXUS_POOL_YIELD

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/results/bench.sh`: result file
- `results/results/bench2.sh`: result file
- `results/results/bench3.sh`: result file
- `results/results/measurements.txt`: result file
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 3 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-13_132703Z_runtime-pool-osub_ba50ab8`
