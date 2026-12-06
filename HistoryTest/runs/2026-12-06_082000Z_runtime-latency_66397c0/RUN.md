# 2026-12-06_082000Z_runtime-latency_66397c0 — LAT round 2: parallel thresholds, shards per thread, grouped projections (cloud A/B)

- **Date (UTC) / duration:** 2026-12-06T08:20:00Z / not recorded
- **Requested by / task or thread:** Find latency improvements across source code
- **Commit / branch / PR:** 66397c06eceed981f793406b574fab2975902d99 / not recorded
- **Area / components under test:** runtime-latency (bench test)
- **Machine:** cloud container

## What was tested and why

Which round-2 candidates are faster: matvec serial/parallel threshold with the spin pool (LAT-21), attention split threshold (LAT-22), grouped q/k/v and gate/up dispatch (LAT-8). Same build, env switches, interleaved runs.

## How it was run

latency_lab LAT_ONLY=decode (64-token greedy after a short prompt, median of 3 per run) and the full lab for the attention sweep; SmolLM2 135M Q8_0 and Qwen2.5 0.5B Q8_0; 4 vCPU cloud box; scripts in results (sweep_min.sh, ab2.sh, ab3.sh). Runs used the working tree that became 66397c06; the only later differences are the grouped-projection default (measured here via the env switch) and comments.

Only a written report of this run is available here: the raw logs are not in this folder.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Matvec threshold 32 Ki: SmolLM2 decode 44.0 -> 75.2 tok/s (4 interleaved rounds; 48.6 -> 82.2 in the 5-round sweep), Qwen 17.5 both. 512-token prefill unchanged. Attention 1<<14 vs 1<<18: SmolLM2 long decode 49.5 vs 43, 1578-token prefill 8.3 vs 9.2 s; Qwen 1579-token prefill 17.4 vs 19.5 s (2 runs, noisy). Grouped projections: 87.8 vs 87.9 (SmolLM2), 18.0 vs 17.9 (Qwen): no gain. One token hash per model in every run (identical tokens).

passed not counted, failed not counted, skipped not counted.

## Failures and analysis

None recorded.

## Verdict: pass

No reason recorded.

## How to reproduce

Check out commit `66397c06ecee` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/SUMMARY.md`: result file
- `results/ab2.sh`: result file
- `results/ab2.txt`: result file
- `results/ab3.sh`: result file
- `results/ab3.txt`: result file
- `results/summary.txt`: verdict, counts, exit code and duration
- `results/sweep_min.sh`: result file
- `results/sweep_min.txt`: result file

Check this folder: `python3 scripts/history_test.py verify 2026-12-06_082000Z_runtime-latency_66397c0`
