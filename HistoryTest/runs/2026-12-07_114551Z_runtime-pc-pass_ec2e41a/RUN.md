# 2026-12-07_114551Z_runtime-pc-pass_ec2e41a — PC pass: Windows desktop click-through (direct-load chat, Try a sweep) + sweep benchmarks on Gemma 4 E2B and 26B

- **Date (UTC) / duration:** 2026-12-07T11:45:51Z / 7164.0 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** ec2e41a3f88cf56efa141a244a9430e32b969981 / not recorded
- **Area / components under test:** runtime-pc-pass (e2e test)
- **Machine:** user PC (Windows)

## What was tested and why

Owner's Windows PC, CPU only: release builds, desktop click-through --only the two 2026-12-07 checks, sweep_bench_http.py through the desktop's route on E2B (7 configs x 7 questions) and 26B-A4B (2 x 3), 26B chat-template check.

## How it was run

Remote Control in a detached worktree on A:; see artifacts/report.md

Only a written report of this run is available here: the raw logs are not in this folder.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Click-through 4/4. E2B sweep: doubling 7/7 at 7.3% of full-sweep prompt tokens; ranked_k4 6/7 (one false stop); one-shot 7/7. 26B: 6/6. Peak 35.2 GiB.

passed 4, failed 0, skipped not counted; duration 7164.0 s.

## Failures and analysis

None recorded.

## Verdict: pass

No reason recorded.

## How to reproduce

Check out commit `ec2e41a3f88c` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/report.md`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-07_114551Z_runtime-pc-pass_ec2e41a`
