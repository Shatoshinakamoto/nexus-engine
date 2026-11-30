# 2026-11-30_051103Z_growth-limits_e1e2514 — growth-limits CLI smoke: set, env override, clear, refusals, fail-closed grow

- **Date (UTC) / duration:** 2026-11-30T05:11:03Z / 0.1 s
- **Requested by / task or thread:** thread: Add growth size caps
- **Commit / branch / PR:** e1e2514fc7d3ada9b580b3a613734f974cad84b7 / claude/project-thread-gaexpa
- **Area / components under test:** growth-limits (e2e test)
- **Machine:** cloud container

## What was tested and why

The real nexus-runtime binary: the growth-limits command writes and reads the policy, env overrides apply, bad values and symlinked files are refused, and a broken policy stops grow before it reads the plan.

## How it was run

bash gl_cli_smoke.sh target/debug/nexus-runtime (script archived under projects/input); temp policy file only

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 9, failed 0, skipped not counted; exit code 0; duration 0.1 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `e1e2514fc7d3` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `projects/input/gl_cli_smoke.sh`: test project as it was given to the test
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-30_051103Z_growth-limits_e1e2514`
