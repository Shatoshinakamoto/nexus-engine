# 2026-12-07_072332Z_work-loop-real_b1f13d3 — CWF-10 real: local models run the 3-thread work loop (Qwen2.5-Coder 1.5B Q8_0, Qwen2.5 0.5B Q8_0), re-run

- **Date (UTC) / duration:** 2026-12-07T07:23:32Z / 76.4 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** b1f13d38a6dbdfd2da74bb738fce93e4caac3426 / not recorded
- **Area / components under test:** work-loop-real (integration test)
- **Machine:** cloud container

## What was tested and why

Does a local model, as coordinator plus two workers, finish a two-file task with the approved check passing?

## How it was run

nexus-runtime serve (release, CPU, 127.0.0.1:11500) with both GGUF files; scripts/work_loop_e2e.py BINARY --real ENDPOINT MODEL for each; scripts/work_loop_show.py prints each report

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 76.4 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `b1f13d38a6db` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `NOTES.md`: dated notes and corrections added to this run
- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-07_072332Z_work-loop-real_b1f13d3`
