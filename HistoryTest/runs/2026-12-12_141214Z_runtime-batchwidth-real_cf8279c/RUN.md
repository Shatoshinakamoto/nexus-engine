# 2026-12-12_141214Z_runtime-batchwidth-real_cf8279c — PRC-45b batch width on SmolLM2-135M Q8 (cloud 4 vCPU)

- **Date (UTC) / duration:** 2026-12-12T14:12:14Z / 37.2 s
- **Requested by / task or thread:** claude
- **Commit / branch / PR:** cf8279c175acd6f5bced667995f894aa3557fc5b / not recorded
- **Area / components under test:** runtime-batchwidth-real (bench test)
- **Machine:** cloud container

## What was tested and why

nexus-fit --batch-width: c(W) one sequence W=1..8, Fibonacci batch-width search over 1..16 vs an exhaustive sweep of all 16 widths, twice; model SmolLM2-135M-Instruct compiled to Q8_0 .nexus (not committed)

## How it was run

nexus-fit --batch-width --model target/smol-q8.nexus --max-batch 16 --exhaustive --json (x2), release build of this commit

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 37.2 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `cf8279c175ac` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_141214Z_runtime-batchwidth-real_cf8279c`
