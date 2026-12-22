# 2026-12-22_125605Z_distil_a4f105a — Pilot for the long lesson: 300 steps at learning rate 0.00005, Qwen2.5-1.5B teaches Qwen2.5-0.5B, 20 held-out answers

- **Date (UTC) / duration:** 2026-12-22T12:56:05Z / 4229.3 s
- **Requested by / task or thread:** distillation thread
- **Commit / branch / PR:** a4f105ab725fa5dac1eb064e325ea6463cc5fbf3 / not recorded
- **Area / components under test:** distil (eval test)
- **Machine:** cloud container

## What was tested and why

How large the adapter gets at the learning rate planned for the long lesson on the PC. The verifier refuses an adapter that changes a weight matrix by more than 5 %; after 60 steps at 0.0002 the largest change was 0.0214. This run trains 300 steps (30 % of the planned 1,000) at 0.00005 and reads largest_change, the held-out loss and the answers on 20 held-out questions. Pass rule fixed beforehand: the adapter is kept (--need kept).

## How it was run

scripts/real/dst_long_lesson.py with the release nexus-runtime built at this commit, on 4 vCPU without GPU. Rows: dst_rows_gsm8k.py --heldout 60 --train 600 (the first run's files). Models pinned by SHA-256. Benchmark items: GSM8K test items, sha256 65ec5cf4.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 4229.3 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `a4f105ab725f` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.json`: result file
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_125605Z_distil_a4f105a`
