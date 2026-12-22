# 2026-12-22_083548Z_runtime-nxdb49-heal-real_186a3aa — NXDB-49-3 quick model + Heal vs best source vs from scratch

- **Date (UTC) / duration:** 2026-12-22T08:35:48Z / 2184.3 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 186a3aa849c37e1d48bcf162f484357665574f58 / not recorded
- **Area / components under test:** runtime-nxdb49-heal-real (eval test)
- **Machine:** cloud container

## What was tested and why

store depth grow of Qwen2.5-0.5B-Instruct F16 (24->30 layers) healed with one LoRA round (40 steps x 4 rows x 96 tokens), vs the source with and without the same round, vs a seeded random model of the same shape with the same round; held-out next-token loss on unseen code files

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 1, failed 0, skipped 0 (tests); exit code 0; duration 2184.3 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `186a3aa849c3` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_083548Z_runtime-nxdb49-heal-real_186a3aa`
