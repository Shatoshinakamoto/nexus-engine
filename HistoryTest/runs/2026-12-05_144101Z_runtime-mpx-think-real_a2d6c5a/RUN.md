# 2026-12-05_144101Z_runtime-mpx-think-real_a2d6c5a — Think longer (minimum thinking budget) on Qwen3-0.6B, six short counting questions

- **Date (UTC) / duration:** 2026-12-05T14:41:01Z / 2140.5 s
- **Requested by / task or thread:** Mid-prompt extensions thread, MPX-7
- **Commit / branch / PR:** a2d6c5affbfe3f1a65430b26f2a2721408694b99 (plus uncommitted changes) / not recorded
- **Area / components under test:** runtime-mpx-think-real (e2e test)
- **Machine:** cloud container

## What was tested and why

MPX-7: greedy Qwen3-0.6B Q8_0 answers six short questions (letter counts, a decimal subtraction, days in two months) with no thinking budget and with budgets of 512 and 1024 tokens. Checks that a budgeted run equals the unbudgeted one up to its first cue, that a closed thinking block reached the budget or used cues, and records thinking length, cues and whether the final number is right (an answer whose thinking never closed counts as wrong).

## How it was run

NEXUS_REAL_THINK_MODEL=<models>/qwen3-0.6b-gguf/Qwen3-0.6B-Q8_0.gguf (Qwen/Qwen3-0.6B-GGUF, pinned in scripts/real/models.lock.json, not committed), NEXUS_REAL_THINK_BUDGETS=512,1024, NEXUS_REAL_THINK_MAX=2048, release build, 4 CPU cores.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 1, failed 0, skipped 0 (tests); exit code 0; duration 2140.5 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `a2d6c5affbfe` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-05_144101Z_runtime-mpx-think-real_a2d6c5a`
