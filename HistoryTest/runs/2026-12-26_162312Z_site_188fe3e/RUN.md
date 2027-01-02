# 2026-12-26_162312Z_site_188fe3e — Example programs of the public site against a fresh runtime

- **Date (UTC) / duration:** 2026-12-26T16:23:12Z / 10.5 s
- **Requested by / task or thread:** Update all project sites and visual labs
- **Commit / branch / PR:** 188fe3e2ab060df705e59ce6e08c6847d14b2d60 / not recorded
- **Area / components under test:** site (e2e test)
- **Machine:** cloud container

## What was tested and why

The five example programs and the live panel of the public site are clicked through in Chromium: chat, streamed chat, a message into a running answer, search by meaning, a long document, and a live request.

## How it was run

Release build of nexus-runtime from main de49b758b, Qwen2.5 0.5B Instruct q4_k_m, 4 processor cores, site served with its production headers on 127.0.0.1.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 10.5 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `188fe3e2ab06` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_162312Z_site_188fe3e`
