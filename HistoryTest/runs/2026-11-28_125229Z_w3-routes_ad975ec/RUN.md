# 2026-11-28_125229Z_w3-routes_ad975ec — RR-W3-050..066 live merge/consent routes and the D10 switch

- **Date (UTC) / duration:** 2026-11-28T12:52:29Z / 0.4 s
- **Requested by / task or thread:** w3-merge-quantize-train
- **Commit / branch / PR:** ad975ec377edba11685405e4162651034313d928 / claude/project-thread-evso16
- **Area / components under test:** w3-routes (e2e test)
- **Machine:** cloud container

## What was tested and why

Start nexus-runtime serve, drive the merge job route (gate, refusal honesty) and the training consent check with the D10 safeguard switch on and off.

## How it was run

tests/real/merge/live_routes.py target/release/nexus-runtime

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 11, failed 0, skipped not counted; exit code 0; duration 0.4 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `ad975ec377ed` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-28_125229Z_w3-routes_ad975ec`
