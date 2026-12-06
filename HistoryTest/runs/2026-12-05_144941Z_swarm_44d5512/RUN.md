# 2026-12-05_144941Z_swarm_44d5512 — SWM-13 PC: nexus-stuns Windows clean stop (Ctrl-Break and Ctrl-C)

- **Date (UTC) / duration:** 2026-12-05T14:49:41Z / 11.2 s
- **Requested by / task or thread:** SWM-13 PC half
- **Commit / branch / PR:** 44d551294b4823664ddabddb343fefcd752e5145 / claude/project-thread-u4polm
- **Area / components under test:** swarm (e2e test)
- **Machine:** user PC (Windows)

## What was tested and why

Checks the new Windows shutdown_signal code on Windows: release build, then serve --lab (STUN + relay on 127.0.0.1:0) stopped once by CTRL_BREAK_EVENT and once by CTRL_C_EVENT; each must print the stopped JSON line and exit 0.

## How it was run

swm13_windows_stop.py drives cargo build and ctrlc_runner.py (both in artifacts). The runner starts the server in a private hidden console; Ctrl-Break goes to the server process group only (CREATE_NEW_PROCESS_GROUP), Ctrl-C to the private console.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 2, failed 0, skipped not counted; exit code 0; duration 11.2 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `44d551294b48` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/ctrlc_runner.py`: other evidence
- `artifacts/swm13_windows_stop.py`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `logs/u4/stop-break.stderr.log`: log of the run
- `logs/u4/stop-break.stdout.log`: log of the run
- `logs/u4/stop-c.stderr.log`: log of the run
- `logs/u4/stop-c.stdout.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-05_144941Z_swarm_44d5512`
