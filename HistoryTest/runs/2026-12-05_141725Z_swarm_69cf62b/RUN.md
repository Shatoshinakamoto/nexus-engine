# 2026-12-05_141725Z_swarm_69cf62b — SWM-13 PC: nexus-stuns release binary, lab serve on loopback, Ctrl-C stop

- **Date (UTC) / duration:** 2026-12-05T14:17:25Z / 5.2 s
- **Requested by / task or thread:** SWM-13 PC half
- **Commit / branch / PR:** 69cf62b97e27db2475f83985fb6aa43e739793d4 / not recorded
- **Area / components under test:** swarm (e2e test)
- **Machine:** user PC (Windows)

## What was tested and why

Release nexus-stuns serve --lab with STUN, rendezvous and relay on 127.0.0.1:0; listening and stopped JSON lines captured; stopped by a real CTRL_C_EVENT.

## How it was run

ctrlc_runner.py (in the run artifacts) runs the binary in a private hidden console, waits 5 s, sends GenerateConsoleCtrlEvent(CTRL_C_EVENT). Binary built with cargo build -p nexus-swarm --bin nexus-stuns --release.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 5.2 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `69cf62b97e27` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/ctrlc_runner.py`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `logs/stuns-build.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-05_141725Z_swarm_69cf62b`
