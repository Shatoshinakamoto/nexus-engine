# 2026-12-07_213412Z_swarm_84b9f77 — SWM-17 profile gates on peer stages

- **Date (UTC) / duration:** 2026-12-07T21:34:12Z / 370.0 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 84b9f7703e46ec51fb79907d70d1c2576f711aa9 (plus uncommitted changes) / not recorded
- **Area / components under test:** swarm (integration test)
- **Machine:** cloud container

## What was tested and why

profile=<16 hex> gate: stage peers holding the verified profile run it on their own state; split equals one node running the profile (real Qwen3-0.6B, differs from dense); peer without it refuses (NotHave); bare profile refused; NNS gate tests for the engine hook change; whole stage lab.

## How it was run

Cloud container, release build, loopback QUIC.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 72, failed 0, skipped 1 (tests); exit code 0; duration 370.0 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

bash the script in command.txt (NEXUS_SWARM_REAL_GGUF=<Qwen3-0.6B-Q8_0.gguf>)

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-07_213412Z_swarm_84b9f77`
