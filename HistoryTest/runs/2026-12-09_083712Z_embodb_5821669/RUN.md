# 2026-12-09_083712Z_embodb_5821669 — nexus-embodb full suite after EMB-17 fact vault

- **Date (UTC) / duration:** 2026-12-09T08:37:12Z / 19.0 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 5821669120e77c1515c4b0630b689494b7c722e0 / not recorded
- **Area / components under test:** embodb (unit test)
- **Machine:** cloud container

## What was tested and why

All nexus-embodb tests incl. tests/vault.rs (blind fill policies, hostile input, encryption at rest + tamper, MCP never returns values, CLI reads value from stdin, malformed handles)

## How it was run

CARGO_INCREMENTAL=0 cargo test -p nexus-embodb

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 57, failed 0, skipped 0 (tests); exit code 0; duration 19.0 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `5821669120e7` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-09_083712Z_embodb_5821669`
