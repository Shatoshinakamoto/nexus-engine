# 2026-12-07_211211Z_runtime_d794d28 — Runtime lib, small crates and claude-rust-core after serde_json 1.0.157

- **Date (UTC) / duration:** 2026-12-07T21:12:11Z / 79.0 s
- **Requested by / task or thread:** Finish desktop redesign and release checklists
- **Commit / branch / PR:** d794d282ff4c12cc9a7787f0dd9c6df22c89c447 / not recorded
- **Area / components under test:** runtime (unit test)
- **Machine:** cloud container

## What was tested and why

Regression check of the dependency updates (serde_json 1.0.157, pin-project-lite 0.2.19) and the new runtime module: nexus-runtime lib tests, proxy/store/packer/ollama/p2p-profile/p2pg, claude-rust-core.

## How it was run

cargo test with debug info off; claude-rust in its own workspace

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 1695, failed 0, skipped 4 (tests); exit code 0; duration 79.0 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cargo test -p nexus-runtime --lib && cargo test -p nexus-proxy -p nexus-store -p nexus-packer -p nexus-ollama -p nexus-p2p-profile -p nexus-p2pg && (cd claude-rust && cargo test -p claude-rust-core)

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-07_211211Z_runtime_d794d28`
