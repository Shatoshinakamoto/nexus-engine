# 2026-12-07_231323Z_fourth-mode-caps_d721e0b — FM-V evidence: all fourth-mode contract files incl. Domains III-V

- **Date (UTC) / duration:** 2026-12-07T23:13:23Z / 113.5 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** d721e0b4bf6fac77906946d739d7ca9e21f99f61 / not recorded
- **Area / components under test:** fourth-mode-caps (unit test)
- **Machine:** cloud container

## What was tested and why

Every TEST_FILES contract file of the FM-V evidence script, including the new Domains III-V file (102 tests), so CAP ids can be ticked from one run.

## How it was run

cargo test per crate, single-threaded, in the cloud container

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 368, failed 0, skipped 0 (tests); exit code 0; duration 113.5 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

bash -c 'cargo test -p nexus-ollama --test fourth_mode_cap_contracts -- --test-threads=1 && cargo test -p nexus-runtime --test fourth_mode_cap_contracts -- --test-threads=1 && cargo test -p nexus-runtime --test fourth_mode_ix_x_contracts -- --test-threads=1 && cargo test -p nexus-proxy --test fourth_mode_cap_contracts -- --test-threads=1 && cargo test -p nexus-airlock -- --test-threads=1 && cargo test -p nexus-mesh --test fourth_mode_cap_contracts -- --test-threads=1 && cargo test -p nexus-store --features sqlite-nx --test fourth_mode_cap_contracts -- --test-threads=1 && cargo test -p nexus-runtime --test fourth_mode_swarm_sweep_caps -- --test-threads=1 && cargo test -p nexus-store --test fourth_mode_coordination_caps -- --test-threads=1 && cargo test -p nexus-packer -- --test-threads=1 && cargo test -p nexus-runtime --test fourth_mode_iii_v_caps -- --test-threads=1'

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-07_231323Z_fourth-mode-caps_d721e0b`
