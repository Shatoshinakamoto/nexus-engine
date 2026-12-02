# 2026-12-02_033248Z_swarm_5775526 — SWM-10 after merging main: runtime route, nexus-swarm, claude-ui tests + typecheck, claude-rust-core + parity

- **Date (UTC) / duration:** 2026-12-02T03:32:48Z / 317.0 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 5775526c8a1516c03e6d0c1f2b58fb021091001a / not recorded
- **Area / components under test:** swarm (integration test)
- **Machine:** cloud container

## What was tested and why

Same checks as 2026-12-02_010911Z_swarm_add8379, re-run after merging origin/main into the SWM-10 branch

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 237, failed 0, skipped 1 (tests); exit code 0; duration 317.0 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cargo test -p nexus-swarm; cargo clippy -p nexus-swarm --all-targets -- -D warnings; cargo test -p nexus-runtime --test swarm_routes; (cd claude-ui && npm test && npm run typecheck); claude-ui/node_modules/.bin/tsx claude-rust/parity/generate-fixtures.ts --check; (cd claude-rust && cargo test -p claude-rust-core)

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-02_033248Z_swarm_5775526`
