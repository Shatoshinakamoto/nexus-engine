# 2026-12-07_052032Z_claude-rust-coord-e2e_bc123cc — two-thread MCP end-to-end incl. coordinator digest

- **Date (UTC) / duration:** 2026-12-07T05:20:32Z / 0.2 s
- **Requested by / task or thread:** Build coordinator workflows into NEXUS (CWF-12)
- **Commit / branch / PR:** bc123cc78e8aad0ea1a4ec495100d4bb8e6b6518 / not recorded
- **Area / components under test:** claude-rust-coord-e2e (e2e test)
- **Machine:** cloud container

## What was tested and why

scripts/coord_e2e.py with the real binary; adds the check that the coordinator's coord_read context carries the digest from docs_kit::thread_summary. A first unrecorded try placed the new check before the hand-off check, which consumed the hand-off message (it rides along with every tool result) and failed that check; the check was moved after it.

## How it was run

cargo build --bin nexus-develop; python3 scripts/coord_e2e.py claude-rust/target/debug/nexus-develop

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 0.2 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `bc123cc78e8a` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-07_052032Z_claude-rust-coord-e2e_bc123cc`
