# 2026-11-28_195408Z_claude-rust_2e1261f — installer static tests after F17

- **Date (UTC) / duration:** 2026-11-28T19:54:08Z / 0.3 s
- **Requested by / task or thread:** W6
- **Commit / branch / PR:** 2e1261f746d7a8329f5bcf333a5901eed4927ca4 (plus uncommitted changes) / w6-msi
- **Area / components under test:** claude-rust (unit test)
- **Machine:** cloud container

## What was tested and why

claude-rust script tests including the MSI install-folder regression tests; the real MSI check is on the Windows PC

## How it was run

npm --prefix claude-rust test

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 33, failed 0, skipped 0 (tests); exit code 0; duration 0.3 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cd claude-rust && npm test

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-28_195408Z_claude-rust_2e1261f`
