# 2026-12-14_050238Z_ngc-linkout-nti130_f709a52 — NTI-130 link-out: allow-list, Discover button, UI tests

- **Date (UTC) / duration:** 2026-12-14T05:02:38Z / 180.5 s
- **Requested by / task or thread:** Claude (NTI thread)
- **Commit / branch / PR:** f709a52c54aac6237e56dfd1867b4181978b71aa (plus uncommitted changes) / not recorded
- **Area / components under test:** ngc-linkout-nti130 (unit test)
- **Machine:** cloud container

## What was tested and why

catalog.ngc.nvidia.com added to the open-external allow-list (TS + Rust + parity fixture); Discover 'Search on NGC' button; ngcSearchUrl encoding test; full claude-ui unit tests; UI smoke.

## How it was run

claude-ui: tsx --test tests/*.test.ts; npm run build; node tests/ui-smoke.mjs. claude-rust: cargo test -p claude-rust-core --test parity and --lib links.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 600, failed 0, skipped 0 (tests); exit code 0; duration 180.5 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

same commands

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-14_050238Z_ngc-linkout-nti130_f709a52`
