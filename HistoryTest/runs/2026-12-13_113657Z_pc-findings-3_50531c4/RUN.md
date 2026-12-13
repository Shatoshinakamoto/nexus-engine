# 2026-12-13_113657Z_pc-findings-3_50531c4 — PC findings: Quality tabs wrap at 1280x820, catdb counters refresh, Run in sandbox refuses before the dialog

- **Date (UTC) / duration:** 2026-12-13T11:36:57Z / 148.3 s
- **Requested by / task or thread:** Claude (NTI thread)
- **Commit / branch / PR:** 50531c4fe4d1feff48fd1956c1e01a7ec2b1dcc8 (plus uncommitted changes) / not recorded
- **Area / components under test:** pc-findings-3 (unit test)
- **Machine:** cloud container

## What was tested and why

claude-rust-core lib (code_runner preflight + refusal text), claude-ui tsc + catdb test + UI smoke, and a 1280x820 Playwright check that Docs & summaries, Checks and Credits are clickable with Show beside on

## How it was run

cargo test -p claude-rust-core --lib; claude-ui tsc, tests/catdb.test.ts, build, tests/ui-smoke.mjs; scratch Playwright clicks at 1280x820 (screenshots in artifacts)

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 5, failed 0, skipped 0 (tests); exit code 0; duration 148.3 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

see command.txt

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/after.png`: other evidence
- `artifacts/before.png`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-13_113657Z_pc-findings-3_50531c4`
