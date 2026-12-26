# 2026-12-26_181938Z_engine_9e8257d — PR 588 after merging main: Rust, desktop, end-to-end and script tests

- **Date (UTC) / duration:** 2026-12-26T18:19:38Z / not recorded
- **Requested by / task or thread:** Support security audits for any project
- **Commit / branch / PR:** 9e8257d4d56845a8212806388663b03ce1099951 / 588
- **Area / components under test:** engine (integration test)
- **Machine:** cloud container

## What was tested and why

The merge of main 2026-12-26 into the pull request, tested before it is pushed: clippy, the tests of nexus-proxy, nexus-router9, nexus-audit and claude-rust-core, the claude-ui tests, release builds, the four end-to-end tiers and the script tests.

## How it was run

cargo clippy; cargo test -p nexus-proxy -p nexus-router9 -p nexus-audit; cargo build --release of six packages; cargo test -p claude-rust-core; npm test in claude-ui; run_e2e.py --tier 1 to 4; python3 -m unittest discover -s tests; gitleaks on origin/main..HEAD.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Rust 1626 passed, 35 ignored. claude-ui 806 passed, 3 skipped. End to end 234 of 234. Script tests 342 run, 6 skipped. gitleaks: no leaks. Not run: the other workspace crates and Windows; GitHub runs those.

passed 3002, failed 0, skipped 44.

## Failures and analysis

None recorded.

## Verdict: pass

No reason recorded.

## How to reproduce

Run the commands above on the commit under test.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/e2e-all.log`: log of the run
- `logs/m-core.log`: log of the run
- `logs/m-engine.log`: log of the run
- `logs/m-ui.log`: log of the run
- `logs/ut.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_181938Z_engine_9e8257d`
