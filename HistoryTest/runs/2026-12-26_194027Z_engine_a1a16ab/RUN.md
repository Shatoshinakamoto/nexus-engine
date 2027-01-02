# 2026-12-26_194027Z_engine_a1a16ab — PR 588 after the second merge of main: Rust, desktop, end-to-end and script tests

- **Date (UTC) / duration:** 2026-12-26T19:40:27Z / not recorded
- **Requested by / task or thread:** Support security audits for any project
- **Commit / branch / PR:** a1a16ab309974250a9151f4dd426a621eb4c3332 / 588
- **Area / components under test:** engine (integration test)
- **Machine:** cloud container

## What was tested and why

The second merge of main of 2026-12-26 into the pull request, tested before it is pushed: clippy, the tests of nexus-proxy, nexus-router9, nexus-audit, nexus-distil, nexus-runtime (library, programs and the two test files that main changed) and claude-rust-core, the claude-ui tests, release builds, the four end-to-end tiers and the script tests.

## How it was run

cargo clippy; cargo test of the five packages; cargo build --release of six packages; cargo test -p claude-rust-core; npm test in claude-ui; run_e2e.py --tier 1 to 4; python3 -m unittest discover -s tests; gitleaks on origin/main..HEAD.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Rust 3543 passed, 45 ignored. claude-ui 818 passed, 3 skipped. End to end 234 of 234. Script tests: see logs/ut.log. gitleaks: no leaks. Not run: the other nexus-runtime test files, the other workspace crates and Windows; GitHub runs those.

passed 4595, failed 0, skipped 48.

## Failures and analysis

A first try stopped because the disk was full. The build cache was deleted and everything was run again from the start.

## Verdict: pass

No reason recorded.

## How to reproduce

Check out commit `a1a16ab30997` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/e2e-all.log`: log of the run
- `logs/m-core.log`: log of the run
- `logs/m-engine.log`: log of the run
- `logs/m-runtime.log`: log of the run
- `logs/ut.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 2 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_194027Z_engine_a1a16ab`
