# 2027-01-02_142119Z_engine_a625ad4 — PR 588 on the second joint engine base 20e336fb5: format, lock, clippy, Rust tests, claude-ui, E2E tiers

- **Date (UTC) / duration:** 2027-01-02T14:21:19Z / not recorded
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** a625ad4d46fd8c07df29cde033a831f48a8d951b / 588
- **Area / components under test:** engine (integration test)
- **Machine:** cloud container

## What was tested and why

PR 588 merged with the joint engine branch before it is handed over.

## How it was run

cargo fmt check; cargo metadata --locked; clippy -D warnings and tests of nexus-audit, nexus-router9, nexus-proxy; release build of runtime, proxy, ollama, ternary-kernels, ir; claude-rust-core tests; claude-ui typecheck, tests, i18n; root build; E2E tiers 1-4; python unittest discover.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Rust 774 + desktop core 919 passed; claude-ui 955 passed, 3 skipped; E2E 234/234; python 361 of 362 with 6 skipped.

passed 2882, failed 1, skipped 9.

## Failures and analysis

One python test, test_generated_files_match_sources: the roadmap check list is stale. Expected: the joint merge makes the census once at the end.

## Verdict: partial

The only failure is a generated file that this branch must not edit.

## How to reproduce

Check out commit `a625ad4d46fd` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/a.out`: log of the run
- `logs/core.log`: log of the run
- `logs/e1.log`: log of the run
- `logs/e2.log`: log of the run
- `logs/e3.log`: log of the run
- `logs/e4.log`: log of the run
- `logs/engine.log`: log of the run
- `logs/py.log`: log of the run
- `logs/ui.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2027-01-02_142119Z_engine_a625ad4`
