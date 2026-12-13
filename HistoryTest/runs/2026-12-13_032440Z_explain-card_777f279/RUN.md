# 2026-12-13_032440Z_explain-card_777f279 — NTI-108 part 2: develop.act explain bridge tests

- **Date (UTC) / duration:** 2026-12-13T03:24:40Z / 30.5 s
- **Requested by / task or thread:** Claude (thread: Plan native tools and integrations for NEXUS)
- **Commit / branch / PR:** 777f2791248190eb7f2480630ab44d9c1e2f0e46 / not recorded
- **Area / components under test:** explain-card (unit test)
- **Machine:** cloud container

## What was tested and why

claude-rust core bridge tests for the new develop.act explain action: model refused outside Bypass, not-a-git-repo refused, option-looking and non-text ranges refused, working-tree outline marks an untested changed symbol unexplained with the untracked hint, HEAD range gives zero symbols; plus the explain_diff module tests (git config allow-list, hardened git flags).

## How it was run

cargo test -p claude-rust-core --lib with filters develop_ and explain_diff (debug info off, incremental off, -j 2).

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 19, failed 0, skipped 0 (tests); exit code 0; duration 30.5 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cd claude-rust && CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0 CARGO_INCREMENTAL=0 cargo test -p claude-rust-core --lib -j 2 -- develop_ explain_diff

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-13_032440Z_explain-card_777f279`
