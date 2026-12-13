# 2026-12-12_234245Z_command-risk_b65522e — NTI-95 clean-tree check: unit, real-git and fuzz tests

- **Date (UTC) / duration:** 2026-12-12T23:42:45Z / 48.2 s
- **Requested by / task or thread:** Claude (NTI-95 thread)
- **Commit / branch / PR:** b65522eee4f4963e069338d6ffa79b3dcff42e89 (plus uncommitted changes) / not recorded
- **Area / components under test:** command-risk (unit test)
- **Machine:** cloud container

## What was tested and why

claude-rust-core full suite after NTI-95 (git_index parser and stat check, command_risk relaxation, agent re-check before start), the real-git scenarios in tests/nti95_clean_tree.rs (index v2/v4, packs, packed refs, split index, skip-worktree, intent-to-add, submodule entry, moved work tree, merge in progress, lock, racy, linked folder, .git file, SHA-256, unborn branch; every 'normal' verdict is followed by running the command and checking no file changed) and the 10,000-file index fuzz test with its counts.

## How it was run

cargo test -p claude-rust-core (all targets), then the fuzz test again with --nocapture to print its counts

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 527, failed 0, skipped 7 (tests); exit code 0; duration 48.2 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cd claude-rust && cargo test -p claude-rust-core && cargo test -p claude-rust-core --lib fuzzed_index_files_never_panic -- --nocapture

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_234245Z_command-risk_b65522e`
