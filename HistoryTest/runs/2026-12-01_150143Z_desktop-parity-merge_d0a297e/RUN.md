# 2026-12-01_150143Z_desktop-parity-merge_d0a297e — Re-test after merging main (MPI-12, RCR-6, NT-05) into desktop parity part 2

- **Date (UTC) / duration:** 2026-12-01T15:01:43Z / not recorded
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** d0a297e195f1a0fbdf97ef733a03a9e09f3e15e4 / not recorded
- **Area / components under test:** desktop-parity-merge (unit test)
- **Machine:** cloud container

## What was tested and why

Merged origin/main into PR #417. Main changed runtime and proxy code (adapter generations, mid-prompt injection, serving). Re-ran the suites that cover this PR's code on the merged commit.

## How it was run

cargo test --release -p nexus-runtime --test desktop_tasks_server; cargo build --release -p nexus-runtime -p nexus-proxy --bins; (claude-rust) cargo test -p claude-rust-core; (claude-ui) npm run typecheck && npm test; node --check claude-rust/tests/e2e/tauri-native-clickthrough.mjs

Only a written report of this run is available here: the raw logs are not in this folder.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

desktop_tasks_server 1/1; release build ok; shell core 172 + 13 pass; UI typecheck clean, 217/217 pass; merged click-through script parses (both MPI-12 and the command-line tool checks kept)

passed 403, failed 0, skipped not counted.

## Failures and analysis

None recorded.

## Verdict: pass

No reason recorded.

## How to reproduce

Run the commands under How on this commit.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-01_150143Z_desktop-parity-merge_d0a297e`
