# 2026-12-01_153717Z_desktop-parity-merge_7b44e7b — Re-test after the third main merge (NT, RCR, MPI-12, SD, Qwen3.5 work from main)

- **Date (UTC) / duration:** 2026-12-01T15:37:17Z / not recorded
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 7b44e7bcb11774c07dd5025544164ce87f26551b / not recorded
- **Area / components under test:** desktop-parity-merge (unit test)
- **Machine:** cloud container

## What was tested and why

Main changed runtime, proxy and nexus-ollama code again. Re-ran the suites covering this PR on the merged commit; grep audit found no new unsafe GPU calls (Instance::default, Backends::all, Maintain::Wait).

## How it was run

cargo build --release -p nexus-runtime -p nexus-proxy --bins; cargo test --release -p nexus-runtime --test desktop_tasks_server; (claude-rust) cargo test -p claude-rust-core; (claude-ui) npm run typecheck && npm test; node --check the click-through

Only a written report of this run is available here: the raw logs are not in this folder.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

build ok; desktop_tasks_server 1/1; shell 172 + 13; UI typecheck clean, 217/217; click-through parses

passed 403, failed 0, skipped not counted.

## Failures and analysis

None recorded.

## Verdict: pass

No reason recorded.

## How to reproduce

Run How on this commit.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-01_153717Z_desktop-parity-merge_7b44e7b`
