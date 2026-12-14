# 2026-12-14_052247Z_kaggle-nti123_a2cf0aa — NTI-123 Kaggle Models search (real, anonymous) + bridge/UI tests

- **Date (UTC) / duration:** 2026-12-14T05:22:47Z / 29.1 s
- **Requested by / task or thread:** Claude (NTI thread)
- **Commit / branch / PR:** a2cf0aaef60330fd720ef61dc488f6c5c853f3af (plus uncommitted changes) / not recorded
- **Area / components under test:** kaggle-nti123 (integration test)
- **Machine:** cloud container

## What was tested and why

Kaggle source in Discover: anonymous search of Kaggle's public model list through the real catalog client, rows normalized (licence, frameworks, GGUF sizes), link-out only; bridge refuses repo/download for kaggle; UI allow-list adds www.kaggle.com.

## How it was run

cargo test real_kaggle_search (NEXUS_REAL_KAGGLE=1, --ignored) + bridge/lib kaggle tests + links + parity

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 33, failed 0, skipped 1 (tests); exit code 0; duration 29.1 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cd claude-rust && NEXUS_REAL_KAGGLE=1 cargo test -p claude-rust-core --lib -- --ignored real_kaggle_search --nocapture; cargo test -p claude-rust-core --lib -- source_kaggle hub_kaggle links; cargo test -p claude-rust-core --test parity

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-14_052247Z_kaggle-nti123_a2cf0aa`
