# 2026-12-09_063647Z_embodb_3ccb02b — Embodied databases on Windows PC, key folder lock + foreign-key refusal check

- **Date (UTC) / duration:** 2026-12-09T06:36:47Z / not recorded
- **Requested by / task or thread:** Design embodied-AI database architectures
- **Commit / branch / PR:** 3ccb02b95b23f1ab39ee65763b306f277c63819c / not recorded
- **Area / components under test:** embodb (integration test)
- **Machine:** user PC (Windows)

## What was tested and why

Windows check of the follow-up in 3ccb02b9: a key folder the loader creates is owner-only, keys owned by another account are refused; plus the nexus-p2pg unused-variable warning fix.

## How it was run

Remote Control session on the owner's PC, detached worktree on A: at 3ccb02b9, CPU only, BelowNormal priority, -j 2. cargo test -p nexus-embodb; cargo build -p nexus-p2pg; nexus-embodb pack-key into a new folder; icacls on key and folder.

Only a written report of this run is available here: the raw logs are not in this folder.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

nexus-embodb 51/51 (pack test includes the new folder icacls check). nexus-p2pg builds; the unused max warning is gone. New key: only <host>\<user>:(F). New keys folder: only <host>\<user>:(F) and <host>\<user>:(OI)(CI)(IO)(F), nothing inherited.

passed 51, failed 0, skipped not counted.

## Failures and analysis

None. Two remaining Windows-only cosmetic warnings in nexus-p2pg files.rs (unreachable statement, unused mut) caused by the fail-closed non-Unix branch; silenced in the next commit.

## Verdict: pass

all tests pass; folder and key are owner-only

## How to reproduce

Check out commit `3ccb02b95b23` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-09_063647Z_embodb_3ccb02b`
