# 2026-12-26_142346Z_catdb_5e71a77 — Category database: folder guess as a hint; tests and routing-mode benchmark

- **Date (UTC) / duration:** 2026-12-26T14:23:46Z / 202.0 s
- **Requested by / task or thread:** thread Learn from infinity and ICM videos
- **Commit / branch / PR:** 5e71a777352ee6dd2e1bc92a867e3f029c3e0b16 / not recorded
- **Area / components under test:** catdb (integration test)
- **Machine:** cloud container

## What was tested and why

All nexus-catdb tests, the HTTP tests of the category database, and ten test programs of crates that use nexus-catdb.

## How it was run

The ten programs had failed before in a run of all 4 affected crates: less than 10 GiB of disk was free (the tests keep a floor of 10 to 16 GiB) and two copies of the test run overlapped by mistake. Here they run alone with more space. The recorder ran two cargo commands one after the other.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

results/rank-*.txt: routing modes on six question sets (K=4). results/walk-*.json: folder-map check of four public repositories. artifacts: scripts of the data sets and of the geometry experiments. SQuAD 1.1 text is not stored (CC BY-SA 4.0).

passed 358, failed 0, skipped 3 (tests); exit code 0; duration 202.0 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `5e71a777352e` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/ev/data.py`: other evidence
- `artifacts/ev/emb.py`: other evidence
- `artifacts/ev/tile.rs`: other evidence
- `artifacts/ev/tree.py`: other evidence
- `artifacts/ev/tree2.py`: other evidence
- `artifacts/ev/vec.py`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/evr/rank-big1k.txt`: result file
- `results/evr/rank-dev.txt`: result file
- `results/evr/rank-docs-nexus-engine.txt`: result file
- `results/evr/rank-docs-nexus-p2p-ide.txt`: result file
- `results/evr/rank-docs-nexus-p2p-network.txt`: result file
- `results/evr/rank-tune.txt`: result file
- `results/evr/walk-nexus-database.json`: result file
- `results/evr/walk-nexus-engine.json`: result file
- `results/evr/walk-nexus-p2p-ide.json`: result file
- `results/evr/walk-nexus-p2p-network.json`: result file
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_142346Z_catdb_5e71a77`
