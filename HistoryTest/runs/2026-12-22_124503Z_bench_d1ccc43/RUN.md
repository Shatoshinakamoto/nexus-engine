# 2026-12-22_124503Z_bench_d1ccc43 — Real-binary gate for the hardware export: scripts/real/nbs_hardware_export_check.sh (NBS-55)

- **Date (UTC) / duration:** 2026-12-22T12:45:03Z / 0.8 s
- **Requested by / task or thread:** thread: Plan decentralized network benchmark scoring and universal score
- **Commit / branch / PR:** d1ccc4335c840ff7453aefd9d155da08e72b047f / not recorded
- **Area / components under test:** bench (integration test)
- **Machine:** cloud container

## What was tested and why

nexus-bench host export and host export-check with the built binary: nine throwaway nodes sign results for two models on three hardware classes and four host cards. Checked: the plain export against values worked out by hand (middle host, of two the worse, also for a word error rate; slower of the hosts with usage facts; a key's newer 70 % run beats its older 95 %; a 51-day-old run, a run dated tomorrow, another benchmark version and a four-item run count for nobody); byte equality with the committed example file crates/nexus-bench/tests/data/hardware-export-v1.json; the same bytes for the opposite input order; --cards-only, --admitted (one key in upper case), --max-age-days 60, --min-items 4 and 101; an existing output file is kept; bad flags stop before writing; a record changed after signing is skipped; the reference reader refuses six kinds of changed export.

## How it was run

NEXUS_BENCH_BIN=target/debug/nexus-bench (built from this commit) on the cloud container. Fresh random keys in a temporary folder that is removed at the end; no network, no GPU, no model.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 0.8 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cargo build -p nexus-bench && NEXUS_BENCH_BIN=target/debug/nexus-bench bash scripts/real/nbs_hardware_export_check.sh

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_124503Z_bench_d1ccc43`
