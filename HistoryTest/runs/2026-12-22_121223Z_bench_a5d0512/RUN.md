# 2026-12-22_121223Z_bench_a5d0512 — Gate nbs_tally_check.sh: verdicts and standing with the real nexus-bench binary, final tree (NBS-33)

- **Date (UTC) / duration:** 2026-12-22T12:12:23Z / 0.5 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** a5d0512806f3139c91fdbe6f8f09dc9aeed3dd32 (plus uncommitted changes) / not recorded
- **Area / components under test:** bench (integration test)
- **Machine:** cloud container

## What was tested and why

The built nexus-bench binary signs one job, five providers' results and the re-run claims of two checkers, a helper and the cheat itself (real keys, real verification draws), then queue tally must give: confirmed, rejected with the producer struck and a re-run standing instead, disputed for one objector and for two re-runs that differ from each other, unchecked; no vote from a self-check, an unadmitted key or a foreign draw; the same answer for keys typed in upper case; an unadmitted producer is no voice for itself; two admitted colluding keys do get an honest checker struck (the stated limit); stricter tolerance, a tampered claim and a bad flag behave as documented.

## How it was run

NEXUS_BENCH_BIN=target/debug/nexus-bench bash scripts/real/nbs_tally_check.sh in the cloud container. Throwaway keys in a temporary folder, no network, no GPU, no model. Uncommitted working tree on top of the named commit.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 0.5 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

The tested files are in the commit that added this run folder: git log -1 -- HistoryTest/runs/<this folder>. Check that commit out and run the command in command.txt.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_121223Z_bench_a5d0512`
