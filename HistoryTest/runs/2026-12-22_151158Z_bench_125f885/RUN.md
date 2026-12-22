# 2026-12-22_151158Z_bench_125f885 — All 22 checks that call nexus-bench and need no model server, on the strict command line (NBS-56, NBS-26)

- **Date (UTC) / duration:** 2026-12-22T15:11:58Z / 52.9 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 125f8850686b8088c6c8b8a57dd259fe4a6e8315 (plus uncommitted changes) / not recorded
- **Area / components under test:** bench (integration test)
- **Machine:** cloud container

## What was tested and why

NBS-56: no check script of this repository passes an option that a command does not take, and the tool still gives the results they expect: scores, imports from real Epoch AI, LMArena, Hugging Face and model card data, packs, reviews, host cards, queue records, tally, evidence lines, runtime routes. NBS-26: the real Qwen2.5-0.5B file packed with its licence text shows its real score in the catalog search

## How it was run

each script of scripts/real/ once, three at a time, with the debug programs built from this commit; published scores from real downloads of 2026-12-21 (Epoch AI, LMArena) and 2026-12-22 (284 Hugging Face models); the runtime is an optimised build of the same day

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 8, failed 0, skipped 0 (tests); exit code 1; duration 52.9 s.

## Failures and analysis

Not analysed in this record; see the logs.

## Verdict: fail

The command ended with exit code 1.

## How to reproduce

NBS_SRC_DIR=DIR bash scripts/real/<name>.sh for each script named in the log

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_151158Z_bench_125f885`
