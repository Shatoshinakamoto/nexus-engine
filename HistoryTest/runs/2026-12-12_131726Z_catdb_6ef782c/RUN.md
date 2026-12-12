# 2026-12-12_131726Z_catdb_6ef782c — LRN-PC-6 local model rewrites lesson summaries (readability not judged)

- **Date (UTC) / duration:** 2026-12-12T13:17:26Z / not recorded
- **Requested by / task or thread:** single PC pass
- **Commit / branch / PR:** 6ef782c81 / not recorded
- **Area / components under test:** catdb (eval test)
- **Machine:** user PC (Windows)

## What was tested and why

lessons summarize with a local instruct model on real HistoryTest lessons.

## How it was run

Gemma 4 E2B Q4_0 test model served by nexus-runtime on loopback, CPU only, one summarize call, 1000 s.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

39 summaries written, 11 rejected as ungrounded, 23 remaining, 0 failed calls. Mean length 635 characters before, 182 after. Summaries are stored in model_summary; the original summary text is unchanged.

passed 1, failed 0, skipped 0.

## Failures and analysis

None recorded.

## Verdict: pass

The command finished, wrote grounded summaries and rejected ungrounded ones.

## How to reproduce

Check out commit `6ef782c81` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `NOTES.md`: dated notes and corrections added to this run
- `RUN.md`: this description
- `artifacts/lrn-pc-6-side-by-side.md`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/lrn-pc-6.txt`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/lrn-pc-6-stats.txt`: result file
- `results/summarize-report.json`: result file
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_131726Z_catdb_6ef782c`
