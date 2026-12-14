# 2026-12-13_132022Z_cs-dbpedia-turns_3f5767b — DBpedia catdb chat turns, broad screen ON, after catdb fit-to-gate

- **Date (UTC) / duration:** 2026-12-13T13:20:22Z / 367.8 s
- **Requested by / task or thread:** Claude (NTI thread)
- **Commit / branch / PR:** 3f5767ba44f6cb87710a60c652b1952e8e9c0e9f (plus uncommitted changes) / not recorded
- **Area / components under test:** cs-dbpedia-turns (eval test)
- **Machine:** cloud container

## What was tested and why

Coordinator ask 12:12Z: the 3 DBpedia catdb-context turns refused at 83884e5 (run 2026-12-13_100600Z_runtime_83884e5). Re-run of the same 100 turns on the fixed build with the broad screen at its default (on).

## How it was run

tests/real/runtime/nxdb_chat_eval.py, SmolLM2-135M Q8_0, catdb built from DBpedia (HF DeveloperOats/DBPedia_Classes rev 4d0aa960, digests as docs/research/data/nxdb5/dataset-meta.json), prepare_fact_eval.py n 200 seed 0, first 100 turns, max-tokens 1. Output keeps ids and counts only (corpus text stays outside the repo).

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 367.8 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Build the catdb with nxdb34_catdb build from the DBpedia CSVs, then run the wrapper with mode on

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-13_132022Z_cs-dbpedia-turns_3f5767b`
