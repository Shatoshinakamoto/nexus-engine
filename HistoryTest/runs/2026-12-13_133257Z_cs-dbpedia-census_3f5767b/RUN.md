# 2026-12-13_133257Z_cs-dbpedia-census_3f5767b — DBpedia child-safety census + 100 turns on main before the catdb fix

- **Date (UTC) / duration:** 2026-12-13T13:32:57Z / 0.0 s
- **Requested by / task or thread:** Claude (NTI thread)
- **Commit / branch / PR:** 3f5767ba44f6cb87710a60c652b1952e8e9c0e9f (plus uncommitted changes) / not recorded
- **Area / components under test:** cs-dbpedia-census (eval test)
- **Machine:** cloud container

## What was tested and why

Coordinator ask 12:12Z. Before the fix (main 3f5767b, release runtime 12:52Z): 100 DBpedia catdb turns with broad screen on and off, and the whole-corpus census (child_safety_false_flag_census, 240,942 DBpedia docs, release lib tests, 123 s). Counts and ids only.

## How it was run

Census: NEXUS_CS_CORPUS=<scratch cs-corpus.jsonl built from the DBpedia CSVs, sha recorded in NOTES> cargo test --release -p nexus-runtime --lib child_safety_false_flag_census -- --ignored. Turns: tests/real/runtime/nxdb_chat_eval.py as in run 132022Z. This run re-prints the saved results.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 0.0 s.

## Failures and analysis

Not analysed in this record; see the logs.

## Verdict: partial

The command ended with exit code 0.

## How to reproduce

Rebuild the scratch corpus and catdb, run the census test and the wrapper on the pre-fix commit

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-13_133257Z_cs-dbpedia-census_3f5767b`
