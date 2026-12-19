# 2026-12-16_155603Z_sitelearn_9754044 — NTI-131 NXDB-primary code-learning ingest (code_learn + full sitelearn lib)

- **Date (UTC) / duration:** 2026-12-16T15:56:03Z / 1.0 s
- **Requested by / task or thread:** claude
- **Commit / branch / PR:** 975404432398e5ea22fb546933aa2bb69ca31073 (plus uncommitted changes) / not recorded
- **Area / components under test:** sitelearn (unit test)
- **Machine:** cloud container

## What was tested and why

Verify NTI-131 code-learning ingest after making NXDB the primary store (CodeGraph index + optional NXDB corpus store + catdb mirror). Covers license/language classification, temp-guard, clone URL validation, really_ran gate, NXDB code graph index/outline/read, and NXDB corpus store build/open/query.

## How it was run

cargo test -p nexus-sitelearn --lib (debug, local Windows). No network clone, no real binary execution, no cargo audit.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 48, failed 0, skipped 0 (tests); exit code 0; duration 1.0 s.

## Failures and analysis

None in this run. Prior dev iterations: compile errors from unfinished NXDB refactor (undefined helpers/type mismatch Option<&Path> vs &Path) fixed; two new tests initially failed (expected 2 indexed files but README.md not code-scanned => adjusted to >=1; corpus build required >=2 topics => added summary topic) fixed before this recorded run.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cd nexus-engine && cargo test -p nexus-sitelearn --lib

## Files in this snapshot

- `NOTES.md`: dated notes and corrections added to this run
- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-16_155603Z_sitelearn_9754044`
