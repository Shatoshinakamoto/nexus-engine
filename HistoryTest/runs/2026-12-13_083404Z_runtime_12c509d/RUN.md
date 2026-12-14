# 2026-12-13_083404Z_runtime_12c509d — NXDB-39b: nxdb config patch + preview gate step, nexus-runtime unit tests

- **Date (UTC) / duration:** 2026-12-13T08:34:04Z / 1.2 s
- **Requested by / task or thread:** NXDB-39b desktop card (Design the new database LLM architecture)
- **Commit / branch / PR:** 12c509d3e205d858ffc8bccd0186f0545b2aefd7 / not recorded
- **Area / components under test:** runtime (unit test)
- **Machine:** cloud container

## What was tested and why

nxdb_routes.rs and isolation.rs unit tests after NXDB-39b: the config POST is a ConfigPatch applied under the NXDB lock (new test a_config_change_keeps_every_key_it_does_not_name: [REDACTED:secret] keep the stores, unknown keys and wrong types refused, a damaged file is only replaced by a patch naming stores, the merged result is validated), plus every NXDB-39 test (helper jail, answer checks, gate fit with the real ContentGate).

## How it was run

cargo test -p nexus-runtime --lib -j 2 -- nxdb_routes isolation (debug build, cloud Linux x86_64).

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 21, failed 0, skipped 0 (tests); exit code 0; duration 1.2 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cargo test -p nexus-runtime --lib -- nxdb_routes isolation

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-13_083404Z_runtime_12c509d`
