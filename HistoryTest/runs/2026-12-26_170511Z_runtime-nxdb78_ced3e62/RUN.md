# 2026-12-26_170511Z_runtime-nxdb78_ced3e62 — NXDB-78: merge-probe writes the distillation record id into the lineage evidence (recorder ran the test itself)

- **Date (UTC) / duration:** 2026-12-26T17:05:11Z / 274.7 s
- **Requested by / task or thread:** Claude Opus 5 (thread: build NXDB and embodied AI databases)
- **Commit / branch / PR:** ced3e6297d30369edd5be8497cfb5aadf9dc9eb6 (plus uncommitted changes) / not recorded
- **Area / components under test:** runtime-nxdb78 (unit test)
- **Machine:** cloud container

## What was tested and why

Same check as run 2026-12-26_170451Z_runtime-nxdb78_ced3e62, re-run with the recorder executing the test command itself, so command.txt holds the real invocation instead of a placeholder. NXDB-78 asked that a built model's evidence name the distillation record its training came from; until today nothing but unit tests wrote EvidenceRec.distillation_id.

## How it was run

The recorder ran the command in command.txt in the repository folder on the cloud container (toolchain 1.100.1); the binary had already been built by cargo check --offline --locked -p nexus-runtime --bins.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 1, failed 0, skipped 0; exit code 0; duration 274.7 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cd nexus-engine && cargo test --offline -p nexus-runtime --lib merge_probe

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_170511Z_runtime-nxdb78_ced3e62`
