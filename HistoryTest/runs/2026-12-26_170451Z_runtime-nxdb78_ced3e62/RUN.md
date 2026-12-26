# 2026-12-26_170451Z_runtime-nxdb78_ced3e62 — NXDB-78: merge-probe writes the distillation record id into the lineage evidence

- **Date (UTC) / duration:** 2026-12-26T17:04:51Z / 0.0 s
- **Requested by / task or thread:** Claude Opus 5 (thread: build NXDB and embodied AI databases)
- **Commit / branch / PR:** ced3e6297d30369edd5be8497cfb5aadf9dc9eb6 (plus uncommitted changes) / not recorded
- **Area / components under test:** runtime-nxdb78 (unit test)
- **Machine:** cloud container

## What was tested and why

NXDB-78 asked that a built model's evidence name the distillation record its training came from. The field existed in nexus-database's lineage reader since NXDB-73, but a caller search over nexus-engine/crates and nexus-database/crates showed nothing ever wrote it: merge_probe.rs filled in None and only unit tests set a value. This run checks the new path: merge-probe takes --distillation-id, the probe writes it into every evidence record, and the records carry none when the caller gives nothing.

## How it was run

cargo test --offline -p nexus-runtime --lib merge_probe on the cloud container (toolchain 1.100.1), after cargo check --offline --locked -p nexus-runtime --bins built the binary with the new clap flag.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

1 passed, 0 failed (1751 other runtime lib tests filtered out). The test asserts that both evidence records of a subject carry the id the caller gave, and that sanity_to_evidence(None) leaves the field empty.

passed 1, failed 0, skipped not counted; exit code 0; duration 0.0 s.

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
- `logs/eng-test.log`: log of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_170451Z_runtime-nxdb78_ced3e62`
