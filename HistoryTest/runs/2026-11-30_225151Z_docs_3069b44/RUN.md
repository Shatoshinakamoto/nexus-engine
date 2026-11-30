# 2026-11-30_225151Z_docs_3069b44 — docs tests after the NNSR plan and gate page

- **Date (UTC) / duration:** 2026-11-30T22:51:51Z / 0.8 s
- **Requested by / task or thread:** NNS-1 Neuro-Synaptic gate
- **Commit / branch / PR:** 3069b4410d5afe5276db0369aa169cb2c53b7299 / not recorded
- **Area / components under test:** docs (unit test)
- **Machine:** cloud container

## What was tested and why

Docs structure, feature sections, links and index after adding NEURO-SYNAPTIC-PLAN.md and neuro-synaptic-gate.md.

## How it was run

python3 -I scripts/docs-tests.py

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 0, failed 1, skipped 0 (packages); exit code 1; duration 0.8 s.

## Failures and analysis

Not analysed in this record; see the logs.

## Verdict: fail

The command ended with exit code 1.

## How to reproduce

python3 -I scripts/docs-tests.py

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-30_225151Z_docs_3069b44`
