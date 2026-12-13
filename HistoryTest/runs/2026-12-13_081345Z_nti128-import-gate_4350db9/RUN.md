# 2026-12-13_081345Z_nti128-import-gate_4350db9 — NTI-128 real GGUF import (copy/link/move) then nexus-runtime lists and generates

- **Date (UTC) / duration:** 2026-12-13T08:13:45Z / 9.0 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 4350db9186f3b06efe4dfe1d985bab2f8fe11c47 / not recorded
- **Area / components under test:** nti128-import-gate (e2e test)
- **Machine:** cloud container

## What was tested and why

Import stories15M-q4_0.gguf (ggml-org/models, 19,077,344 bytes, sha256 66967fbe...) three ways into a throwaway NEXUS library; runtime must list imported--* and generate; links, pickle, re-import refused

## How it was run

scripts/research/nti128_import_gate.py with release nexus-runtime at 4350db91

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 9.0 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `4350db9186f3` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/gate-out/generate.json`: result file
- `results/gate-out/import-test.log`: result file
- `results/gate-out/runtime.log`: result file
- `results/gate-out/summary.json`: result file
- `results/gate-out/tags.json`: result file
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-13_081345Z_nti128-import-gate_4350db9`
