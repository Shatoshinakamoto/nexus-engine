# 2026-12-01_112231Z_runtime_632b2e8 — Regression after Gated DeltaNet + NRT-7: nexus-ollama all tests, nexus-runtime lib + related integration tests

- **Date (UTC) / duration:** 2026-12-01T11:22:31Z / 150.9 s
- **Requested by / task or thread:** Build full native NEXUS runtime (NRT-3 Gated DeltaNet)
- **Commit / branch / PR:** 632b2e8f3d32a2bdba71fca53d4e86e2de254b12 (plus uncommitted changes) / not recorded
- **Area / components under test:** runtime (unit test)
- **Machine:** cloud container

## What was tested and why

Converter (arch.rs, compiler.rs, synth.rs) and engine (attention gate, shared-expert gate, new layer kind, tokenizer) changed; checks nothing else moved.

## How it was run

No real-model env vars set (real-model tests skip).

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 101; duration 150.9 s.

## Failures and analysis

Not analysed in this record; see the logs.

## Verdict: fail

The command ended with exit code 101.

## How to reproduce

Check out commit `632b2e8f3d32` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-01_112231Z_runtime_632b2e8`
