# 2026-12-01_023342Z_runtime-mpi-real-gate_505e0da — Real models: injected user turn equals a longer prompt (gate: sffn=0.6)

- **Date (UTC) / duration:** 2026-12-01T02:33:42Z / 31.6 s
- **Requested by / task or thread:** MPI-2/MPI-6
- **Commit / branch / PR:** 505e0da180cae832973bc27e181658da488b22cf / claude/project-thread-i2euww
- **Area / components under test:** runtime-mpi-real-gate (integration test)
- **Machine:** cloud container

## What was tested and why

Qwen 2.5 0.5B Q8_0, Granite 4.0 H 350M Q8_0 (hybrid), Gemma 3 270M Q8_0, loaded directly from GGUF. A user turn 'Stop counting now. Reply with only the word DONE.' is injected after 14 counting steps; the test checks the model follows it, that the continuation equals a session whose prompt already held the same tokens, and (gate on) that the gate zeroed FFN work. Gate setting: sffn=0.6.

## How it was run

NEXUS_REAL_INJECT_MODELS=<3 GGUF paths> NEXUS_REAL_INJECT_GATE='sffn=0.6' cargo test --release -p nexus-runtime --test mpi_inject_real -- --nocapture. Models from scripts/real/fetch_models.py (weights not stored).

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 1, failed 0, skipped 0 (tests); exit code 0; duration 31.6 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

python3 -I scripts/real/fetch_models.py fetch --dest <dir> --accept-licence gemma-3-270m-it-gguf granite-4.0-h-350m-gguf qwen2.5-0.5b-instruct-gguf; then the command in command.txt

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-01_023342Z_runtime-mpi-real-gate_505e0da`
