# 2026-11-28_131527Z_w2-roundtrip_2b59392 — W2 real-model conversion round trips, load-and-run, tamper and hostile files

- **Date (UTC) / duration:** 2026-11-28T13:15:27Z / 28.2 s
- **Requested by / task or thread:** W2-formats-thread
- **Commit / branch / PR:** 2b593928d8552c15cc2b54c3ee4a73b4632256a1 / not recorded
- **Area / components under test:** w2-roundtrip (e2e test)
- **Machine:** cloud container

## What was tested and why

Real SmolLM2 and tiny-llama models converted GGUF/safetensors/.nexus/.nxm/composite and each output loaded and run; tampered and hostile files

## How it was run

tests/fixtures/w2/real_run_w2.py with release binaries; known failures carry RRB ids

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 28.2 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

python3 -I tests/fixtures/w2/real_run_w2.py --out /tmp/w2run --profile release

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-28_131527Z_w2-roundtrip_2b59392`
