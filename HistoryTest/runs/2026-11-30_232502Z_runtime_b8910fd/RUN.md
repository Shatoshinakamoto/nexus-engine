# 2026-11-30_232502Z_runtime_b8910fd — NNS-1 tests after merging main (NFL-1, RCR-4) before merge of PR 362

- **Date (UTC) / duration:** 2026-11-30T23:25:02Z / 1.2 s
- **Requested by / task or thread:** NNS-1 Neuro-Synaptic gate
- **Commit / branch / PR:** b8910fdd9bab318128f73f46ea506488d28d8705 / not recorded
- **Area / components under test:** runtime (unit test)
- **Machine:** cloud container

## What was tested and why

Gate, kernel and cube tests after main gained direct model loading and mid-prompt injection.

## How it was run

cargo test --release: nexus-ternary-kernels block_sparse; nexus-runtime lib neuro_gate; tests nns_gate, cube_slices.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 16, failed 0, skipped 0 (tests); exit code 0; duration 1.2 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

see command.txt

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-30_232502Z_runtime_b8910fd`
