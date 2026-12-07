# 2026-12-07_033510Z_nt12-diloco_1524579 — NT-12 research: DiLoCo-style rare sharing vs every-step sharing, Qwen 2.5 0.5B, 4 workers with separate facts

- **Date (UTC) / duration:** 2026-12-07T03:35:10Z / 3202.4 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 1524579958809b3dc7822b5647d24843638b4962 (plus uncommitted changes) / main
- **Area / components under test:** nt12-diloco (eval test)
- **Machine:** cloud container

## What was tested and why

examples/nt12_diloco_lab.rs: 4 workers x 32 inner AdamW steps, H in {1,4,16,32}, outer avg vs Nesterov (0.7, 0.9); final loss over all 64 facts vs upload bytes

## How it was run

cargo run --release -p nexus-runtime --example nt12_diloco_lab -- qwen2.5-0.5b.nexus 32 1,4,16,32 4 (uncommitted lab + set_adapter_tensors on main)

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 3202.4 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `152457995880` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-07_033510Z_nt12-diloco_1524579`
