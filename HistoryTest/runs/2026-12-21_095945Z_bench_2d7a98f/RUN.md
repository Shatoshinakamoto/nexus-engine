# 2026-12-21_095945Z_bench_2d7a98f — NBS-2 real IFEval pack gate

- **Date (UTC) / duration:** 2026-12-21T09:59:45Z / 0.8 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 2d7a98f9be1f59b2b172c1eb1d1b0ff6cef7bd5c / not recorded
- **Area / components under test:** bench (e2e test)
- **Machine:** cloud container

## What was tested and why

Real IFEval input data (google/IFEval rev 966cd895, sha256 6a85310c...) turned into a signed pack with a 10 % sealed share, verified with --require-pq; tampered items, bad signature, existing output, unknown licence, sealing/packing CC-BY-NC data and duplicate ids refused; CC-BY-NC builds as pointer pack

## How it was run

bash scripts/real/nbs_pack_real.sh (network for the one pinned download)

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 0.8 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

bash scripts/real/nbs_pack_real.sh

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-21_095945Z_bench_2d7a98f`
