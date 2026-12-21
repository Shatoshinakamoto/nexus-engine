# 2026-12-21_112910Z_runtime-elastic_ab1f3f3 — CQ3 default for Q4_0 experts: unit + nns_moe tests

- **Date (UTC) / duration:** 2026-12-21T11:29:10Z / 65.8 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** ab1f3f3eef020e1890aadf9c660405af775c1e0d / not recorded
- **Area / components under test:** runtime-elastic (unit test)
- **Machine:** cloud container

## What was tested and why

neuro_elastic + vision_mirage unit tests (incl. new default_bits_give_q4_0_experts_cq3_copies) and nns_moe elastic integration tests after making CQ3 the bits=4 copy for Q4_0/K-quant experts

## How it was run

cargo test -p nexus-runtime --lib -- neuro_elastic vision_mirage; cargo test -p nexus-runtime --test nns_moe -- elastic

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

lib 31 passed 1 ignored; nns_moe elastic 5 passed

passed 36, failed 0, skipped 1 (tests); exit code 0; duration 65.8 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `ab1f3f3eef02` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-21_112910Z_runtime-elastic_ab1f3f3`
