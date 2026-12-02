# 2026-12-02_053700Z_runtime-nns_c0c1910 — nexus-runtime library, nns_moe and lora_native tests after NNS-9

- **Date (UTC) / duration:** 2026-12-02T05:37:00Z / 110.0 s
- **Requested by / task or thread:** NNS-9
- **Commit / branch / PR:** c0c19105 / claude/project-thread-d4u7oq
- **Area / components under test:** runtime-nns (unit test)
- **Machine:** cloud container

## What was tested and why

Regression and the new elastic tests (4 unit, 1 synthetic engine test).

## How it was run

cargo test --release -p nexus-runtime --lib; --test nns_moe --test lora_native.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Library 890 passed, 3 ignored; nns_moe 6 passed; lora_native 7 passed.

passed 903, failed 0, skipped 3; duration 110.0 s.

## Failures and analysis

None recorded.

## Verdict: pass

No reason recorded.

## How to reproduce

Check out commit `c0c19105` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/unit.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-02_053700Z_runtime-nns_c0c1910`
