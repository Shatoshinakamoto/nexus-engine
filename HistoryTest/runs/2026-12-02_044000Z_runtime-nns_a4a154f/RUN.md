# 2026-12-02_044000Z_runtime-nns_a4a154f — NNS-12 LoRA and Hebbian unit and integration tests (synthetic models)

- **Date (UTC) / duration:** 2026-12-02T04:40:00Z / not recorded
- **Requested by / task or thread:** NNS-12
- **Commit / branch / PR:** a4a154fe / claude/project-thread-d4u7oq
- **Area / components under test:** runtime-nns (unit test)
- **Machine:** cloud container

## What was tested and why

lora_native (new hebbian_write_is_bounded_and_clears_exactly), lora_dp, nns_recover after the NNS-12 change.

## How it was run

cargo test --release -p nexus-runtime --test lora_native --test lora_dp --test nns_recover

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

16 passed, 0 failed (5 + 7 + 4).

passed 16, failed 0, skipped not counted.

## Failures and analysis

None recorded.

## Verdict: pass

No reason recorded.

## How to reproduce

Check out commit `a4a154fe` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/unit.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-02_044000Z_runtime-nns_a4a154f`
