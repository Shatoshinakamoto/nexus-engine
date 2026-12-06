# 2026-12-06_075247Z_runtime-kv-store_4dcae6f — AR-21b direct-read KV attention: real models, tokens/memory/speed

- **Date (UTC) / duration:** 2026-12-06T07:52:47Z / 394.0 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 4dcae6f273222a71200cd3f075e6d107dff44df5 / not recorded
- **Area / components under test:** runtime-kv-store (integration test)
- **Machine:** cloud container

## What was tested and why

f16 and int8c KV with the new in-place attention kernel vs f32 on Qwen2.5-0.5B and SmolLM2-135M

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 6, failed 0, skipped 0 (tests); exit code 0; duration 394.0 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `4dcae6f27322` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-06_075247Z_runtime-kv-store_4dcae6f`
