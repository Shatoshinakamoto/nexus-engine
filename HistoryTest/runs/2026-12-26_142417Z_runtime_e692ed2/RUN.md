# 2026-12-26_142417Z_runtime_e692ed2 — nexus-runtime: the whole package with the LoRA provider, requester and offers

- **Date (UTC) / duration:** 2026-12-26T14:24:17Z / 1388.9 s
- **Requested by / task or thread:** Plan autonomous decentralized distillation training
- **Commit / branch / PR:** e692ed2e82c82370af077964d00e4cecc6b04ad1 / not recorded
- **Area / components under test:** runtime (unit test)
- **Machine:** cloud container

## What was tested and why

Every test of the package after LTS-3, LTS-4 and LTS-6: tests/lora_service.rs, tests/distil.rs, tests/lora_dp.rs and all others.

## How it was run

cargo test, debug profile

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 3642, failed 19, skipped 122 (tests); exit code 101; duration 1388.9 s.

## Failures and analysis

Not analysed in this record; see the logs.

## Verdict: fail

The command ended with exit code 101.

## How to reproduce

Check out commit `e692ed2e82c8` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_142417Z_runtime_e692ed2`
