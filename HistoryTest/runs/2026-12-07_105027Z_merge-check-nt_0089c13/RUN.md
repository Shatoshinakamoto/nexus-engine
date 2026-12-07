# 2026-12-07_105027Z_merge-check-nt_0089c13 — Post-merge check of latest main (network-training thread)

- **Date (UTC) / duration:** 2026-12-07T10:50:27Z / 18.4 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 0089c137521f3e62d66028f257af36ab3dd536b9 / not recorded
- **Area / components under test:** merge-check-nt (unit test)
- **Machine:** cloud container

## What was tested and why

After many parallel merges: nexus-runtime lib suite + lora_native on latest main; confirms NT-17 code present and nothing broken

## How it was run

cargo test --release -p nexus-runtime --lib; --test lora_native

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 988, failed 0, skipped 4 (tests); exit code 0; duration 18.4 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `0089c137521f` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-07_105027Z_merge-check-nt_0089c13`
