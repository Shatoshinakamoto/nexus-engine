# 2026-12-07_071511Z_nt16-update-replay_024bf12 — NT-16 update replay: lora_native (10 tests incl. CLI replay) + real SmolVLM replay checks

- **Date (UTC) / duration:** 2026-12-07T07:15:11Z / 65.9 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 024bf121a643114ac0ee47f82ed94ede00b69d39 (plus uncommitted changes) / main
- **Area / components under test:** nt16-update-replay (integration test)
- **Machine:** cloud container

## What was tested and why

tests/lora_native.rs incl. update_replay_accepts_only_the_same_training; real-model replay of two SmolVLM updates, wrong lr and other data refused

## How it was run

cargo test --release -p nexus-runtime --test lora_native; replay-real.sh

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 10, failed 0, skipped 0 (tests); exit code 0; duration 65.9 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `024bf121a643` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-07_071511Z_nt16-update-replay_024bf12`
