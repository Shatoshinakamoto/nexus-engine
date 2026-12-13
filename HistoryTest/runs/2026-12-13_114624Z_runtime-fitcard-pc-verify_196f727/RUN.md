# 2026-12-13_114624Z_runtime-fitcard-pc-verify_196f727 — PRC-41 PC-made fit cards verify in the cloud

- **Date (UTC) / duration:** 2026-12-13T11:46:24Z / 0.1 s
- **Requested by / task or thread:** claude
- **Commit / branch / PR:** 196f7278d7f2854f2c44aa3667fb47d95217d3bf / not recorded
- **Area / components under test:** runtime-fitcard-pc-verify (integration test)
- **Machine:** cloud container

## What was tested and why

machine.json and model.json made and signed on the owner's Windows PC (12 cores, key id fe08ecbf134dbb07; PC half passed 2026-12-13 per coordinator) verified by the cloud build; one-field-changed copies must be refused. Cards hold no path, user or host name (read before use).

## How it was run

tests/real/runtime/prc41_verify_pc_cards.sh target/prc41 fe08ecbf134dbb07 (release nexus-fit of this commit)

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 0.1 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `196f7278d7f2` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `projects/input/machine.json`: test project as it was given to the test
- `projects/input/model.json`: test project as it was given to the test
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-13_114624Z_runtime-fitcard-pc-verify_196f727`
