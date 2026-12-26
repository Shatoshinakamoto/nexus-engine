# 2026-12-26_130516Z_ci-replay_e4d55fb — GitHub end-to-end job run on a cloud machine: suite check, Track 2 tests, four tiers

- **Date (UTC) / duration:** 2026-12-26T13:05:16Z / 76.2 s
- **Requested by / task or thread:** Update all project sites and visual labs
- **Commit / branch / PR:** e4d55fb4f067cbabc20f7994fd88872d53ed5f72 / 557
- **Area / components under test:** ci-replay (e2e test)
- **Machine:** cloud container

## What was tested and why

The steps of the jobs 'E2E suite validation' and 'E2E tier 1 to 4' of .github/workflows/ci.yml after the image job was changed to build through Docker Compose and 22 guides were written again.

## How it was run

Python environment from research/weight-compiler/requirements.txt, programs from cargo build --release, npm ci and npm run build done before. The four tiers ran one after the other.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 353, failed 0, skipped 4 (tests); exit code 0; duration 76.2 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `e4d55fb4f067` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_130516Z_ci-replay_e4d55fb`
