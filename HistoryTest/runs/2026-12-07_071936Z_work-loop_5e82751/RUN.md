# 2026-12-07_071936Z_work-loop_5e82751 — CWF-10 work loop: unit tests + scripted 3-thread e2e

- **Date (UTC) / duration:** 2026-12-07T07:19:36Z / 31.1 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 5e82751987ed56a8035169a9f6aa46c28823a4bc (plus uncommitted changes) / not recorded
- **Area / components under test:** work-loop (e2e test)
- **Machine:** cloud container

## What was tested and why

nexus-develop work: plan, fresh-context workers, approved check, failure fed back, hostile writes refused, unapproved check never run

## How it was run

cargo test --lib work_loop:: then scripts/work_loop_e2e.py claude-rust/target/debug/nexus-develop

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 3, failed 0, skipped 0 (tests); exit code 0; duration 31.1 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `5e82751987ed` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-07_071936Z_work-loop_5e82751`
