# 2026-11-29_085655Z_grow_9e09eb1 — Workspace test suite with model growth

- **Date (UTC) / duration:** 2026-11-29T08:56:55Z / 270.0 s
- **Requested by / task or thread:** Grow .nxm models to 600B
- **Commit / branch / PR:** 9e09eb1f6ab9b59cc2a503ba589083eba4ffac6a / claude/project-thread-jh4n8n
- **Area / components under test:** grow (unit test)
- **Machine:** cloud container

## What was tested and why

Full cargo workspace tests on the growth branch (regression check).

## How it was run

cargo test --workspace --release

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 1186, failed 0, skipped 16 (tests); exit code 0; duration 270.0 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `9e09eb1f6ab9` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-11-29_085655Z_grow_9e09eb1`
