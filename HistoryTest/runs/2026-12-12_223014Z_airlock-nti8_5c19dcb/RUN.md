# 2026-12-12_223014Z_airlock-nti8_5c19dcb — NTI-8 query-aware folding vs concept map (19 cases, 6 held out)

- **Date (UTC) / duration:** 2026-12-12T22:30:14Z / 1.6 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 5c19dcb05bd27a391963d5dbb3383fc691701b80 / not recorded
- **Area / components under test:** airlock-nti8 (eval test)
- **Machine:** cloud container

## What was tested and why

Whether folding a big tool output to the lines that match the agent's ask costs fewer tokens per solved task than the Airlock concept map.

## How it was run

cargo test -p nexus-airlock --test nti8_fold_study -- --nocapture: 19 recorded tool outputs from this repo (13 design + 6 held-out), scripted follow-up policy (artifact.query with the case's regex, up to 3), solved = all answer lines visible.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 1, failed 0, skipped 0 (tests); exit code 0; duration 1.6 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `5c19dcb05bd2` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_223014Z_airlock-nti8_5c19dcb`
