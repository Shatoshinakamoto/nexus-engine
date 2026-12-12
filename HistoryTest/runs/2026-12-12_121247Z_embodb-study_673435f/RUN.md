# 2026-12-12_121247Z_embodb-study_673435f — EMB-18b journal bench: 300 scripted organise/edit/settings actions x 3 seeds, undo, conflict run

- **Date (UTC) / duration:** 2026-12-12T12:12:47Z / 37.8 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 673435fd2843938095540f7300135e72a07c1c76 / not recorded
- **Area / components under test:** embodb-study (bench test)
- **Machine:** cloud container

## What was tested and why

Share of actions undone exactly; tree identical after undo; person's mid-run edit kept and undo stops at the agent's write; journal copy bytes vs tree bytes; journal time per action

## How it was run

nexus-embodb journal-bench in fresh mktemp folders, seeds 18, 7, 42

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 37.8 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `673435fd2843` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_121247Z_embodb-study_673435f`
