# 2027-01-02_123851Z_sheets_c280d49 — OMS-E6: the nexus agent with and without its file checkers

- **Date (UTC) / duration:** 2027-01-02T12:38:51Z / not recorded
- **Requested by / task or thread:** Finish the spreadsheet feature rows
- **Commit / branch / PR:** c280d4994fc7d9bf056045a8d0571c9b0611ef9c / claude/project-thread-atmgfo
- **Area / components under test:** sheets (eval test)
- **Machine:** cloud container

## What was tested and why

OMS-E6 asks for fewer broken-file turns. Same tasks with the checkers on and off.

## How it was run

nexus-runtime with Qwen2.5-Coder 1.5B Q8_0 on 4 cloud cores; study.py (first wording, 3 repeats) and variants.py (two more wordings). The off arm is a local build switch NEXUS_E6_OFF that skips written_files_clean; it is not in the repository.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

36 runs per arm: broken 5 vs 6; DONE with a broken file 0 vs 6; correct 22 vs 22; mean 40.5 s vs 16.6 s. passed/failed count correct/not correct runs over both arms (22+22 and 14+14).

passed 44, failed 28, skipped 0.

## Failures and analysis

Not analysed in this record; see the logs.

## Verdict: partial

No reason recorded.

## How to reproduce

Check out commit `c280d4994fc7` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `NOTES.md`: dated notes and corrections added to this run
- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/final.py`: log of the run
- `logs/runs.jsonl`: log of the run
- `logs/study.py`: log of the run
- `logs/variants.jsonl`: log of the run
- `logs/variants.py`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2027-01-02_123851Z_sheets_c280d49`
