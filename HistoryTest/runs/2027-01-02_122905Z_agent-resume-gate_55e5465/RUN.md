# 2027-01-02_122905Z_agent-resume-gate_55e5465 — NTI-144: next step after a resumed session, 12 new sessions, 7B

- **Date (UTC) / duration:** 2027-01-02T12:29:05Z / 5400.0 s
- **Requested by / task or thread:** Claude (NTI thread)
- **Commit / branch / PR:** 55e546504 / not recorded
- **Area / components under test:** agent-resume-gate (eval test)
- **Machine:** cloud container

## What was tested and why

Whether a coding agent that was compacted and resumed does the right next step, with the STILL TO DO line that NEXUS works out from the steps. Twelve scripted sessions of a new seed (2712), not used while writing the line, run once; goal 8 of 12.

## How it was run

Qwen2.5-7B-Instruct Q4_K_M on the NEXUS runtime, 4 cloud CPU cores; the conversations are the exact ones the program makes. Sessions 1 to 10 ran on 2026-12-27, sessions 11 and 12 on 2027-01-02 after the container had stopped; finished answers were kept in a cache.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

7 of 12 right: work left 4 of 4, failed check to run again 2 of 4, finished work 1 of 4. Before the line: 0 of 4 in the stopped run of this seed family.

passed 7, failed 5, skipped not counted; duration 5400.0 s.

## Failures and analysis

All five misses read a file again that was already done, instead of running the failed check again (s04, s10) or saying DONE (s02, s08, s11). Nothing wrong was changed by them; each costs one extra step.

## Verdict: fail

No reason recorded.

## How to reproduce

python3 -I scripts/research/nti83_recovery_packet.py --endpoint http://127.0.0.1:11436 --model qwen2.5-7b-instruct-q4_k_m --sessions 12 --seed 2712 --arms S --first-turns FILE (see the script's header)

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/new.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/new.json`: result file
- `results/new.jsonl`: result file
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2027-01-02_122905Z_agent-resume-gate_55e5465`
