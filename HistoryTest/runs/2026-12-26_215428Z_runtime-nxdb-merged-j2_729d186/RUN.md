# 2026-12-26_215428Z_runtime-nxdb-merged-j2_729d186 — Affected tests after merging main, built with two jobs

- **Date (UTC) / duration:** 2026-12-26T21:54:28Z / 238.5 s
- **Requested by / task or thread:** Build NXDB and embodied AI databases
- **Commit / branch / PR:** 729d186877dc2443e557f81389d5137c34c25c4f / 603
- **Area / components under test:** runtime-nxdb-merged-j2 (integration test)
- **Machine:** cloud container

## What was tested and why

Repeat of run 2026-12-26_213750Z_runtime-nxdb-merged_729d186, which stopped while building: the kernel killed a compiler for lack of memory.

## How it was run

Same commands with cargo -j 2, so fewer compilers share the machine's memory. Debug build without debug info.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 1928, failed 0, skipped 11 (tests); exit code 0; duration 238.5 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `729d186877dc` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_215428Z_runtime-nxdb-merged-j2_729d186`
