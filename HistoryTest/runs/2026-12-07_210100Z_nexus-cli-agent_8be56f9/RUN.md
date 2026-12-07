# 2026-12-07_210100Z_nexus-cli-agent_8be56f9 — CLI-8 resume after restart (Qwen2.5-Coder 7B)

- **Date (UTC) / duration:** 2026-12-07T21:01:00Z / not recorded
- **Requested by / task or thread:** Build Develop tab and NEXUS CLI (CLI-8)
- **Commit / branch / PR:** 8be56f9afaa39cbf41e79868d852e7c9118c21d3 / not recorded
- **Area / components under test:** nexus-cli-agent (e2e test)
- **Machine:** cloud container

## What was tested and why

Plan acceptance for CLI-8: resume a session after restart.

## How it was run

nexus auto-edit on the median sample repo with --max-steps 2 (stops unfinished; session saved), nexus-runtime killed and restarted, then nexus --resume ID --max-steps 8. Session file mode checked. Built from the working tree that became 8be56f9afaa39cbf41e79868d852e7c9118c21d3 (same agent code).

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Part 1: 2 steps (READ, READ), finished=false, session 0600 in a 0700 folder. Part 2 after the runtime restart: steps 3-5 (FILE fix, RUN test passed in bubblewrap, DONE with check passed); receipt totals 5 calls, 3,862 prompt + 140 completion tokens, 864.6 s; sessions list shows done.

passed 1, failed 0, skipped not counted.

## Failures and analysis

None recorded.

## Verdict: pass

No reason recorded.

## How to reproduce

see command lines in the logs

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/agdrive.py`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/console.txt`: log of the run
- `logs/part1.log.txt`: log of the run
- `logs/part2.log.txt`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/list1.txt`: result file
- `results/list2.txt`: result file
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-07_210100Z_nexus-cli-agent_8be56f9`
