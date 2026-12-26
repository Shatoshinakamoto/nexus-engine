# 2026-12-22_162618Z_runtime-tools-pc_5e7e037 — PRC-19b: native tool calls on three model families

- **Date (UTC) / duration:** 2026-12-22T16:26:18Z / not recorded
- **Requested by / task or thread:** PC test pass, row PRC-19b
- **Commit / branch / PR:** 5e7e037e5f1f3328d7a60baba9d6fd97bd75279a / not recorded
- **Area / components under test:** runtime-tools-pc (other test)
- **Machine:** user PC (Windows)

## What was tested and why

engine 5e7e037e5. PRC-19b: native tool calls on three model families

## How it was run

Windows 11, Ryzen 9 5900X (12 cores), 96 GB. tool_loop_bench.py, plus ten plain questions with the tools offered.  The PC pass recorded this run as `2026-12-22_162618Z_runtime-tools_5e7e037`; the time in the name is the time of that record.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Calls 5/5 on all three; loop answers 4/4, 4/4 and 3/4 (Llama 3.2 3B answered about the weather after a currency result). Plain questions: call-shaped text 0 of 20; needless real calls 3 of 10 for Llama, 1 of 10 for Mistral.

passed 15, failed 0, skipped 0.

## Failures and analysis

None.

## Verdict: pass

Every call right; the wrong answer and the needless calls are the models' choices. The ten questions are a small sample.

## How to reproduce

Build the commit named above on Windows and repeat the steps in "How it was run".

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/prc19b-plain.txt`: log of the run
- `logs/prc19b.json`: log of the run
- `logs/prc19b.txt`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_162618Z_runtime-tools-pc_5e7e037`
