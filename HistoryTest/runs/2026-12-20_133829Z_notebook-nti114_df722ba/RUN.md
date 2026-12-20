# 2026-12-20_133829Z_notebook-nti114_df722ba — NTI-114 notebook retrieval on a NEW question set (20 in-scope + 4 out-of-scope, Qwen2.5-7B)

- **Date (UTC) / duration:** 2026-12-20T13:38:29Z / 0.0 s
- **Requested by / task or thread:** Claude (NTI thread)
- **Commit / branch / PR:** df722baf44360dd9b7280963e946133deabe376b (plus uncommitted changes) / not recorded
- **Area / components under test:** notebook-nti114 (eval test)
- **Machine:** cloud container

## What was tested and why

Notebook retrieval changes (6 shown passages, heading boost, spoken not-checked note) judged on a new question set over four other pages.

## How it was run

scripts/research/nti107_notebook_gate.py --set 114 against a loopback nexus-runtime with the 7B

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 0.0 s.

## Failures and analysis

Not analysed in this record; see the logs.

## Verdict: fail

The command ended with exit code 0.

## How to reproduce

python3 -I scripts/research/nti107_notebook_gate.py --catdb target/release/nexus-catdb --docconv target/release/nexus-docconv --model qwen2.5-7b-instruct-q4_k_m --set 114 --resume --work DIR/w --out DIR/report.json

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/report.json`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-20_133829Z_notebook-nti114_df722ba`
