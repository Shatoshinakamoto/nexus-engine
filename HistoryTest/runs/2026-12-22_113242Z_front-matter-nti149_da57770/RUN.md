# 2026-12-22_113242Z_front-matter-nti149_da57770 — NTI-149 front-matter gate on NEW held-out set 5 (48 docs, Qwen2.5-7B, prompt v4 people with roles)

- **Date (UTC) / duration:** 2026-12-22T11:32:42Z / 2434.7 s
- **Requested by / task or thread:** NTI-149 thread
- **Commit / branch / PR:** da57770602f2dc4bb3cd2e142a6df14a95990d2f (plus uncommitted changes) / not recorded
- **Area / components under test:** front-matter-nti149 (eval test)
- **Machine:** cloud container

## What was tested and why

Front-matter accuracy, with authors as the target, judged once on held-out set 5 (sha256 151fff68..., committed in 8ddb5edf before any NTI-149 code or run). Also seconds per document, runtime CPU time and peak memory.

## How it was run

nexus-docconv --front-matter (release build of da577706) through scripts/research/nti105_front_matter_gate.py --set 5 against a loopback nexus-runtime (Q4_K_M, 4 CPU cores, model loaded and warmed by one 30-token request first).

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 2434.7 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Fetch Qwen/Qwen2.5-7B-Instruct-GGUF Q4_K_M (two parts), start nexus-runtime serve --models-dir DIR --port 11561, then run the command in command.txt.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/report.json`: result file
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_113242Z_front-matter-nti149_da57770`
