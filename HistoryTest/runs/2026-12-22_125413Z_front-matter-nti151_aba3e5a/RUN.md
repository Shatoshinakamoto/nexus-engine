# 2026-12-22_125413Z_front-matter-nti151_aba3e5a — NTI-151 front-matter gate on NEW held-out set 6 (48 docs, Qwen2.5-7B, titles in front of a name)

- **Date (UTC) / duration:** 2026-12-22T12:54:13Z / 2840.1 s
- **Requested by / task or thread:** NTI-151 thread
- **Commit / branch / PR:** aba3e5a122384a8cc6bd69536cb954f79faeac2a (plus uncommitted changes) / not recorded
- **Area / components under test:** front-matter-nti151 (eval test)
- **Machine:** cloud container

## What was tested and why

Front-matter accuracy, with authors as the target (90 percent), judged once on held-out set 6 (sha256 02eb17d5..., committed in 60e4f1a8 before any NTI-151 code or run). Also seconds per document, runtime CPU time and peak memory.

## How it was run

nexus-docconv --front-matter (release build of aba3e5a1) through scripts/research/nti105_front_matter_gate.py --set 6 against a loopback nexus-runtime (Q4_K_M, 4 CPU cores, model loaded and warmed by one 30-token request first).

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 1; duration 2840.1 s.

## Failures and analysis

Not analysed in this record; see the logs.

## Verdict: fail

The command ended with exit code 1.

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

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_125413Z_front-matter-nti151_aba3e5a`
