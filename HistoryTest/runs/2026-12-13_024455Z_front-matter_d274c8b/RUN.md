# 2026-12-13_024455Z_front-matter_d274c8b — NTI-105 prompt v2 on the development set (set 1, 42 docs), Qwen2.5-7B

- **Date (UTC) / duration:** 2026-12-13T02:44:55Z / not recorded
- **Requested by / task or thread:** NTI-105
- **Commit / branch / PR:** d274c8bd75724ffcae3a770522bb72a542067822 (plus uncommitted changes) / not recorded
- **Area / components under test:** front-matter (eval test)
- **Machine:** cloud container

## What was tested and why

Checks the v2 prompt (field hints) and the first-heading title fallback on the development set before the final gate on set 2.

## How it was run

scripts/research/nti105_front_matter_gate.py --set 1; nexus-docconv built from d274c8bd; qwen2.5-7b-instruct-q4_k_m (sha256 65b8fcd9...1423, Apache-2.0) on nexus-runtime serve (loopback).

Only a written report of this run is available here: the raw logs are not in this folder.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

overall 0.9048 (v1 0.8175); title 0.952, authors 0.786, date 0.929, type 0.952, organization 0.81, language 1.0; ungrounded 0; mean 38.9 s/doc (CPU shared with builds)

passed not counted, failed not counted, skipped not counted.

## Failures and analysis

None recorded.

## Verdict: pass

No reason recorded.

## How to reproduce

Check out commit `d274c8bd7572` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `NOTES.md`: dated notes and corrections added to this run
- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/gate-7b-v2-set1.json`: result file
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-13_024455Z_front-matter_d274c8b`
