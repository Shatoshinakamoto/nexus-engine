# 2026-12-26_122946Z_front-matter-nti153_98a3c34 — front-matter-nti153

- **Date (UTC) / duration:** 2026-12-26T12:29:46Z / 2015.1 s
- **Requested by / task or thread:** NTI-153
- **Commit / branch / PR:** 98a3c34d26ec23275e85274ec00a4b4a72ce3fa3 / not recorded
- **Area / components under test:** front-matter-nti153 (eval test)
- **Machine:** cloud container

## What was tested and why

Gate of NTI-153: front matter of 48 unseen documents (set 8). A separate helper wrote them from a short brief, without seeing the rules or the earlier sets. The set (316f6fc4) and then the rules (98a3c34d) were committed before this run. Every document is asked once: a restart of the cloud machine on 2026-12-22 stopped the first part after 29 of 48 documents before the recorder could write a run. Their saved answers were kept unread, and this part asks the last 19 with the same program and rules.

## How it was run

Release nexus-docconv; native nexus-runtime with Qwen2.5-7B-Instruct Q4_K_M on 4 cloud cores, loopback.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 1; duration 2015.1 s.

## Failures and analysis

Not analysed in this record; see the logs.

## Verdict: fail

The command ended with exit code 1.

## How to reproduce

Serve the model on 127.0.0.1:11561, then run the command.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_122946Z_front-matter-nti153_98a3c34`
