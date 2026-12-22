# 2026-12-22_171915Z_front-matter-nti152_8f76568 — front-matter-nti152

- **Date (UTC) / duration:** 2026-12-22T17:19:15Z / 878.4 s
- **Requested by / task or thread:** NTI-152
- **Commit / branch / PR:** 8f7656850bc36faa30a30cd23cc62368e692004d / not recorded
- **Area / components under test:** front-matter-nti152 (eval test)
- **Machine:** cloud container

## What was tested and why

Gate of NTI-152: front matter of 48 unseen documents (set 7). A separate helper wrote them from a short brief, without seeing the rules or the earlier sets. Set and rules were committed before this run, and every document is asked once: the recorder stopped the first part (run 2026-12-22_161835Z) after 40 of 48 documents, their saved answers are kept, and this part asks the last 8. No answer was looked at in between.

## How it was run

Release nexus-docconv; native nexus-runtime with Qwen2.5-7B-Instruct Q4_K_M on 4 cloud cores, loopback.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 1; duration 878.4 s.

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

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_171915Z_front-matter-nti152_8f76568`
