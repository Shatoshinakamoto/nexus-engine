# 2026-12-07_074455Z_coord-runner-real_f776a54 — CWF-14 runner on real local models (Qwen2.5 0.5B, Coder 1.5B)

- **Date (UTC) / duration:** 2026-12-07T07:44:55Z / 104.2 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** f776a54e6e6245deff27b94d935044f6b28ba7a9 / not recorded
- **Area / components under test:** coord-runner-real (eval test)
- **Machine:** cloud container

## What was tested and why

A closed thread gets 'your turn' from the person; runner --once runs its turn on a real model via nexus-runtime

## How it was run

nexus-runtime serve on 127.0.0.1:11500 with qwen05.gguf (Qwen2.5-0.5B-Instruct q8_0) and coder15.gguf (Qwen2.5-Coder-1.5B q8_0 f86cb2c1fa58); 3 runs each

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

coder15: replied 3/3 and set status 3/3 via reply block, but addressed the person not the coordinator. qwen05: echoed its prompt (note to coordinator), no status. Earlier prompt variants (same session, not archived as runs): send-first example -> both models reached the coordinator but never set status; small models write exactly one block, which is why the reply action exists.

passed not counted, failed not counted, skipped not counted; exit code 0; duration 104.2 s.

## Failures and analysis

Neither model met the full ask (coordinator + status) in one answer; needs a larger model: listed for the PC pass

## Verdict: partial

The command ended with exit code 0.

## How to reproduce

Check out commit `f776a54e6e62` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-07_074455Z_coord-runner-real_f776a54`
