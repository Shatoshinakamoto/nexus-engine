# 2026-12-09_071955Z_embodb-study_cc7a909 — EMB-9 blackboard + EMB-12 cliche study (Qwen2.5-Coder 1.5B, native runtime)

- **Date (UTC) / duration:** 2026-12-09T07:19:55Z / 10.9 s
- **Requested by / task or thread:** Design embodied-AI database architectures
- **Commit / branch / PR:** cc7a90994425547b2eb068360ff4ac01ad462b79 / not recorded
- **Area / components under test:** embodb-study (eval test)
- **Machine:** cloud container

## What was tested and why

Measured whether a cliche library (EMB-12) or a 3-specialist blackboard (EMB-9) beats plain free-form edits by a local model on 24 Python edit tasks with hidden tests. The logged study (study.log, report artifact) ran 07:15-07:27Z on this commit's harness; this run re-executes the oracle self-check and archives the study output.

## How it was run

nexus-runtime serve (release) with qwen2.5-coder-1.5b-instruct-q4_k_m.gguf (sha256 cc324af070c2ecbfd324a30884d2f951a7ff756aba85cb811a6ec436933bb046), python3 -I scripts/research/emb12_study.py --model coder; conditions free, cliche, best3, board3-test, board3-conf.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

free 22/24, cliche 15/24 (15/16 shaped, 0/8 other), best3 23/24, board3-test 24/24, board3-conf 24/24; 70/72 confidences >= 0.9. Self-check 24/24 oracle ok, originals fail.

passed 24, failed 0, skipped not counted; exit code 0; duration 10.9 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `cc7a90994425` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/emb9-emb12-report.json`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-09_071955Z_embodb-study_cc7a909`
