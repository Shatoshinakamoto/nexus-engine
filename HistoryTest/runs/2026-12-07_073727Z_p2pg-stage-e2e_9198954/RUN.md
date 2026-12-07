# 2026-12-07_073727Z_p2pg-stage-e2e_9198954 — ADR-038 E4: real-model NEXUS/C++ stage pairings (qwen2.5 0.5B q8_0)

- **Date (UTC) / duration:** 2026-12-07T07:37:27Z / 48.2 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 919895429d6d0d65b637b2f9c09d5639d0f7d919 / claude/project-thread-hkmdqq
- **Area / components under test:** p2pg-stage-e2e (e2e test)
- **Machine:** cloud container

## What was tested and why

Every head/tail pairing of nexus-runtime stage and the C++ p2p_stage_worker/head over mTLS on loopback, raw and ChatML prompts, 32 greedy tokens, split 12/24; plan replay refusal; references from nexus-runtime run and llama.cpp infer_cli

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 48.2 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `919895429d6d` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `NOTES.md`: dated notes and corrections added to this run
- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `projects/output/cpp-head_cpp-tail_chatml.head.log`: finished project after the run
- `projects/output/cpp-head_cpp-tail_chatml.tail.log`: finished project after the run
- `projects/output/cpp-head_cpp-tail_raw.head.log`: finished project after the run
- `projects/output/cpp-head_cpp-tail_raw.tail.log`: finished project after the run
- `projects/output/cpp-head_nexus-tail_chatml.head.log`: finished project after the run
- `projects/output/cpp-head_nexus-tail_chatml.tail.log`: finished project after the run
- `projects/output/cpp-head_nexus-tail_raw.head.log`: finished project after the run
- `projects/output/cpp-head_nexus-tail_raw.tail.log`: finished project after the run
- `projects/output/nexus-head_cpp-tail_chatml.head.log`: finished project after the run
- `projects/output/nexus-head_cpp-tail_chatml.tail.log`: finished project after the run
- `projects/output/nexus-head_cpp-tail_raw.head.log`: finished project after the run
- `projects/output/nexus-head_cpp-tail_raw.tail.log`: finished project after the run
- `projects/output/nexus-head_nexus-tail_chatml.head.log`: finished project after the run
- `projects/output/nexus-head_nexus-tail_chatml.tail.log`: finished project after the run
- `projects/output/nexus-head_nexus-tail_raw.head.log`: finished project after the run
- `projects/output/nexus-head_nexus-tail_raw.tail.log`: finished project after the run
- `projects/output/results.json`: finished project after the run
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 4 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-07_073727Z_p2pg-stage-e2e_9198954`
