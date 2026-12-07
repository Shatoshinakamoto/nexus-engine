# 2026-12-07_082451Z_swarm_3c96576 — SWM-16 stage failover: peer leaving mid-prompt / mid-answer replaced, same tokens

- **Date (UTC) / duration:** 2026-12-07T08:24:51Z / 631.3 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 3c96576780311578658fa79da11f29173deb1808 / not recorded
- **Area / components under test:** swarm (integration test)
- **Machine:** cloud container

## What was tested and why

Stage failover in StagedGeneration (set_reopen, replay of kept inputs, failed peers excluded) plus the full swarm crate, runtime swarm unit tests and the stage lab incl. real Qwen3-0.6B.

## How it was run

Cloud container, release build, loopback QUIC; model Qwen3-0.6B-Q8_0.gguf (not in repo).

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 116, failed 0, skipped 0 (tests); exit code 0; duration 631.3 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

bash the script in command.txt (NEXUS_SWARM_REAL_GGUF=<Qwen3-0.6B-Q8_0.gguf>)

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-07_082451Z_swarm_3c96576`
