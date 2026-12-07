# 2026-12-07_211038Z_swarm_d4791e0 — SWM-11 OpenAI-style chat route on a peer split, two real serve nodes through the relay

- **Date (UTC) / duration:** 2026-12-07T21:10:38Z / 70.4 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** d4791e0d1bed6334f26d3c1ca7ab930f8ab71322 (plus uncommitted changes) / not recorded
- **Area / components under test:** swarm (e2e test)
- **Machine:** cloud container

## What was tested and why

POST /v1/nexus/swarm/chat/completions on two real nexus-runtime serve processes with a lab nexus-stuns (rendezvous + relay): JSON, SSE and stop strings equal the local chat route at temperature 0 on real Qwen3-0.6B; tools 422, no token 401.

## How it was run

Cloud container; private lab address [REDACTED:private-ip] added on lo; release binaries; model Qwen3-0.6B-Q8_0.gguf (not in repo).

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 70.4 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

bash tests/real/runtime/swarm_chat_e2e.sh <Qwen3-0.6B-Q8_0.gguf> <out dir> (needs [REDACTED:private-ip] on lo)

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-07_211038Z_swarm_d4791e0`
