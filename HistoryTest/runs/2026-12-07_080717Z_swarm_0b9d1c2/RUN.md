# 2026-12-07_080717Z_swarm_0b9d1c2 — SWM-17: activation gate carried to peer stages

- **Date (UTC) / duration:** 2026-12-07T08:07:17Z / 235.7 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 0b9d1c2d / not recorded
- **Area / components under test:** swarm (integration test)
- **Machine:** cloud container

## What was tested and why

Gate setting on stage open (wire allow-list, runtime allow-list), per-state gate in the engine (shared engine gate unchanged), local layers gated via StagedGeneration::set_gate; gated split equals one node with the gate on (synthetic sffn/sdown/keep; real Qwen3-0.6B sffn=0.75 and pred=0.5) and differs from dense; refused gates (profile, lpred, ekeep, out of range). Regression: nexus-swarm suite, runtime swarm/neuro unit tests, nns_gate/moe/nxn/recover, swarm_profile_lab, all swarm_stage_lab.

## How it was run

Cloud container, release build, loopback QUIC; model Qwen3-0.6B-Q8_0.gguf (not in repo, 639446688 bytes).

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 173, failed 0, skipped 1 (tests); exit code 0; duration 235.7 s.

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

Check this folder: `python3 scripts/history_test.py verify 2026-12-07_080717Z_swarm_0b9d1c2`
