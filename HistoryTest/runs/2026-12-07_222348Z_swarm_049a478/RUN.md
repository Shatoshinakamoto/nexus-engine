# 2026-12-07_222348Z_swarm_049a478 — SWM-19 split LoRA training on real Qwen2.5-0.5B + synthetic (two lab nodes)

- **Date (UTC) / duration:** 2026-12-07T22:23:48Z / 21.5 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 049a478ef9d1417469eeb0a0554ae6e0bc12aad5 / not recorded
- **Area / components under test:** swarm (integration test)
- **Machine:** cloud container

## What was tested and why

Split LoRA training stages (type 43): requester holds embedding, head and layers 0..k, a lab peer trains k..L; loss and adapters compared with one-node LoraTrainer::step. Also refusals: training switch off, inference stage given training, config first.

## How it was run

cargo test --release --test swarm_stage_lab split_lora with NEXUS_SWARM_REAL_TRAIN_MODEL = Qwen2.5-0.5B-Instruct Q8_0 GGUF (HF pinned commit 9217f5db, sha256 ca59ca7f13d0e15a8cfa77bd17e65d24f6844b554a7b6c12e07a5f89ff76844e) compiled to .nexus in the test; loopback QUIC lab endpoints.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 2, failed 0, skipped 0 (tests); exit code 0; duration 21.5 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `049a478ef9d1` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `NOTES.md`: dated notes and corrections added to this run
- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `logs/swm19.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-07_222348Z_swarm_049a478`
