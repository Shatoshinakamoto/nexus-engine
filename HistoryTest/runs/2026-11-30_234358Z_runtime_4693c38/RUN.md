# 2026-11-30_234358Z_runtime_4693c38 — NNS-1b real model: input-major sparse FFN on Phi-4-mini 3.8B (Q4_K_M GGUF compiled to Q8_0)

- **Date (UTC) / duration:** 2026-11-30T23:43:58Z / 433.8 s
- **Requested by / task or thread:** NNS-1b Neuro-Synaptic gate
- **Commit / branch / PR:** 4693c38b3dd7bbcdd1517fa4c7efa0fea608ce70 / not recorded
- **Area / components under test:** runtime (eval test)
- **Machine:** cloud container

## What was tested and why

Does the NNS-1b sparse FFN give a whole-token speed-up on a larger model where the FFN is a bigger share of the work, and at what quality cost? Native NEXUS run.

## How it was run

unsloth/Phi-4-mini-instruct-GGUF Q4_K_M (pinned in models.lock.json) compiled with nexus-ollama compile --policy q8_0. GGUF and .nexus sha256: 88c00229914083cd112853aab84ed51b87bdf6b9ce42f532d8c85c7c63b1730a c0428c7e45e46b04b4474e6a30d7e668a6a2768f3b325a2104cc3df0076537c3 . Settings off, ekeep=0.5, sdown=0.5, sdown=0.4, sffn=0.75, sffn=0.6 over the fixed passage, plus the projection microbench. Nothing else running. 4 vCPU cloud container.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 2, failed 0, skipped 0 (tests); exit code 0; duration 433.8 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

NEXUS_NNS_SETTINGS=off,ekeep=0.5,sdown=0.5,sdown=0.4,sffn=0.75,sffn=0.6 NEXUS_NNS_MODEL=phi4mini-q8.nexus cargo test --release -p nexus-runtime --test nns_gate real_model -- --nocapture --test-threads=1

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-30_234358Z_runtime_4693c38`
