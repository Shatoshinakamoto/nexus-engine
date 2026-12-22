# 2026-12-22_174522Z_share_45dc2be — Community items in use on a real runtime, with three real public adapters (CSH-46, CSH-48, CSH-60)

- **Date (UTC) / duration:** 2026-12-22T17:45:22Z / 443.3 s
- **Requested by / task or thread:** Plan decentralized community sharing hub
- **Commit / branch / PR:** 45dc2be56301bb512fa76e70b63453c99fa37cfb / main
- **Area / components under test:** share (e2e test)
- **Machine:** cloud container

## What was tested and why

scripts/real/csh_use_check.sh: a real server with the real SmolLM2 135M Instruct (GGUF, 16 bit) uses, stops and removes shared items through the committed command line program: an adapter, a quorum, a skill, a model. With the adapter in use the model has to answer word for word like the same model with that adapter merged into the weights by another program. Also every refusal: a changed file, a withdrawn item, a second request while one runs, a foreign origin, no token.

## How it was run

Optimised runtime (opt-level 2 for nexus-runtime, nexus-ollama, nexus-ternary-kernels), nexus-share and nexus from the same commit. One pass of the gate per adapter: picard47at/SmolLM2_135M_Instruct_TaiwanChat (PEFT, rank 8), Bisher/SmolLM2_135M_Instruct_Arabic_test (PEFT), and one in GGUF form (unileon-robotics/SmolLM2-135M-Instruct-BehaviorTree-LoRA-GGUF). Reference: merge.py and merge_gguf.py (numpy, float64), given as artifacts. CPU only, loopback only, fake token.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

The log holds one line per check. Each pass ends with the word PASS, or it stops at the first check that fails and the run is marked fail. The two answers (adapter in use, merged model) are printed.

passed 198, failed 0, skipped 0 (packages); exit code 0; duration 443.3 s.

## Failures and analysis

An earlier unrecorded pass of the same gate found that a request refused as busy freed the lock of the running one (share_use.rs, share_hub.rs). That was fixed before this run and has unit tests.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Build the three programs, make the merged folder with merge.py, then: bash scripts/real/csh_use_check.sh NEXUS_RUNTIME NEXUS_SHARE NEXUS MODEL.gguf ADAPTER_DIR MERGED_DIR (docs/commands/csh-use-check.md).

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/merge.py`: other evidence
- `artifacts/merge_gguf.py`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_174522Z_share_45dc2be`
