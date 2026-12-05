# 2026-12-05_143251Z_licence_2d2aace — D31 licence-detect on 8 real Hugging Face model cards

- **Date (UTC) / duration:** 2026-12-05T14:32:51Z / 0.4 s
- **Requested by / task or thread:** thread: Add license-aware routing and detection
- **Commit / branch / PR:** 2d2aace5ae62bfb698c6b0b20934160235593ccb / not recorded
- **Area / components under test:** licence (e2e test)
- **Machine:** cloud container

## What was tested and why

Real-data check of format-wide detection: README front matter and LICENSE files of 8 public Hugging Face repos (SmolLM2-135M, Qwen2.5-0.5B-Instruct, TinyLlama-1.1B-Chat, phi-2, gpt2, musicgen-small, sd-turbo, FLUX.1-schnell[gated, nothing fetched]).

## How it was run

curl raw README.md / LICENSE / LICENSE.md from huggingface.co main branch into a scratch folder (SHA-256 list in artifacts), then target/debug/nexus-runtime licence-detect on each folder. Card texts are third-party and not archived; only digests.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Expected and got: SmolLM2, Qwen2.5 (card+LICENSE agree), TinyLlama -> apache-2.0; phi-2 (card+LICENSE), gpt2 -> mit; musicgen-small -> cc-by-nc-4.0; sd-turbo -> unknown (Stability licence not in the registry, card has no license field); FLUX.1-schnell -> unknown (gated).

passed not counted, failed not counted, skipped not counted; exit code 0; duration 0.4 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `2d2aace5ae62` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/hf_inputs.sha256`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-05_143251Z_licence_2d2aace`
