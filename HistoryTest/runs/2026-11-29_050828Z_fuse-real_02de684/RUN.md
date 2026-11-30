# 2026-11-29_050828Z_fuse-real_02de684 — Real-model fuse: SmolLM2 GGUF Q8_0+Q4_K_M and instruct+base safetensors fused, converted to .nxm, chatted

- **Date (UTC) / duration:** 2026-11-29T05:08:28Z / 20.5 s
- **Requested by / task or thread:** claude
- **Commit / branch / PR:** 02de6845a5f26deb31cd8c299b8b4a180b715382 / claude/project-thread-yvsmdq
- **Area / components under test:** fuse-real (e2e test)
- **Machine:** cloud container

## What was tested and why

End-to-end Workshop path on real public weights: fuse -> publish -> convert to .nxm -> chat, through the release runtime over HTTP

## How it was run

python3 -I tests/real/production/live_fuse_real.py target/release/nexus-runtime with NEXUS_REAL_MODELS holding smollm2-135m-instruct, smollm2-135m-base, smollm2-135m-instruct-gguf (scripts/real/fetch_models.py)

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 20.5 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

python3 -I scripts/real/fetch_models.py fetch smollm2-135m-instruct smollm2-135m-base smollm2-135m-instruct-gguf; cargo build --release -p nexus-runtime; python3 -I tests/real/production/live_fuse_real.py target/release/nexus-runtime

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-29_050828Z_fuse-real_02de684`
