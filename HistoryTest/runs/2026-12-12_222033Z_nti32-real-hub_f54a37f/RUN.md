# 2026-12-12_222033Z_nti32-real-hub_f54a37f — NTI-32 gate against the real Hugging Face Hub: resume after restart, hash mismatch refused

- **Date (UTC) / duration:** 2026-12-12T22:20:33Z / 8.5 s
- **Requested by / task or thread:** NTI-31..37/66 model management
- **Commit / branch / PR:** f54a37fe60476ca5b3c395e19a968e8f7193c4f0 / not recorded
- **Area / components under test:** nti32-real-hub (integration test)
- **Machine:** cloud container

## What was tested and why

Interrupted download resumes (manager re-created from saved state, Range resume) and a wrong SHA-256 is refused with no file kept, using the production ReqwestSource against huggingface.co at pinned commit 0188c9bf.

## How it was run

cargo test -p claude-rust-core --test nti32_real_hub -- --ignored --nocapture --test-threads=1 (nomic-embed-text-v1.5 GGUF Q4_K_M 84 MB and Q2_K 49 MB)

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 2, failed 0, skipped 0 (tests); exit code 0; duration 8.5 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cd claude-rust && cargo test -p claude-rust-core --test nti32_real_hub -- --ignored --nocapture --test-threads=1

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_222033Z_nti32-real-hub_f54a37f`
