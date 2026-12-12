# 2026-12-12_161408Z_runtime-audio_437b3ed — PRC-21 regressions: runtime audio/tokenizer/vision unit tests + nexus-ollama lib

- **Date (UTC) / duration:** 2026-12-12T16:14:08Z / 1.5 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 437b3ed16f780fcdb210786d2ee247da493b2b99 / not recorded
- **Area / components under test:** runtime-audio (unit test)
- **Machine:** cloud container

## What was tested and why

Unit tests touched by the Qwen2-Audio change (new qwen2a token-count test, Voxtral tower, tokenizers, vision) and the whole nexus-ollama lib (arch/compiler validation).

## How it was run

cargo test --release, cloud box

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 274, failed 0, skipped 1 (tests); exit code 0; duration 1.5 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `437b3ed16f78` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_161408Z_runtime-audio_437b3ed`
