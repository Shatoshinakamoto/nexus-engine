# 2026-12-02_021504Z_runtime_b02f455 — nexus-runtime + nexus-ollama regression after Voxtral audio input

- **Date (UTC) / duration:** 2026-12-02T02:15:04Z / 126.7 s
- **Requested by / task or thread:** Build full native NEXUS runtime (NRT-8)
- **Commit / branch / PR:** b02f455af90e8843828f5c879a9800436fee8fcb (plus uncommitted changes) / not recorded
- **Area / components under test:** runtime (unit test)
- **Machine:** cloud container

## What was tested and why

Full release suites of nexus-runtime and nexus-ollama after NRT-8 (AudioSpec, audio projector checks, Voxtral renderer, tekken pre-tokenizer, input_audio parts, generate_chat_media at the chat call sites). SmolVLM real test included; Voxtral real tests archived separately.

## How it was run

cargo test --release; NEXUS_GROWTH_MIN_FREE_GIB=1 because the cloud disk has about 5 GB free.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 1253, failed 0, skipped 7 (tests); exit code 0; duration 126.7 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `b02f455af90e` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-02_021504Z_runtime_b02f455`
