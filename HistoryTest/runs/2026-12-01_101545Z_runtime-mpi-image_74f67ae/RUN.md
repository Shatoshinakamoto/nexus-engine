# 2026-12-01_101545Z_runtime-mpi-image_74f67ae — Picture injected mid-answer: synthetic equality and real Gemma 3 4B

- **Date (UTC) / duration:** 2026-12-01T10:15:45Z / 110.3 s
- **Requested by / task or thread:** MPI-3
- **Commit / branch / PR:** 74f67aeb75f642d85433cc3e8c00f1b3564c3b9a / claude/project-thread-i2euww
- **Area / components under test:** runtime-mpi-image (integration test)
- **Machine:** cloud container

## What was tested and why

MPI-3: GenSession::inject_tokens_with_images continues exactly like begin_session_with_images on the longer prompt (synthetic model, hand-made soft tokens); the picture changes the continuation; malformed spans are refused with nothing queued; a text-only model refuses inject_image by name. Real Gemma 3 4B (Ollama gemma3:4b with its projector, q8_0 .nexus): while counting, a red picture is injected with 'What colour is this picture?' and the model answers.

## How it was run

NEXUS_REAL_VISION_MODEL=<gemma3-4b-q8.nexus> cargo test --release -p nexus-runtime --test mpi_inject_image -- --nocapture. Model: registry.ollama.ai library/gemma3:4b, every blob SHA-256 checked against the manifest, compiled with nexus-ollama compile --verify-digest --policy q8_0 (weights not stored).

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 3, failed 0, skipped 0 (tests); exit code 0; duration 110.3 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Pull gemma3:4b into an Ollama store, nexus-ollama compile gemma3:4b --models-dir <store> --verify-digest --policy q8_0 -o gemma3-4b-q8.nexus, then the command

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-01_101545Z_runtime-mpi-image_74f67ae`
