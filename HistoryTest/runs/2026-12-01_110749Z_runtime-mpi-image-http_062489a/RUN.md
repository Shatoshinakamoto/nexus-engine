# 2026-12-01_110749Z_runtime-mpi-image-http_062489a — Pictures injected into running streams over HTTP (MPI-3), synthetic + real Gemma 3 4B

- **Date (UTC) / duration:** 2026-12-01T11:07:49Z / 199.4 s
- **Requested by / task or thread:** Mid-prompt injection thread, MPI-3
- **Commit / branch / PR:** 062489a2fba1be040812ec2b3aaa006e570682ce / claude/project-thread-i2euww
- **Area / components under test:** runtime-mpi-image-http (integration test)
- **Machine:** cloud container

## What was tested and why

MPI-3 over HTTP: the injector mailbox carries picture spans exactly like GenSession::inject_tokens_with_images (synthetic equality); malformed spans are refused with nothing queued; the inject route refuses 2 pictures, pictures with as=text and pictures on a text-only model; real Gemma 3 4B: during a streamed /api/chat count, POST /v1/nexus/sessions/{id}/inject with a red 64x64 PNG and 'What colour is this picture?' -> the model answers Red.

## How it was run

cargo test --release -p nexus-runtime --test mpi_inject_image --test mpi_inject_http with NEXUS_REAL_VISION_MODEL=<gemma3-4b-q8.nexus> (Ollama gemma3:4b with projector compiled q8_0 earlier; weights not stored).

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 9, failed 0, skipped 0 (tests); exit code 0; duration 199.4 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `062489a2fba1` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-01_110749Z_runtime-mpi-image-http_062489a`
