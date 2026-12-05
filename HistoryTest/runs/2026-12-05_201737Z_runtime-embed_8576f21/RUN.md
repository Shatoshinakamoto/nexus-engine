# 2026-12-05_201737Z_runtime-embed_8576f21 — BERT-family encoders through nexus-runtime serve: /v1/embeddings and /api/embed (nomic-embed-text F16, MiniLM Q8_0)

- **Date (UTC) / duration:** 2026-12-05T20:17:37Z / 6.4 s
- **Requested by / task or thread:** native runtime thread, NRT-2b
- **Commit / branch / PR:** 8576f2171a217f4305f00e0516e89480071d8bce / not recorded
- **Area / components under test:** runtime-embed (e2e test)
- **Machine:** cloud container

## What was tested and why

NRT-2b end to end through the real server binary: 16-pair retrieval set (recall@1 >= 0.75 each), widths 768/384, mean pooling named in the response, determinism and unit length, /api/embed equals /v1/embeddings, a nomic text that already carries search_query: is not prefixed twice, chat refused by name, an over-long MiniLM input cut to its 512 positions.

## How it was run

cargo build --release -p nexus-runtime; NEXUS_ENCODER_MODELS=<nomic gguf>:<minilm Q8_0 gguf> python3 -I tests/real/runtime/test_encoder_embeddings_real.py

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 4, failed 0, skipped 0 (tests); exit code 0; duration 6.4 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `8576f2171a21` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-05_201737Z_runtime-embed_8576f21`
