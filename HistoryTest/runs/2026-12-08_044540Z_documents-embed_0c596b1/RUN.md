# 2026-12-08_044540Z_documents-embed_0c596b1 — Documents embedded by the native embedder; re-index job on embedder change

- **Date (UTC) / duration:** 2026-12-08T04:45:40Z / not recorded
- **Requested by / task or thread:** universal .nxm + NXLLM thread (UNX-RUN-14, UNX-RUN-26)
- **Commit / branch / PR:** 0c596b18c136b1aab2b34bb88e0f9ec05933a4e3 / not recorded
- **Area / components under test:** documents-embed (e2e test)
- **Machine:** cloud container

## What was tested and why

UNX-RUN-14 automatic embedding attach and UNX-RUN-26 re-index job wiring: documents and memories get vectors from the runtime's own embedder, text queries search with citations, a changed embedder re-embeds everything as a visible job, mixed spaces are refused.

## How it was run

Release build of the working tree on top of the recorded commit. tests/real/production/live_documents_embed.py --bin target/release/nexus-runtime --models-dir <minilm.nexus + qwen-0.5b.nexus> --embed-model minilm --other-model qwen-0.5b. Plus cargo test -p nexus-runtime --lib (new unit test embedding_space_owns_the_index_and_a_new_space_reindexes). Cloud 4 vCPU.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Live 13/13: 3 documents + 1 memory embedded by MiniLM through embed jobs (22 vectors, 0 pending); text queries hit the right document (volcano 0.664, bread 0.725, tides 0.470) and the memory (tea, 0.465); unnamed caller vector refused; switching to Qwen2.5-0.5B answered reindex true and re-embedded 22/22; MiniLM queries then refused (space mismatch -32007); same model again reindex false; hostile scope 400. Library tests 1106 passed, 0 failed, 5 ignored.

passed 14, failed 0, skipped 0.

## Failures and analysis

None recorded.

## Verdict: pass

All live checks and unit tests pass.

## How to reproduce

Build release; hard-link minilm.nexus and qwen-0.5b.nexus into a folder; run the script above.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/demb.log`: log of the run
- `logs/rtlib2.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-08_044540Z_documents-embed_0c596b1`
