# 2026-12-12_195206Z_docconv-html_90c4c5a — NTI-1 regression: NTI-45 helper tests, NTI-71 catdb/site-learning documents, runtime integration suite

- **Date (UTC) / duration:** 2026-12-12T19:52:06Z / 184.3 s
- **Requested by / task or thread:** NTI-1 (Plan native tools and integrations for NEXUS)
- **Commit / branch / PR:** 90c4c5ab87710b649d9a2869d4f0b52ca2e3e864 / not recorded
- **Area / components under test:** docconv-html (integration test)
- **Machine:** cloud container

## What was tested and why

Regression after NTI-1 changed doc_convert, documents.rs, catdb_routes.rs, unx_routes.rs and the nexus-docconv CLI: the NTI-45 isolated-helper suite (recall, imprisonment, hostile files, fuzz, CLI, documents route), the NTI-71 catdb teach + site-learning PDF suite, and the runtime integration suite (documents ingest/search, helper-required refusal for PDF).

## How it was run

Debug profile with feature docconv, -j 2, nice; each target run separately so one failure does not hide the others. Real nexus-docconv helper under its seccomp prison (Linux x86_64). Loopback only.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 74, failed 0, skipped 3 (tests); exit code 0; duration 184.3 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0 CARGO_INCREMENTAL=0 bash -c 'cargo test -p nexus-runtime --features docconv --test nti45_docconv; cargo test -p nexus-runtime --features docconv --test nti71_documents_in_catdb; cargo test -p nexus-runtime --test runtime_integration'

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_195206Z_docconv-html_90c4c5a`
