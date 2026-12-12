# 2026-12-12_150127Z_catdb-docs_a8d93e7 — NTI-71: office/PDF files into catdb (teach op, CLI, site learning) with the real isolated helper

- **Date (UTC) / duration:** 2026-12-12T15:01:27Z / 224.9 s
- **Requested by / task or thread:** thread: Plan native tools and integrations for NEXUS (NTI-71)
- **Commit / branch / PR:** a8d93e7f87dc7f1469c2153fcd474ee7ba6c92fc / not recorded
- **Area / components under test:** catdb-docs (integration test)
- **Machine:** cloud container

## What was tested and why

NTI-71 gate: a taught DOCX answers with a citation; a crawled PDF is learned. Runs the nexus-catdb and nexus-sitelearn crate suites (incl. the new docs/chunk unit tests and the fake-hook site-learning document tests) and the runtime HTTP tests with feature docconv: the new nti71_documents_in_catdb gate (real nexus-docconv helper), plus the existing nti45_docconv, sitelearn_http, catdb_snapshot_http and convert_dbrt_catdb_http tests that share the changed code.

## How it was run

Cloud Linux x86_64, debug profile with CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0 CARGO_INCREMENTAL=0 exported in the shell. Three cargo test invocations chained with ';' and a failure flag so one failing binary does not hide the rest. Loopback-only test sites (insecure_allow_private_hosts test exception); no internet. Fixtures: crates/nexus-runtime/tests/fixtures/docconv (self-written text).

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 122, failed 0, skipped 0 (tests); exit code 0; duration 224.9 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

export CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0 CARGO_INCREMENTAL=0; cargo test -p nexus-catdb -p nexus-sitelearn; cargo test -p nexus-runtime --features docconv --test nti71_documents_in_catdb --test nti45_docconv --test sitelearn_http --test catdb_snapshot_http --test convert_dbrt_catdb_http

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_150127Z_catdb-docs_a8d93e7`
