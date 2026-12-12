# 2026-12-12_194547Z_docconv-html_90c4c5a — NTI-1 native HTML/JSON converter: unit tests + new integration tests + site-learning extractor

- **Date (UTC) / duration:** 2026-12-12T19:45:47Z / 365.8 s
- **Requested by / task or thread:** NTI-1 (Plan native tools and integrations for NEXUS)
- **Commit / branch / PR:** 90c4c5ab87710b649d9a2869d4f0b52ca2e3e864 / not recorded
- **Area / components under test:** docconv-html (unit test)
- **Machine:** cloud container

## What was tested and why

The NTI-1 converter (html_markdown.rs, doc_convert::convert_native) and its wiring: 11 converter unit tests, native label + convert_native tests, documents index test, nexus-sitelearn hidden-text test (whole sitelearn suite), and tests/nti1_html_json.rs (fixture recall and hidden text, 18 hostile ~3 MiB shapes, documents route with no helper, catdb teach).

## How it was run

Debug profile, CARGO_PROFILE_*_DEBUG=0, -j 2, nice. Fixtures self-written (tests/fixtures/docconv, made by scripts/research/nti45_make_fixtures.py --only-nti1). Loopback HTTP only. No helper configured for the route test (NEXUS_DOCCONV_BIN removed).

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 77, failed 0, skipped 0 (tests); exit code 0; duration 365.8 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0 CARGO_INCREMENTAL=0 bash -c 'cargo test -p nexus-runtime --lib -- html_markdown doc_convert documents:: ; cargo test -p nexus-runtime --test nti1_html_json -- --nocapture ; cargo test -p nexus-sitelearn'

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_194547Z_docconv-html_90c4c5a`
