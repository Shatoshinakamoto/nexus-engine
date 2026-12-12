# 2026-12-12_231353Z_render-javascript_75d4ebb — NTI-11 gate: a JavaScript-only site learned with render JavaScript

- **Date (UTC) / duration:** 2026-12-12T23:13:53Z / 198.1 s
- **Requested by / task or thread:** Claude (thread Plan native tools and integrations for NEXUS)
- **Commit / branch / PR:** 75d4ebb55ad18d5b10f08d21be6624b4455808cd (plus uncommitted changes) / not recorded
- **Area / components under test:** render-javascript (integration test)
- **Machine:** cloud container

## What was tested and why

nexus-proxy tests/nti11_render_javascript.rs (real nexus-render helper + real headless Chromium against a JS-only loopback site docs.test: 3 pages learned with their unique sentences and citations, the script's POST never reaches the site, evil.test refused, control without rendering learns only the shell, refusal codes render_disabled/render_unavailable) plus the helper's own request-check unit test, plus the whole nexus-sitelearn suite (render.rs unit tests, e2e, documents, batch2).

## How it was run

cargo test -p nexus-proxy --test nti11_render_javascript --bin nexus-render; cargo test -p nexus-sitelearn (bash -c, set -euo pipefail)

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 53, failed 0, skipped 0 (tests); exit code 0; duration 198.1 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cargo test -p nexus-proxy --test nti11_render_javascript --bin nexus-render && cargo test -p nexus-sitelearn

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_231353Z_render-javascript_75d4ebb`
