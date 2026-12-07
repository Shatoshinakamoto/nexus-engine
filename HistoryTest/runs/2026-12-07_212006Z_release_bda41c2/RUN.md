# 2026-12-07_212006Z_release_bda41c2 — README Option A quick start, verbatim, fresh clone (cloud Docker)

- **Date (UTC) / duration:** 2026-12-07T21:20:06Z / not recorded
- **Requested by / task or thread:** Finish desktop redesign and release checklists
- **Commit / branch / PR:** bda41c2a / not recorded
- **Area / components under test:** release (e2e test)
- **Machine:** cloud container

## What was tested and why

RELEASE-VALIDATION Gate F: the README container quick start on a clean machine.

## How it was run

Fresh git clone, ./scripts/gen-container-token.sh, docker compose up --build (dockerd started in the cloud container).

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

The image build stopped at cargo build: the cloud's TLS-inspecting proxy CA is not trusted inside the build container (index.crates.io: self-signed certificate in chain). Environment limit, not a project result.

passed not counted, failed not counted, skipped not counted.

## Failures and analysis

Not analysed in this record; see the logs.

## Verdict: invalid

Cloud network proxy breaks TLS inside docker build; the quick start could not be exercised. Re-run on the owner's PC (PC pass list).

## How to reproduce

git clone https://github.com/Shatoshinakamoto/nexus-engine.git && cd nexus-engine && ./scripts/gen-container-token.sh && docker compose up --build && curl -s localhost:11435/health

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/compose.log`: log of the run
- `logs/run-clean.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-07_212006Z_release_bda41c2`
