# 2026-12-22_125903Z_desktop_a9c3d75 — Fit grades and full search in the desktop: parity fixtures, type check, build and unit tests (CSH-44, CSH-45)

- **Date (UTC) / duration:** 2026-12-22T12:59:03Z / 22.1 s
- **Requested by / task or thread:** Thread: Plan decentralized community sharing hub
- **Commit / branch / PR:** a9c3d75ed7085b9f7b56a22e3db9a68a03bbe932 / main
- **Area / components under test:** desktop (unit test)
- **Machine:** cloud container

## What was tested and why

The desktop side of the change: the two new bridge actions shareFit and shareFitHash and the wider search call in the TypeScript tables, the fit card (ShareFit.tsx, lib/shareFit.ts), the More filters block of the community page, and the parity fixtures the Rust tables are compared with.

## How it was run

One script (artifacts/desktop-checks.sh) in claude-ui: generate-fixtures.ts --check (the committed fixtures equal what the tables build now), npm run build (tsc and the production build), npm test (all unit tests, including tests/share-fit.test.ts).

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 662, failed 0, skipped 2 (tests); exit code 0; duration 22.1 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

bash desktop-checks.sh from the repository root after npm ci in claude-ui (the script is in artifacts/).

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/desktop-checks.sh`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_125903Z_desktop_a9c3d75`
