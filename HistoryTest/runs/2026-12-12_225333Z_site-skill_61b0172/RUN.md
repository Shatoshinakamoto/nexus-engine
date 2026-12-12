# 2026-12-12_225333Z_site-skill_61b0172 — NTI-48 gate: three Rust documentation folders learned live, exported as Agent Skills, checked by the skill importer

- **Date (UTC) / duration:** 2026-12-12T22:53:33Z / 94.7 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 61b01725d47afe8cb7bf55d017b980ec11816c6d / not recorded
- **Area / components under test:** site-skill (eval test)
- **Machine:** cloud container

## What was tested and why

nexus-sitelearn learns cargo commands, rustup book, rustc book (max 30 pages each, live through the cloud proxy); nexus-catdb skills export per site; skills import checks; skills pick on 15 questions written beforehand

## How it was run

bash full.sh (artifact) with OUT_JSON set

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 94.7 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

OUT_JSON=/tmp/r.json bash artifacts/full.sh (needs network)

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/full.sh`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/gate-run.json`: result file
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_225333Z_site-skill_61b0172`
