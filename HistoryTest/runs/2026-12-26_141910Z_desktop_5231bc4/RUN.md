# 2026-12-26_141910Z_desktop_5231bc4 — Desktop page with My community items: types, build, texts, unit tests (CSH-46, CSH-48)

- **Date (UTC) / duration:** 2026-12-26T14:19:10Z / 30.0 s
- **Requested by / task or thread:** Plan decentralized community sharing hub
- **Commit / branch / PR:** 5231bc4f6e2bd2c4554a82cc3466526f9d3eea45 / main
- **Area / components under test:** desktop (unit test)
- **Machine:** cloud container

## What was tested and why

The shared desktop page: the card My community items (use, stop, remove, one sentence for every refusal), the questions before each change, the checks of the runtime's answers, and every other unit test of the page. Also that the Rust parity fixtures match the TypeScript tables, the type check, the production build and the translation keys.

## How it was run

Parity check, npm run build (with the type check), check:i18n and npm test in claude-ui, one after the other. Node, no network.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Counts are read from the TAP summary of npm test. Skipped tests need a built Electron or Windows.

passed 789, failed 0, skipped 2 (tests); exit code 0; duration 30.0 s.

## Failures and analysis

See the log; the run is marked fail when any step fails.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

bash desktop-checks.sh (given as an artifact) from the repository root, after npm ci in claude-ui.

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/desktop-checks.sh`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_141910Z_desktop_5231bc4`
