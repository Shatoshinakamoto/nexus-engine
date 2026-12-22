# 2026-12-22_143153Z_desktop_0ad5296 — Hub PC fixes 3 to 5 and an own swarm folder for a desktop copy: launch plan, parity fixtures and all desktop unit tests

- **Date (UTC) / duration:** 2026-12-22T14:31:53Z / 25.1 s
- **Requested by / task or thread:** Thread: Plan decentralized community sharing hub
- **Commit / branch / PR:** 0ad5296b8ceb1a6e09df7bbfc16523979b36e96c / main
- **Area / components under test:** desktop (unit test)
- **Machine:** cloud container

## What was tested and why

The desktop side of the second set of fixes from the PC check of the community hub. (1) The launch plan in TypeScript must name a swarm settings file inside the data folder only when NEXUS Desktop was started with --nexus-data-dir (SWM-20), exactly like the Rust plan. (2) The Rust parity fixtures must match what the TypeScript tables build now, so both desktops send the same requests. (3) Nothing else in the shared screens changed behaviour: type check, production build, translation keys and all unit tests.

## How it was run

One script (artifacts/desktop-checks.sh) in claude-ui: the parity fixture check, npm run build (type check and production build), check:i18n, npm test. No app is started.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 663, failed 0, skipped 2 (tests); exit code 0; duration 25.1 s.

## Failures and analysis

None.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

npm ci in claude-ui, then bash desktop-checks.sh from the repository root (the script is in artifacts/).

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/desktop-checks.sh`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_143153Z_desktop_0ad5296`
