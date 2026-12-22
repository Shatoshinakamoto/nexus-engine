# 2026-12-22_090906Z_share_feb0ec3 — Community publish wizard, IPFS switch and secret cleaning nxred2 (CSH-4, CSH-10)

- **Date (UTC) / duration:** 2026-12-22T09:09:06Z / 178.5 s
- **Requested by / task or thread:** Claude
- **Commit / branch / PR:** feb0ec376b5062602bd15e40a1f2f45cd3c45c9e / not recorded
- **Area / components under test:** share (integration test)
- **Machine:** cloud container

## What was tested and why

Unit tests of redact, share, swarm, runtime routes and desktop core; the wizard route on a real runtime; desktop unit and browser click-through. The browser step has 2 known failures ('sandboxed runs are shown off', light and dark) that also fail on main without this change.

## How it was run

One script: cargo tests, scripts/real/csh_publish_wizard_check.sh, claude-ui npm test, tsc, vite build and tests/ui-smoke.mjs

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 632, failed 0, skipped 2 (tests); exit code 0; duration 178.5 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

bash csh10-publish-check.sh from the repository root (script text in command output; steps listed above)

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_090906Z_share_feb0ec3`
