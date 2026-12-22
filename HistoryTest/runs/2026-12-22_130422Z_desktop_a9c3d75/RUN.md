# 2026-12-22_130422Z_desktop_a9c3d75 — Fit grades and full search in the desktop: browser check in light and dark (CSH-44, CSH-45)

- **Date (UTC) / duration:** 2026-12-22T13:04:22Z / 231.0 s
- **Requested by / task or thread:** Thread: Plan decentralized community sharing hub
- **Commit / branch / PR:** a9c3d75ed7085b9f7b56a22e3db9a68a03bbe932 / main
- **Area / components under test:** desktop (e2e test)
- **Machine:** cloud container

## What was tested and why

The built desktop UI in a real Chromium against the demo bridge, light and dark, with console, Content-Security-Policy and axe-core checks. New steps of this change on the community page: More filters (fit switch, sort list, size cap), fits my models, the count of set filters, an adapter graded against each model with the reason, and reading the model file once turning the grade into Made for this model.

## How it was run

One script (artifacts/browser-check.sh): claude-ui/tests/ui-smoke.mjs on this commit, then the same check on a checkout of main without this change (a4f105ab, the merge parent) and its failed lines, for comparison. The preview server binds to loopback only.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

This change: 299 steps expected to pass and 2 to fail. The 2 failing steps are the step named sandboxed runs are shown off, in light and in dark. Main without this change fails the same 2 steps (289 passed, 2 failed there; this change adds 10 steps). All community steps pass in both themes.

passed 299, failed 2, skipped 0 (tests); exit code 1; duration 231.0 s.

## Failures and analysis

The step sandboxed runs are shown off fails in light and dark, on main too, so it is not caused by this change. It belongs to the Develop page and was reported to the coordinator earlier.

## Verdict: partial

The command ended with exit code 1.

## How to reproduce

bash browser-check.sh MAIN_WORKTREE from the repository root after npm run build in claude-ui (the script is in artifacts/).

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/browser-check.sh`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_130422Z_desktop_a9c3d75`
