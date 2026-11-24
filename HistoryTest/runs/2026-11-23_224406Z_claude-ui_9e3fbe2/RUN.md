# 2026-11-23_224406Z_claude-ui_9e3fbe2 — Shared UI smoke test with the setup wizard: development run on uncommitted code (10 axe failures)

- **Date (UTC) / duration:** 2026-11-23T22:44:06Z / 51.0 s
- **Requested by / task or thread:** NEXUS Desktop redesign thread: PR 4b, first-run setup
- **Commit / branch / PR:** 9e3fbe2bb9bf585646c50cd02483d84b31a670ab / claude/project-thread-4nhwej
- **Area / components under test:** claude-ui (e2e test)
- **Machine:** cloud container

## What was tested and why

The first run of the browser smoke test with the new setup wizard flows (finish, skip at 560x860, close without saving, in both themes, with axe-core on every step and dialog). Ran on uncommitted PR 4b changes on top of 9e3fbe2 (the commit line names that base), before commit 7ceaacf; the code it ran is not in any commit, so this run cannot be reproduced exactly.

## How it was run

npm run build, then node tests/ui-smoke.mjs --out <folder> --shots in claude-ui, as root in the cloud container; the demo bridge stands in for the shells. Only report.json is kept (the screenshots show nothing the report does not name).

Only a written report of this run is available here: the raw logs are not in this folder.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 137, failed 10, skipped 0; duration 51.0 s.

## Failures and analysis

10 failing axe checks with 11 serious findings, all in code new in this change. (1) listitem, 6 checks (Ollama, Models, and Models after the download, in both themes): the two radio lists were <ul role=radiogroup> with <li> children; the role removes the list semantics, so the items had no list (WCAG 1.3.1). Fixed: a div radiogroup of labelled radios. (2) aria-prohibited-attr, 3 checks: the Skeleton placeholder put aria-label on a div without a role (ARIA 1.2). Fixed: role=status with a visually hidden 'Loading...'. (3) color-contrast, 2 findings on the 'Skip setup?' dialog: axe ran while the dialog was still fading in, so its colours were between two states; a test-timing fault. Fixed in the test: it waits 300 ms for the fade before axe runs. A vacuous Welcome check was also removed and the narrow check now waits for the import card. Rerun: the next record (149 of 149).

## Verdict: fail

10 of 147 checks failed: serious axe-core findings in the new wizard (product faults, fixed before the commit; see Failures).

## How to reproduce

Check out commit `9e3fbe2bb9bf` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `NOTES.md`: dated notes and corrections added to this run
- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/report.json`: result file
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-23_224406Z_claude-ui_9e3fbe2`
