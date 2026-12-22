# 2026-12-22_143159Z_site_16f2ba6 — Public site: 13 new Learn guides, build, link check and browser check

- **Date (UTC) / duration:** 2026-12-22T14:31:59Z / 22.8 s
- **Requested by / task or thread:** Update all project sites and visual labs
- **Commit / branch / PR:** 16f2ba660b63da0b24440640e14a00728974a41a (plus uncommitted changes) / claude/project-thread-y2fgpw
- **Area / components under test:** site (e2e test)
- **Machine:** cloud container

## What was tested and why

The 13 new Learn guides (agents and tools; scores, sharing and licences; distillation; low-bit and expert models) and the Learn overview. Each guide was written from the code and its archived runs and then checked statement by statement by a second reader. This run checks that the site builds, that every link works, and that all Learn pages open without errors.

## How it was run

node site/tools/check.mjs over the built site; check-ecosystem; a Playwright sweep that opens the home page and all 36 Learn pages at 1440x900 and as an iPhone 13 and records console errors, failed requests, anything past the right edge, pictures that did not load and raw Markdown left in the text (projects/input/page-sweep.cjs). The site was served from this folder on the loopback address. No model, no GPU.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 22.8 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

node site/tools/build.mjs, serve the site folder on 127.0.0.1:8101, then the command in command.txt with projects/input/page-sweep.cjs

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `projects/input/learn.txt`: test project as it was given to the test
- `projects/input/page-sweep.cjs`: test project as it was given to the test
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_143159Z_site_16f2ba6`
