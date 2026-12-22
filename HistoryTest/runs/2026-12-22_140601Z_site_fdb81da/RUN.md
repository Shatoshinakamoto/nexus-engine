# 2026-12-22_140601Z_site_fdb81da — Site: goal totals removed, private repository name kept off every page (19 tests) plus site checks

- **Date (UTC) / duration:** 2026-12-22T14:06:01Z / 33.4 s
- **Requested by / task or thread:** thread: update all project sites and visual labs
- **Commit / branch / PR:** fdb81da959354083dd83cc234ab80b6f60575dfe / claude/project-thread-y2fgpw
- **Area / components under test:** site (unit test)
- **Machine:** cloud container

## What was tested and why

The public site after the totals of the generated idea lists were removed from the home and roadmap pages, and after every page and data file was written through the new shared rule hidePrivate(). The new tests feed the rule all spellings, paths, anchors and a long hostile text, and give the site check a stand-in site that breaks each rule.

## How it was run

Node.js built-in test runner on ecosystem.test.mjs (8 tests), check-diagrams.test.mjs (3) and site-live.test.mjs (8); then the whole-site checker, the cross-site link checker, the coverage audit and the roadmap checks. The site was built before the run with node site/tools/build.mjs (762 pages, 294 diagrams, 0 warnings). No network, no model, no GPU.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 19, failed 0, skipped 0; exit code 0; duration 33.4 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

node site/tools/build.mjs, then the command in command.txt

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_140601Z_site_fdb81da`
