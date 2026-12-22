# 2026-12-22_121635Z_sites2-merge-checks_9596849 — sites2 prototype: site, checker, docs and suite checks after merging main at fe9c163e

- **Date (UTC) / duration:** 2026-12-22T12:16:35Z / 27.5 s
- **Requested by / task or thread:** thread "Prototype a new NEXUS site in sites2"
- **Commit / branch / PR:** 9596849c9c39a4139587fd18cd240862497eb21e / PR 529
- **Area / components under test:** sites2-merge-checks (other test)
- **Machine:** cloud container

## What was tested and why

The checks a docs and static-site change can affect, repeated on the merge of main (fe9c163e, nine new commits, among them the public site's rebuild and new deployment rules from PR 528) into the sites2 branch. The merge changed site/, which sites2/tools/check.mjs reads to confirm that every link to the published docs site points at a page that exists, so the site checks and the checker's own tests were run again, together with the repository's docs tests, E2E suite validation, roadmap inventory, coverage audit, fourth-mode checklist and the Python compile check.

## How it was run

On the merge commit named in this run. Eleven commands, see command.txt; each one's exit code is printed in logs/output.log as a line 'exit <n>: <command>'. The browser suite was not run again: the merge changed nothing under sites2/, and that suite reads only sites2/ (last result: run 2026-12-22_120147Z_sites2-browser_74d2846). The tier-1 tests that start a compiled binary are not part of this run (no Rust binaries are built in this container).

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

10 of 11 commands exited 0. sites2: media up to date, pages match the templates, static checker passed, checker tests 45 of 45. Repository: E2E suite validation, roadmap inventory (726 documents), 15 unit tests, coverage audit, fourth-mode checklist and compile check passed. docs-tests.py exited 1: five of its six tests pass, and the roadmap index check reports three pages that are not linked from docs/roadmap/MASTER-UNIFIED-ROADMAP.md.

passed 10, failed 1, skipped 0; exit code 1; duration 27.5 s.

## Failures and analysis

docs-tests.py, master_roadmap_index_check: docs/commands/site-check-ecosystem.md, docs/configuration/site-vercel.md and docs/files/site-ecosystem.md are not linked from the master roadmap. All three pages were added on main by PR 528 (public site), none by this branch. The same three findings appear on main itself at fe9c163e (checked in a separate worktree of origin/main with python3 scripts/docs-tests.py and python3 scripts/master-roadmap-check.py: 3 problem(s)). The fix is three links in docs/roadmap/MASTER-UNIFIED-ROADMAP.md followed by python3 -I scripts/master-roadmap-inventory.py; it was reported to the project coordinator for the thread that owns those pages and is not made in this branch. GitHub Actions does not run this check, so it does not turn the pull request red.

## Verdict: partial

The command ended with exit code 1.

## How to reproduce

Run the commands in command.txt from the repository root on this commit.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_121635Z_sites2-merge-checks_9596849`
