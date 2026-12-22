# 2026-12-22_121958Z_sites2-merge-checks_e0c67ad — sites2 prototype: site, checker, docs and suite checks after merging main at 2b776ccb

- **Date (UTC) / duration:** 2026-12-22T12:19:58Z / 28.4 s
- **Requested by / task or thread:** thread "Prototype a new NEXUS site in sites2"
- **Commit / branch / PR:** e0c67adf6f11146c1816843e052e2eeea5b17dfe / PR 529
- **Area / components under test:** sites2-merge-checks (other test)
- **Machine:** cloud container

## What was tested and why

The same eleven commands as run 2026-12-22_121635Z_sites2-merge-checks_9596849, repeated on the next merge of main (2b776ccb, ten more commits) into the sites2 branch, before pushing. They are the checks a docs and static-site change can affect: the sites2 media, build, static checker and the checker's own tests, and the repository's docs tests, E2E suite validation, roadmap inventory, coverage audit, fourth-mode checklist and Python compile check.

## How it was run

On the merge commit named in this run. Each command's exit code is printed in logs/output.log as a line 'exit <n>: <command>'. The browser suite was not run again: the merge changed nothing under sites2/ (last result: run 2026-12-22_120147Z_sites2-browser_74d2846). The tier-1 tests that start a compiled binary are not part of this run (no Rust binaries are built in this container).

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

10 of 11 commands exited 0. sites2: media up to date, pages match the templates, static checker passed, checker tests 45 of 45. Repository: E2E suite validation, roadmap inventory (728 documents), 15 unit tests, coverage audit, fourth-mode checklist and compile check passed. docs-tests.py exited 1 on the roadmap index check, for the same three pages as in the run before.

passed 10, failed 1, skipped 0; exit code 1; duration 28.4 s.

## Failures and analysis

docs-tests.py, master_roadmap_index_check: docs/commands/site-check-ecosystem.md, docs/configuration/site-vercel.md and docs/files/site-ecosystem.md are not linked from docs/roadmap/MASTER-UNIFIED-ROADMAP.md. They were added on main by PR 528 and main at 2b776ccb still has no link to any of them (git show origin/main:docs/roadmap/MASTER-UNIFIED-ROADMAP.md has 0 matches). Not caused and not changed by this branch; reported to the project coordinator. GitHub Actions does not run this check.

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

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_121958Z_sites2-merge-checks_e0c67ad`
