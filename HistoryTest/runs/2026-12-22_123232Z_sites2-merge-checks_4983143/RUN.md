# 2026-12-22_123232Z_sites2-merge-checks_4983143 — sites2 prototype: site, checker, docs and suite checks after merging main at d3b16b64

- **Date (UTC) / duration:** 2026-12-22T12:32:32Z / 31.3 s
- **Requested by / task or thread:** thread "Prototype a new NEXUS site in sites2"
- **Commit / branch / PR:** 498314360e0192053d24da137ded2edf5c64c415 / PR 529
- **Area / components under test:** sites2-merge-checks (other test)
- **Machine:** cloud container

## What was tested and why

The same eleven commands as runs 2026-12-22_121635Z_sites2-merge-checks_9596849 and 2026-12-22_121958Z_sites2-merge-checks_e0c67ad, repeated on the next merge of main (d3b16b64, five more commits, among them the rebuilt public site and PR 530, which links the public site's three new docs pages from the master roadmap) into the sites2 branch, before pushing. They are the checks a docs and static-site change can affect: the sites2 media, build, static checker and the checker's own tests, and the repository's docs tests, E2E suite validation, roadmap inventory, coverage audit, fourth-mode checklist and Python compile check.

## How it was run

On the merge commit named in this run. Each command's exit code is printed in logs/output.log as a line 'exit <n>: <command>'. The browser suite was not run again: the merge changed nothing under sites2/ (last result: run 2026-12-22_120147Z_sites2-browser_74d2846). The tier-1 tests that start a compiled binary are not part of this run (no Rust binaries are built in this container).

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

11 of 11 commands exited 0. sites2: media up to date, pages match the templates, static checker passed against the rebuilt site/ from main, checker tests 45 of 45. Repository: docs-tests.py now passes all six tests (the roadmap index check that failed in the two runs before passes, because main linked its three pages with PR 530), E2E suite validation, roadmap inventory (728 documents), 15 unit tests, coverage audit, fourth-mode checklist and compile check passed.

passed 11, failed 0, skipped 0; exit code 1; duration 31.3 s.

## Failures and analysis

Not analysed in this record; see the logs.

## Verdict: fail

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

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_123232Z_sites2-merge-checks_4983143`
