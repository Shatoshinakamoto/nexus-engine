# 2026-12-22_125048Z_sites2-merge-checks_28ca26e — sites2 prototype: every check after the live-count fix and the merge of main at a4f105ab

- **Date (UTC) / duration:** 2026-12-22T12:50:48Z / 56.0 s
- **Requested by / task or thread:** thread "Prototype a new NEXUS site in sites2"
- **Commit / branch / PR:** 28ca26e9b60c5a31ca26414b7c8c2648316857eb / PR 529
- **Area / components under test:** sites2-merge-checks (other test)
- **Machine:** cloud container

## What was tested and why

Every check of the sites2 prototype branch, on the commit that merges main at a4f105ab into the branch after the fix for the live-count fault (commit f146f232). Why: the run before this one, 2026-12-22_123232Z_sites2-merge-checks_4983143 (verdict fail), found that build.mjs counted the folders in HistoryTest/runs/ when it built the pages, so the committed pages were reported as stale when the count reached 2,700. This run shows the fixed tree passing with 2,714 run folders. It also replays, before the push, the steps of GitHub Actions that a docs and static-site change can affect: the Python steps of the e2e-validate job and the two audit scripts of the js job.

## How it was run

A scratch script ran the thirteen commands in command.txt from the repository root on a clean checkout of the commit (git status showed no changed or untracked file) and printed 'exit <n>: <command>' after each. It does not stop at a failure. The script is kept in artifacts/checks.sh and its whole output in logs/output.log. 'served' is a function of that script. The browser suite (test-browser.cjs) was not run again: the pages, assets/, vercel.json, .vercelignore, serve.mjs and test-browser.cjs are unchanged since the tree of run 2026-12-22_120147Z_sites2-browser_74d2846 (127 of 127), checked with git diff against commit 058973ee. The unit tests ran with the container's system Python, not in the virtual environment that GitHub Actions makes. The Rust and TypeScript builds and the tier-1 tests that start a compiled binary are not part of this run: this branch changes no Rust or TypeScript file. This record was written after the commands had finished, from their output.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

13 of 13 commands exited 0 in 56 s. sites2: media.py, 26 items up to date. build.mjs, 5 files up to date, 14 test runs cited. check.mjs, all checks passed, 12,778 single checks; it reports that the pages quote 2,600+ test runs 6 times and 220+ feature pages once, and that the repository has 2,714 run folders and 225 feature pages. test-check.mjs, 52 of 52: the clean copy accepted, 50 broken copies refused, and the committed pages still up to date in a copy of the repository with 150 more test runs and 15 more feature pages. Preview server: 404 for src/facts.mjs, src/media.json, tools/check.mjs, README.md and .generated.json, 200 for the home page. Repository: docs-tests.py 6 of 6. E2E suite validation, 234 tests and the F-01..F-20 contracts. Roadmap inventory check, 735 documents and 140,763 source entries. unittest discover, 220 tests OK, 6 skipped. Coverage audit OK. Fourth-mode checklist PASS. compileall, no error. mend_conflicts.py --check, 0 files with conflict markers.

passed 13, failed 0, skipped 0; duration 56.0 s.

## Failures and analysis

None in this run.

## Verdict: pass

All thirteen commands exited 0.

## How to reproduce

On this commit, from the repository root, run the commands in command.txt in order. artifacts/checks.sh is the script that was used; it expects the repository at the path named in its second command, and needs Node.js 22, Python 3.11 or newer with Pillow from sites2/tools/requirements.txt, curl and git.

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/checks.sh`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_125048Z_sites2-merge-checks_28ca26e`
