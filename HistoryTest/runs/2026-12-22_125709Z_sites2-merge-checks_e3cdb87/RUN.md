# 2026-12-22_125709Z_sites2-merge-checks_e3cdb87 — sites2 prototype: every check after the merge of main at c6c56bff

- **Date (UTC) / duration:** 2026-12-22T12:57:09Z / 54.0 s
- **Requested by / task or thread:** thread "Prototype a new NEXUS site in sites2"
- **Commit / branch / PR:** e3cdb879d9c56f79759273f5ac389e31760ac79d / PR 529
- **Area / components under test:** sites2-merge-checks (other test)
- **Machine:** cloud container

## What was tested and why

The same thirteen commands as run 2026-12-22_125048Z_sites2-merge-checks_28ca26e, repeated on the next merge of main (at c6c56bff, three more commits: the NBS-55 hardware export of nexus-bench with its docs and test runs) into the sites2 branch, before the push. They are the sites2 checks plus the steps of GitHub Actions that a docs and static-site change can affect: the Python steps of the e2e-validate job and the two audit scripts of the js job.

## How it was run

The scratch script in artifacts/checks.sh ran the commands in command.txt from the repository root on a clean checkout of the merge commit (git status showed no changed or untracked file) and printed 'exit <n>: <command>' after each. It does not stop at a failure. Its whole output is in logs/output.log. 'served' is a function of that script. The browser suite (test-browser.cjs) was not run again: no served file has changed since run 2026-12-22_120147Z_sites2-browser_74d2846 (127 of 127). The unit tests ran with the container's system Python, not in the virtual environment that GitHub Actions makes. The Rust and TypeScript builds and the tier-1 tests that start a compiled binary are not part of this run: this branch changes no Rust or TypeScript file. This record was written after the commands had finished, from their output.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

13 of 13 commands exited 0 in 54 s. sites2: media.py, 26 items up to date. build.mjs, 5 files up to date, 14 test runs cited. check.mjs, all checks passed, 12,778 single checks; the pages quote 2,600+ test runs 6 times and 220+ feature pages once, and the repository has 2,718 run folders and 225 feature pages. test-check.mjs, 52 of 52 (the clean copy accepted, 50 broken copies refused, the pages still up to date in a grown copy of the repository). Preview server: 404 for src/facts.mjs, src/media.json, tools/check.mjs, README.md and .generated.json, 200 for the home page. Repository: docs-tests.py 6 of 6. E2E suite validation, 234 tests and the F-01..F-20 contracts. Roadmap inventory check, 736 documents and 140,763 source entries. unittest discover, 220 tests OK, 6 skipped. Coverage audit OK. Fourth-mode checklist PASS. compileall, no error. mend_conflicts.py --check, 0 files with conflict markers.

passed 13, failed 0, skipped 0; duration 54.0 s.

## Failures and analysis

None in this run.

## Verdict: pass

All thirteen commands exited 0.

## How to reproduce

On this commit, from the repository root, run the commands in command.txt in order. artifacts/checks.sh is the script that was used; it expects the repository at the path named in its cd line, and needs Node.js 22, Python 3.11 or newer with Pillow from sites2/tools/requirements.txt, curl and git.

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/checks.sh`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output2.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_125709Z_sites2-merge-checks_e3cdb87`
