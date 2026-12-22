# 2026-12-22_142056Z_ci-rust-pin-age_83721bf — Weekly read-only check of the Rust pin's age: the workflow, its 13 tests, and 19 forbidden changes that the tests refuse

- **Date (UTC) / duration:** 2026-12-22T14:20:56Z / 75.0 s
- **Requested by / task or thread:** thread Learn big-model speed tricks from TPU video (coordinator request: weekly check of the pin's age)
- **Commit / branch / PR:** 83721bfce4164cd97170e5a6ae993894adbf1eec / claude/project-thread-37a4f5
- **Area / components under test:** ci-rust-pin-age (unit test)
- **Machine:** cloud container

## What was tested and why

The new workflow .github/workflows/rust-pin-age.yml must do one thing: once a week, with a read-only token, turn red when the pinned Rust release has been behind the newest stable release for more than 14 days or when that cannot be found out. Tested: its rights, triggers, weekly time, pinned action and single command; the messages and exit codes of its shell step; the day limit with made-up release dates; and that its own test really refuses changes that would weaken it.

## How it was run

Cloud container, merge commit of the thread branch with main f35274ba. (1) All Python tests as the CI job 'E2E suite validation' discovers them, on Python 3.11 and 3.13; they contain the 13 new tests. The shell step is taken from the workflow file and run in bash with a stand-in for python3 that ends with 0, 1, 2, 3 or 127. (2) A throwaway script (logs/pinage_mutate.py) copies the workflow, its test and the check script to a new folder, makes one forbidden change at a time and runs the test. (3) rust_toolchain.py freshness against the real release manifest. (4) zizmor 1.33.1, a scanner for GitHub workflows, offline. (5) The documentation checks.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Python 3.11 and 3.13: 275 tests each, 269 passed, 6 skipped, 0 failed. Forbidden changes: 19 of 19 refused, and the unchanged file passes (write permission, extra permission, read-all at the top, pull_request_target, push trigger, hourly or doubled schedule, full hour, action by tag, second action, token left on disk, --max-age-days 365, --manifest-file, git push, always green, 'unknown' turned green, a secret, event text in the shell, no time limit). Day 14 after a release passes, day 15 fails with exit code 1, an unreadable manifest gives exit code 3. Real manifest: pin 1.100.1 is the newest stable release (published 2026-11-27). zizmor: no findings with its normal rules. With the stricter 'auditor' rules it makes one low suggestion, a concurrency limit; not taken, because the job takes seconds and changes nothing. Documentation checks: 5 of 5 pass.

passed 565, failed 0, skipped 12; duration 75.0 s.

## Failures and analysis

None. Not shown by this run: the workflow on a GitHub runner (that needs the pull request) and a run started by the schedule (that needs the file on main).

## Verdict: pass

Every check passed, and every forbidden change was refused by the test.

## How to reproduce

python3 -m unittest tests.test_rust_pin_age_workflow; python3 -m unittest discover -s tests -p 'test_*.py'; python3 -I scripts/rust_toolchain.py freshness; python3 -I scripts/docs-tests.py. For the forbidden changes set ROOT in logs/pinage_mutate.py to the checkout and run it with python3 -I. zizmor: pip install zizmor==1.33.1, then zizmor --offline .github/workflows/rust-pin-age.yml.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/pinage-logs/docs.log`: log of the run
- `logs/pinage-logs/freshness.log`: log of the run
- `logs/pinage-logs/mutations.log`: log of the run
- `logs/pinage-logs/pinage_mutate.py`: log of the run
- `logs/pinage-logs/python311_all.log`: log of the run
- `logs/pinage-logs/python313_all.log`: log of the run
- `logs/pinage-logs/unit.log`: log of the run
- `logs/pinage-logs/zizmor.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_142056Z_ci-rust-pin-age_83721bf`
