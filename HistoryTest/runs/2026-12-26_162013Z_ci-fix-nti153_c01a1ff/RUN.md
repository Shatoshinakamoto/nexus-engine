# 2026-12-26_162013Z_ci-fix-nti153_c01a1ff — Main merged into the NTI-153 branch: runtime library tests, and the database start test under load

- **Date (UTC) / duration:** 2026-12-26T16:20:13Z / not recorded
- **Requested by / task or thread:** NTI-153
- **Commit / branch / PR:** c01a1ffbc1eb09d01b417cc2f43a863279ffe3ed / not recorded
- **Area / components under test:** ci-fix-nti153 (unit test)
- **Machine:** cloud container

## What was tested and why

PR 587 was red because a MariaDB test server did not start within 20 s. The fix of PR 592 is taken over; the old and the new test ran under the same artificial load. The runtime library tests ran again on the merged code.

## How it was run

28 load processes on 4 cores with disk writes; pinned MariaDB 11.4.14, Postgres 16.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Old test under load: 6 passed, 2 failed (mariadb did not start). New test under load: 8 passed. Runtime library, privacy and network audit tests: 1752 passed, 10 ignored. Clippy and fmt passed.

passed 1760, failed 0, skipped 10.

## Failures and analysis

The two failures belong to the old test file and show the fault.

## Verdict: pass

The new test and the merged code pass.

## How to reproduce

Check out commit `c01a1ffbc1eb` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/clippy2.log`: log of the run
- `logs/fm2.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_162013Z_ci-fix-nti153_c01a1ff`
