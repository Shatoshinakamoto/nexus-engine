# 2026-12-26_231906Z_review-faults_1d5d1cf — 31 functional review faults on main with 589: Rust workspace, desktop core, release build, E2E tiers, real and search mo

- **Date (UTC) / duration:** 2026-12-26T23:19:06Z / not recorded
- **Requested by / task or thread:** Fix Desktop RAM spike and model eject
- **Commit / branch / PR:** 1d5d1cfbfde085b4cff20fac1a1b7ace195734c5 / not recorded
- **Area / components under test:** review-faults (other test)
- **Machine:** cloud container

## What was tested and why

The second list of functional faults (items 90-104, 110-120, 127-129, 132, 134, 137, 138 of the review, without the ones fixed in PR 589), rebuilt on main after PR 589.

## How it was run

Commands of ci.yml, run by hand in parts. The Rust workspace ran on the same code before the branch was rebuilt on main; the release build, E2E tiers, real-model, search-model, Python and Node tests ran on this commit.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Rust workspace 6,373 passed in the first round and 5 failed; all 5 passed when run again. claude-rust-core 890 and deprecated desktop crates passed. E2E tiers 1 to 4 and the gateway integration passed. Real-model tests 5 of 5, search-model tests 5 of 5. Clippy, format, release build, Python (350, 4 skipped), coverage, golden and Node tests passed.

passed 7292, failed 0, skipped 0.

## Failures and analysis

Four tests of desktop_routes and desktop_tasks_server stopped on the free-disk floor (14.8 GiB free, 16 needed): test machine. direct_load library_lists_imported_and_downloaded_models expected the wrong name for a folder with one file: test fault, expectation corrected, run again.

## Verdict: pass

No reason recorded.

## How to reproduce

Check out commit `1d5d1cfbfde0` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/ev2/c5_clippy.log`: log of the run
- `logs/ev2/claude-rust-node.log`: log of the run
- `logs/ev2/desktop-core.log`: log of the run
- `logs/ev2/e2e1.log`: log of the run
- `logs/ev2/e2e2.log`: log of the run
- `logs/ev2/e2e3.log`: log of the run
- `logs/ev2/e2e4.log`: log of the run
- `logs/ev2/js.log`: log of the run
- `logs/ev2/real.log`: log of the run
- `logs/ev2/rust-workspace.log`: log of the run
- `logs/ev2/search-models.log`: log of the run
- `logs/ev2/ui.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_231906Z_review-faults_1d5d1cf`
