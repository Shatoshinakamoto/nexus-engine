# 2026-12-19_231153Z_ci-local-replay_9561cb7 — Local replay of the CI rust workspace tests (chunked) and the fuzz job before pushing

- **Date (UTC) / duration:** 2026-12-19T23:11:53Z / not recorded
- **Requested by / task or thread:** Sync repos and fix CI with local runs
- **Commit / branch / PR:** 9561cb7cf2e8479c49d5ee3958383b5d3e2b95fd / not recorded
- **Area / components under test:** ci-local-replay (integration test)
- **Machine:** cloud container

## What was tested and why

Owner rule 2026-12-19: no push until the GitHub Actions workflow passes locally. Replays the 'Rust build & unit tests' workspace test step (on branch sync-main = origin/main c7adf8c3 + NXDB-46 + CI fixes) and the 'Fuzz smoke (UNX-SEC-02)' job, which had been killed on GitHub since 2026-12-17.

## How it was run

Workspace tests run package by package and one nexus-runtime test file at a time (cargo test --no-fail-fast, CARGO_INCREMENTAL=0, debug info off, the ci.yml --skip list for 5 release-only real-model tests), deleting each test binary's build dir after it ran so the debug build fits the ~70 GB cloud disk (scripts in projects/input). The container restarted at file 63 of 189; part 2 resumed there and re-ran the nexus-runtime lib tests (part 1's lib build was OOM-killed while gitleaks ran alongside). Fuzz: nightly 1.103.0 (2026-12-18), cargo-fuzz 0.13.2, exactly the CI command first (one codegen unit: rustc for nexus_runtime reached >11 GB RSS and was OOM-killed at the 15 GB limit, same as the GitHub runner), then with --codegen-units 16 for build and run; each of 21 targets fuzzed 20 s.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Workspace: 5,188 tests passed, 141 ignored. 1 failure in part 1 (nexus-ollama prequant_formats hostile_or_unsupported_layouts_are_refused): two parallel tests shared one fixture folder; fixed with a per-call folder counter, then 6/6 passed in 5 consecutive runs. nexus-runtime lib: 1,476 passed in part 2. Fuzz with 16 codegen units: build 1,397 s, peak memory used ~9.9 GB (sampler log), 19 targets clean; fuzz_p2pg_frame and fuzz_p2pg_plan refused to start (missing corpus dirs): seeds added, then both ran 20 s clean. Earlier the same day on this branch: fmt, clippy -D warnings, release build, real-model tests 5/5, js job, e2e-validate passed (logs included).

passed 5188, failed 0, skipped 141.

## Failures and analysis

None recorded.

## Verdict: pass

No reason recorded.

## How to reproduce

Check out commit `9561cb7cf2e8` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `NOTES.md`: dated notes and corrections added to this run
- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/ht-ne/fuzz-build-memory.log`: log of the run
- `logs/ht-ne/fuzz-replay.log`: log of the run
- `logs/ht-ne/fuzz-replay.sh`: log of the run
- `logs/ht-ne/ne-chunked.sh`: log of the run
- `logs/ht-ne/ne-clippy-final.log`: log of the run
- `logs/ht-ne/ne-e2e-validate.log`: log of the run
- `logs/ht-ne/ne-js-test.log`: log of the run
- `logs/ht-ne/ne-resume.sh`: log of the run
- `logs/ht-ne/ne-track2.log`: log of the run
- `logs/ht-ne/workspace-tests-part1.log`: log of the run
- `logs/ht-ne/workspace-tests-part2-after-restart.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `projects/input/fuzz-build-memory.log`: test project as it was given to the test
- `projects/input/fuzz-replay.log`: test project as it was given to the test
- `projects/input/fuzz-replay.sh`: test project as it was given to the test
- `projects/input/ne-chunked.sh`: test project as it was given to the test
- `projects/input/ne-clippy-final.log`: test project as it was given to the test
- `projects/input/ne-e2e-validate.log`: test project as it was given to the test
- `projects/input/ne-js-test.log`: test project as it was given to the test
- `projects/input/ne-resume.sh`: test project as it was given to the test
- `projects/input/ne-track2.log`: test project as it was given to the test
- `projects/input/workspace-tests-part1.log`: test project as it was given to the test
- `projects/input/workspace-tests-part2-after-restart.log`: test project as it was given to the test
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-19_231153Z_ci-local-replay_9561cb7`
