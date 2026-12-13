# 2026-12-13_154951Z_embodb_1d4dbed — EMB-34b: embodb explain asks competence for app:<app> (all nexus-embodb tests)

- **Date (UTC) / duration:** 2026-12-13T15:49:51Z / 37.6 s
- **Requested by / task or thread:** Build NXDB and embodied AI databases
- **Commit / branch / PR:** 1d4dbedbf566e496ff17d21b344cb500bf022a02 / not recorded
- **Area / components under test:** embodb (unit test)
- **Machine:** cloud container

## What was tested and why

Fix check for EMB-34b: nexus-embodb explain_task asked competence about the bare app name, which is never a valid domain, so competence_advice was always empty. The fix asks app:<app>. New regression test emb34_explain_asks_competence_for_the_app_domain (tests/part2.rs) was confirmed to fail without the fix (stash of explain.rs: 1 failed) and pass with it. This run is the whole nexus-embodb test suite at the fix commit.

## How it was run

cargo test -p nexus-embodb --offline, debug info off (CARGO_PROFILE_DEV_DEBUG=0, CARGO_PROFILE_TEST_DEBUG=0) to fit the cloud disk; separate target dir.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 80, failed 0, skipped 0 (tests); exit code 0; duration 37.6 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0 cargo test -p nexus-embodb --offline

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-13_154951Z_embodb_1d4dbed`
