# 2026-12-26_224756Z_runtime-memory_bddefc7 — PR 589 with main (601 and 612) in: Rust workspace, desktop core, release build, E2E tiers, real models

- **Date (UTC) / duration:** 2026-12-26T22:47:56Z / not recorded
- **Requested by / task or thread:** Fix Desktop RAM spike and model eject
- **Commit / branch / PR:** bddefc7b6c1f3b2a920b69885db156e87bcf148e / 589
- **Area / components under test:** runtime-memory (other test)
- **Machine:** cloud container

## What was tested and why

The tree that PR 589 merges, after main with PR 601 and PR 612 came in.

## How it was run

Commands of ci.yml, run by hand. The Rust workspace, the release build, the E2E tiers and the real-model tests ran on a local combination of the same code (only test records and .gitleaksignore differ). The desktop core, deprecated desktop crates, Python, coverage, i18n and golden checks ran on this commit.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Rust workspace 6,356 passed, 0 failed, 149 ignored. claude-rust-core 886 and deprecated desktop crates 14 passed. Python 350 (4 skipped). E2E tiers 233 of 234, and the one miss passed on its own run. Real-model tests 5 of 5. Clippy, format, release build, gateway integration, claude-ui and claude-rust Node tests passed.

passed 7261, failed 0, skipped 0.

## Failures and analysis

T1-F01-01 failed because the test folder used a symbolic link named target, which the ignore rule target/ does not cover. Run again without the link it passed. Test setup, not a product fault.

## Verdict: pass

No reason recorded.

## How to reproduce

Check out commit `bddefc7b6c1f` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/ev589/cr_core.log`: log of the run
- `logs/ev589/dep1.log`: log of the run
- `logs/ev589/dep2.log`: log of the run
- `logs/ev589/e2e1.log`: log of the run
- `logs/ev589/e2e2.log`: log of the run
- `logs/ev589/e2e3.log`: log of the run
- `logs/ev589/e2e4.log`: log of the run
- `logs/ev589/real.log`: log of the run
- `logs/ev589/rust-workspace.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 2 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_224756Z_runtime-memory_bddefc7`
