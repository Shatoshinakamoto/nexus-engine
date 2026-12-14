# 2026-12-13_025649Z_explain-outline_7301dcc — NTI-108 explain outline: nexus-codescan explain module + claude-rust explain_diff (nexus explain) unit tests

- **Date (UTC) / duration:** 2026-12-13T02:56:49Z / 164.6 s
- **Requested by / task or thread:** thread: Plan native tools and integrations (NTI-108)
- **Commit / branch / PR:** 7301dcc0c1f652874b3574023297f04b9ad8a4ec / not recorded
- **Area / components under test:** explain-outline (unit test)
- **Machine:** cloud container

## What was tested and why

The new library module nexus_codescan::explain (marks checked/reached/assumed/unexplained, callees-first order, crafted paths never read, Markdown escaping, caps, DirTree never follows links, identifier sets agree with the prototype's substring scan) and claude-rust explain_diff (range parsing refuses options and ..., commit range read from git objects while the working tree differs, uncommitted changes, planted .git/config keys fsmonitor/textconv/filter/include/showSignature+gpg/partialClone refused before git starts with no planted program run, the fixed git flags alone block fsmonitor/textconv/external diff/pager/showSignature, plain configs with remotes/branches accepted, gitfile refused, refusal text has no escape characters, patch mode needs no git).

## How it was run

cargo test -p nexus-codescan --lib, then cargo test -p claude-rust-core --lib explain_diff (claude-rust workspace), debug builds without debug info, -j 2, nice 19. git 2.43.0 on scratch repositories only (empty HOME, no system config).

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 23, failed 0, skipped 0 (tests); exit code 0; duration 164.6 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cargo test -p nexus-codescan --lib && (cd claude-rust && cargo test -p claude-rust-core --lib explain_diff)

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-13_025649Z_explain-outline_7301dcc`
