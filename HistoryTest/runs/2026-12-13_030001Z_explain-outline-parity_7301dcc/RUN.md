# 2026-12-13_030001Z_explain-outline-parity_7301dcc — NTI-108 parity: prototype vs library vs nexus explain (git objects) on the NTI-53 study diffs

- **Date (UTC) / duration:** 2026-12-13T03:00:01Z / 1.5 s
- **Requested by / task or thread:** thread: Plan native tools and integrations (NTI-108)
- **Commit / branch / PR:** 7301dcc0c1f652874b3574023297f04b9ad8a4ec / not recorded
- **Area / components under test:** explain-outline-parity (integration test)
- **Machine:** cloud container

## What was tested and why

Moving the NTI-53 prototype into nexus_codescan::explain and adding nexus explain must not change the marks the NTI-53 mutation check validated. Three producers on the same two diffs: the prototype binary (example source as of 5473750, built before the change), the library-backed example (this commit) and nexus explain BASE..HEAD, which reads the new side from git objects instead of a checkout. Diffs: fa5f6c72 (NTI-84, 67 symbols, in sample for the study) and 8439687e (NTI-58, 48 symbols, the study's held-out diff).

## How it was run

scripts in artifacts/scripts (parity_run.sh, parity.py, parity_cli.py). Worktrees of the two commits at /tmp/ntiwork/nti108/tree-<c> (git worktree add, our own repo). Prototype and library examples built --release from nexus-codescan; nexus is the claude-rust debug build of this commit. Comparison per symbol handle: same handles and same mark; named-test lists compared as sets (the prototype iterated a HashMap, so which 3 of more than 3 naming tests it listed is not stable).

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 1.5 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cargo build --release -p nexus-codescan --example nti53_explain_diff at 5473750 (proto) and at this commit (lib); cargo build -p claude-rust-core --bin nexus; git worktree add --detach /tmp/ntiwork/nti108/tree-C C for both commits; bash artifacts/scripts/parity_run.sh OUT

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/scripts/parity.py`: other evidence
- `artifacts/scripts/parity_cli.py`: other evidence
- `artifacts/scripts/parity_run.sh`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/parity.fmiG/8439687e-cli.json`: result file
- `results/parity.fmiG/8439687e-cli.md`: result file
- `results/parity.fmiG/8439687e-lib.json`: result file
- `results/parity.fmiG/8439687e-lib.md`: result file
- `results/parity.fmiG/8439687e-proto.json`: result file
- `results/parity.fmiG/8439687e-proto.md`: result file
- `results/parity.fmiG/8439687e.msg`: result file
- `results/parity.fmiG/8439687e.patch`: result file
- `results/parity.fmiG/fa5f6c72-cli.json`: result file
- `results/parity.fmiG/fa5f6c72-cli.md`: result file
- `results/parity.fmiG/fa5f6c72-lib.json`: result file
- `results/parity.fmiG/fa5f6c72-lib.md`: result file
- `results/parity.fmiG/fa5f6c72-proto.json`: result file
- `results/parity.fmiG/fa5f6c72-proto.md`: result file
- `results/parity.fmiG/fa5f6c72.msg`: result file
- `results/parity.fmiG/fa5f6c72.patch`: result file
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 4 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-13_030001Z_explain-outline-parity_7301dcc`
