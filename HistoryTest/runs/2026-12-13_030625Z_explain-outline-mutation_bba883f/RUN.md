# 2026-12-13_030625Z_explain-outline-mutation_bba883f — NTI-108 held-out mutation gate: nexus explain marks vs panic mutants on the NTI-106 commit (nexus-pq-sign)

- **Date (UTC) / duration:** 2026-12-13T03:06:25Z / 45.0 s
- **Requested by / task or thread:** thread: Plan native tools and integrations (NTI-108)
- **Commit / branch / PR:** bba883f3151c1b5183d6c50ed7adaa5d3af31bfa / not recorded
- **Area / components under test:** explain-outline-mutation (eval test)
- **Machine:** cloud container

## What was tested and why

Gate of plan row NTI-108: on a new held-out diff, checked and reached symbols must be caught by tests at least 90% in a mutation check. Held-out diff: commit 80506193 (NTI-106 part 1, written after the NTI-53 study, never used to tune the marks). Marks from nexus explain 80506193^..80506193 --json (commit 7301dcc0 code). One mutant per changed function in crate nexus-pq-sign (a panic as the first statement), every function, not a sample; winacl.rs left out because it is compiled only on Windows (its 7 functions could never be caught by a Linux run).

## How it was run

scripts/research/nti53_mutation_check.py --all --skip-path winacl.rs --crates nexus-pq-sign in a git worktree of 80506193 (our own repository), CARGO_TARGET_DIR shared between mutants, cargo test -q --no-fail-fast per mutant (900 s cap), nice 19, while the NTI-80 study used the other cores. Summary and gate computed by artifacts/scripts/mutation_gate.sh.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 45.0 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

git worktree add --detach /tmp/ntiwork/nti108/tree-80506193 80506193; nexus explain 80506193^..80506193 --json -o /tmp/ntiwork/nti108/80506193-cli.json; bash artifacts/scripts/mutation_gate.sh OUT

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/scripts/mutation_gate.sh`: other evidence
- `artifacts/scripts/parity.py`: other evidence
- `artifacts/scripts/parity_cli.py`: other evidence
- `artifacts/scripts/parity_run.sh`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/mut.SRKO/marks.json`: result file
- `results/mut.SRKO/mutation.json`: result file
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 3 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-13_030625Z_explain-outline-mutation_bba883f`
