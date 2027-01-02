# 2027-01-02_130500Z_distil_2ba04ca — A real lesson killed three times ends with the same adapter as one that ran through (DST-17)

- **Date (UTC) / duration:** 2027-01-02T13:05:00Z / not recorded
- **Requested by / task or thread:** Plan autonomous decentralized distillation training
- **Commit / branch / PR:** 2ba04cac6236ee7c77cae050e0aa37105801fb70 / not recorded
- **Area / components under test:** distil (e2e test)
- **Machine:** cloud container

## What was tested and why

Whether distil --checkpoint gives the same result after a sudden end, with real models. Until now only small synthetic models had shown it.

## How it was run

Qwen2.5-1.5B-Instruct teaches Qwen2.5-0.5B-Instruct (Q4_K_M), teacher text, 10 rows, 30 steps at 0.0002, 12 answers before and after. The first run was killed (SIGKILL) while the teacher wrote, during the training after step 25, and during the answers, and continued each time (26 December). The second ran in one piece (2 January). Same machine type, 4 cores.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

The body of both adapters has the same SHA-256 (d95cfe49...07dfad). Of 30 fields of the result only two differ: the time (47.6 and 25.2 minutes) and the content id of the file, because each run signs with its own new key. Same losses, same answers (9 right before, 6 after).

passed 1, failed 0, skipped not counted.

## Failures and analysis

none

## Verdict: pass

The bodies are equal byte for byte.

## How to reproduce

proof.py STUDENT TEACHER ITEMS cut, then the same with one; then cmp.py

## Files in this snapshot

- `NOTES.md`: dated notes and corrections added to this run
- `RUN.md`: this description
- `artifacts/cmp.py`: other evidence
- `artifacts/proof.py`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/pf/compare.txt`: log of the run
- `logs/pf/cut.json`: log of the run
- `logs/pf/cut.out`: log of the run
- `logs/pf/one.json`: log of the run
- `logs/pf/one.out`: log of the run
- `logs/pf/proof-cut.log`: log of the run
- `logs/pf/proof-one.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2027-01-02_130500Z_distil_2ba04ca`
