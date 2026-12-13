# 2026-12-13_020813Z_front-matter_02a7265 — NTI-105 front-matter gate, set 1 (42 docs), model 1p5b

- **Date (UTC) / duration:** 2026-12-13T02:08:13Z / not recorded
- **Requested by / task or thread:** NTI-105
- **Commit / branch / PR:** 02a72653deeb3e2701d562157577555ad979c8ae / not recorded
- **Area / components under test:** front-matter (eval test)
- **Machine:** cloud container

## What was tested and why

Plan row NTI-105 gate: >=90% field accuracy on >=40 held-out converter outputs, 0 ungrounded values, loopback only.

## How it was run

scripts/research/nti105_front_matter_gate.py; 30 docs tests/fixtures/nti105/docs.py + 12 NTI-60 held-out; rendered by pandoc/soffice, converted by nexus-docconv --front-matter; model on nexus-runtime serve (loopback).

Only a written report of this run is available here: the raw logs are not in this folder.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

overall 0.8016 fields {'title': 0.881, 'authors': 0.667, 'date': 0.929, 'doc_type': 0.833, 'organization': 0.595, 'language': 0.905} ungrounded 3 gate {'a_accuracy_ge_90': False, 'b_zero_ungrounded': False, 'c_loopback_only': True}

passed not counted, failed not counted, skipped not counted.

## Failures and analysis

Not analysed in this record; see the logs.

## Verdict: fail

No reason recorded.

## How to reproduce

Check out commit `02a72653deeb` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `NOTES.md`: dated notes and corrections added to this run
- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/gate-1p5b.json`: result file
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-13_020813Z_front-matter_02a7265`
