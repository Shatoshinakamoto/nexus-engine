# 2026-12-20_121148Z_front-matter-nti113_eeb8abe — NTI-113 front-matter gate on new held-out set 3 (44 docs, Qwen2.5-7B)

- **Date (UTC) / duration:** 2026-12-20T12:11:48Z / 0.0 s
- **Requested by / task or thread:** Claude (NTI thread)
- **Commit / branch / PR:** eeb8abe34eb7acf340b897695ae714d543a458eb / not recorded
- **Area / components under test:** front-matter-nti113 (eval test)
- **Machine:** cloud container

## What was tested and why

Front matter authors (honorific stripping, company filter, signer lines) judged once on the new held-out set 3.

## How it was run

nexus-docconv --front-matter through scripts/research/nti105_front_matter_gate.py --set 3 against a loopback nexus-runtime with the 7B

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 0.0 s.

## Failures and analysis

Not analysed in this record; see the logs.

## Verdict: fail

The command ended with exit code 0.

## How to reproduce

python3 -I scripts/research/nti105_front_matter_gate.py --docconv target/release/nexus-docconv --model qwen2.5-7b-instruct-q4_k_m --set 3 --work DIR/work --out DIR/report.json

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/report.json`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-20_121148Z_front-matter-nti113_eeb8abe`
