# 2026-12-12_232258Z_front-matter-study_a54c17c — NTI-60 front matter: rules vs local Qwen2.5-1.5B vs model+grounding

- **Date (UTC) / duration:** 2026-12-12T23:22:58Z / 430.8 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** a54c17cedb0d87d131365b621086bbfc4749db4f / not recorded
- **Area / components under test:** front-matter-study (eval test)
- **Machine:** cloud container

## What was tested and why

Field accuracy (title, authors, date, doc_type, organization, language) of three front-matter extractors on 48 synthetic converter-shaped docs (rules written against these templates = in-sample) and 12 hand-written held-out docs (out of sample)

## How it was run

nexus-runtime release serve on loopback 11560, model qwen2.5-1.5b-instruct-q4_k_m.gguf (Apache-2.0, sha in artifact), temperature 0; hybrid = model answer with every value grounded in the text, else the rules value

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 430.8 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `a54c17cedb0d` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/model.sha256`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/report.json`: result file
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_232258Z_front-matter-study_a54c17c`
