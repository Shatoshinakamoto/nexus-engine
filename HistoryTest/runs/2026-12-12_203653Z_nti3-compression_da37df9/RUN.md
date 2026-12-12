# 2026-12-12_203653Z_nti3-compression_da37df9 — NTI-3 study score: LLMLingua-2 context compression at 2x and 4x vs full context (gate not met)

- **Date (UTC) / duration:** 2026-12-12T20:36:53Z / 2.3 s
- **Requested by / task or thread:** NTI-3 compression study
- **Commit / branch / PR:** da37df9a681ad8200718481a65808ba2be1cb05a / not recorded
- **Area / components under test:** nti3-compression (eval test)
- **Machine:** cloud container

## What was tested and why

NTI-3 plan gate: at least 30% fewer prompt tokens with at most 1 F1 point loss on every set. Scores 360 answers (2 sets x 60 items x 3 conditions) that Qwen2.5-1.5B-Instruct Q4_K_M gave through the native nexus-runtime: full context, LLMLingua-2 (xlm-roberta-large meetingbank) at rate 0.5 and 0.25. Sets: HotpotQA distractor (10 paragraphs, catdb-style retrieved context) and SQuAD v1.1 questions against whole articles (long-document QA).

## How it was run

The generation ran 15:30-20:17Z on this cloud box (driver in a scratch folder; commands in docs/research/nti3-compression-study.md). This run re-scores the recorded answers with the committed scorer (SQuAD EM/F1, paired bootstrap 95% intervals, refusals excluded pairwise plus errors-as-wrong numbers) and exports numbers-only rows. setup.json pins the model, compressor revision and dataset parquet SHA-256s; inputs_sha256 pins the answer and compression files that are not archived (CC BY-SA text).

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 2.3 s.

## Failures and analysis

Not analysed in this record; see the logs.

## Verdict: fail

The command ended with exit code 0.

## How to reproduce

python3 -I scripts/research/nti3_compression_study.py score --items items.jsonl --answers answers.jsonl > score.json; python3 -I scripts/research/nti3_compression_study.py export --items items.jsonl --answers answers.jsonl --out numbers.jsonl (full pipeline in docs/research/nti3-compression-study.md)

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/numbers.jsonl`: other evidence
- `artifacts/score.json`: other evidence
- `artifacts/setup.json`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_203653Z_nti3-compression_da37df9`
