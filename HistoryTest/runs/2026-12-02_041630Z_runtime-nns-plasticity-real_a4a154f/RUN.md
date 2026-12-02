# 2026-12-02_041630Z_runtime-nns-plasticity-real_a4a154f — NNS-12 run 4: LoRA alone, lr 1e-3, 40 steps with replay, on Qwen2.5 0.5B

- **Date (UTC) / duration:** 2026-12-02T04:16:30Z / 742.0 s
- **Requested by / task or thread:** NNS-12
- **Commit / branch / PR:** a4a154fe / claude/project-thread-d4u7oq
- **Area / components under test:** runtime-nns-plasticity-real (eval test)
- **Machine:** cloud container

## What was tested and why

Fair LoRA baseline for the Hebbian comparison after lr 5e-3 diverged in run 3.

## How it was run

Same facts and scoring as run 3; Hebbian rows skipped (empty NEXUS_NNS_HEBB_ETAS); LoRA rank 8 lr 1e-3, 40 AdamW steps on 6 facts plus 6 replay rows.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

LoRA: recall 6/6, paraphrase 6/6, keep loss 2.924 (base 3.746), keep recall 0/6; 585 s, final loss 0.001. Unrelated questions now get short answers drawn from the trained set (Paris -> Quellmar, colour of the sky -> Violet).

passed 1, failed 0, skipped not counted; duration 742.0 s.

## Failures and analysis

LoRA learns all facts and their paraphrases but overfits: every unrelated question is answered with a trained word. The lower keep loss only reflects the short 'X.' answer style, not kept knowledge.

## Verdict: partial

No reason recorded.

## How to reproduce

Same command on commit a4a154fe.

## Files in this snapshot

- `NOTES.md`: dated notes and corrections added to this run
- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/run4.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/run4.json`: result file
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-02_041630Z_runtime-nns-plasticity-real_a4a154f`
