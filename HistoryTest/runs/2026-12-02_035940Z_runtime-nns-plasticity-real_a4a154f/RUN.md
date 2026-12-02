# 2026-12-02_035940Z_runtime-nns-plasticity-real_a4a154f — NNS-12 run 3: centred sparse Hebbian (eta 8/16/32) vs LoRA lr 5e-3 on Qwen2.5 0.5B

- **Date (UTC) / duration:** 2026-12-02T03:59:40Z / 969.0 s
- **Requested by / task or thread:** NNS-12
- **Commit / branch / PR:** a4a154fe / claude/project-thread-d4u7oq
- **Area / components under test:** runtime-nns-plasticity-real (eval test)
- **Machine:** cloud container

## What was tested and why

Does a one-pass three-factor Hebbian write teach 6 invented facts as well as LoRA, without damaging unrelated answers? Adopted only if it wins (plan NNS-12).

## How it was run

Qwen2.5 0.5B Q8 .nexus (tied head). Hebbian: last 4 down_proj layers, keys centred on 6 reference questions, top 5% of key entries, one forward pass per fact. LoRA rank 8 lr 5e-3, 40 AdamW steps on facts plus 6 replay rows. Scored on 6 training questions, 6 held-out paraphrases, 6 unrelated questions (greedy 16 tokens) and their answer loss.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Base: recall 0/6, paraphrase 0/6, keep loss 3.746, keep 5/6. Hebbian eta 8: 2/6, 0/6, 4.572, 1/6 (write 3.2 s). eta 16: 1/6, 1/6, 7.032, 1/6. eta 32: 4/6, 1/6, 11.238, 0/6. LoRA lr 5e-3: 0/6, 0/6, 7.101, 0/6 (574 s, final loss 3.77; outputs collapsed to empty strings).

passed 0, failed 1, skipped not counted; duration 969.0 s.

## Failures and analysis

Hebbian writes bleed into every prompt: general answers turn into the invented words. LoRA at lr 5e-3 diverged (see run 4 for a fair LoRA).

## Verdict: fail

No reason recorded.

## How to reproduce

Same command on commit a4a154fe with a Qwen2.5 0.5B Instruct Q8 .nexus.

## Files in this snapshot

- `NOTES.md`: dated notes and corrections added to this run
- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/run3.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/run3.json`: result file
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-02_035940Z_runtime-nns-plasticity-real_a4a154f`
