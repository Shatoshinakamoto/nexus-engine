# 2026-12-12_130559Z_runtime-elastic_079de45 — MRG-R1: CQ3 vs Q2A cold-expert copies, perplexity on Qwen2.5 0.5B

- **Date (UTC) / duration:** 2026-12-12T13:05:59Z / 215.6 s
- **Requested by / task or thread:** Mirage vision thread
- **Commit / branch / PR:** 079de451f9980d1575ce08335c207b2bf32ab689 (plus uncommitted changes) / not recorded
- **Area / components under test:** runtime-elastic (eval test)
- **Machine:** cloud container

## What was tested and why

Owner rule: build idea-list items only on a measured win. Do Cactus-style CQ copies beat NEXUS's Q2A cold-expert copies? Every MLP matrix (gate/up/down, the expert shape) of a dense 0.5B model is fake-quantised; perplexity on 4,096 tokens of this repository's own docs text. Two sets: from float, and from Q4_0 first (what NEXUS actually copies).

## How it was run

scripts/research/mirage/cq_ppl_measure.py in a scratch CPU venv (safetensors weights, trust_remote_code off). Q2A = NumPy port of neuro_elastic.rs; CQ levels from the released mirage.cact codebook (the Rust build uses Max 1960 Gaussian levels, which differ by <1%).

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

From float: float 28.55, Q2A (3.0 bpw) 505.96, CQ2 (2.125) 184.99, CQ3 (3.125) 41.12, CQ4 (4.125) 30.81. From Q4_0: Q4_0 31.30, Q4_0->Q2A 340.99, Q4_0->CQ2 217.54, Q4_0->CQ3 45.94. CQ3 is ~7x better perplexity than Q2A for +4% bytes.

passed not counted, failed not counted, skipped not counted; exit code 0; duration 215.6 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

MIRAGE_DIR=<mirage dir> <venv>/bin/python -I scripts/research/mirage/cq_ppl_measure.py <Qwen2.5-0.5B dir> <text> 4096 [conditions]

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/pplev/evaltext.txt`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_130559Z_runtime-elastic_079de45`
