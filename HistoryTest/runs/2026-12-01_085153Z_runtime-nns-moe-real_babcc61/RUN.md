# 2026-12-01_085153Z_runtime-nns-moe-real_babcc61 — NNS-3: expert mass over 1,024 tokens of WikiText-2 test, Granite 4.0 H Tiny (Q8_0)

- **Date (UTC) / duration:** 2026-12-01T08:51:53Z / 0.0 s
- **Requested by / task or thread:** NNS-3
- **Commit / branch / PR:** babcc61d / not recorded
- **Area / components under test:** runtime-nns-moe-real (eval test)
- **Machine:** cloud container

## What was tested and why

Whether the expert-mass quality cost seen on the 199-token passage holds on a longer held-out text.

## How it was run

Granite 4.0 H Tiny Q8_0 .nexus (same as earlier runs). Text: scripts/real/fetch_wikitext_eval.py output (WikiText-2 raw test split, CC BY-SA 4.0; SHA-256 477569f249f28ed3da949792e7e38e0bf627541ec8ed8e186d9061bc33db37ef; not archived), first 1,024 tokens. NEXUS_NNS_MOE_ROWS=mass (off and mass rows only). 4 vCPU cloud. Commit babcc61d.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

off 7.138 ppl, 304 ms/token, 9.4 % experts; mass 0.95: 7.159 (+0.3 %), 304 ms, 9.2 %; 0.9: 7.164 (+0.4 %), 290 ms (-5 %), 8.2 %; 0.8: 7.325 (+2.6 %), 267 ms (-12 %), 6.7 %; 0.7: 7.305 (+2.3 %), 258 ms (-15 %), 5.4 %.

passed not counted, failed not counted, skipped not counted; exit code 0; duration 0.0 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

python -I scripts/real/fetch_wikitext_eval.py wt2test.txt; NEXUS_NNS_MOE_MODEL=<model> NEXUS_NNS_EVAL_FILE=wt2test.txt NEXUS_NNS_EVAL_TOKENS=1024 NEXUS_NNS_MOE_ROWS=mass cargo test --release -p nexus-runtime --test nns_moe real_moe -- --nocapture

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/moe3.log`: log of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/moe3.json`: result file
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-01_085153Z_runtime-nns-moe-real_babcc61`
