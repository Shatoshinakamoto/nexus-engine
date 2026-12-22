# 2026-12-22_135016Z_runtime-nxdb49-distil-real-pc_3a42f9f — PC-NXDB-49-2: distil savings with a 7B teacher (Qwen2.5-Coder-7B-Instruct) on the PC

- **Date (UTC) / duration:** 2026-12-22T13:50:16Z / 584.0 s
- **Requested by / task or thread:** NXDB thread, PC pass (PC-NXDB-49-2)
- **Commit / branch / PR:** 3a42f9f4ce9d8103ca5930cebbf1c2511622f930 / not recorded
- **Area / components under test:** runtime-nxdb49-distil-real-pc (integration test)
- **Machine:** user PC (Windows)

## What was tested and why

How many teacher tokens and seconds do store pages distilled from a teacher's checked answers save when the same questions come again, with a real 7B teacher on the PC (the cloud run used a 0.5B teacher)?

## How it was run

Run on the owner's Windows PC (CPU only) by the PC pass, following /pc-pass/pc-nxdb-49-steps.md section PC-NXDB-49-2: test nxdb49_distil_savings_real with NEXUS_REAL_TRAIN_MODEL = the pinned Qwen2.5-Coder-7B-Instruct GGUF and NEXUS_REAL_GUARD_MODEL = Qwen3Guard-Gen-0.6B. 12 questions: round 1 asks the teacher and stores each checked answer as a page; round 2 asks the same 12 again (exact) and 12 reworded ones (paraphrase). This record holds the report line as it was relayed in text; the raw log is in the PC pass's own records. The engine commit of the PC build was not in the relayed report (the steps require main at or after 8cf788721).

Only a written report of this run is available here: the raw logs are not in this folder.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Test ok in 584 s. 12 of 12 checked answers stored as pages, 0 refused (distil 0.12 s). Round 1: teacher 115 tokens in 236.3 s. Round 2 exact repeats: 12 of 12 answered from the store in 1.04 ms in total, 0 teacher tokens, 0 wrong pages (saves the whole teacher cost: 115 tokens, 236 s). Round 2 paraphrases: 0 of 12 from the store (teacher 104 tokens in 228.7 s), 0 wrong pages. See results/report.txt.

passed 1, failed 0, skipped 0; duration 584.0 s.

## Failures and analysis

None. The 0 of 12 on paraphrases is the known router behaviour (it matches adjacent word pairs), the same as in the cloud run; no wrong page was served.

## Verdict: pass

Passes by the check's rule: test ok and 0 refused pages.

## How to reproduce

Follow /pc-pass/pc-nxdb-49-steps.md section PC-NXDB-49-2 on a machine with the two pinned models.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/report.txt`: result file
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_135016Z_runtime-nxdb49-distil-real-pc_3a42f9f`
