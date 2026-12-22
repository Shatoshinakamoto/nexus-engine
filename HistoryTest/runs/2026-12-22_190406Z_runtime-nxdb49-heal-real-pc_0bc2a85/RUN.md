# 2026-12-22_190406Z_runtime-nxdb49-heal-real-pc_0bc2a85 — PC-NXDB-49-3: a grown 1.5B model after one short training round, against its source and against a model from scratch, on

- **Date (UTC) / duration:** 2026-12-22T19:04:06Z / 5449.0 s
- **Requested by / task or thread:** NXDB thread, PC pass (PC-NXDB-49-3)
- **Commit / branch / PR:** 0bc2a85177b13d6c36f821ea5cb041f0dd4f0722 / not recorded
- **Area / components under test:** runtime-nxdb49-heal-real-pc (eval test)
- **Machine:** user PC (Windows)

## What was tested and why

Is a model that a store builds quickly from an existing one (depth grow, no tensor bytes written) worth more after one short training round than the same round on its source, and than the same round on a model that starts from random numbers? The cloud run used a 0.5B model; this one uses Qwen2.5-1.5B-Instruct.

## How it was run

Run on the owner's Windows PC (CPU only) by the PC pass, following /pc-pass/pc-nxdb-49-steps.md section PC-NXDB-49-3. Builds: nexus-engine 0bc2a8517 and nexus-database 3605c27fee72bdb57ba91cfb3b114c2012b538c6. Source: the F16 GGUF written in step 49-1 from the published Qwen2.5-1.5B-Instruct safetensors (28 layers). The store grows it to 35 layers with 0 tensor bytes written. All three arms get the same round: LoRA rank 8, learning rate 3e-4, 40 steps of 4 rows of 96 tokens. The random model has the same shape as the source; the engine has no trainer for all numbers of a language model, so that arm trains a LoRA too. Measure: mean next-token loss on 24 held-out rows of code files the training never saw (lower is better). The PC also did light downloads, file hashing and git checkouts during the run, which can change the seconds a little and not the losses. The start time was not recorded: the run ended before 2026-12-22 15:13 UTC, and the time in this folder's name is the time of archiving.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Held-out loss before and after the round: source 2.711 to 2.244 (1,301 s), grown model 5.072 to 2.429 (1,924 s), random model 12.209 to 11.154 (1,743 s). The grown model ends 0.185 above (worse than) its source and 8.725 below (better than) the random one. The cloud run with 0.5B: 2.65 grown, 2.45 source, 11.32 random.

passed 1, failed 0, skipped 0; duration 5449.0 s.

## Failures and analysis

None. Reading: the grown model recovers almost all of what growing it cost, and is far ahead of starting from nothing, but it does NOT beat its source given the same training. The check passes because it asks for the comparison, not for a win.

## Verdict: pass

Test ok, exit 0. It passes by the check's own rule; it does not say that the quick model is better than its source.

## How to reproduce

Follow /pc-pass/pc-nxdb-49-steps.md sections PC-NXDB-49-1 (writes the source GGUF) and PC-NXDB-49-3. Needs about 30 GB of memory at 1.5B.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/nxdb49-3.txt`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/nxdb49_report.json`: result file
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_190406Z_runtime-nxdb49-heal-real-pc_0bc2a85`
