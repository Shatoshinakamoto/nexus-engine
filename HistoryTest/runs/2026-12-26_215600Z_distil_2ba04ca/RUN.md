# 2026-12-26_215600Z_distil_2ba04ca — Trial: a lesson on the student's own answers (DST-16)

- **Date (UTC) / duration:** 2026-12-26T21:56:00Z / not recorded
- **Requested by / task or thread:** Plan autonomous decentralized distillation training
- **Commit / branch / PR:** 2ba04cac6236ee7c77cae050e0aa37105801fb70 / not recorded
- **Area / components under test:** distil (eval test)
- **Machine:** cloud container

## What was tested and why

Whether a lesson does harm when the student learns the teacher's word probabilities on its own answers. The kept pilot lesson, on the rows' short answers, had lost 13 of 100 benchmark questions.

## How it was run

Qwen2.5-1.5B-Instruct teaches Qwen2.5-0.5B-Instruct (both Q4_K_M), 300 steps at 0.00005 as in the pilot, 100 held-out GSM8K training-set questions before and after. The student's answers were written beforehand over the batching server (gen_s.py, 145 finished answers of at most 400 tokens, 81 of them right) and passed as the text of the rows, which is what --text student does. 140 rows were short enough, so most rows were used twice. Rule fixed beforehand: harm = the job's own verdict 'worse'.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

48 of 100 right before, 49 after; 13 won, 12 lost: no_clear_difference. Kept. Held-out loss 0.6818 to 0.6330 (7.1 % lower). Largest change of a weight matrix 1.31 %. Training 44.7 minutes, memory peak 13.8 GB in the first part and 13.3 GB in the second.

passed not counted, failed not counted, skipped not counted.

## Failures and analysis

The system ended the program once for lack of memory at step 30 of 300 (limit of the test machine about 14 GB). The same command went on from the checkpoint at step 25.

## Verdict: pass

The job ended by itself and the lesson did no harm by the rule fixed beforehand. This is not a proof of a gain.

## How to reproduce

trial.sh writes the rows, run_trial.sh starts and continues the job; models and rows as pinned in docs/commands/dst-long-lesson.md

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/gen_s.py`: other evidence
- `artifacts/rows/heldout.jsonl`: other evidence
- `artifacts/rows/train.jsonl`: other evidence
- `artifacts/run_trial.sh`: other evidence
- `artifacts/trial.sh`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/run.json`: result file
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_215600Z_distil_2ba04ca`
