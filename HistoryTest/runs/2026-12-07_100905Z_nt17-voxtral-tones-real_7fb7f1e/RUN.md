# 2026-12-07_100905Z_nt17-voxtral-tones-real_7fb7f1e — NT-17 c: Voxtral Mini 3B LoRA on audio rows, 30 steps with a speech row mixed in

- **Date (UTC) / duration:** 2026-12-07T10:09:05Z / not recorded
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 7fb7f1e81d4ce77efefb5ef7b523699b0405d668 / not recorded
- **Area / components under test:** nt17-voxtral-tones-real (eval test)
- **Machine:** cloud container

## What was tested and why

Follow-up to run 085015Z: Voxtral learned the answer form but not the tone difference in 12 steps and broke transcription. Here 30 steps, 6 tone rows + 1 JFK transcription row.

## How it was run

vox2.sh: train-lora --data tones2.jsonl --steps 30 --batch 2 --rank 8 --lr 5e-4 --receipt (swept), then run --audio --adapter --temp 0 on unseen tones (test-low 309 Hz, test-high 1236 Hz) and JFK.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Unseen tones 2/2 right (LIMA low, HOTEL high). JFK transcription correct, but JFK was a training row, so this only shows the mixed row prevents the collapse, not that unrelated speech is unharmed. 4,069 s, 11.4 GB peak, last loss 0.001.

passed 2, failed 0, skipped not counted.

## Failures and analysis

None recorded.

## Verdict: pass

No reason recorded.

## How to reproduce

Check out commit `7fb7f1e81d4c` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `NOTES.md`: dated notes and corrections added to this run
- `RUN.md`: this description
- `artifacts/tones2.jsonl`: other evidence
- `artifacts/update-digest.txt`: other evidence
- `artifacts/vox-tones2.nxr`: other evidence
- `artifacts/vox2.sh`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/vox-run2.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-07_100905Z_nt17-voxtral-tones-real_7fb7f1e`
