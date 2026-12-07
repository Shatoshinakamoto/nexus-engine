# 2026-12-07_085015Z_nt17-media-training-real_f219991 — NT-17 c/d real models: LoRA on picture/audio rows + receipt replay

- **Date (UTC) / duration:** 2026-12-07T08:50:15Z / not recorded
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** f219991586f51cb8ceca9d916e3a91ede42fed96 / not recorded
- **Area / components under test:** nt17-media-training-real (eval test)
- **Machine:** cloud container

## What was tested and why

Decoder-only LoRA trained on rows with a picture (SmolVLM 256M) or audio clip (Voxtral Mini 3B); invented code words per picture colour / tone pitch, so only reading the soft tokens can give the right word. Receipt replay from data alone on the real SmolVLM update.

## How it was run

make_data.py (seed 17) builds pictures/tones; train-lora --receipt; run --image/--audio --adapter --temp 0; update replay --receipt; one-pixel tamper. See vox.sh and smol-eval.txt.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

SmolVLM: 4/4 unseen pictures right (ALPHA red, BRAVO blue), colour question still answered, 142 s, 2.5 GB; receipt replay matched (body 22b6a422...), tampered picture refused before training. Voxtral run 1 (6 tone rows, 12 steps swept, 1,428 s, 11.3 GB): learned the answer form but said LIMA for both tones (1/2) and broke JFK transcription (repeats code words). A longer run with a speech row mixed in follows as its own run.

passed 6, failed 2, skipped not counted.

## Failures and analysis

Voxtral 12 steps on 6 rows: did not separate the two tones and hurt transcription.

## Verdict: partial

No reason recorded.

## How to reproduce

python3 -I scripts/real/fetch_models.py fetch smolvlm-256m-gguf voxtral-mini-3b-gguf --allow-large; python3 -I make_data.py; nexus-runtime train-lora SmolVLM-256M-Instruct-Q8_0.gguf --data pics.jsonl --out smol-pics.nxu --receipt smol-pics.nxr --steps 20 --batch 2 --rank 8 --lr 5e-4; nexus-runtime update replay smol-pics.nxu --model SmolVLM-256M-Instruct-Q8_0.gguf --data pics.jsonl --receipt smol-pics.nxr

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/make_data.py`: other evidence
- `artifacts/pics.jsonl`: other evidence
- `artifacts/smol-pics.nxr`: other evidence
- `artifacts/tones.jsonl`: other evidence
- `artifacts/update-digests.txt`: other evidence
- `artifacts/vox-tones.nxr`: other evidence
- `artifacts/vox.sh`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/smol-train.log`: log of the run
- `logs/vox-run1.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/smol-eval.txt`: result file
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-07_085015Z_nt17-media-training-real_f219991`
