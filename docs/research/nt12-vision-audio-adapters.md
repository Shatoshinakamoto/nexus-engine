# NT-12 research: network-training adapters for vision and audio models (measured, 2026-12-07)

Roadmap row: `NT-12` in [`roadmap/NETWORK-TRAINING-ROADMAP.md`](../roadmap/NETWORK-TRAINING-ROADMAP.md).
Status: **research; no new feature.** Two small trainer fixes came out of it (section 5).

## 1. Question

Can the `.nxu` adapters that NEXUS trains and shares be used with the native vision and audio models (NRT-5,
NRT-8), and what would full vision/audio adapters need?

## 2. How it was tested

Real models (pinned in `scripts/real/models.lock.json`), cloud box (4 cores, 15 GB), release build:

- **SmolVLM-256M-Instruct** (SigLIP + idefics3 projector, SmolLM2 text decoder), GGUF Q8_0 + f16 `mmproj`.
- **Voxtral Mini 3B** (Whisper-style audio encoder + projector, Mistral text decoder), GGUF Q4_K_M + Q8_0 `mmproj`.

Each model got a rank-8 LoRA trained with plain `nexus-runtime train-lora` on two text-only rows teaching one
invented fact ("The NEXUS mascot is Nexa the arctic fox."). The model was then run with a picture (`--image`, a
synthetic 4-colour PNG) or the public JFK speech clip (`--audio`), with and without `--adapter`.

Run: [`HistoryTest/runs/2026-12-07_065611Z_nt12-vision-audio-adapters_5957343`](../../HistoryTest/runs/2026-12-07_065611Z_nt12-vision-audio-adapters_5957343/RUN.md).

## 3. Results

| Model | Adapter | Size (BF16 `.nxu`) | Train | Fact asked with picture/clip attached | Picture/clip task |
|---|---|---|---|---|---|
| SmolVLM 256M | none | | | "a purple and blue dog" (made up) | names the colours |
| SmolVLM 256M | 210 decoder targets | 4.9 MB | 20 steps, 23 s, 1.2 GB peak | **"Nexa the arctic fox."** | still names the colours |
| Voxtral Mini 3B | none | | | "The audio does not mention a mascot..." | exact JFK transcript |
| Voxtral Mini 3B | 210 decoder targets | 27.1 MB | 12 swept steps, 534 s, 8.6 GB peak | **"Nexa the arctic fox."** | exact JFK transcript (one comma dropped) |

- An adapter trained on **text only** applies to the language decoder during picture and audio prompts, teaches the
  fact, and leaves seeing and listening intact on these probes.
- The verifier's norm cap works on these models too: a first SmolVLM try at lr 2e-3 x 30 steps was refused
  `norm_too_large`.

## 4. What this means for network training

- **Works today:** passive and network training of vision/audio models' text decoders, shared as ordinary `.nxu`
  updates (decoder target names, the same verifier and aggregator). Nothing new is needed for that.
- **Not there yet (would each need its own roadmap row):**
  1. *Training on picture/audio examples.* The trainer only takes token sequences; it would need the encoder's
     embeddings spliced into the training sequence (the inference engine already does this splice) so the loss
     can depend on the picture or clip.
  2. *Adapters on the vision/audio encoder or projector.* Their tensor names (`v.blk.*`, `a.blk.*`, `mm.*`) are not on
     the `.nxu` target allow-list, and the trainer does not differentiate through the encoders. Allowing them would
     widen what a stranger's update can change, so it needs its own threat review.
- Recommendation: next build step (if wanted) is item 1 for the decoder only, which keeps the allow-list unchanged.

## 5. Fixes found on the way (on main)

- **Out-of-memory with no budget:** without `--max-resident-mb`, `train-lora` always chose resident mode; Voxtral's
  17.8 GB estimate on a 15 GB box was killed by the kernel. It now picks slice-swept mode when the estimate is above
  3/4 of the memory available (`lora_train::auto_resident_budget_bytes`, CLI and desktop job). Checked: Voxtral then
  ran swept at 8.6 GB.
- **Signing key path:** a bare file name (`--key k.pk8`) failed with "signing key could not be loaded or created",
  and an existing parent folder (for example the current working folder) was changed to mode 0700. A bare name now
  means the current folder, and only folders the command creates are made owner-only; the key file is 0600 as before.
  Tests: [`HistoryTest/runs/2026-12-07_065615Z_train-fixes_5957343`](../../HistoryTest/runs/2026-12-07_065615Z_train-fixes_5957343/RUN.md).

## 6a. Follow-up: training on picture and audio rows (NT-17 c, 2026-12-07)

Training rows can now carry one `"image"` or `"audio"` file; the frozen encoder's soft tokens are spliced into the
decoder input and only decoder projections train. Test: invented code words per picture colour (red ALPHA, blue
BRAVO) and per tone pitch (300 Hz LIMA, 1200 Hz HOTEL), so only reading the soft tokens gives the right word.

| Model | Rows | Training | Unseen inputs right | Side effects |
|---|---|---|---|---|
| SmolVLM 256M | 8 pictures | 20 steps, 142 s, 2.5 GB | **4 of 4** | colour question still answered |
| Voxtral Mini 3B | 6 tones | 12 steps swept, 1,428 s, 11.3 GB | 1 of 2 (LIMA for both) | JFK transcription broke (repeats code words) |
| Voxtral Mini 3B | 6 tones + 1 speech row | 30 steps swept, 4,069 s, 11.4 GB | **2 of 2** | JFK transcribed correctly (but it was a training row) |

The SmolVLM update replayed bit-for-bit from the data alone with its signed receipt, and a one-pixel change to a
training picture was refused before training. Voxtral needed more steps and a normal row mixed in: with 30 steps and one transcription row it got both unseen
tones right ([run](../../HistoryTest/runs/2026-12-07_100905Z_nt17-voxtral-tones-real_7fb7f1e/RUN.md)). Speech outside
the training data was not checked after training; mix normal rows into media training to keep old skills. Evidence:
[`HistoryTest/runs/2026-12-07_085015Z_nt17-media-training-real_f219991`](../../HistoryTest/runs/2026-12-07_085015Z_nt17-media-training-real_f219991/RUN.md).

## 6. Limits

- One prompt per probe, greedy decoding, tiny data; this shows the mechanism works, not quality at scale.
- Qwen2-VL and Gemma 3 vision were not tried here (same decoder path; larger downloads).
- PC check for the later full pass: rerun this lab on the PC with Qwen2-VL 2B and Gemma 3 4B.

## 7. Reproduce

```bash
python3 -I scripts/real/fetch_models.py fetch smolvlm-256m-gguf voxtral-mini-3b-gguf --allow-large
nexus-runtime train-lora SmolVLM-256M-Instruct-Q8_0.gguf --data rows.jsonl --out smol.nxu --steps 20 --batch 2 --rank 8 --lr 5e-4
nexus-runtime run SmolVLM-256M-Instruct-Q8_0.gguf --image pic.png --prompt "Who is the NEXUS mascot?" --adapter smol.nxu --temp 0
```
