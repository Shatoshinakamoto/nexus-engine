# `scripts/research/ltx_e31_sana_step0.py`: Sana against SD-Turbo in one framework (`LTX-E31` step 0)

**Purpose.** Answers one question before anybody writes a native engine for diffusion transformers: is a small
transformer picture model (Sana-Sprint 0.6B, Sana 0.6B) really better than the SD-Turbo that NEXUS already runs, and
what does it cost in time and memory on a processor? The same eight prompts and the same seed go through the authors'
reference code (Hugging Face diffusers) for each model. The results are in
[LTX-CONCEPTS-PLAN](../roadmap/LTX-CONCEPTS-PLAN.md), section 4.5.2.

This is test tooling. Nothing in the product calls it, and no model file is bundled with NEXUS.

**Synopsis.**

```
python -I scripts/research/ltx_e31_sana_step0.py --models DIR --out DIR [--family F]... [--set S]... [--prompts N]
       [--threads N] [--part P]
```

**Privileges.** A normal user account. It reads the model folders and writes into `--out` only. No network.

## How it works

Each model is split into its text encoder, its denoiser and its decoder. Every part runs in its own process, so its
load time, its resident memory and its peak memory belong to it alone. The parts hand their results on as
safetensors files in `--out`. Peak memory is `VmHWM` of `/proc/self/status`, reset before each set, so the script needs
Linux.

| Set | Model | Pixels | Steps | Guidance |
|---|---|---|---|---|
| `sprint-1024-s2`, `sprint-1024-s1` | Sana-Sprint 0.6B | 1024 | 2, 1 | 4.5 (inside the model, one pass per step) |
| `sprint-512-s2` | Sana-Sprint 0.6B, below the size it was trained for | 512 | 2 | 4.5 |
| `sana-512-s20` | Sana 0.6B (512 pixel version) | 512 | 20 | 4.5 (two passes per step) |
| `turbo-512-s1`, `turbo-512-s2`, `turbo-512-s4` | SD-Turbo | 512 | 1, 2, 4 | none |
| `turbo-1024-s2` | SD-Turbo, twice the side it was trained for: the only rival at that size | 1024 | 2 | none |

Denoisers and decoders compute in f32, as the NEXUS engine does on a processor. The Gemma-2 text encoder computes in
bf16, the type it is stored in, because f32 would need about 10 GiB.

## Options

| Option | Type | Default | Allowed | What it does |
|---|---|---|---|---|
| `--models` | folder | required | holds `sana-sprint-0.6b`, `sana-600m-512`, `sd-turbo` | where the models are; make it with [fetch-models](fetch-models.md) |
| `--out` | folder | required | new or empty | results; a picture that exists already is never overwritten |
| `--family` | choice, repeatable | all three | `sprint`, `sana`, `turbo` | only these models |
| `--set` | choice, repeatable | all | the sets above | only these sets |
| `--prompts` | number | 8 | 1 to 8 | only the first N prompts |
| `--threads` | number | 0 | 0 to 256 | processor threads; 0 means all cores |
| `--part` | choice | all parts | `encode`, `denoise`, `decode`, `sheet` | one part in this process (used by the script for its own children) |

**Output.** One JSON line per measured part on the screen and in `OUT/results.jsonl`, the pictures in
`OUT/<set>/<prompt>.png`, `OUT/pairs-<set>.json` for the scorer, and `OUT/sheet.jpg`, a labelled sheet with all pictures side by side.
**Exit codes.** 0 done, 1 a part failed (its message is above), 2 wrong options.
**Environment.** The script sets `HF_HUB_OFFLINE`, `TRANSFORMERS_OFFLINE` and `HF_HUB_DISABLE_TELEMETRY` itself.

## Security

* No code from a model folder runs: `trust_remote_code` is never set, and weights are read as safetensors only
  (CWE-502, CWE-829).
* The model folders come from a pinned commit with a SHA-256 for every file (NIST SI-7).
* Offline by construction: the variables above are set before any library is loaded (NIST SC-7).
* Child processes get an argument list, never a shell line (CWE-78); file names come from fixed tables (CWE-22).

**Licences.** Sana and Sana-Sprint: Apache-2.0 by their model cards. The Gemma-2 text encoder in the same repository is
under the Gemma Terms of Use, so the download needs `--accept-licence sana-sprint-0.6b`. SD-Turbo: Stability AI Community Licence. All
of them are used for tests here and are not shipped.

## Examples

Fetch the models, make a separate Python environment, run everything (about 25 minutes on 4 cores):

```bash
export NEXUS_REAL_MODELS="$HOME/nexus-models"
python3 -I scripts/real/fetch_models.py fetch sana-sprint-0.6b sana-600m-512 sd-turbo \
    --allow-large --accept-licence sana-sprint-0.6b --accept-licence sd-turbo
python3 -m venv /tmp/sana-venv
/tmp/sana-venv/bin/pip install --index-url https://download.pytorch.org/whl/cpu torch==2.16.0
/tmp/sana-venv/bin/pip install diffusers==0.43.0 transformers==5.27.1 accelerate==1.16.0 safetensors==0.8.0 \
    sentencepiece==0.2.3 protobuf==7.37.1 pillow==13.0.0
/tmp/sana-venv/bin/python -I scripts/research/ltx_e31_sana_step0.py --models "$NEXUS_REAL_MODELS" --out /tmp/sana-out
```

One model, one set, one prompt as a quick look:

```bash
/tmp/sana-venv/bin/python -I scripts/research/ltx_e31_sana_step0.py --models "$NEXUS_REAL_MODELS" --out /tmp/look \
    --family sprint --set sprint-512-s2 --prompts 1
```

Score the pictures of one set against their prompts (see [real-measurement-scripts](real-measurement-scripts.md)):

```bash
python3 -I scripts/real/fetch_models.py fetch clip-vit-base-patch32 clip-vit-base-patch32-tokenizer
mkdir /tmp/clip && cp "$NEXUS_REAL_MODELS"/clip-vit-base-patch32/0_CLIPModel/* \
    "$NEXUS_REAL_MODELS"/clip-vit-base-patch32-tokenizer/tokenizer.json /tmp/clip/
/tmp/sana-venv/bin/python -I scripts/real/clip_score.py --clip-dir /tmp/clip --pairs /tmp/sana-out/pairs-sprint-1024-s2.json
```

**Dependencies** (this environment only, not a product dependency). Checked on 2026-12-22 against PyPI and OSV: torch
2.16.0, diffusers 0.43.0, transformers 5.27.1, accelerate 1.16.0, safetensors 0.8.0, sentencepiece 0.2.3, protobuf
7.37.1 have no open advisory. Pillow 13.0.0 has GHSA-rr9w-vmjp-9cg9 (CVE-2026-137940, a crash in `ImageMath` with a
crafted TIFF, no fixed release yet); this script uses neither `ImageMath` nor TIFF files.

**Limits.** Eight prompts and one seed show a clear difference, not a fine one. The CLIP score measures whether a
picture matches its words, not whether it looks good. The times are those of the reference code; a native engine
would have its own.
