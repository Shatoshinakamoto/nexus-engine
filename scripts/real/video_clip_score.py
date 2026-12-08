#!/usr/bin/env python3
"""scripts/real/video_clip_score.py -- score generated clips with Hugging Face CLIP (UNX-RUN-10; TEST TOOLING).

Purpose: an independent check of the native video backend: decode each GIF with Pillow, then measure
  (a) per-frame CLIP similarity to the clip's own prompt and to decoy prompts (transformers CLIPModel, the
      sentence-transformers copy of openai/clip-vit-base-patch32, safetensors only), and
  (b) frame-to-frame change (mean absolute pixel difference, 0..255) and the first frame's difference to a
      reference picture (image-to-video).
Inputs: --clip-dir (a transformers CLIP folder: config.json, model.safetensors, preprocessor_config.json,
  tokenizer.json), --job JSON file: [{"name", "gif", "prompt", "decoys": [...], "reference_png"?}].
Outputs: JSON on stdout.
Trust boundary: local files written by the test itself. Dependencies: torch, transformers, Pillow (test venv only).
"""
import argparse, json, os, sys

import numpy as np
import torch
from PIL import Image, ImageSequence
from transformers import CLIPImageProcessor, CLIPModel, CLIPTokenizerFast

ap = argparse.ArgumentParser()
ap.add_argument("--clip-dir", required=True)
ap.add_argument("--job", required=True)
args = ap.parse_args()

model = CLIPModel.from_pretrained(args.clip_dir, use_safetensors=True).eval()
tok = CLIPTokenizerFast(tokenizer_file=os.path.join(args.clip_dir, "tokenizer.json"))
proc = CLIPImageProcessor.from_pretrained(args.clip_dir)


def frames(path):
    with Image.open(path) as im:
        return [np.asarray(f.convert("RGB")) for f in ImageSequence.Iterator(im)]


def small(a):
    """Box-downsample an RGB array to 32x32 floats (removes GIF dither before differencing)."""
    return np.asarray(Image.fromarray(np.asarray(a, dtype=np.uint8)).resize((32, 32), Image.BOX)).astype(float)


def embed(arrs):
    """Unit-length CLIP image embeddings for a list of RGB arrays."""
    with torch.no_grad():
        e = model.get_image_features(**proc(images=[Image.fromarray(np.asarray(a, dtype=np.uint8)) for a in arrs],
                                            return_tensors="pt"))
    return (e / e.norm(dim=-1, keepdim=True)).numpy()


out = []
for job in json.load(open(args.job)):
    fr = frames(job["gif"])
    texts = [job["prompt"]] + job.get("decoys", [])
    with torch.no_grad():
        ti = tok(texts, padding=True, return_tensors="pt")
        t = model.get_text_features(**ti)
        t = t / t.norm(dim=-1, keepdim=True)
        pi = proc(images=[Image.fromarray(f) for f in fr], return_tensors="pt")
        v = model.get_image_features(**pi)
        v = v / v.norm(dim=-1, keepdim=True)
        sims = (v @ t.T).numpy()
    change = [float(np.abs(fr[i + 1].astype(int) - fr[i].astype(int)).mean()) for i in range(len(fr) - 1)]
    # Dither-free change: compare 32x32 box-downsampled frames, so GIF dithering noise does not count as motion.
    sm = [small(f) for f in fr]
    change_small = [float(np.abs(sm[i + 1] - sm[i]).mean()) for i in range(len(sm) - 1)]
    # Content coherence: CLIP image-embedding cosine between consecutive frames (1.0 = same content).
    vv = v.numpy()
    coh = [float(vv[i] @ vv[i + 1]) for i in range(len(vv) - 1)]
    rec = {"name": job["name"], "frames": len(fr), "size": list(fr[0].shape[:2]),
           "own_prompt_sim": [round(float(s[0]), 4) for s in sims],
           "best_decoy_sim": [round(float(s[1:].max()), 4) if len(texts) > 1 else None for s in sims],
           "own_beats_decoys": [bool(len(texts) == 1 or s[0] > s[1:].max()) for s in sims],
           "frame_change_mean": round(float(np.mean(change)), 3) if change else 0.0,
           "frame_change_small_mean": round(float(np.mean(change_small)), 3) if change_small else 0.0,
           "frame_clip_cos_mean": round(float(np.mean(coh)), 4) if coh else 1.0}
    if job.get("reference_png"):
        ref = np.asarray(Image.open(job["reference_png"]).convert("RGB").resize(fr[0].shape[1::-1], Image.BILINEAR))
        rec["first_frame_vs_reference"] = round(float(np.abs(fr[0].astype(int) - ref.astype(int)).mean()), 3)
        rec["first_frame_vs_reference_small"] = round(float(np.abs(sm[0] - small(ref)).mean()), 3)
        rec["first_frame_ref_clip_cos"] = round(float(embed([ref])[0] @ vv[0]), 4)
    for other in job.get("unrelated_pngs", []):
        # An unrelated picture gives the floor that "starts from the reference" must beat.
        o = np.asarray(Image.open(other).convert("RGB"))
        rec.setdefault("unrelated_ref_clip_cos", []).append(round(float(embed([o])[0] @ vv[0]), 4))
    out.append(rec)
# Baseline: two independent pictures of one prompt (what "no temporal consistency" looks like).
bl = json.load(open(args.job + ".baseline")) if os.path.exists(args.job + ".baseline") else []
if len(bl) == 2:
    a, b = [np.asarray(Image.open(x).convert("RGB")) for x in bl]
    e = embed([a, b])
    out.append({"name": "baseline_independent_pictures", "change": round(float(np.abs(a.astype(int) - b.astype(int)).mean()), 3),
                "change_small": round(float(np.abs(small(a) - small(b)).mean()), 3),
                "clip_cos": round(float(e[0] @ e[1]), 4)})
print(json.dumps(out))
