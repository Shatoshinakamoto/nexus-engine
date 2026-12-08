#!/usr/bin/env python3
"""scripts/real/pix2pix_reference.py -- diffusers InstructPix2Pix reference for the native edit (UNX-RUN-09 G3; TEST TOOLING).

Purpose: run diffusers' StableDiffusionInstructPix2PixPipeline with DDIM (eta 0) from the SAME starting noise the
  native run used (written by examples/instruct_edit_probe or the live test) and compare the two pictures: max and
  mean per-pixel difference and SSIM (8x8 windows, grey), plus CLIP: does the edit move the picture toward the
  edited caption more than toward the original one?
Inputs: --model-dir, --input (resized input PNG), --noise (f32 LE 1x4xH/8xW/8) or --seed, --nexus (native PNG),
  --instruction, --steps, --text-guidance, --image-guidance, --out (JSON), --save (reference PNG),
  optional --clip-dir, --caption-before, --caption-after.
Outputs: JSON. Local files only, safetensors only (no pickle, CWE-502), no network.
Dependencies: torch, diffusers, transformers, Pillow, numpy in a scratch venv (not shipped).
"""
import argparse, json

import numpy as np
import torch
from diffusers import DDIMScheduler, StableDiffusionInstructPix2PixPipeline
from PIL import Image

ap = argparse.ArgumentParser()
for a in ("--model-dir", "--input", "--nexus", "--instruction", "--out"):
    ap.add_argument(a, required=True)
ap.add_argument("--noise", help="f32 LE noise file; or give --seed")
ap.add_argument("--seed", type=int, help="regenerate the native SplitMix64/Box-Muller noise for this seed")
ap.add_argument("--save")
ap.add_argument("--steps", type=int, default=20)
ap.add_argument("--text-guidance", type=float, default=7.5)
ap.add_argument("--image-guidance", type=float, default=1.5)
ap.add_argument("--clip-dir")
ap.add_argument("--caption-before")
ap.add_argument("--caption-after")
args = ap.parse_args()

src = Image.open(args.input).convert("RGB")
w, h = src.size
pipe = StableDiffusionInstructPix2PixPipeline.from_pretrained(args.model_dir, variant="fp16", torch_dtype=torch.float32,
                                                              use_safetensors=True, safety_checker=None,
                                                              feature_extractor=None, requires_safety_checker=False)
pipe.scheduler = DDIMScheduler.from_config(pipe.scheduler.config, timestep_spacing="leading", set_alpha_to_one=False)


def native_noise(seed, n):
    """Port of image_diffusion_candle::Rng (SplitMix64 + Box-Muller, f64 math, f32 result)."""
    import math
    m, st, out = (1 << 64) - 1, seed & ((1 << 64) - 1), []

    def nxt():
        nonlocal st
        st = (st + 0x9E3779B97F4A7C15) & m
        z = st
        z = ((z ^ (z >> 30)) * 0xBF58476D1CE4E5B9) & m
        z = ((z ^ (z >> 27)) * 0x94D049BB133111EB) & m
        return z ^ (z >> 31)

    def unit():
        return ((nxt() >> 11) + 0.5) / float(1 << 53)
    for _ in range(n):
        u1, u2 = unit(), unit()
        out.append(math.sqrt(-2.0 * math.log(u1)) * math.cos(2.0 * math.pi * u2))
    return np.asarray(out, dtype=np.float32)


if args.noise:
    noise = np.fromfile(args.noise, dtype="<f4").reshape(1, 4, h // 8, w // 8)
else:
    noise = native_noise(args.seed, 4 * (h // 8) * (w // 8)).reshape(1, 4, h // 8, w // 8)
out = pipe(prompt=args.instruction, image=src, num_inference_steps=args.steps, guidance_scale=args.text_guidance,
           image_guidance_scale=args.image_guidance, latents=torch.from_numpy(noise.copy()), eta=0.0).images[0]
if args.save:
    out.save(args.save)
a = np.asarray(out).astype(float)
b = np.asarray(Image.open(args.nexus).convert("RGB")).astype(float)


def ssim(x, y):
    """Mean SSIM over 8x8 windows of the grey images (standard constants)."""
    x, y = x.mean(2), y.mean(2)
    c1, c2 = (0.01 * 255) ** 2, (0.03 * 255) ** 2
    vals = []
    for i in range(0, x.shape[0] - 7, 4):
        for j in range(0, x.shape[1] - 7, 4):
            p, q = x[i:i + 8, j:j + 8], y[i:i + 8, j:j + 8]
            mp, mq = p.mean(), q.mean()
            vp, vq, cv = p.var(), q.var(), ((p - mp) * (q - mq)).mean()
            vals.append(((2 * mp * mq + c1) * (2 * cv + c2)) / ((mp * mp + mq * mq + c1) * (vp + vq + c2)))
    return float(np.mean(vals))


res = {"size": [w, h], "steps": args.steps, "max_abs": float(np.abs(a - b).max()), "mean_abs": float(np.abs(a - b).mean()),
       "ssim": round(ssim(a, b), 5), "input_vs_nexus_mean_abs": float(np.abs(np.asarray(src).astype(float) - b).mean())}
if args.clip_dir and args.caption_before and args.caption_after:
    from transformers import CLIPModel, CLIPProcessor
    m = CLIPModel.from_pretrained(args.clip_dir, use_safetensors=True).eval()
    pr = CLIPProcessor.from_pretrained(args.clip_dir)
    with torch.no_grad():
        inp = pr(text=[args.caption_before, args.caption_after], images=[src, Image.open(args.nexus).convert("RGB"), out],
                 return_tensors="pt", padding=True)
        t = m.get_text_features(input_ids=inp["input_ids"], attention_mask=inp["attention_mask"])
        v = m.get_image_features(pixel_values=inp["pixel_values"])
    t, v = t / t.norm(dim=-1, keepdim=True), v / v.norm(dim=-1, keepdim=True)
    s = (v @ t.T).numpy()
    # Directional CLIP: picture change vs caption change (Gal et al. 2022), and before/after caption scores.
    dt = (t[1] - t[0]) / (t[1] - t[0]).norm()
    dv = (v[1] - v[0]) / (v[1] - v[0]).norm()
    res["clip"] = {"input": [round(float(x), 4) for x in s[0]], "nexus": [round(float(x), 4) for x in s[1]],
                   "reference": [round(float(x), 4) for x in s[2]], "nexus_directional": round(float(dv @ dt), 4),
                   "nexus_image_similarity": round(float(v[0] @ v[1]), 4)}
json.dump(res, open(args.out, "w"), indent=1)
print(json.dumps(res))
