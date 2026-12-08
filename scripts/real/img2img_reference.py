#!/usr/bin/env python3
"""scripts/real/img2img_reference.py -- diffusers image-to-image reference for NEXUS image-to-video (UNX-RUN-10; TEST TOOLING).

Purpose: answer "how far does SD 2.1-base itself drift from a starting picture at this strength and size?" so the
  NEXUS image-to-video first frame is judged against the reference pipeline, not against a guessed threshold.
How: runs diffusers StableDiffusionImg2ImgPipeline (DDIM, same prompt/size/steps/guidance/seed) on the reference
  picture, then scores with Hugging Face CLIP image embeddings and a dither-free 32x32 mean absolute difference:
  reference picture vs diffusers output, vs the NEXUS first frame (from the GIF), vs an unrelated render.
Inputs: --sd-dir (diffusers folder, fp16 variant files), --clip-dir, --reference, --gif, --unrelated, --prompt,
  --strength, --steps, --size, --seed, --out (JSON), --save (diffusers output PNG).
Outputs: JSON with the scores. No network access (local folders only).
Trust boundary: local files the tester chose. Uses safetensors only (no pickle loading, CWE-502).
Dependencies: torch, diffusers, transformers, Pillow, numpy in a scratch venv (not shipped).
"""
import argparse, json

import numpy as np
import torch
from diffusers import DDIMScheduler, StableDiffusionImg2ImgPipeline
from PIL import Image, ImageSequence
from transformers import CLIPImageProcessor, CLIPModel

ap = argparse.ArgumentParser()
for a in ("--sd-dir", "--clip-dir", "--reference", "--gif", "--unrelated", "--prompt", "--out", "--save"):
    ap.add_argument(a, required=a != "--save")
ap.add_argument("--strength", type=float, default=0.35)
ap.add_argument("--steps", type=int, default=20)
ap.add_argument("--size", type=int, default=256)
ap.add_argument("--guidance", type=float, default=7.5)
ap.add_argument("--seed", type=int, default=3)
args = ap.parse_args()

# SECURITY: safetensors weights only; the safety checker is not needed because the output is only scored locally.
pipe = StableDiffusionImg2ImgPipeline.from_pretrained(args.sd_dir, variant="fp16", torch_dtype=torch.float32,
                                                      use_safetensors=True, safety_checker=None,
                                                      feature_extractor=None, requires_safety_checker=False)
pipe.scheduler = DDIMScheduler.from_config(pipe.scheduler.config)
ref = Image.open(args.reference).convert("RGB").resize((args.size, args.size), Image.BICUBIC)
out = pipe(prompt=args.prompt, image=ref, strength=args.strength, num_inference_steps=args.steps,
           guidance_scale=args.guidance, generator=torch.Generator().manual_seed(args.seed)).images[0]
if args.save:
    out.save(args.save)
first = next(iter(ImageSequence.Iterator(Image.open(args.gif)))).convert("RGB")
unrel = Image.open(args.unrelated).convert("RGB")

model = CLIPModel.from_pretrained(args.clip_dir, use_safetensors=True).eval()
proc = CLIPImageProcessor.from_pretrained(args.clip_dir)
with torch.no_grad():
    e = model.get_image_features(**proc(images=[ref, out, first, unrel], return_tensors="pt"))
e = (e / e.norm(dim=-1, keepdim=True)).numpy()


def small(im):
    """32x32 box-downsampled floats (removes GIF dither before differencing)."""
    return np.asarray(im.resize((32, 32), Image.BOX)).astype(float)


res = {"settings": {k: getattr(args, k) for k in ("strength", "steps", "size", "guidance", "seed", "prompt")},
       "diffusers_ref_clip_cos": round(float(e[0] @ e[1]), 4), "nexus_ref_clip_cos": round(float(e[0] @ e[2]), 4),
       "unrelated_ref_clip_cos": round(float(e[0] @ e[3]), 4),
       "diffusers_ref_change_small": round(float(np.abs(small(ref) - small(out)).mean()), 3),
       "nexus_ref_change_small": round(float(np.abs(small(ref) - small(first)).mean()), 3)}
# Pass: NEXUS keeps the picture at least as well as the reference pipeline (CLIP within 0.05) and clearly better
# than an unrelated render.
res["pass"] = bool(res["nexus_ref_clip_cos"] >= res["diffusers_ref_clip_cos"] - 0.05
                   and res["nexus_ref_clip_cos"] > res["unrelated_ref_clip_cos"] + 0.1)
json.dump(res, open(args.out, "w"), indent=1)
print(json.dumps(res))
