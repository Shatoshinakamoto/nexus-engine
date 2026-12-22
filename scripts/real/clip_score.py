#!/usr/bin/env python3
"""scripts/real/clip_score.py -- CLIP prompt-match score for generated pictures (UNX-RUN-09 quality; TEST TOOLING).

Purpose: a measured, model-independent quality number for the native image backend. Each picture is scored
  against its own prompt and against every other prompt in the set (decoys) with an independent CLIP model
  (Hugging Face transformers, not NEXUS code):
    * clip_score   = cosine(image, own prompt) (higher = closer match; SD 2.1 at 512 px is usually ~0.30-0.34);
    * retrieval    = share of pictures whose own prompt scores highest among all prompts;
    * margin       = own score minus the best decoy score.
Inputs: --clip-dir (a local CLIP folder, read offline), --pairs JSON file [{"png": path, "prompt": text}, ...].
Outputs: JSON on stdout (and --out): per picture and the means.
Security: local files only (HF_HUB_OFFLINE=1, no downloads); Pillow decodes PNGs (size-capped by Pillow's own
  decompression-bomb guard); no network, no pickle (safetensors weights in the CLIP folder).
Dependencies: torch, transformers, Pillow from the reference venv (versions recorded in the output).
"""
import argparse
import json
import os

os.environ["HF_HUB_OFFLINE"] = "1"  # SECURITY: never reach the network from a test tool.
os.environ["TRANSFORMERS_OFFLINE"] = "1"

import torch  # noqa: E402
import transformers  # noqa: E402
from PIL import Image  # noqa: E402
from transformers import CLIPModel, CLIPProcessor  # noqa: E402


def features(r):
    """The projected feature tensor of a get_*_features call: transformers 4.x returns the tensor itself, 5.x an
    output object whose `pooler_output` is that tensor."""
    return getattr(r, "pooler_output", r)


def main():
    """Scores every picture against every prompt and prints the summary JSON."""
    ap = argparse.ArgumentParser()
    ap.add_argument("--clip-dir", required=True)
    ap.add_argument("--pairs", required=True)
    ap.add_argument("--out")
    a = ap.parse_args()
    pairs = json.load(open(a.pairs))
    # SECURITY: bounded input (CWE-400): a test set, not a corpus.
    if not (1 <= len(pairs) <= 64):
        raise SystemExit("pairs must hold 1..=64 entries")
    model = CLIPModel.from_pretrained(a.clip_dir, local_files_only=True).eval()
    proc = CLIPProcessor.from_pretrained(a.clip_dir, local_files_only=True)
    prompts = [p["prompt"] for p in pairs]
    with torch.no_grad():
        t = features(model.get_text_features(**proc(text=prompts, return_tensors="pt", padding=True)))
        t = t / t.norm(dim=-1, keepdim=True)
        imgs = [Image.open(p["png"]).convert("RGB") for p in pairs]
        v = features(model.get_image_features(**proc(images=imgs, return_tensors="pt")))
        v = v / v.norm(dim=-1, keepdim=True)
    sim = (v @ t.T).tolist()
    rows = []
    for i, p in enumerate(pairs):
        own = sim[i][i]
        decoy = max((s for j, s in enumerate(sim[i]) if j != i), default=0.0)
        rows.append({"png": os.path.basename(p["png"]), "prompt": p["prompt"], "clip_score": round(own, 4),
                     "best_decoy": round(decoy, 4), "own_is_best": own > decoy})
    n = len(rows)
    out = {"pictures": rows,
           "mean_clip_score": round(sum(r["clip_score"] for r in rows) / n, 4),
           "mean_margin": round(sum(r["clip_score"] - r["best_decoy"] for r in rows) / n, 4),
           "retrieval": round(sum(r["own_is_best"] for r in rows) / n, 4),
           "engine": {"torch": torch.__version__, "transformers": transformers.__version__,
                      "clip": os.path.basename(os.path.normpath(a.clip_dir))}}
    s = json.dumps(out, indent=1)
    print(s)
    if a.out:
        open(a.out, "w").write(s)


if __name__ == "__main__":
    main()
