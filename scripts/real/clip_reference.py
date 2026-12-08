#!/usr/bin/env python3
# =============================================================================
# File: scripts/real/clip_reference.py
# Purpose: UNX-RUN-16 reference (TEST TOOLING, not shipped): CLIP image and text embeddings and zero-shot scores from
#          Hugging Face transformers (CLIPModel + CLIPProcessor), to check the native backend (`vision_clip.rs`).
# Inputs:  --model-dir (HF CLIP folder: config.json, model.safetensors, tokenizer.json, preprocessor_config.json; read
#          only), --image PATH (repeatable), --label TEXT (repeatable).
# Outputs: JSON on stdout: per image the embedding and the softmax(logit_scale * cosine) scores per label.
# Trust boundary: local files only; HF_HUB_OFFLINE forced; safetensors only (CWE-502).
# Dependencies (test venv only): torch, transformers, pillow.
# =============================================================================
"""transformers CLIP reference for the native CLIP backend."""
import argparse, json, os, sys

os.environ["HF_HUB_OFFLINE"] = "1"  # SECURITY: never fetch during a measurement


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--model-dir", required=True)
    ap.add_argument("--image", action="append", required=True)
    ap.add_argument("--label", action="append", required=True)
    a = ap.parse_args()
    import torch
    from PIL import Image
    from transformers import CLIPImageProcessor, CLIPModel, CLIPTokenizerFast

    torch.set_grad_enabled(False)
    model = CLIPModel.from_pretrained(a.model_dir, use_safetensors=True, local_files_only=True).eval()
    proc = CLIPImageProcessor.from_pretrained(a.model_dir, local_files_only=True)
    tok = CLIPTokenizerFast(tokenizer_file=os.path.join(a.model_dir, "tokenizer.json"))
    text = tok(a.label, padding=True, return_tensors="pt")
    tf = model.get_text_features(**text)
    tf = tf / tf.norm(dim=-1, keepdim=True)
    out = {"labels": a.label, "text_embeddings": tf.tolist(), "logit_scale": float(model.logit_scale.exp()), "images": []}
    for p in a.image:
        px = proc(images=Image.open(p).convert("RGB"), return_tensors="pt")["pixel_values"]
        f = model.get_image_features(pixel_values=px)
        f = f / f.norm(dim=-1, keepdim=True)
        sims = (f @ tf.T)[0]
        scores = torch.softmax(sims * model.logit_scale.exp(), dim=-1)
        out["images"].append({"path": os.path.basename(p), "embedding": f[0].tolist(),
                              "scores": dict(zip(a.label, [float(x) for x in scores]))})
    json.dump(out, sys.stdout)
    return 0


if __name__ == "__main__":
    sys.exit(main())
