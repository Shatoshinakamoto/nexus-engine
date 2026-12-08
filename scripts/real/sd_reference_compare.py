#!/usr/bin/env python3
# =============================================================================
# File: scripts/real/sd_reference_compare.py
# Purpose: UNX-QA-05 - image reproducibility against a reference engine with fixed seeds (TEST TOOLING, not shipped).
#          Renders the same Stable Diffusion 2.1-base request with Hugging Face diffusers (the reference engine) from
#          the exact starting noise the native NEXUS pipeline uses for that seed (`image_diffusion_sd.rs`: SplitMix64
#          + Box-Muller, rebuilt here bit for bit), then compares the two pictures pixel by pixel: maximum and mean
#          absolute difference, PSNR and SSIM, against the tolerance stated on page 09 (max abs <= 2/255, SSIM >= 0.99).
# Inputs:  --model-dir (the diffusers folder, read only), --nexus-png (the picture NEXUS made), the request fields
#          (prompt, negative, size, steps, guidance, seed, scheduler).
# Outputs: a JSON report (--out-json) and the reference PNG (--out-png).
# Trust boundary: local files only; no network (diffusers is told to stay offline); nothing is executed from the
#          model folder (safetensors only, `use_safetensors=True`, CWE-502).
# Security: no secrets; HF_HUB_OFFLINE is forced so a missing file fails instead of downloading (NIST CM-7).
# Dependencies (test venv only, pinned in the run's environment.md): torch (CPU), diffusers, transformers,
#          numpy, pillow, scikit-image.
# =============================================================================
"""Compare a NEXUS SD 2.1 picture with the diffusers reference rendered from identical starting noise."""
import argparse
import json
import os
import sys
import time

os.environ["HF_HUB_OFFLINE"] = "1"  # SECURITY: never fetch anything during a measurement

import numpy as np  # noqa: E402

MASK = np.uint64(0xFFFFFFFFFFFFFFFF)
C = np.uint64(0x9E3779B97F4A7C15)


def splitmix_outputs(seed: int, n: int) -> np.ndarray:
    """The first n outputs of the runtime's SplitMix64 (`Rng::next_u64`), vectorised with wrapping uint64 math."""
    with np.errstate(over="ignore"):
        k = np.arange(1, n + 1, dtype=np.uint64)
        z = np.uint64(seed) + k * C
        z = (z ^ (z >> np.uint64(30))) * np.uint64(0xBF58476D1CE4E5B9)
        z = (z ^ (z >> np.uint64(27))) * np.uint64(0x94D049BB133111EB)
        return z ^ (z >> np.uint64(31))


def nexus_noise(seed: int, count: int) -> np.ndarray:
    """`Rng::normal` repeated `count` times: Box-Muller on two units, computed in float64, stored as float32."""
    u = splitmix_outputs(seed, 2 * count)
    unit = ((u >> np.uint64(11)).astype(np.float64) + 0.5) / float(1 << 53)
    u1, u2 = unit[0::2], unit[1::2]
    return (np.sqrt(-2.0 * np.log(u1)) * np.cos(2.0 * np.pi * u2)).astype(np.float32)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--model-dir", required=True)
    ap.add_argument("--nexus-png", required=True)
    ap.add_argument("--prompt", required=True)
    ap.add_argument("--negative", default="")
    ap.add_argument("--size", type=int, default=512)
    ap.add_argument("--steps", type=int, default=25)
    ap.add_argument("--guidance", type=float, default=7.5)
    ap.add_argument("--seed", type=int, required=True)
    ap.add_argument("--scheduler", choices=["ddim"], default="ddim")
    ap.add_argument("--out-json", required=True)
    ap.add_argument("--out-png", required=True)
    # Drift study (QA-05): render the reference in float64 to measure how far float32 rounding alone moves the
    # picture, and compare against an earlier reference picture as well as the NEXUS one.
    ap.add_argument("--ref-dtype", choices=["float32", "float64"], default="float32")
    ap.add_argument("--also-compare", action="append", default=[], metavar="NAME=PNG",
                    help="extra pictures to compare with this reference (repeatable)")
    # Cause study (QA-05): make the reference use the tanh-approximated GELU that candle's SD 2.1 code uses, in the
    # CLIP text encoder and/or the U-Net GEGLU feed-forward, to see whether that explains the NEXUS difference.
    ap.add_argument("--gelu-tanh", choices=["none", "clip", "unet", "both"], default="none")
    # UNX-RUN-09 G4: LoRA adapters loaded with diffusers' own loader (peft), to check the native merge.
    ap.add_argument("--lora", action="append", default=[], metavar="FILE=WEIGHT",
                    help="LoRA safetensors file and its weight (repeatable)")
    a = ap.parse_args()
    extra = []
    for item in a.also_compare:
        # SECURITY: CWE-20 - NAME is a short label only; the path is opened read-only as an image.
        name, sep, path = item.partition("=")
        if not sep or not name.isidentifier() or len(name) > 32:
            ap.error("--also-compare expects NAME=PNG with a short identifier NAME")
        extra.append((name, path))

    import torch
    from diffusers import DDIMScheduler, StableDiffusionPipeline
    from PIL import Image
    from skimage.metrics import peak_signal_noise_ratio, structural_similarity

    torch.set_grad_enabled(False)
    dtype = torch.float64 if a.ref_dtype == "float64" else torch.float32
    # transformers builds CLIP's causal mask with the default dtype; float64 needs it too or the mask overflows.
    torch.set_default_dtype(dtype)
    pipe = StableDiffusionPipeline.from_pretrained(a.model_dir, variant="fp16", torch_dtype=dtype,
                                                   use_safetensors=True, safety_checker=None, feature_extractor=None,
                                                   requires_safety_checker=False, local_files_only=True)
    if a.lora:
        names, weights = [], []
        for i, item in enumerate(a.lora):
            # SECURITY: CWE-20 - the weight must parse as a float in 0..2; the file is safetensors only.
            path, _, w = item.rpartition("=")
            wf = float(w)
            if not path.endswith(".safetensors") or not (0.0 <= wf <= 2.0):
                ap.error("--lora expects FILE.safetensors=WEIGHT with WEIGHT in 0..2")
            pipe.load_lora_weights(os.path.dirname(os.path.abspath(path)), weight_name=os.path.basename(path), adapter_name=f"a{i}")
            names.append(f"a{i}")
            weights.append(wf)
        pipe.set_adapters(names, adapter_weights=weights)
    if a.gelu_tanh in ("clip", "both"):
        for layer in pipe.text_encoder.text_model.encoder.layers:
            layer.mlp.activation_fn = torch.nn.GELU(approximate="tanh")
    if a.gelu_tanh in ("unet", "both"):
        import torch.nn.functional as F
        from diffusers.models.activations import GEGLU
        GEGLU.gelu = lambda self, gate: F.gelu(gate, approximate="tanh")
    # The native DDIM: leading spacing, the folder's steps_offset, eta 0, epsilon prediction, alphas from the config.
    pipe.scheduler = DDIMScheduler.from_config(pipe.scheduler.config, timestep_spacing="leading")
    lw = lh = a.size // 8
    noise = nexus_noise(a.seed, 4 * lw * lh).reshape(1, 4, lh, lw)
    latents = torch.from_numpy(noise).to(dtype)
    t0 = time.time()
    out = pipe(prompt=a.prompt, negative_prompt=a.negative or None, height=a.size, width=a.size,
               num_inference_steps=a.steps, guidance_scale=a.guidance, eta=0.0, latents=latents, output_type="latent")
    # Decode separately after freeing the U-Net and text encoder: float64 weights plus full-size VAE activations do
    # not fit in 15 GB together (the first float64 attempt was killed by the memory limit during the decode).
    lat = out.images
    del pipe.unet, pipe.text_encoder
    __import__("gc").collect()
    dec = pipe.vae.decode(lat / pipe.vae.config.scaling_factor, return_dict=False)[0]
    secs = time.time() - t0
    img = (dec / 2 + 0.5).clamp(0, 1)[0].permute(1, 2, 0).to(torch.float64).numpy()  # float in [0, 1], HWC
    # The native pipeline converts with a cast (truncation) after clamp; diffusers' PIL path rounds. Both are kept so
    # the conversion difference is visible and not mistaken for an engine difference.
    ref_trunc = (np.clip(img, 0, 1) * 255.0).astype(np.uint8)
    ref_round = np.round(np.clip(img, 0, 1) * 255.0).astype(np.uint8)
    Image.fromarray(ref_trunc).save(a.out_png)
    nexus = np.asarray(Image.open(a.nexus_png).convert("RGB"))
    report = {"request": vars(a), "reference_seconds": round(secs, 1), "reference_engine": {
        "torch": torch.__version__, "diffusers": __import__("diffusers").__version__}}
    for name, ref in (("truncate", ref_trunc), ("round", ref_round)):
        d = np.abs(nexus.astype(np.int16) - ref.astype(np.int16))
        report[name] = {
            "max_abs": int(d.max()), "mean_abs": float(d.mean()), "share_within_2": float((d <= 2).mean()),
            "psnr_db": float(peak_signal_noise_ratio(ref, nexus, data_range=255)),
            "ssim": float(structural_similarity(ref, nexus, channel_axis=2, data_range=255)),
        }
    def metrics(ref, other):
        d = np.abs(other.astype(np.int16) - ref.astype(np.int16))
        return {"max_abs": int(d.max()), "mean_abs": float(d.mean()), "share_within_2": float((d <= 2).mean()),
                "share_within_8": float((d <= 8).mean()),
                "psnr_db": float(peak_signal_noise_ratio(ref, other, data_range=255)),
                "ssim": float(structural_similarity(ref, other, channel_axis=2, data_range=255))}
    report["also_compare"] = {name: metrics(ref_trunc, np.asarray(Image.open(path).convert("RGB")))
                              for name, path in extra}
    r = report["truncate"]
    report["tolerance"] = {"max_abs_le": 2, "ssim_ge": 0.99,
                           "max_abs_ok": r["max_abs"] <= 2, "ssim_ok": r["ssim"] >= 0.99}
    with open(a.out_json, "w", encoding="utf-8") as f:
        json.dump(report, f, indent=1)
    print(json.dumps(report))
    return 0


if __name__ == "__main__":
    sys.exit(main())
