#!/usr/bin/env python3
"""tests/real/runtime/sdxl_ref.py -- PRC-20 SDXL reference + tiny-model maker (TEST TOOLING, not a product feature).

Purpose: check the native SDXL pipeline (crates/nexus-runtime/src/image_diffusion_sdxl.rs) stage by stage against
diffusers in float32, started from the SAME noise (the NEXUS probe dumps it):
  make-tiny  builds a reduced-size SDXL folder with random weights (same graph: two CLIP encoders, a text_time U-Net
             with a Down + CrossAttn path, a 4-block VAE) next to the real tokenizers and scheduler config, so the
             whole pipeline can be compared in seconds on any box.
  compare    reads a dump of `cargo run --example sdxl_probe` and runs diffusers on the same inputs:
             --stage text  (two text encoders, `encode_prompt`), --stage unet1 (one U-Net pass, float32),
             --stage full  (the diffusers `StableDiffusionXLPipeline.__call__` with `latents=` the NEXUS noise).
             Prints one JSON line of metrics (max abs diff, relative to the reference range, cosine, pixels PSNR).

Inputs / trust boundary: local diffusers folders the caller names (weights read as safetensors only, never pickle:
`use_safetensors=True`); the probe dump (safetensors). Nothing is downloaded (HF_HUB_OFFLINE=1 is set).
Security controls: no pickle / torch.load (CWE-502); offline (no network, NIST SC-7); output paths are plain files the
caller names; the prompt is test text.
Dependencies (scratch venv, not shipped): torch 2.15.0+cpu, diffusers 0.43.0, transformers 5.27.1, safetensors, numpy.

Usage:
  python3 -I tests/real/runtime/sdxl_ref.py make-tiny --src <sdxl-base folder> --out <dir>
  python3 -I tests/real/runtime/sdxl_ref.py compare --dir <folder> --nexus dump.safetensors --stage full \
      [--prompt ...] [--negative ...] [--width 128] [--height 128] [--steps 4] [--guidance 5] [--cond text.safetensors]
"""
from __future__ import annotations

import argparse
import json
import os
import shutil
import sys
from pathlib import Path

os.environ.setdefault("HF_HUB_OFFLINE", "1")  # SECURITY: never reach the network from the reference tool

import numpy as np
import torch
from safetensors.torch import load_file


def metrics(name: str, got: torch.Tensor, ref: torch.Tensor) -> dict:
    """max abs diff, that diff relative to the reference range, and cosine similarity."""
    got, ref = got.double().flatten(), ref.double().flatten()
    if got.shape != ref.shape:
        return {"stage": name, "error": f"shape {tuple(got.shape)} vs {tuple(ref.shape)}"}
    d = (got - ref).abs().max().item()
    rng = (ref.max() - ref.min()).item() or 1.0
    cos = torch.nn.functional.cosine_similarity(got, ref, dim=0).item()
    return {"stage": name, "max_abs": d, "rel_range": d / rng, "cosine": cos, "ref_range": rng}


def make_tiny(src: Path, out: Path, seed: int) -> None:
    """Reduced-size SDXL folder: random weights, real tokenizers + scheduler config, SDXL-shaped configs."""
    from diffusers import AutoencoderKL, UNet2DConditionModel
    from transformers import CLIPTextConfig, CLIPTextModel, CLIPTextModelWithProjection

    torch.manual_seed(seed)
    out.mkdir(parents=True, exist_ok=True)
    for sub in ("tokenizer", "tokenizer_2", "scheduler"):
        shutil.copytree(src / sub, out / sub, dirs_exist_ok=True)
    shutil.copy(src / "model_index.json", out / "model_index.json")
    for sub, cls in (("text_encoder", CLIPTextModel), ("text_encoder_2", CLIPTextModelWithProjection)):
        cfg = json.loads((src / sub / "config.json").read_text())
        cfg.update(hidden_size=32, intermediate_size=37, num_hidden_layers=5, num_attention_heads=4, projection_dim=32,
                   torch_dtype="float32", dtype="float32")
        m = cls(CLIPTextConfig(**{k: v for k, v in cfg.items() if not k.startswith("_") and k != "architectures"}))
        m.save_pretrained(out / sub, safe_serialization=True)
    unet = UNet2DConditionModel(
        sample_size=16, in_channels=4, out_channels=4, layers_per_block=2, block_out_channels=(32, 64),
        down_block_types=("DownBlock2D", "CrossAttnDownBlock2D"), up_block_types=("CrossAttnUpBlock2D", "UpBlock2D"),
        attention_head_dim=(2, 4), use_linear_projection=True, addition_embed_type="text_time",
        addition_time_embed_dim=8, transformer_layers_per_block=(1, 2), projection_class_embeddings_input_dim=32 + 6 * 8,
        cross_attention_dim=64, norm_num_groups=32)
    # Default init gives near-identity attention; spread the weights a little so every path matters numerically.
    with torch.no_grad():
        for p in unet.parameters():
            p.add_(torch.randn_like(p) * 0.02)
    unet.save_pretrained(out / "unet", safe_serialization=True)
    vae = AutoencoderKL(in_channels=3, out_channels=3, block_out_channels=(32, 32, 64, 64), layers_per_block=1,
                        down_block_types=("DownEncoderBlock2D",) * 4, up_block_types=("UpDecoderBlock2D",) * 4,
                        latent_channels=4, norm_num_groups=32, sample_size=128, scaling_factor=0.13025)
    vae.save_pretrained(out / "vae", safe_serialization=True)
    print(json.dumps({"tiny": str(out), "seed": seed}))


def variant_of(d: Path) -> str | None:
    """`fp16` when the folder holds the half-precision files only (SDXL base as pinned); they load as float32."""
    return "fp16" if (Path(d) / "text_encoder" / "model.fp16.safetensors").is_file() else None


def pipe_text_only(d: Path):
    from diffusers import StableDiffusionXLPipeline
    return StableDiffusionXLPipeline.from_pretrained(d, unet=None, vae=None, torch_dtype=torch.float32, variant=variant_of(d),
                                                     use_safetensors=True, local_files_only=True)


def compare(a: argparse.Namespace) -> None:
    dump = load_file(a.nexus)
    guided = a.guidance > 1.0
    neg = a.negative if a.negative else None
    res = []
    torch.set_grad_enabled(False)
    if a.stage == "text":
        pipe = pipe_text_only(Path(a.dir))
        pe, npe, pp, npp = pipe.encode_prompt(a.prompt, device="cpu", num_images_per_prompt=1,
                                              do_classifier_free_guidance=guided, negative_prompt=neg)
        ctx = torch.cat([npe, pe]) if guided else pe
        pooled = torch.cat([npp, pp]) if guided else pp
        res += [metrics("context", dump["context"], ctx), metrics("pooled", dump["pooled"], pooled)]
        ids = torch.tensor([[a.height, a.width, 0, 0, a.height, a.width]] * (2 if guided else 1), dtype=torch.float32)
        res.append(metrics("time_ids", dump["time_ids"], ids))
    elif a.stage == "unet1":
        from diffusers import EulerDiscreteScheduler, UNet2DConditionModel
        cond = load_file(a.cond)
        sched = EulerDiscreteScheduler.from_pretrained(a.dir, subfolder="scheduler")
        sched.set_timesteps(a.steps)
        t = sched.timesteps[0]
        variant = "fp16" if (Path(a.dir) / "unet" / "diffusion_pytorch_model.fp16.safetensors").is_file() else None
        unet = UNet2DConditionModel.from_pretrained(a.dir, subfolder="unet", torch_dtype=torch.float32, variant=variant,
                                                    use_safetensors=True, local_files_only=True).eval()
        # The scaled model input is rebuilt here from the noise (checks NEXUS' init sigma + scaling too).
        lat = dump["noise"] * sched.init_noise_sigma
        inp = sched.scale_model_input(lat, t)
        b = cond["context"].shape[0]
        inp = torch.cat([inp] * b)
        res.append(metrics("unet_in", dump["unet_in"], inp))
        out = unet(inp, t, encoder_hidden_states=cond["context"],
                   added_cond_kwargs={"text_embeds": cond["pooled"], "time_ids": cond["time_ids"]}).sample
        res.append(metrics("unet_out", dump["unet_out"], out))
        if b == 2:
            u, c = out.chunk(2)
            gu, gc = dump["unet_out"].chunk(2)
            res.append(metrics("eps0_guided", gu + a.guidance * (gc - gu), u + a.guidance * (c - u)))
    else:
        from diffusers import EulerDiscreteScheduler, StableDiffusionXLPipeline
        kw = {}
        if a.staged:
            # 16 GB boxes: encode with the text encoders alone, free them, then run the same diffusers __call__
            # (denoising loop + VAE) with the precomputed embeddings and no text encoders loaded.
            tp = pipe_text_only(Path(a.dir))
            pe, npe, pp, npp = tp.encode_prompt(a.prompt, device="cpu", num_images_per_prompt=1,
                                                do_classifier_free_guidance=guided, negative_prompt=neg)
            del tp
            kw = dict(prompt_embeds=pe, negative_prompt_embeds=npe, pooled_prompt_embeds=pp,
                      negative_pooled_prompt_embeds=npp, text_encoder=None, text_encoder_2=None)
        load_kw = {k: kw.pop(k) for k in ("text_encoder", "text_encoder_2") if k in kw}
        pipe = StableDiffusionXLPipeline.from_pretrained(a.dir, torch_dtype=torch.float32, use_safetensors=True,
                                                         variant=variant_of(a.dir), local_files_only=True, **load_kw)
        pipe.scheduler = EulerDiscreteScheduler.from_config(pipe.scheduler.config)
        first = {}

        def grab(_m, _i, o):
            if "out" not in first:
                first["out"] = o[0] if isinstance(o, tuple) else o.sample
        h = pipe.unet.register_forward_hook(grab)
        prompt_kw = kw if a.staged else dict(prompt=a.prompt, negative_prompt=neg)
        lat = pipe(**prompt_kw, height=a.height, width=a.width, num_inference_steps=a.steps,
                   guidance_scale=a.guidance, latents=dump["noise"].clone(), output_type="latent").images
        h.remove()
        out = first["out"]
        if guided:
            u, c = out.chunk(2)
            out = u + a.guidance * (c - u)
        res.append(metrics("eps0", dump["eps0"], out))
        res.append(metrics("latents", dump["latents"], lat))
        img = pipe.vae.decode(lat / pipe.vae.config.scaling_factor).sample
        img = pipe.image_processor.postprocess(img, output_type="np")[0]
        ref_px = torch.from_numpy((img * 255).round().astype(np.float32))
        m = metrics("pixels", dump["pixels"], ref_px)
        mse = ((dump["pixels"].double() - ref_px.double()) ** 2).mean().item()
        m["psnr_db"] = float("inf") if mse == 0 else 10 * np.log10(255.0 ** 2 / mse)
        m["mean_abs"] = (dump["pixels"].double() - ref_px.double()).abs().mean().item()
        res.append(m)
        if a.ref_png:
            from PIL import Image
            Image.fromarray(ref_px.numpy().astype(np.uint8)).save(a.ref_png)
    # Pass bar: every tensor within --max-rel of the reference range (float32 accumulation-order noise), pixels within
    # 2/255 with PSNR >= 60 dB (rounding of near-.5 values). Any miss (or a shape error) fails the run.
    bad = 0
    for r in res:
        ok = "error" not in r and (r["max_abs"] <= 2.0 and r.get("psnr_db", 99) >= 60 if r["stage"] == "pixels"
                                   else r["rel_range"] <= a.max_rel)
        r["pass"] = bool(ok)
        bad += not ok
        print(json.dumps(r))
    if bad:
        sys.exit(1)


def main() -> int:
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = p.add_subparsers(dest="cmd", required=True)
    t = sub.add_parser("make-tiny")
    t.add_argument("--src", type=Path, required=True)
    t.add_argument("--out", type=Path, required=True)
    t.add_argument("--seed", type=int, default=0)
    c = sub.add_parser("compare")
    c.add_argument("--dir", required=True)
    c.add_argument("--nexus", required=True)
    c.add_argument("--stage", choices=["text", "unet1", "full"], required=True)
    c.add_argument("--cond")
    c.add_argument("--prompt", default="a red fox in the snow, photo")
    c.add_argument("--negative", default="")
    c.add_argument("--width", type=int, default=512)
    c.add_argument("--height", type=int, default=512)
    c.add_argument("--steps", type=int, default=20)
    c.add_argument("--guidance", type=float, default=5.0)
    c.add_argument("--ref-png")
    c.add_argument("--max-rel", type=float, default=1e-3, help="pass bar for tensors (max abs diff / reference range)")
    c.add_argument("--staged", action="store_true", help="full stage: text encoders freed before the U-Net loads")
    a = p.parse_args()
    if a.cmd == "make-tiny":
        make_tiny(a.src, a.out, a.seed)
    else:
        compare(a)
    return 0


if __name__ == "__main__":
    sys.exit(main())
