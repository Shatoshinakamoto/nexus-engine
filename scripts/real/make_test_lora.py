#!/usr/bin/env python3
"""scripts/real/make_test_lora.py -- writes a SYNTHETIC LoRA for an SD 2.x folder (UNX-RUN-09 G4; TEST TOOLING).

Purpose: the conformance check for the native LoRA merge needs an adapter whose effect is visible and which both
  NEXUS and diffusers can load. Public SD 2.1 LoRAs on the Hub are under CreativeML OpenRAIL-M (not on the fetch
  allow-list), so this writes a seeded random rank-r adapter in the kohya layout (`lora_unet_*`/`lora_te_*`,
  `.lora_down/.lora_up/.alpha`) over every U-Net attention projection (to_q/to_k/to_v/to_out.0) and the text
  encoder's q/v projections. It is a test fixture, not a style.
Inputs: --model-dir (diffusers folder; reads layer shapes only), --out, --rank, --scale, --seed, --format kohya|peft.
Outputs: one .safetensors file. Local files only; safetensors only.
Dependencies: torch + safetensors (scratch venv).
"""
import argparse, json, os

import torch
from safetensors import safe_open
from safetensors.torch import save_file

ap = argparse.ArgumentParser()
ap.add_argument("--model-dir", required=True)
ap.add_argument("--out", required=True)
ap.add_argument("--rank", type=int, default=4)
ap.add_argument("--scale", type=float, default=0.05)
ap.add_argument("--alpha", type=float, default=2.0)
ap.add_argument("--seed", type=int, default=1)
ap.add_argument("--format", choices=["kohya", "peft"], default="kohya")
a = ap.parse_args()
g = torch.Generator().manual_seed(a.seed)


def weights(sub, name):
    for f in (f"{name}.safetensors", f"{name}.fp16.safetensors"):
        p = os.path.join(a.model_dir, sub, f)
        if os.path.isfile(p):
            return p
    raise SystemExit(f"missing {sub}")


out = {}
for sub, name, pick, kpre, ppre in (
        ("unet", "diffusion_pytorch_model", lambda k: any(f".{x}.weight" in k for x in ("to_q", "to_k", "to_v", "to_out.0"))
         and "attentions" in k, "lora_unet_", "unet."),
        ("text_encoder", "model", lambda k: k.endswith(("self_attn.q_proj.weight", "self_attn.v_proj.weight")), "lora_te_", "text_encoder.")):
    with safe_open(weights(sub, name), "pt") as f:
        for k in f.keys():
            if not pick(k):
                continue
            o, i = f.get_slice(k).get_shape()[:2]
            mod = k[: -len(".weight")]
            down = torch.randn(a.rank, i, generator=g) * a.scale
            up = torch.randn(o, a.rank, generator=g) * a.scale
            if a.format == "kohya":
                base = kpre + mod.replace(".", "_")
                out[base + ".lora_down.weight"] = down
                out[base + ".lora_up.weight"] = up
                out[base + ".alpha"] = torch.tensor(a.alpha)
            else:
                out[ppre + mod + ".lora_A.weight"] = down
                out[ppre + mod + ".lora_B.weight"] = up
save_file(out, a.out, metadata={"nexus_test_fixture": "synthetic random LoRA (make_test_lora.py)", "rank": str(a.rank)})
print(json.dumps({"tensors": len(out), "out": a.out}))
