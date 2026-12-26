#!/usr/bin/env python3
"""scripts/research/ltx_e31_sana_reference.py -- LTX-E31 step 1: numbers of the reference Sana-Sprint (TEST TOOLING).

Purpose: run one picture through the authors' reference code (Hugging Face diffusers, CPU) and keep what goes in and
  out of every part, so `sana_sprint_probe compare` (crates/nexus-runtime/examples) can hold the native engine
  against it part by part.
Where it fits: scripts/research/. Nothing in the product reads it. Manual: docs/features/native-sana.md, section 4.
Inputs: MODEL, a Sana-Sprint folder made by scripts/real/fetch_models.py (pinned commit + SHA-256 per file); OUT, a new
  .safetensors file; --size 512 or 1024; --text-numbers f32 (default: exact, needs 11 GiB of memory) or bf16 (as
  stored and as the authors run it; it rounds every sum to 8 bits, so it shows how much rounding the picture stands);
  --rounds 1 to 9 (default 1): how often every part runs, so that a slow first call does not count as its time.
  Trust boundary: the folder is third-party data, opened as safetensors and JSON only.
Outputs: OUT with `states` (text states the transformer reads), `noise`, `step_noise`, `latents` (after two steps) and
  `image`; on stdout one JSON line with seconds per part and round, token count and versions. No prompt or path is printed.
Security:
  - Offline: HF_HUB_OFFLINE / TRANSFORMERS_OFFLINE are set before any import (NIST SC-7); no telemetry.
  - No code from a model repository runs: `trust_remote_code` is never set, `use_safetensors=True` refuses pickles
    (CWE-502).
  - OUT must not exist (CWE-59): an existing file or link is refused.
Dependencies (reference environment only, not a product dependency): torch, diffusers, transformers, safetensors.
"""
import argparse
import gc
import inspect
import json
import os
import time
from pathlib import Path

os.environ["HF_HUB_OFFLINE"] = "1"  # SECURITY: never reach the network from a test tool.
os.environ["TRANSFORMERS_OFFLINE"] = "1"
os.environ["HF_HUB_DISABLE_TELEMETRY"] = "1"
os.environ["DIFFUSERS_VERBOSITY"] = "error"

import diffusers  # noqa: E402  (after the offline switches)
import diffusers.schedulers.scheduling_scm as scm  # noqa: E402
import torch  # noqa: E402
import transformers  # noqa: E402
from safetensors.torch import save_file  # noqa: E402

PROMPT = "a small red boat on a calm lake at sunrise, mist over the water"


def main() -> None:
    """Runs the reference once and writes the numbers. Exits non-zero on a missing folder or an existing OUT."""
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("model", type=Path)
    parser.add_argument("out", type=Path)
    parser.add_argument("--size", type=int, choices=(512, 1024), default=512)
    parser.add_argument("--text-numbers", choices=("f32", "bf16"), default="f32")
    parser.add_argument("--rounds", type=int, choices=range(1, 10), default=1)
    args = parser.parse_args()
    if not (args.model / "transformer").is_dir():
        parser.error("MODEL is not a Sana folder")
    if args.out.exists() or args.out.is_symlink():
        parser.error("OUT exists")
    torch.set_grad_enabled(False)
    root, seconds, out, kept = str(args.model), {}, {}, []
    local = {"local_files_only": True, "use_safetensors": True}

    def timed(name, run):
        seconds[name] = []
        for _ in range(args.rounds):
            kept.clear()  # the same noise in every round, so every round computes the same numbers
            start = time.time()
            result = run()
            seconds[name].append(round(time.time() - start, 2))
        return result

    kind = {"f32": torch.float32, "bf16": torch.bfloat16}[args.text_numbers]
    text = transformers.AutoModel.from_pretrained(root + "/text_encoder", dtype=kind, **local).eval()
    words = transformers.AutoTokenizer.from_pretrained(root + "/tokenizer", local_files_only=True)
    pipe = diffusers.SanaSprintPipeline.from_pretrained(
        root, text_encoder=text, tokenizer=words, transformer=None, vae=None, **local
    )
    instruction = inspect.signature(pipe.__call__).parameters["complex_human_instruction"].default
    states, mask = timed("text", lambda: pipe.encode_prompt(PROMPT, complex_human_instruction=instruction))
    out["states"] = states[0, : int(mask.sum())].float()
    pipe.text_encoder = None
    del text
    gc.collect()

    pipe.transformer = diffusers.SanaTransformer2DModel.from_pretrained(
        root, subfolder="transformer", torch_dtype=torch.float32, **local
    ).eval()

    def noise(shape, **_):
        kept.append(torch.randn(shape, generator=torch.Generator().manual_seed(100 + len(kept))))
        return kept[-1].clone()

    scm.randn_tensor = noise  # the sampler's noise between two steps, kept for the comparison
    side = args.size // 32
    out["noise"] = torch.randn((1, 32, side, side), generator=torch.Generator().manual_seed(7))
    latents = timed(
        "denoise",
        lambda: pipe(
            prompt=None,
            prompt_embeds=states.float(),
            prompt_attention_mask=mask,
            latents=out["noise"].clone(),
            height=args.size,
            width=args.size,
            num_inference_steps=2,
            output_type="latent",
            use_resolution_binning=False,
        ).images,
    )
    out["latents"], out["step_noise"] = latents, kept[0]
    pipe.transformer = None
    gc.collect()

    vae = diffusers.AutoencoderDC.from_pretrained(root, subfolder="vae", torch_dtype=torch.float32, **local).eval()
    out["image"] = timed("decode", lambda: vae.decode(latents / vae.config.scaling_factor, return_dict=False)[0])
    save_file({name: value.contiguous().clone() for name, value in out.items()}, str(args.out))
    print(
        json.dumps(
            {
                "size": args.size,
                "text_numbers": args.text_numbers,
                "seconds": seconds,
                "text_tokens": out["states"].shape[0],
                "threads": torch.get_num_threads(),
                "torch": torch.__version__,
                "diffusers": diffusers.__version__,
                "transformers": transformers.__version__,
            }
        )
    )


if __name__ == "__main__":
    main()
