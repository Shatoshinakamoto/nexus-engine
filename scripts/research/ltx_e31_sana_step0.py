#!/usr/bin/env python3
"""scripts/research/ltx_e31_sana_step0.py -- LTX-E31 step 0: Sana against SD-Turbo in one framework (TEST TOOLING).

Purpose: decide whether a native Sana-class engine (docs/roadmap/LTX-CONCEPTS-PLAN.md, section 4.5.1) is worth
  building. The same prompts and seeds go through the authors' reference pipelines (Hugging Face diffusers, CPU) of
  Sana-Sprint 0.6B, Sana 0.6B and SD-Turbo. Each part (text encoder, denoiser, decoder) runs in a process of its own,
  so its seconds and its peak memory are its own and never hide behind another part's.
Where it fits: scripts/research/, a one-off study. Nothing in the product reads it. Manual: docs/commands/ltx-e31-sana-step0.md.
Inputs: --models DIR with the folders made by scripts/real/fetch_models.py (pinned commit + SHA-256 per file);
  --out DIR (new files only). Trust boundary: the model folders are third-party data; they are opened as safetensors
  and JSON only.
Outputs: OUT/<set>/<prompt>.png, OUT/results.jsonl (one line per measured part), OUT/pairs-<set>.json for
  scripts/real/clip_score.py, OUT/sheet.jpg.
Security:
  - Offline: HF_HUB_OFFLINE / TRANSFORMERS_OFFLINE are set before any import (NIST SC-7); no telemetry.
  - No code from a model repository runs: `trust_remote_code` is never set, `use_safetensors=True` refuses pickles
    (CWE-502).
  - Child processes get argument lists, never a shell string (CWE-78); names come from the fixed tables below.
  - Output files are created with mode "x" (never overwritten) inside OUT (CWE-22: no name comes from outside).
Dependencies (reference environment only, not a product dependency): torch, diffusers, transformers, accelerate,
  safetensors, Pillow; the versions are written into results.jsonl.
"""
import argparse
import inspect
import json
import os
import subprocess
import sys
import time
from pathlib import Path

os.environ["HF_HUB_OFFLINE"] = "1"  # SECURITY: never reach the network from a test tool.
os.environ["TRANSFORMERS_OFFLINE"] = "1"
os.environ["HF_HUB_DISABLE_TELEMETRY"] = "1"
os.environ["DIFFUSERS_VERBOSITY"] = "error"

# Fixed prompts: the three of the OGEC measurements first, then harder ones (count, text, position, unusual pairing).
PROMPTS = [
    ("fox", "a photo of a red fox sitting in fresh snow, sharp focus"),
    ("fruit", "an oil painting of a bowl of fruit on a wooden table"),
    ("neon", "a neon-lit city street at night in the rain"),
    ("three-cups", "three blue coffee cups in a row on a white shelf"),
    ("sign", "a wooden sign in a forest with the word HELLO painted on it"),
    ("cat-book", "a black cat lying on top of an open book next to a lit candle"),
    ("lake", "a mountain lake at sunrise with a small red boat"),
    ("robot", "a small yellow robot watering a potted sunflower on a balcony"),
]
SEED = 7

# set name -> model family, side, steps, guidance
SETS = {
    "turbo-512-s1": ("turbo", 512, 1, 0.0),
    "turbo-512-s2": ("turbo", 512, 2, 0.0),
    "turbo-512-s4": ("turbo", 512, 4, 0.0),
    "sprint-512-s2": ("sprint", 512, 2, 4.5),  # half the side it was trained for
    "sana-512-s20": ("sana", 512, 20, 4.5),
    "turbo-1024-s2": ("turbo", 1024, 2, 0.0),  # twice the side it was trained for: the only fair rival at 1,024
    "sprint-1024-s1": ("sprint", 1024, 1, 4.5),
    "sprint-1024-s2": ("sprint", 1024, 2, 4.5),
}
FOLDERS = {"sprint": "sana-sprint-0.6b", "sana": "sana-600m-512", "turbo": "sd-turbo"}
# The Gemma text encoder and tokenizer are byte-identical in both Sana repositories; only one copy is fetched.
TEXT_FOLDER = {"sprint": "sana-sprint-0.6b", "sana": "sana-sprint-0.6b", "turbo": "sd-turbo"}


def status_kib(field: str) -> int:
    """Returns one kB field of /proc/self/status (VmRSS or VmHWM) as an integer (Linux only)."""
    for line in open("/proc/self/status", encoding="ascii"):
        if line.startswith(field + ":"):
            return int(line.split()[1])
    raise RuntimeError(field)


def reset_peak() -> None:
    """Resets this process's own memory high-water mark, so the next reading belongs to the next part."""
    with open("/proc/self/clear_refs", "w", encoding="ascii") as f:
        f.write("5")


def report(out: Path, row: dict) -> None:
    """Appends one result line and prints it."""
    line = json.dumps(row, sort_keys=True)
    with open(out / "results.jsonl", "a", encoding="utf-8") as f:
        f.write(line + "\n")
    print(line, flush=True)


def pipeline_class(family: str):
    """The reference pipeline of a family. Imported late so each child loads only what it needs."""
    import diffusers
    return {"sprint": diffusers.SanaSprintPipeline, "sana": diffusers.SanaPipeline,
            "turbo": diffusers.StableDiffusionPipeline}[family]


def part_encode(models: Path, out: Path, family: str) -> None:
    """Text encoder alone: loads it, encodes every prompt, stores the hidden states as safetensors."""
    import torch
    from safetensors.torch import save_file
    t0 = time.perf_counter()
    if family == "turbo":
        from transformers import CLIPTextModel, CLIPTokenizer
        d = models / FOLDERS[family]
        tok = CLIPTokenizer.from_pretrained(d / "tokenizer")
        enc = CLIPTextModel.from_pretrained(d / "text_encoder", use_safetensors=True, torch_dtype=torch.float32).eval()

        def encode(p):
            ids = tok(p, padding="max_length", max_length=tok.model_max_length, truncation=True, return_tensors="pt").input_ids
            return {"embeds": enc(ids)[0]}
    else:
        from transformers import AutoTokenizer, Gemma2Model
        d = models / TEXT_FOLDER[family]
        tok = AutoTokenizer.from_pretrained(d / "tokenizer")
        # Stored as bf16 (4.9 GiB); f32 would need 9.7 GiB. This processor has bf16 instructions.
        enc = Gemma2Model.from_pretrained(d / "text_encoder", use_safetensors=True, torch_dtype=torch.bfloat16).eval()
        cls = pipeline_class(family)
        pipe = cls(tokenizer=tok, text_encoder=enc, vae=None, transformer=None, scheduler=None)
        # The authors' own prompt template, taken from the pipeline's default so nothing is retyped here.
        chi = inspect.signature(cls.__call__).parameters["complex_human_instruction"].default

        def encode(p):
            kw = dict(clean_caption=False, max_sequence_length=300, complex_human_instruction=chi)
            r = pipe.encode_prompt(p, **kw) if family == "sprint" else pipe.encode_prompt(p, True, **kw)
            names = ["embeds", "mask", "neg_embeds", "neg_mask"][: len(r)]
            return {k: v for k, v in zip(names, r)}
    load_s = time.perf_counter() - t0
    resident = status_kib("VmRSS")
    load_peak = status_kib("VmHWM")
    reset_peak()
    (out / "embeds").mkdir(exist_ok=True)
    times = []
    with torch.no_grad():
        for key, p in PROMPTS:
            t = time.perf_counter()
            r = encode(p)
            times.append(time.perf_counter() - t)
            save_file({k: v.contiguous().clone() for k, v in r.items()}, out / "embeds" / f"{family}-{key}.safetensors")
    report(out, {"part": "text-encoder", "family": family, "load_s": round(load_s, 2), "resident_kib": resident,
                 "load_peak_kib": load_peak, "work_peak_kib": status_kib("VmHWM"),
                 "seconds": [round(x, 2) for x in times]})


def load_denoiser(models: Path, family: str):
    """The pipeline with only its denoiser in memory (f32, as every CPU engine here computes)."""
    import torch
    cls = pipeline_class(family)
    kw = dict(use_safetensors=True, torch_dtype=torch.float32, text_encoder=None, tokenizer=None, vae=None)
    if family == "sana":
        kw["variant"] = "fp16"  # the half-precision file (1.1 GiB) read as f32; the f32 file is twice the download
    if family == "turbo":
        kw.update(safety_checker=None, feature_extractor=None, requires_safety_checker=False)
    pipe = cls.from_pretrained(models / FOLDERS[family], **kw)
    pipe.set_progress_bar_config(disable=True)
    return pipe


def part_denoise(models: Path, out: Path, family: str) -> None:
    """Denoiser alone: every set of the family, every prompt; stores the latents."""
    import torch
    from safetensors.torch import load_file, save_file
    t0 = time.perf_counter()
    pipe = load_denoiser(models, family)
    load_s = time.perf_counter() - t0
    resident, load_peak = status_kib("VmRSS"), status_kib("VmHWM")
    (out / "latents").mkdir(exist_ok=True)
    for name, (fam, side, steps, cfg) in SETS.items():
        if fam != family:
            continue
        reset_peak()
        times = []
        for key, _ in PROMPTS:
            e = load_file(out / "embeds" / f"{family}-{key}.safetensors")
            kw = dict(prompt_embeds=e["embeds"].float(), num_inference_steps=steps, guidance_scale=cfg, height=side, width=side,
                      generator=torch.Generator("cpu").manual_seed(SEED), output_type="latent")
            if family != "turbo":
                kw.update(prompt_attention_mask=e["mask"], use_resolution_binning=False)
            if family == "sana":
                # The default negative prompt is an empty text; it was encoded already, so only its numbers are passed.
                kw.update(negative_prompt=None, negative_prompt_embeds=e["neg_embeds"].float(), negative_prompt_attention_mask=e["neg_mask"])
            if family == "sprint" and steps != 2:
                kw.update(intermediate_timesteps=None)  # the pipeline's default value exists for two steps only
            t = time.perf_counter()
            with torch.no_grad():
                lat = pipe(**kw).images
            times.append(time.perf_counter() - t)
            save_file({"latents": lat.contiguous().clone()}, out / "latents" / f"{name}-{key}.safetensors")
        report(out, {"part": "denoise", "set": name, "load_s": round(load_s, 2), "resident_kib": resident, "load_peak_kib": load_peak,
                     "work_peak_kib": status_kib("VmHWM"), "seconds": [round(x, 2) for x in times], "latent_shape": list(lat.shape)})


def part_decode(models: Path, out: Path, family: str) -> None:
    """Decoder alone: turns every latent of the family into a PNG."""
    import torch
    from diffusers import AutoencoderDC, AutoencoderKL
    from PIL import Image
    from safetensors.torch import load_file
    t0 = time.perf_counter()
    cls = AutoencoderKL if family == "turbo" else AutoencoderDC
    vae = cls.from_pretrained(models / FOLDERS[family] / "vae", use_safetensors=True, torch_dtype=torch.float32).eval()
    load_s = time.perf_counter() - t0
    resident, load_peak = status_kib("VmRSS"), status_kib("VmHWM")
    for name, (fam, *_rest) in SETS.items():
        if fam != family:
            continue
        reset_peak()
        (out / name).mkdir(exist_ok=True)
        times, pairs = [], []
        for key, prompt in PROMPTS:
            lat = load_file(out / "latents" / f"{name}-{key}.safetensors")["latents"].float()
            t = time.perf_counter()
            with torch.no_grad():
                px = vae.decode(lat / vae.config.scaling_factor, return_dict=False)[0]
            times.append(time.perf_counter() - t)
            arr = ((px[0].permute(1, 2, 0) / 2 + 0.5).clamp(0, 1) * 255).round().to(torch.uint8).numpy()
            path = out / name / f"{key}.png"
            with open(path, "xb") as f:
                Image.fromarray(arr).save(f, "PNG")
            pairs.append({"png": str(path), "prompt": prompt})
        with open(out / f"pairs-{name}.json", "x", encoding="utf-8") as f:
            json.dump(pairs, f, indent=1)
        report(out, {"part": "decode", "set": name, "load_s": round(load_s, 2), "resident_kib": resident, "load_peak_kib": load_peak,
                     "work_peak_kib": status_kib("VmHWM"), "seconds": [round(x, 2) for x in times]})


def sheet(out: Path) -> None:
    """One contact sheet with labels: a row per set, a column per prompt, 256 pixels each (JPEG, for people)."""
    from PIL import Image, ImageDraw, ImageFont
    names = [n for n in SETS if (out / n).is_dir()]
    left, top, font = 150, 30, ImageFont.load_default(16)
    img = Image.new("RGB", (left + 256 * len(PROMPTS), top + 256 * len(names)), "white")
    draw = ImageDraw.Draw(img)
    for x, (key, _) in enumerate(PROMPTS):
        draw.text((left + 256 * x + 6, 6), key, fill="black", font=font)
    title = {"turbo": "SD-Turbo", "sprint": "Sana-Sprint", "sana": "Sana"}
    for y, n in enumerate(names):
        fam, side, steps, _ = SETS[n]
        draw.text((6, top + 256 * y + 100), f"{title[fam]}\n{side} px\n{steps} step{'s' if steps > 1 else ''}", fill="black", font=font)
        for x, (key, _) in enumerate(PROMPTS):
            p = Image.open(out / n / f"{key}.png").convert("RGB").resize((256, 256), Image.LANCZOS)
            img.paste(p, (left + 256 * x, top + 256 * y))
    img.save(out / "sheet.jpg", quality=88)


def main() -> int:
    """Runs one part (`--part`, used by the parent) or all parts, each in a child process."""
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--models", required=True, type=Path)
    ap.add_argument("--out", required=True, type=Path)
    ap.add_argument("--family", choices=sorted(FOLDERS), action="append")
    ap.add_argument("--part", choices=["encode", "denoise", "decode", "sheet"])
    ap.add_argument("--threads", type=int, default=0, help="torch threads, 0 = all cores")
    ap.add_argument("--set", choices=sorted(SETS), action="append", help="only these sets (default: all)")
    ap.add_argument("--prompts", type=int, default=len(PROMPTS), choices=range(1, len(PROMPTS) + 1), help="only the first N prompts")
    a = ap.parse_args()
    del PROMPTS[a.prompts:]
    for name in [n for n in SETS if a.set and n not in a.set]:
        del SETS[name]
    a.out.mkdir(parents=True, exist_ok=True)
    families = a.family or ["turbo", "sprint", "sana"]
    if a.part == "sheet":
        sheet(a.out)
        return 0
    if a.part:
        import torch
        if a.threads > 0:
            torch.set_num_threads(min(a.threads, 256))
        {"encode": part_encode, "denoise": part_denoise, "decode": part_decode}[a.part](a.models, a.out, families[0])
        return 0
    import importlib.metadata as md
    report(a.out, {"part": "versions", "seed": SEED, "cpus": os.cpu_count(),
                   **{p: md.version(p) for p in ("torch", "diffusers", "transformers", "safetensors", "Pillow")}})
    for fam in families:
        for part in ("encode", "denoise", "decode"):
            # SECURITY: argument list, no shell (CWE-78); -I keeps the current folder off the import path.
            r = subprocess.run([sys.executable, "-I", __file__, "--models", str(a.models), "--out", str(a.out),
                                "--family", fam, "--part", part, "--threads", str(a.threads), "--prompts", str(a.prompts),
                                *[x for n in (a.set or []) for x in ("--set", n)]])
            if r.returncode != 0:
                print(f"{fam} {part} failed ({r.returncode})", file=sys.stderr)
                return 1
    sheet(a.out)
    return 0


if __name__ == "__main__":
    sys.exit(main())
