#!/usr/bin/env python3
"""OGEC-1 real measurement: full vs tiled vs tiny (TAESD) decoding of SD latents on the CPU.

Purpose
    Measures spec section 3.1 ("tiled micro-VAE decoding") of
    docs/architecture/rubiks-cube-runtime/omnimodal_generative_efferent_cortex_continuous_synthesis_specification.md
    with real weights and real photos, for docs/roadmap/OMNIMODAL-GENERATIVE-CORTEX-PLAN.md (task OGEC-1).

How it works
    1. Each photo is centre-cropped and resized to SIDE x SIDE and written as a binary PPM.
    2. `ogec_decode_bench encode` turns it into SD latents with the sd-vae-ft-mse encoder (once per photo, so every
       decoder sees the same latents).
    3. `ogec_decode_bench decode` runs each mode in its own process (full, tiled with several tile sizes, tiny) and
       prints time and peak memory; this script computes PSNR against the original photo and against the full decode.

Inputs   --bench   path to the built example binary (target/release/examples/ogec_decode_bench)
         --vae     sd-vae-ft-mse folder, --taesd taesd_decoder.safetensors, --images photo files, --out work dir.
Outputs  one JSON file (results.json) and the decoded PPMs in --out.
Security Development measurement only, never shipped. Runs the bench binary with an argument list (no shell,
         CWE-78), reads only the files given, writes only under --out. Photos are public test pictures.
Dependencies Pillow (already in the dev environment) for crop/resize and PSNR; numpy is not required.
"""
from __future__ import annotations

import argparse
import json
import math
import subprocess
import sys
from pathlib import Path

from PIL import Image


def to_ppm(src: Path, side: int, dst: Path) -> None:
    """Centre-crop to a square and resize to side x side (Lanczos), save as P6 PPM."""
    im = Image.open(src).convert("RGB")
    w, h = im.size
    s = min(w, h)
    im = im.crop(((w - s) // 2, (h - s) // 2, (w - s) // 2 + s, (h - s) // 2 + s)).resize((side, side), Image.LANCZOS)
    im.save(dst, format="PPM")


def psnr(a: Path, b: Path) -> float:
    """PSNR in dB between two equally sized RGB pictures."""
    x, y = Image.open(a).convert("RGB").tobytes(), Image.open(b).convert("RGB").tobytes()
    if len(x) != len(y):
        raise ValueError("size mismatch")
    mse = sum((p - q) ** 2 for p, q in zip(x, y)) / len(x)
    return float("inf") if mse == 0 else 10 * math.log10(255 * 255 / mse)


def run(cmd: list[str]) -> dict:
    """Runs the bench (argument list, no shell) and parses its last JSON line."""
    p = subprocess.run(cmd, capture_output=True, text=True, timeout=3600, check=False)
    if p.returncode != 0:
        raise RuntimeError(f"bench failed: {p.stderr.strip()[-300:]}")
    return json.loads(p.stdout.strip().splitlines()[-1])


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--bench", required=True)
    ap.add_argument("--vae", required=True)
    ap.add_argument("--taesd", required=True)
    ap.add_argument("--images", nargs="+", required=True)
    ap.add_argument("--sides", nargs="+", type=int, default=[512, 768])
    ap.add_argument("--tiles", nargs="+", default=["32:8", "48:8", "64:8"], help="latent tile:overlap pairs")
    ap.add_argument("--shared", nargs="*", default=[],
                    help="OGEC-1b: tile:overlap:stats triples (stats t<n>, d<side> or exact) for the shared-statistics tiled decode (adds native + shared modes)")
    ap.add_argument("--skip-tiny", action="store_true", help="leave out the TAESD decoder")
    ap.add_argument("--out", required=True)
    a = ap.parse_args()
    out = Path(a.out)
    out.mkdir(parents=True, exist_ok=True)
    rows = []
    for side in a.sides:
        for img in a.images:
            stem = f"{Path(img).stem}_{side}"
            ppm = out / f"{stem}.ppm"
            to_ppm(Path(img), side, ppm)
            lat = out / f"{stem}.lat"
            run([a.bench, "encode", a.vae, str(ppm), str(lat)])
            modes = [("full", a.vae, [])] + [("tiled", a.vae, t.split(":")) for t in a.tiles]
            if a.shared:
                modes += [("native", a.vae, [])] + [("shared", a.vae, t.split(":")) for t in a.shared]
            if not a.skip_tiny:
                modes += [("tiny", a.taesd, [])]
            full_png = None
            for mode, weights, extra in modes:
                tag = mode + ("" if not extra else f"{extra[0]}o{extra[1]}") + (f"_{extra[2]}" if len(extra) > 2 else "")
                dst = out / f"{stem}_{tag}.ppm"
                r = run([a.bench, "decode", mode, weights, str(lat), str(dst), *extra])
                if mode == "full":
                    full_png = dst
                r.update(image=Path(img).name, side=side, variant=tag,
                         psnr_vs_original_db=round(psnr(ppm, dst), 2),
                         psnr_vs_full_db=round(psnr(full_png, dst), 2) if full_png and dst != full_png else None)
                rows.append(r)
                print(json.dumps(r), flush=True)
    (out / "results.json").write_text(json.dumps(rows, indent=1) + "\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    sys.exit(main())
