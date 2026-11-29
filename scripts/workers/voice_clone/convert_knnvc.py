#!/usr/bin/env python3
# =============================================================================
# File: scripts/workers/voice_clone/convert_knnvc.py
# Purpose: One-time install step for the user-installed voice-cloning worker
#          (kNN-VC, MIT). The upstream release ships two PyTorch checkpoints
#          (pickle format). This script checks their pinned SHA-256, opens them
#          with the restricted unpickler (`torch.load(weights_only=True)`, which
#          only rebuilds tensors and plain values and never runs code), and
#          writes `.safetensors` plus JSON configs. The worker then loads ONLY
#          safetensors, so no pickle is read at run time (UNX-D18 rule).
# Inputs:  --src: folder with WavLM-Large.pt and prematch_g_02500000.pt
#          (downloaded by the person from github.com/bshall/knn-vc releases v0.1)
#          --code: a checkout of github.com/bshall/knn-vc (for the HiFi-GAN config)
#          --out: the folder the runtime reads, `<models>/voice-clone-knnvc/`
# Outputs: wavlm-large.safetensors, wavlm-large.config.json,
#          hifigan-prematched.safetensors, hifigan.config.json, MANIFEST.json
# Security controls:
#   - CWE-502: pinned digests checked BEFORE any load; restricted unpickler.
#   - CWE-345: the manifest records the SHA-256 of every file written.
#   - Not shipped: an install-time tool the person runs; product code never
#     imports it.
#   - CVE-2026-24747 (GHSA-63cw-57p8-fm3p, CVSS 3.1 8.8): torch before 2.10.0
#     has a memory-corruption flaw in the `weights_only` unpickler itself, so
#     the script refuses an older torch; the digest pin above is a second
#     barrier (only the two known release files are ever opened).
# Dependencies: torch 2.15.0 (CPU wheel), safetensors 0.7.0 - the worker's own
#          venv only (OSV.dev checked 2026-11-29: no advisory for these pins).
# =============================================================================
import argparse
import hashlib
import json
import shutil
import sys
from pathlib import Path

PINS = {
    # From the v0.1 release, checked 2026-11-29.
    "WavLM-Large.pt": "6fb4b3c3e6aa567f0a997b30855859cb81528ee8078802af439f7b2da0bf100f",
    "prematch_g_02500000.pt": "f924c7632c6eaf99004386d62293e124419e33582573552a6ae976eb88ed2dd5",
}


def sha256(p: Path) -> str:
    h = hashlib.sha256()
    with p.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--src", required=True, type=Path)
    ap.add_argument("--code", required=True, type=Path)
    ap.add_argument("--out", required=True, type=Path)
    a = ap.parse_args()
    for name, want in PINS.items():
        got = sha256(a.src / name)
        if got != want:
            print(f"refused: {name} digest {got} is not the pinned {want}", file=sys.stderr)
            return 2
    import torch
    from safetensors.torch import save_file

    major, minor = (int(x) for x in torch.__version__.split("+")[0].split(".")[:2])
    if (major, minor) < (2, 10):
        # SECURITY: CVE-2026-24747 - the restricted unpickler is unsafe before 2.10.0.
        print(f"refused: torch {torch.__version__} is older than 2.10.0 (CVE-2026-24747)", file=sys.stderr)
        return 2

    a.out.mkdir(parents=True, exist_ok=True)
    # SECURITY: weights_only=True - the restricted unpickler (no code runs).
    wl = torch.load(a.src / "WavLM-Large.pt", map_location="cpu", weights_only=True)
    save_file({k: v.contiguous() for k, v in wl["model"].items()}, a.out / "wavlm-large.safetensors")
    (a.out / "wavlm-large.config.json").write_text(json.dumps(wl["cfg"], indent=1, default=str))
    g = torch.load(a.src / "prematch_g_02500000.pt", map_location="cpu", weights_only=True)
    save_file({k: v.contiguous() for k, v in g["generator"].items()}, a.out / "hifigan-prematched.safetensors")
    shutil.copyfile(a.code / "hifigan" / "config_v1_wavlm.json", a.out / "hifigan.config.json")
    manifest = {
        "backend": "knn-vc",
        "licence": "MIT (code and weights, github.com/bshall/knn-vc)",
        "source_sha256": PINS,
        "files": {p.name: sha256(p) for p in sorted(a.out.iterdir()) if p.name != "MANIFEST.json"},
    }
    (a.out / "MANIFEST.json").write_text(json.dumps(manifest, indent=1))
    print(json.dumps({"ok": True, "files": list(manifest["files"])}))
    return 0


if __name__ == "__main__":
    sys.exit(main())
