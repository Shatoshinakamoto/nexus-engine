#!/usr/bin/env python3
# =============================================================================
# File: scripts/unx-fetch-headers.py
# Purpose: Builds the real-file fixtures for the structural fingerprints of the
#          universal .nxm plan (UNX-DET-03, page 04 section 5). For each pinned
#          public model file listed in SOURCES below it downloads ONLY the
#          header (safetensors: the 8-byte length plus the JSON header; GGUF:
#          the key-value section and the tensor descriptors), never the weights,
#          and writes a small JSON fixture with tensor names, dtypes and shapes
#          to tests/fixtures/unx-headers/.
# Inputs:  Network responses from huggingface.co at pinned revisions (untrusted).
# Outputs: tests/fixtures/unx-headers/<id>.json and SOURCES.json (manifest).
# Trust boundary: Every byte from the network. Nothing is executed, unpickled or
#          rendered; only safetensors and GGUF headers are parsed, as data.
# Security controls:
#   - Pinned revisions (commit SHAs) so a fixture cannot silently change
#     (SLSA source integrity, NIST SP 800-161); the SHA-256 of the header bytes
#     is recorded so a re-run can be compared.
#   - Byte caps decided before reading: safetensors headers over 16 MiB and
#     GGUF prefixes over 64 MiB are refused (CWE-400, CWE-770); counts in GGUF
#     are capped (CWE-789); the JSON parser refuses duplicate keys (CWE-436).
#   - HTTPS with certificate verification left on (the default context honours
#     SSL_CERT_FILE); only https://huggingface.co URLs are built (CWE-918).
#   - Header metadata values are dropped; only the key names are kept, so no
#     trainer path or caption can reach the repository (CWE-200, UNX-SR-11).
#   - Output names come from the fixed SOURCES table, not from the network
#     (CWE-22).
# Dependencies: Python 3 standard library only.
# Usage:   python3 -I scripts/unx-fetch-headers.py [--only ID] [--dry-run]
#          See docs/commands/unx-fetch-headers.md.
# =============================================================================
"""Fetch header-only fixtures for UNX-DET-03 fingerprint tests."""

from __future__ import annotations

import argparse
import hashlib
import json
import struct
import sys
import urllib.parse
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "tests" / "fixtures" / "unx-headers"

MAX_SAFETENSORS_HEADER = 16 * 1024 * 1024
MAX_GGUF_PREFIX = 64 * 1024 * 1024
MAX_GGUF_COUNT = 1_000_000
TIMEOUT_S = 60

# Each source: fixture id, repository, pinned revision, file path, licence, and
# what the fixture is for. Adding a source: add a row, run the script, review the
# fixture diff, and document the row in docs/files/unx-header-fixtures.md.
SOURCES = [
    ("tinyllama-1.1b-chat", "TinyLlama/TinyLlama-1.1B-Chat-v1.0", "fe8a4ea1ffedaf415f4da2f062534de366a451e6", "model.safetensors", "apache-2.0", "decoder language model, Transformers names (corpus 01)"),
    ("qwen2.5-0.5b-instruct-q2_k", "Qwen/Qwen2.5-0.5B-Instruct-GGUF", "9217f5db79a29953eb74d5343926648285ec7e67", "qwen2.5-0.5b-instruct-q2_k.gguf", "apache-2.0", "decoder language model, GGUF names, tied embeddings (corpus 02)"),
    ("all-minilm-l6-v2", "sentence-transformers/all-MiniLM-L6-v2", "1110a243fdf4706b3f48f1d95db1a4f5529b4d41", "model.safetensors", "apache-2.0", "encoder without a head (corpus 03)"),
    ("bge-reranker-base", "BAAI/bge-reranker-base", "2cfc18c9415c912f9d8155881c133215df768a70", "model.safetensors", "mit", "encoder with a one-output classifier, reranker (corpus 04)"),
    ("whisper-tiny", "openai/whisper-tiny", "169d4a4341b33bc18d8881c4b69c2e104e1cc0af", "model.safetensors", "apache-2.0", "speech recogniser, mel front end (corpus 05)"),
    ("clip-vit-large-patch14", "openai/clip-vit-large-patch14", "32bd64288804d66eefd0ccbe215aa642df71cc41", "model.safetensors", "mit", "contrastive image-text model (corpus 06 has no safetensors; same family)"),
    ("sd15-unet", "stable-diffusion-v1-5/stable-diffusion-v1-5", "451f4fe16113bff5a5d2269ed5ad43b0592e9a14", "unet/diffusion_pytorch_model.safetensors", "creativeml-openrail-m", "UNet denoiser, Diffusers layout, 768 cross-attention"),
    ("sd15-vae", "stable-diffusion-v1-5/stable-diffusion-v1-5", "451f4fe16113bff5a5d2269ed5ad43b0592e9a14", "vae/diffusion_pytorch_model.safetensors", "creativeml-openrail-m", "autoencoder, Diffusers layout, 4 latent channels"),
    ("sd15-text-encoder", "stable-diffusion-v1-5/stable-diffusion-v1-5", "451f4fe16113bff5a5d2269ed5ad43b0592e9a14", "text_encoder/model.safetensors", "creativeml-openrail-m", "CLIP text encoder alone"),
    ("sd15-single-file", "stable-diffusion-v1-5/stable-diffusion-v1-5", "451f4fe16113bff5a5d2269ed5ad43b0592e9a14", "v1-5-pruned-emaonly.safetensors", "creativeml-openrail-m", "single-file checkpoint, original layout: UNet, autoencoder and text encoder together"),
    ("sdxl-lightning-4step-unet", "ByteDance/SDXL-Lightning", "c9a24f48e1c025556787b0c58dd67a091ece2e44", "sdxl_lightning_4step_unet.safetensors", "openrail++", "UNet denoiser, Diffusers layout, 2048 cross-attention (corpus 08)"),
    ("sdxl-lightning-4step-lora", "ByteDance/SDXL-Lightning", "c9a24f48e1c025556787b0c58dd67a091ece2e44", "sdxl_lightning_4step_lora.safetensors", "openrail++", "LoRA, kohya layout (corpus 08)"),
    ("peft-tiny-bert-lora", "peft-internal-testing/tiny-random-BertModel-lora", "725b8056ecf78182ad5b8fae7e2e4aa0a614da95", "adapter_model.safetensors", "apache-2.0", "LoRA, PEFT layout (corpus 09)"),
    ("controlnet-sd15-canny", "lllyasviel/control_v11p_sd15_canny", "115a470d547982438f70198e353a921996e2e819", "diffusion_pytorch_model.safetensors", "openrail", "ControlNet, Diffusers layout"),
    ("mamba-130m", "state-spaces/mamba-130m-hf", "1e76775f628fbf1350fbe4dbb3d971ba64af25a1", "model.safetensors", "apache-2.0", "state-space language model"),
    ("bert-base-uncased", "google-bert/bert-base-uncased", "86b5e0934494bd15c9632b12f734a8a67f723594", "model.safetensors", "apache-2.0", "encoder with a masked-language head (corpus 12)"),
    # Added 2026-11-25 for the rule pack v1 (UNX-DET-05): families without a fingerprint.
    ("sam-vit-base", "facebook/sam-vit-base", "70c1a07f894ebb5b307fd9eaaee97b9dfc16068f", "model.safetensors", "apache-2.0", "segment-anything mask generator, Transformers layout"),
    ("llava-interleave-qwen-0.5b", "llava-hf/llava-interleave-qwen-0.5b-hf", "1090956dd1c79bc93ae98dcf395590369435ec91", "model.safetensors", "other", "vision-language model: SigLIP tower, projector, Qwen2 decoder in one file"),
    ("qwen1.5-moe-a2.7b-shard1", "Qwen/Qwen1.5-MoE-A2.7B", "1a758c50ecb6350748b9ce0a99d2352fd9fc11c9", "model-00001-of-00008.safetensors", "other", "mixture-of-experts decoder, first shard"),
    ("mixtral-tiny", "hf-internal-testing/Mixtral-tiny", "746eaa355d31052d3a20bb1dfaa734454df41568", "model.safetensors", "unknown", "Mixtral-layout mixture-of-experts decoder, tiny test model (no licence on the Hub)"),
    ("wan2.1-t2v-1.3b", "Wan-AI/Wan2.1-T2V-1.3B", "37ec512624d61f7aa208f7ea8140a131f93afc9a", "diffusion_pytorch_model.safetensors", "apache-2.0", "video diffusion transformer, original layout"),
    ("ip-adapter-sd15", "h94/IP-Adapter", "018e402774aeeddd60609b4ecdb7e298259dc729", "models/ip-adapter_sd15.safetensors", "apache-2.0", "image-prompt adapter for SD 1.5"),
    ("animatediff-motion-v1-5-2", "guoyww/animatediff-motion-adapter-v1-5-2", "6167b88ffe39b4441fdf2113e77b99a6f56b7906", "diffusion_pytorch_model.safetensors", "apache-2.0", "motion module for SD 1.5, Diffusers layout"),
    ("depth-anything-v2-small-hf", "depth-anything/Depth-Anything-V2-Small-hf", "5426e4f0f36572d16453bbda7a8389317b1bef99", "model.safetensors", "apache-2.0", "depth estimator, Transformers layout"),
    ("flux1-schnell-q2_k-gguf", "city96/FLUX.1-schnell-gguf", "f495746ed9c5efcf4661f53ef05401dceadc17d2", "flux1-schnell-Q2_K.gguf", "apache-2.0", "FLUX.1 diffusion transformer as GGUF, prefix stripped"),
    ("smolvlm-256m-mmproj-gguf", "ggml-org/SmolVLM-256M-Instruct-GGUF", "b9e4379657e1450d04d02eec8e345667265b0a00", "mmproj-SmolVLM-256M-Instruct-Q8_0.gguf", "apache-2.0", "vision encoder and projector as a GGUF mmproj file"),
    ("t5-v1_1-xxl-encoder-gguf", "city96/t5-v1_1-xxl-encoder-gguf", "005a6ea51a7d0b84d677b3e633bb52a8c85a83d9", "t5-v1_1-xxl-encoder-Q3_K_S.gguf", "apache-2.0", "T5 text encoder alone as GGUF (image and video kits)"),
    ("sd3.5-medium-bundle", "Comfy-Org/stable-diffusion-3.5-fp8", "934251d1e6168bcb45a069abc5bd5cdd5f8fea00", "sd3.5_medium_incl_clips_t5xxlfp8scaled.safetensors", "other", "SD 3.5 medium single file: MMDiT, autoencoder, two CLIP and one T5 encoder"),
    # Added 2026-12-08 for UNX-DET-03 families 3 and 4 (real files; huggingface.co reachable from the cloud box).
    ("vocoder-bigvgan-ups", "ryota-komatsu/bigvgan", "67f33817d060e3805bf4c5834073bc9836a6d2cc", "model.safetensors", "mit", "HiFi-GAN-style vocoder (BigVGAN), original conv_pre/ups/resblocks/conv_post layout (UNX-DET-03 family 3)"),
    ("audio-codec-dac-16khz", "descript/dac_16khz", "7c2fc5e759f1f501aefc6e7a0265cc57f5d17ba7", "model.safetensors", "mit", "neural audio codec (DAC, Transformers layout: encoder.block/decoder.block/quantizer.quantizers; licence from upstream descript-audio-codec, the card states none) (UNX-DET-03 family 4)"),
]

# GGML tensor type numbers (llama.cpp ggml.h) with well-known names.
GGML_TYPES = {0: "F32", 1: "F16", 2: "Q4_0", 3: "Q4_1", 6: "Q5_0", 7: "Q5_1", 8: "Q8_0", 9: "Q8_1",
              10: "Q2_K", 11: "Q3_K", 12: "Q4_K", 13: "Q5_K", 14: "Q6_K", 15: "Q8_K", 30: "BF16"}
# GGUF key-value types and fixed sizes (GGUF specification).
GGUF_FIXED = {0: 1, 1: 1, 2: 2, 3: 2, 4: 4, 5: 4, 6: 4, 7: 1, 10: 8, 11: 8, 12: 8}
KEEP_GGUF_SCALARS = ("general.architecture", "general.file_type")


class Truncated(Exception):
    """The fetched prefix ended before the structure did."""


def fetch(repo: str, rev: str, path: str, start: int, end: int) -> bytes:
    """GET bytes [start, end] of a pinned file. SECURITY: fixed host, TLS verified."""
    url = "https://huggingface.co/{}/resolve/{}/{}".format(
        urllib.parse.quote(repo, safe="/"), rev, urllib.parse.quote(path, safe="/"))
    req = urllib.request.Request(url, headers={"Range": f"bytes={start}-{end}", "User-Agent": "nexus-engine-fixture-fetch"})
    with urllib.request.urlopen(req, timeout=TIMEOUT_S) as resp:
        # SECURITY: never read more than asked for, whatever the server sends (CWE-400).
        return resp.read(end - start + 1)


def no_duplicates(pairs):
    out = {}
    for k, v in pairs:
        if k in out:
            raise ValueError(f"duplicate key in header: {k!r}")
        out[k] = v
    return out


def safetensors_fixture(repo, rev, path):
    n = struct.unpack("<Q", fetch(repo, rev, path, 0, 7))[0]
    if n > MAX_SAFETENSORS_HEADER:
        raise ValueError(f"header of {n} bytes is over the cap")
    raw = fetch(repo, rev, path, 8, 8 + n - 1)
    header = json.loads(raw.decode("utf-8"), object_pairs_hook=no_duplicates)
    meta = header.pop("__metadata__", {}) or {}
    tensors = {}
    for name, t in header.items():
        tensors[name] = [str(t["dtype"]), [int(d) for d in t["shape"]]]
    return {
        "format": "safetensors",
        "header_bytes": n,
        "header_sha256": hashlib.sha256(raw).hexdigest(),
        # SECURITY: values dropped; key names only (CWE-200, UNX-SR-11).
        "metadata_keys": sorted(meta.keys()),
        "metadata": {k: meta[k] for k in ("format",) if k in meta},
        "tensors": dict(sorted(tensors.items())),
    }


class Reader:
    def __init__(self, data: bytes):
        self.d, self.p = data, 0

    def take(self, n: int) -> bytes:
        if self.p + n > len(self.d):
            raise Truncated()
        b = self.d[self.p:self.p + n]
        self.p += n
        return b

    def u32(self):
        return struct.unpack("<I", self.take(4))[0]

    def u64(self):
        return struct.unpack("<Q", self.take(8))[0]

    def string(self) -> bytes:
        n = self.u64()
        if n > MAX_GGUF_PREFIX:
            raise ValueError("string over the cap")
        return self.take(n)


def skip_value(r: Reader, t: int, depth: int = 0):
    if t in GGUF_FIXED:
        r.take(GGUF_FIXED[t])
    elif t == 8:
        r.string()
    elif t == 9 and depth == 0:
        et, n = r.u32(), r.u64()
        if n > MAX_GGUF_COUNT * 10:
            raise ValueError("array over the cap")
        if et in GGUF_FIXED:
            r.take(GGUF_FIXED[et] * n)
        else:
            for _ in range(n):
                skip_value(r, et, depth + 1)
        return n
    else:
        raise ValueError(f"unsupported GGUF value type {t}")
    return None


def parse_gguf(data: bytes):
    r = Reader(data)
    if r.take(4) != b"GGUF":
        raise ValueError("not GGUF")
    version = r.u32()
    if version != 3:
        raise ValueError("only GGUF v3")
    n_tensors, n_kv = r.u64(), r.u64()
    if n_tensors > MAX_GGUF_COUNT or n_kv > MAX_GGUF_COUNT:
        raise ValueError("count over the cap")
    scalars, keys, token_count = {}, [], None
    for _ in range(n_kv):
        key = r.string().decode("ascii")
        t = r.u32()
        keys.append(key)
        if key in KEEP_GGUF_SCALARS and t == 8:
            scalars[key] = r.string().decode("utf-8")
        elif key in KEEP_GGUF_SCALARS and t == 4:
            scalars[key] = r.u32()
        else:
            n = skip_value(r, t)
            if key == "tokenizer.ggml.tokens":
                token_count = n
    tensors = {}
    for _ in range(n_tensors):
        name = r.string().decode("utf-8")
        nd = r.u32()
        if nd > 8:
            raise ValueError("too many dimensions")
        dims = [r.u64() for _ in range(nd)]
        typ = r.u32()
        r.u64()  # offset
        # GGUF lists the fastest-varying dimension first; fixtures use outermost first.
        tensors[name] = [GGML_TYPES.get(typ, f"GGML_{typ}"), list(reversed(dims))]
    return {
        "format": "gguf",
        "header_bytes": r.p,
        "header_sha256": hashlib.sha256(data[:r.p]).hexdigest(),
        "metadata_keys": sorted(keys),
        "metadata": scalars,
        "token_count": token_count,
        "tensors": dict(sorted(tensors.items())),
    }


def gguf_fixture(repo, rev, path):
    size = 8 * 1024 * 1024
    while True:
        data = fetch(repo, rev, path, 0, size - 1)
        try:
            return parse_gguf(data)
        except Truncated:
            if size >= MAX_GGUF_PREFIX:
                raise ValueError("GGUF header larger than the cap")
            size *= 2


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--only", help="fetch one fixture id")
    ap.add_argument("--dry-run", action="store_true", help="list what would be fetched")
    args = ap.parse_args()
    OUT.mkdir(parents=True, exist_ok=True)
    manifest = []
    failures = 0
    for fid, repo, rev, path, lic, why in SOURCES:
        entry = {"id": fid, "repo_id": repo, "revision": rev, "path": path, "license": lic, "purpose": why}
        manifest.append(entry)
        if args.only and fid != args.only:
            continue
        if args.dry_run:
            print(f"would fetch {fid}: {repo}@{rev[:8]} {path}")
            continue
        try:
            fx = gguf_fixture(repo, rev, path) if path.endswith(".gguf") else safetensors_fixture(repo, rev, path)
        except Exception as e:  # noqa: BLE001 - report and continue with the next source
            failures += 1
            print(f"FAIL {fid}: {type(e).__name__}: {e}", file=sys.stderr)
            continue
        fx = {"source": entry, **fx}
        (OUT / f"{fid}.json").write_text(json.dumps(fx, indent=1, sort_keys=False) + "\n", encoding="utf-8")
        print(f"ok   {fid}: {len(fx['tensors'])} tensors, header {fx['header_bytes']} bytes")
    if not args.only and not args.dry_run:
        (OUT / "SOURCES.json").write_text(json.dumps({"schema_version": 1, "task_id": "UNX-DET-03", "sources": manifest}, indent=1) + "\n", encoding="utf-8")
    print(f"passed {len(SOURCES) - failures if not args.only else 1 - failures}, failed {failures}")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
