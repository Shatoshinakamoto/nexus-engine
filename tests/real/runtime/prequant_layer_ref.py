#!/usr/bin/env python3
"""tests/real/runtime/prequant_layer_ref.py -- NFL-4 reference slices (TEST TOOLING, not a product feature).

Purpose: the native GPTQ / AWQ / MLX / FP8 decoders (crates/nexus-ollama/src/prequant.rs) must reproduce the weights
of the ORIGINAL BF16 checkpoint up to quantisation error. Downloading the whole original (988 MB) does not fit the
cloud disk, so this tool range-fetches only the named tensors from the pinned original `model.safetensors` and writes
them, unchanged (BF16), into a small local safetensors file. The Rust test `real_prequant_matches_bf16_original`
(crates/nexus-ollama/tests/prequant_formats.rs) then compares each decoded weight with it.

Inputs / trust boundary: a lock-file model id (allow-listed) and tensor names; bytes from huggingface.co at the pinned
revision (untrusted). The remote header is parsed as JSON only, its size is capped, offsets are range-checked, and the
output path is a plain file the caller names.
Security controls: https only, TLS verification on (NIST SC-8); header cap 16 MiB and per-tensor cap 64 MiB (CWE-400);
offsets validated against the advertised header (CWE-20); nothing is executed or unpickled (CWE-502).
Dependencies: Python standard library only.

Usage: python3 -I tests/real/runtime/prequant_layer_ref.py --model qwen2.5-0.5b-instruct --out ref.safetensors NAME...
"""
from __future__ import annotations

import argparse
import hashlib
import json
import struct
import sys
import urllib.request
from pathlib import Path

LOCK = Path(__file__).resolve().parents[3] / "scripts" / "real" / "models.lock.json"
MAX_HEADER = 16 << 20
MAX_TENSOR = 64 << 20


def get_range(url: str, start: int, end_incl: int) -> bytes:
    req = urllib.request.Request(url, headers={"Range": f"bytes={start}-{end_incl}", "User-Agent": "nexus-real-tests"})
    with urllib.request.urlopen(req, timeout=120) as r:  # SECURITY: default TLS verification (NIST SC-8)
        data = r.read(end_incl - start + 2)
    if len(data) != end_incl - start + 1:
        sys.exit(f"short range read {len(data)} for {start}-{end_incl}")
    return data


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--model", required=True)
    ap.add_argument("--file", default="model.safetensors")
    ap.add_argument("--out", required=True)
    ap.add_argument("--rows", type=int, default=0, help="fetch only the first N rows of each tensor (large embeddings)")
    ap.add_argument("--config-out", help="also fetch the pinned config.json (Git blob id checked) into this path")
    ap.add_argument("names", nargs="+")
    a = ap.parse_args()
    m = json.loads(LOCK.read_text())["models"].get(a.model) or sys.exit("model id not in the lock")  # SECURITY: allow-list
    if a.file not in {f["path"] for f in m["files"]}:
        sys.exit("file not pinned for this model")
    url = f"https://huggingface.co/{m['repo']}/resolve/{m['revision']}/{a.file}"
    if a.config_out:
        pin = next((f for f in m["files"] if f["path"] == "config.json"), None) or sys.exit("config.json not pinned")
        cfg_url = f"https://huggingface.co/{m['repo']}/resolve/{m['revision']}/config.json"
        req = urllib.request.Request(cfg_url, headers={"User-Agent": "nexus-real-tests"})
        with urllib.request.urlopen(req, timeout=120) as r:
            body = r.read(pin["size"] + 1)
        # SECURITY: integrity against the pinned Git blob id before the file is used (CWE-494, NIST SI-7).
        if hashlib.sha1(b"blob %d\0" % len(body) + body).hexdigest() != pin["git_blob"]:
            sys.exit("config.json does not match its pin")
        Path(a.config_out).write_bytes(body)
    (hlen,) = struct.unpack("<Q", get_range(url, 0, 7))
    if hlen > MAX_HEADER:
        sys.exit("remote header too large")  # SECURITY: CWE-400
    header = json.loads(get_range(url, 8, 8 + hlen - 1))
    base = 8 + hlen
    out_hdr, blobs, off = {}, [], 0
    for n in a.names:
        t = header.get(n) or sys.exit(f"no tensor {n}")
        s, e = t["data_offsets"]
        shape = list(t["shape"])
        if a.rows and len(shape) == 2 and a.rows < shape[0]:
            # Leading rows only: row-major, so the first rows are one contiguous prefix of the tensor.
            if (e - s) % shape[0]:
                sys.exit(f"bad offsets for {n}")
            e = s + (e - s) // shape[0] * a.rows
            shape[0] = a.rows
        if not (0 <= s < e) or e - s > MAX_TENSOR:
            sys.exit(f"bad offsets for {n}")  # SECURITY: CWE-20 / CWE-400
        b = get_range(url, base + s, base + e - 1)
        out_hdr[n] = {"dtype": t["dtype"], "shape": shape, "data_offsets": [off, off + len(b)]}
        blobs.append(b)
        off += len(b)
    h = json.dumps(out_hdr).encode()
    h += b" " * (-len(h) % 8)
    with open(a.out, "wb") as f:
        f.write(struct.pack("<Q", len(h)) + h + b"".join(blobs))
    print(json.dumps({"model": a.model, "revision": m["revision"], "tensors": a.names, "bytes": off}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
