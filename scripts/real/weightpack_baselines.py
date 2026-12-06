#!/usr/bin/env python3
"""scripts/real/weightpack_baselines.py -- generic-compressor controls for the NXWP benchmark (TEST TOOLING).

Purpose: the opt-in exact weight codec (crates/nexus-weightpack) must be compared with strong ordinary
compressors on the SAME real model files, as arena-nexus-engine chapter 38 requires ("beating ZIP is not enough").
This script measures, per file: zlib level 9, xz preset 6, zstd level 19, and zstd 19 after a byte-plane shuffle
(the strongest layout-aware generic control used in arena chapter 38). Every candidate is decompressed and
compared byte-for-byte; sizes count the compressed stream only (no container), which favours the controls.

Inputs / trust boundary: model file paths chosen by the operator (read-only). Output: one JSON line per file on
stdout (file name only, no absolute paths -- CWE-200). Nothing is written next to the models.

Security: read-only, no network, no deserialization of the inputs (CWE-502), bounded by --max-bytes (CWE-400).
Dependencies: Python stdlib (zlib, lzma) + `zstandard==0.25.0` (bundles zstd 1.5.7) in a throwaway venv; optional,
the zstd rows are skipped when it is missing. CVE status: checked 2026-12-06 with pip-audit (see the HistoryTest run).

Usage:
  python3 scripts/real/weightpack_baselines.py --width 2 model.safetensors [--max-bytes N] [--skip-xz]
  (--width: element size for the byte-plane shuffle: 2 for BF16/F16, 4 for F32, 1 to disable)
Exit codes: 0 ok, 1 a round trip failed, 2 usage error.
"""
from __future__ import annotations

import argparse
import json
import lzma
import os
import sys
import time
import zlib

try:
    import zstandard  # type: ignore
except ImportError:  # optional control
    zstandard = None


def shuffle(data: bytes, width: int) -> bytes:
    """Byte-plane split: all byte 0s, then all byte 1s, ... (exact, reversible; tail kept as-is)."""
    if width <= 1:
        return data
    n = len(data) // width * width
    planes = [data[i:n:width] for i in range(width)]
    return b"".join(planes) + data[n:]


def unshuffle(data: bytes, width: int, length: int) -> bytes:
    if width <= 1:
        return data
    n = length // width * width
    per = n // width
    out = bytearray(length)
    for i in range(width):
        out[i:n:width] = data[i * per:(i + 1) * per]
    out[n:] = data[n:]
    return bytes(out)


def timed(fn, *a):
    t = time.perf_counter()
    r = fn(*a)
    return r, time.perf_counter() - t


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("files", nargs="+")
    ap.add_argument("--width", type=int, default=2, choices=(1, 2, 4))
    ap.add_argument("--max-bytes", type=int, default=2 << 30)
    ap.add_argument("--skip-xz", action="store_true")
    ap.add_argument("--threads", type=int, default=4)
    a = ap.parse_args()
    ok = True
    for path in a.files:
        size = os.path.getsize(path)
        if size > a.max_bytes:
            print(json.dumps({"source": os.path.basename(path), "skipped": "larger than --max-bytes"}))
            continue
        with open(path, "rb") as f:
            data = f.read()
        rows = {}

        def check(name, comp, dec, d_s, e_s):
            nonlocal ok
            exact = dec == data
            ok = ok and exact
            rows[name] = {"bytes": len(comp), "ratio": round(len(comp) / len(data), 4), "encode_s": round(e_s, 2),
                          "decode_s": round(d_s, 2), "decode_mb_s": round(len(data) / 1e6 / max(d_s, 1e-9), 1),
                          "byte_exact": exact}

        c, e = timed(zlib.compress, data, 9)
        d, ds = timed(zlib.decompress, c)
        check("zlib9", c, d, ds, e)
        if not a.skip_xz:
            c, e = timed(lzma.compress, data, lzma.FORMAT_XZ, -1, 6)
            d, ds = timed(lzma.decompress, c)
            check("xz6", c, d, ds, e)
        if zstandard is not None:
            cc = zstandard.ZstdCompressor(level=19, threads=a.threads)
            dc = zstandard.ZstdDecompressor()
            c, e = timed(cc.compress, data)
            d, ds = timed(dc.decompress, c)
            check("zstd19", c, d, ds, e)
            s = shuffle(data, a.width)
            c, e = timed(cc.compress, s)
            d2, ds = timed(dc.decompress, c)
            d, ds2 = timed(unshuffle, d2, a.width, len(data))
            check(f"zstd19_shuffle{a.width}", c, d, ds + ds2, e)
        print(json.dumps({"source": os.path.basename(path), "original_bytes": len(data), "controls": rows,
                          "zstd": getattr(zstandard, "ZSTD_VERSION", None)}), flush=True)
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
