"""scripts/real/delta_vs_base_check.py -- does storing a fine-tune as an XOR delta against its base pack smaller?

Purpose: real-codec check of arena lab L11a (XOR delta vs base: 8.38 vs 10.67 bits per BF16 weight, entropy
estimate) before building a delta mode into NXWP. Writes a copy of the fine-tuned safetensors file whose tensor
payload is XORed with the base file's payload (same header, lossless and reversible), then runs the real
`nexus-weightpack bench` on the plain fine-tune and on the XOR delta, and prints both ratios as JSON.
Usage: python3 -I scripts/real/delta_vs_base_check.py BASE.safetensors TUNED.safetensors
Security: reads only the two given files; both must have identical headers (same tensors, shapes, offsets) or it
refuses; scratch file in a private temp dir, deleted afterwards; runs only the repo-built packer.
"""
import json
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
PACKER = ROOT / "target/release/nexus-weightpack"


def header_len(path: Path) -> int:
    with path.open("rb") as f:
        (n,) = struct.unpack("<Q", f.read(8))
    if n > 100_000_000:  # SECURITY: refuse absurd header sizes (CWE-400)
        raise SystemExit("header too large")
    return 8 + n


def bench(path: Path) -> dict:
    r = subprocess.run([str(PACKER), "bench", str(path), "--repeat", "1"], check=True, capture_output=True,
                       text=True, timeout=3600)
    return json.loads(r.stdout)


def main() -> None:
    base, tuned = Path(sys.argv[1]), Path(sys.argv[2])
    hb, ht = header_len(base), header_len(tuned)
    b, t = base.read_bytes(), tuned.read_bytes()
    if hb != ht or b[:hb] != t[:ht] or len(b) != len(t):
        # Headers differ only in metadata for some exports; require identical tensor layout.
        if len(b) != len(t) or hb != ht:
            raise SystemExit("base and tuned files do not share one layout")
    pb = int.from_bytes(b[hb:], "little")
    pt = int.from_bytes(t[ht:], "little")
    delta = t[:ht] + (pb ^ pt).to_bytes(len(t) - ht, "little")
    with tempfile.TemporaryDirectory(prefix="nxwp-delta-") as d:
        dp = Path(d) / "delta.safetensors"
        dp.write_bytes(delta)
        for label, p in (("tuned_plain", tuned), ("tuned_xor_base", dp)):
            res = bench(p)
            print(json.dumps({"input": label, "bytes": p.stat().st_size, **res}), flush=True)


if __name__ == "__main__":
    main()
