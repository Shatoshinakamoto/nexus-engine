#!/usr/bin/env python3 -I
"""research/merge-reference/merge_reference.py -- NumPy ORACLE for model merges (RESEARCH/TEST TOOLING, not shipped).

Purpose: the runtime has no in-process merge compute (merge jobs refuse until a reviewed backend exists; see
docs/qa/real-run/w3-merge.md). This reference implements linear, SLERP, TIES and DARE-linear merges of two
same-architecture safetensors checkpoints, deterministically, so (a) real merged checkpoints can be produced and run
through the engine, and (b) a future merge backend can be compared tensor-by-tensor against it.
Inputs: two .safetensors paths, a method, parameters, an output path. Output: a merged .safetensors (same dtypes/shapes)
and a JSON report on stdout. Trust boundary: the input files are untrusted: the header is parsed with bounds checks, no
pickle, no dynamic code execution (CWE-502, CWE-20); tensor names and shapes must match exactly or the merge refuses (never a silent skip).
Security controls: header size cap 100 MiB, offsets validated inside the file (CWE-125), output written to a new file
via a temp name then renamed, no network.
Dependencies: numpy (BSD-3). bf16 is handled by bit manipulation, so no torch is needed.
"""
import argparse, hashlib, json, os, struct, sys
import numpy as np

HEADER_CAP = 100 * 1024 * 1024
DT = {"BF16": 2, "F16": 2, "F32": 4}

def read_st(path):
    with open(path, "rb") as f:
        n = struct.unpack("<Q", f.read(8))[0]
        if n > HEADER_CAP:
            raise ValueError("header too large")
        hdr = json.loads(f.read(n))
        base = 8 + n
        size = os.fstat(f.fileno()).st_size
        meta = hdr.pop("__metadata__", None)
        for k, v in hdr.items():
            if v["dtype"] not in DT:
                raise ValueError(f"{k}: unsupported dtype {v['dtype']}")
            s, e = v["data_offsets"]
            if not (0 <= s <= e and base + e <= size):
                raise ValueError(f"{k}: offsets outside file")
            if (e - s) != int(np.prod(v["shape"] or [1])) * DT[v["dtype"]]:
                raise ValueError(f"{k}: byte length does not match shape")
    return hdr, base, meta

def load(path, hdr, base, name):
    v = hdr[name]; s, e = v["data_offsets"]
    with open(path, "rb") as f:
        f.seek(base + s); raw = f.read(e - s)
    if v["dtype"] == "BF16":
        u = np.frombuffer(raw, dtype="<u2").astype(np.uint32) << 16
        a = u.view(np.float32)
    elif v["dtype"] == "F16":
        a = np.frombuffer(raw, dtype="<f2").astype(np.float32)
    else:
        a = np.frombuffer(raw, dtype="<f4").copy()
    return a.reshape(v["shape"])

def to_bytes(a, dtype):
    a = np.ascontiguousarray(a, dtype=np.float32)
    if dtype == "BF16":
        u = a.view(np.uint32)
        # round-to-nearest-even; NaN/inf pass through unchanged
        rnd = ((u >> 16) & 1) + 0x7FFF
        out = ((u + rnd) >> 16).astype("<u2")
        nonfinite = ~np.isfinite(a)
        out[nonfinite] = (u[nonfinite] >> 16).astype("<u2")
        return out.tobytes()
    if dtype == "F16":
        return a.astype("<f2").tobytes()
    return a.astype("<f4").tobytes()

def linear(a, b, t):
    return (1 - t) * a + t * b

def slerp(a, b, t, eps=1e-8):
    af, bf = a.ravel().astype(np.float64), b.ravel().astype(np.float64)
    na, nb = np.linalg.norm(af), np.linalg.norm(bf)
    if na < eps or nb < eps:
        return linear(a, b, t)
    cos = np.clip(af @ bf / (na * nb), -1.0, 1.0)
    if cos > 0.9995:                       # nearly parallel: lerp is the stable limit
        return linear(a, b, t)
    th = np.arccos(cos); s = np.sin(th)
    return ((np.sin((1 - t) * th) / s) * a + (np.sin(t * th) / s) * b).astype(np.float32)

def ties(base, a, b, density, t):
    """TIES: trim each task vector to top-`density` magnitude, elect sign by summed mass, average agreeing entries."""
    outs = []
    for x in (a, b):
        d = (x - base).ravel()
        k = max(1, int(round(density * d.size)))
        thr = np.partition(np.abs(d), d.size - k)[d.size - k]
        outs.append(np.where(np.abs(d) >= thr, d, 0.0))
    w = np.array([1 - t, t], dtype=np.float32)
    stack = np.stack([outs[0] * w[0], outs[1] * w[1]])
    sign = np.sign(stack.sum(0))
    agree = (np.sign(stack) == sign) & (stack != 0)
    num = (stack * agree).sum(0)
    den = (np.abs(w)[:, None] * agree).sum(0)
    merged = np.where(den > 0, num / np.maximum(den, 1e-12), 0.0)
    return (base.ravel() + merged).reshape(base.shape).astype(np.float32)

def dare_linear(base, a, b, p_drop, t, seed, name):
    """DARE: randomly drop a fraction of each task vector, rescale by 1/(1-p), then linear-combine."""
    h = int.from_bytes(hashlib.sha256(f"{seed}:{name}".encode()).digest()[:8], "little")
    rng = np.random.default_rng(h)
    outs = []
    for x in (a, b):
        d = x - base
        keep = rng.random(d.shape) >= p_drop
        outs.append(np.where(keep, d / (1 - p_drop), 0.0))
    return (base + (1 - t) * outs[0] + t * outs[1]).astype(np.float32)

def merge(args):
    ha, ba, ma = read_st(args.a); hb, bb, _ = read_st(args.b)
    hbase = None
    if args.method in ("ties", "dare"):
        hbase, bbase, _ = read_st(args.base)
        if set(hbase) != set(ha):
            raise ValueError("base tensor set differs")
    if set(ha) != set(hb):
        raise ValueError("tensor name sets differ: refusing to merge unlike architectures")
    for k in ha:
        if ha[k]["shape"] != hb[k]["shape"] or ha[k]["dtype"] != hb[k]["dtype"]:
            raise ValueError(f"{k}: shape/dtype differ")
    names = sorted(ha, key=lambda k: ha[k]["data_offsets"][0])
    out_hdr, chunks, off = {}, [], 0
    for k in names:
        x, y = load(args.a, ha, ba, k), load(args.b, hb, bb, k)
        if args.method == "linear":
            m = linear(x, y, args.t)
        elif args.method == "slerp":
            m = slerp(x, y, args.t) if x.ndim >= 2 else linear(x, y, args.t)
        else:
            z = load(args.base, hbase, bbase, k)
            m = ties(z, x, y, args.density, args.t) if args.method == "ties" else dare_linear(z, x, y, args.drop, args.t, args.seed, k)
        raw = to_bytes(m, ha[k]["dtype"])
        out_hdr[k] = {"dtype": ha[k]["dtype"], "shape": ha[k]["shape"], "data_offsets": [off, off + len(raw)]}
        chunks.append(raw); off += len(raw)
    out_hdr["__metadata__"] = {"format": "pt", "merge_method": args.method}
    hj = json.dumps(out_hdr, separators=(",", ":")).encode()
    hj += b" " * ((-len(hj)) % 8)
    tmp = args.out + ".part"
    with open(tmp, "wb") as f:
        f.write(struct.pack("<Q", len(hj))); f.write(hj)
        for c in chunks: f.write(c)
    os.replace(tmp, args.out)
    h = hashlib.sha256(); h.update(open(args.out, "rb").read())
    print(json.dumps({"method": args.method, "t": args.t, "tensors": len(names), "sha256": h.hexdigest()}))

if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("method", choices=["linear", "slerp", "ties", "dare"])
    p.add_argument("a"); p.add_argument("b"); p.add_argument("out")
    p.add_argument("--base"); p.add_argument("--t", type=float, default=0.5)
    p.add_argument("--density", type=float, default=0.5); p.add_argument("--drop", type=float, default=0.3)
    p.add_argument("--seed", type=int, default=0)
    a = p.parse_args()
    if not 0.0 <= a.t <= 1.0 or not 0.0 < a.density <= 1.0 or not 0.0 <= a.drop < 1.0:
        sys.exit("parameter out of range")
    if a.method in ("ties", "dare") and not a.base:
        sys.exit("--base is required for ties/dare")
    merge(a)
