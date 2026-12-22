#!/usr/bin/env python3
"""scripts/research/nxdb49_st_to_gguf_f16.py -- NXDB-49 helper: write an F16 GGUF of a Qwen2 safetensors checkpoint,
using an official F16 GGUF of a SIBLING model (same architecture, same tokenizer) as the template.

Why: the store's linear merge (nexus-database `nxdb lineage merge`) blends only F32/F16/BF16 GGUF models with the same
shapes and metadata, and real same-parent pairs are not published as GGUF (Qwen publishes only Instruct GGUFs; Qwen2.5
Coder Instruct is too far from Qwen2.5 Instruct, weight cosine 0.52, refused by the store). The base model's weights are
published as BF16 safetensors. This script copies the template GGUF byte for byte (header, metadata, tokenizer, layout)
and replaces every tensor payload with the checkpoint's tensor of the same name, converted to the template tensor's
type (F16 by round-to-nearest-even, or F32), so the output differs from the template only in weights.

Proof that the mapping is right: `check` converts the template's OWN source checkpoint (Qwen2.5-0.5B-Instruct
safetensors) and compares it with the official Instruct F16 GGUF: every tensor must be byte-identical.

Inputs / trust boundary: two local files the operator names (template GGUF, safetensors file), both untrusted data:
the GGUF header and the safetensors JSON header are parsed with size caps; tensor names come from the template only
and must map to a checkpoint tensor with the same element count; no code is loaded or evaluated (no pickle, no eval;
CWE-502, CWE-94). Output is written to a new path (refuses to overwrite) via a temp file and rename (CWE-377).
Security controls: header caps (CWE-400, CWE-20), bounds checks on every offset (CWE-125), no network.
Dependencies: Python 3 standard library + numpy (already used by other research scripts) for the BF16 -> F16 cast.

Usage:
  python3 -I scripts/research/nxdb49_st_to_gguf_f16.py check TEMPLATE.gguf SIBLING.safetensors
  python3 -I scripts/research/nxdb49_st_to_gguf_f16.py write TEMPLATE.gguf MODEL.safetensors OUT.gguf
Exit codes: 0 ok, 1 mismatch or refusal, 2 usage.
"""
import json
import os
import re
import struct
import sys

import numpy as np

MAX_HEADER = 64 << 20  # SECURITY: cap header sizes (CWE-400).
GGML_F32, GGML_F16 = 0, 1

# GGUF tensor name -> HF Qwen2 tensor name (llama.cpp's convert_hf_to_gguf mapping for Qwen2: no Q/K permutation).
LAYER_MAP = {
    "attn_q.weight": "self_attn.q_proj.weight", "attn_q.bias": "self_attn.q_proj.bias",
    "attn_k.weight": "self_attn.k_proj.weight", "attn_k.bias": "self_attn.k_proj.bias",
    "attn_v.weight": "self_attn.v_proj.weight", "attn_v.bias": "self_attn.v_proj.bias",
    "attn_output.weight": "self_attn.o_proj.weight",
    "attn_norm.weight": "input_layernorm.weight", "ffn_norm.weight": "post_attention_layernorm.weight",
    "ffn_gate.weight": "mlp.gate_proj.weight", "ffn_up.weight": "mlp.up_proj.weight",
    "ffn_down.weight": "mlp.down_proj.weight",
}
GLOBAL_MAP = {"token_embd.weight": "model.embed_tokens.weight", "output_norm.weight": "model.norm.weight",
              "output.weight": "lm_head.weight"}
BLK = re.compile(r"^blk\.(\d{1,4})\.(.+)$")


def hf_name(g):
    """Maps a GGUF tensor name to the HF checkpoint name (None if unknown)."""
    if g in GLOBAL_MAP:
        return GLOBAL_MAP[g]
    m = BLK.match(g)
    if m and m.group(2) in LAYER_MAP:
        return f"model.layers.{int(m.group(1))}.{LAYER_MAP[m.group(2)]}"
    return None


class R:
    """Bounded little-endian reader over a bytes-like object."""

    def __init__(self, b, at=0):
        self.b, self.at = b, at

    def take(self, n):
        if n < 0 or self.at + n > len(self.b):  # SECURITY: bounds check (CWE-125).
            raise ValueError("truncated header")
        v = self.b[self.at:self.at + n]
        self.at += n
        return v

    def u(self, fmt):
        return struct.unpack("<" + fmt, self.take(struct.calcsize("<" + fmt)))[0]

    def s(self):
        n = self.u("Q")
        if n > MAX_HEADER:
            raise ValueError("string too long")
        return bytes(self.take(n)).decode("utf-8")


SCALAR = {0: "B", 1: "b", 2: "H", 3: "h", 4: "I", 5: "i", 6: "f", 7: "?", 10: "Q", 11: "q", 12: "d"}


def skip_value(r, t):
    if t == 8:
        r.s()
    elif t == 9:
        et, n = r.u("I"), r.u("Q")
        if n > MAX_HEADER:
            raise ValueError("array too long")
        for _ in range(n):
            skip_value(r, et)
    elif t in SCALAR:
        r.u(SCALAR[t])
    else:
        raise ValueError("unknown GGUF value type")


def gguf_tensors(b):
    """Returns (alignment-resolved data offset, [(name, type, n_elements, abs_offset, byte_len)]) of a GGUF."""
    r = R(b)
    if bytes(r.take(4)) != b"GGUF":
        raise ValueError("not a GGUF file")
    if r.u("I") not in (2, 3):
        raise ValueError("unsupported GGUF version")
    nt, nk = r.u("Q"), r.u("Q")
    if nt > 100_000 or nk > 100_000:
        raise ValueError("header counts too large")
    align = 32
    for _ in range(nk):
        k = r.s()
        t = r.u("I")
        if k == "general.alignment" and t == 4:
            align = r.u("I")
        else:
            skip_value(r, t)
    infos = []
    for _ in range(nt):
        name = r.s()
        nd = r.u("I")
        if nd > 4:
            raise ValueError("too many dims")
        n = 1
        for _ in range(nd):
            n *= r.u("Q")
        t, off = r.u("I"), r.u("Q")
        infos.append((name, t, n, off))
    data = (r.at + align - 1) // align * align
    out = []
    for name, t, n, off in infos:
        if t == GGML_F16:
            bl = 2 * n
        elif t == GGML_F32:
            bl = 4 * n
        else:
            raise ValueError(f"{name}: only F16/F32 templates are supported")
        if data + off + bl > len(b):  # SECURITY: payload inside the file (CWE-125).
            raise ValueError("tensor outside the file")
        out.append((name, t, n, data + off, bl))
    return out


def st_tensors(path):
    """Memory-maps a safetensors file; returns {name: (dtype, shape, numpy view)}."""
    mm = np.memmap(path, dtype=np.uint8, mode="r")
    n = int(struct.unpack("<Q", bytes(mm[:8]))[0])
    if n > MAX_HEADER or 8 + n > len(mm):
        raise ValueError("bad safetensors header")
    h = json.loads(bytes(mm[8:8 + n]))  # SECURITY: JSON only, no pickle (CWE-502).
    base = 8 + n
    out = {}
    for k, v in h.items():
        if k == "__metadata__":
            continue
        a, z = v["data_offsets"]
        if not (0 <= a <= z <= len(mm) - base):
            raise ValueError("tensor outside the file")
        out[k] = (v["dtype"], v["shape"], mm[base + a:base + z])
    return out


def to_f32(dtype, raw):
    if dtype == "BF16":
        return (raw.view(np.uint16).astype(np.uint32) << 16).view(np.float32)
    if dtype == "F16":
        return raw.view(np.float16).astype(np.float32)
    if dtype == "F32":
        return raw.view(np.float32)
    raise ValueError(f"unsupported checkpoint dtype {dtype}")


def converted(st, name, t, n):
    hn = hf_name(name)
    if hn == "lm_head.weight" and hn not in st:
        # Tied embeddings (Qwen2.5 0.5B has no lm_head): the converter writes the embedding as the output head.
        hn = "model.embed_tokens.weight"
    if hn is None or hn not in st:
        raise ValueError(f"{name}: no checkpoint tensor")
    dtype, shape, raw = st[hn]
    x = to_f32(dtype, raw)
    if x.size != n:
        raise ValueError(f"{name}: element count differs")
    if t == GGML_F16:
        return x.astype(np.float16).tobytes()  # numpy casts with round-to-nearest-even.
    return x.astype(np.float32).tobytes()


def main(argv):
    if len(argv) < 3 or argv[0] not in ("check", "write"):
        print(__doc__.split("Usage:")[1], file=sys.stderr)
        return 2
    tmpl = np.memmap(argv[1], dtype=np.uint8, mode="r")
    ts = gguf_tensors(tmpl)
    st = st_tensors(argv[2])
    if argv[0] == "check":
        same = 0
        for name, t, n, at, bl in ts:
            if converted(st, name, t, n) == bytes(tmpl[at:at + bl]):
                same += 1
            else:
                print(f"differs: {name}")
        print(json.dumps({"tensors": len(ts), "identical": same}))
        return 0 if same == len(ts) else 1
    if len(argv) != 4:
        return 2
    out = argv[3]
    if os.path.lexists(out):
        print("refusing to overwrite the output", file=sys.stderr)
        return 1
    tmp = out + ".partial"
    with open(tmp, "xb") as f:  # SECURITY: exclusive create (CWE-377).
        f.write(bytes(tmpl))
        for name, t, n, at, bl in ts:
            b = converted(st, name, t, n)
            assert len(b) == bl
            f.seek(at)
            f.write(b)
        f.flush()
        os.fsync(f.fileno())
    os.rename(tmp, out)
    print(json.dumps({"tensors": len(ts), "out_bytes": os.path.getsize(out)}))
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main(sys.argv[1:]))
    except ValueError as e:
        print(f"refused: {e}", file=sys.stderr)
        sys.exit(1)
