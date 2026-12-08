#!/usr/bin/env python3
# =============================================================================
# File: scripts/real/nli_ref.py
# @security NIST SP 800-53 SA-11 / SI-10, CWE-20 / CWE-400 / CWE-1284
# Purpose: float64 NumPy reference forward pass for a RoBERTa sequence-classification NLI
#          cross-encoder (e.g. cross-encoder/nli-MiniLM2-L6-H768), used by the fourth mode
#          CAP-376 real-model test to check the native Rust implementation
#          (crates/nexus-runtime/src/fourth_mode_nli.rs). Written from the published RoBERTa
#          architecture, independently of the Rust code.
# Usage:   python3 -I scripts/real/nli_ref.py <model dir>  < ids.json  > logits.json
#            ids.json: [[token ids of pair 1], [token ids of pair 2], ...]
#            logits.json: [[logit per label], ...]
# Inputs:  a local model directory (operator choice; never fetched here) and token ids on stdin.
# Security: safetensors header size and tensor offsets checked; id and length bounds checked; no
#          network, no pickle (safetensors only), no eval.
# Dependencies: Python 3 standard library + NumPy.
# =============================================================================
from __future__ import annotations

import json
import math
import struct
import sys
from pathlib import Path

import numpy as np


def load(path: Path) -> dict[str, np.ndarray]:
    """Reads F32 tensors from a safetensors file as float64 arrays (bounds-checked)."""
    raw = path.read_bytes()
    (n,) = struct.unpack("<Q", raw[:8])
    if n > 16 << 20 or 8 + n > len(raw):
        sys.exit("bad safetensors header length")
    header = json.loads(raw[8 : 8 + n])
    data = raw[8 + n :]
    out = {}
    for name, v in header.items():
        if name == "__metadata__" or v["dtype"] != "F32":
            continue
        a, b = v["data_offsets"]
        count = int(np.prod(v["shape"])) if v["shape"] else 1
        if not (0 <= a <= b <= len(data)) or b - a != 4 * count:
            sys.exit(f"inconsistent offsets for {name}")
        out[name] = np.frombuffer(data[a:b], dtype="<f4").astype(np.float64).reshape(v["shape"])
    return out


def layer_norm(x: np.ndarray, g: np.ndarray, b: np.ndarray, eps: float) -> np.ndarray:
    m = x.mean(-1, keepdims=True)
    v = ((x - m) ** 2).mean(-1, keepdims=True)
    return (x - m) / np.sqrt(v + eps) * g + b


def gelu(x: np.ndarray) -> np.ndarray:
    erf = np.vectorize(math.erf)
    return 0.5 * x * (1.0 + erf(x / math.sqrt(2.0)))


def forward(w: dict, cfg: dict, ids: list[int]) -> list[float]:
    h, heads, eps = cfg["hidden_size"], cfg["num_attention_heads"], cfg["layer_norm_eps"]
    off = cfg.get("pad_token_id", 1) + 1
    if not ids or len(ids) + off > cfg["max_position_embeddings"]:
        sys.exit("bad length")
    p = "roberta"
    we = w[f"{p}.embeddings.word_embeddings.weight"]
    if max(ids) >= we.shape[0] or min(ids) < 0:
        sys.exit("id out of range")
    x = we[ids] + w[f"{p}.embeddings.position_embeddings.weight"][np.arange(len(ids)) + off] + w[f"{p}.embeddings.token_type_embeddings.weight"][0]
    x = layer_norm(x, w[f"{p}.embeddings.LayerNorm.weight"], w[f"{p}.embeddings.LayerNorm.bias"], eps)
    hd = h // heads
    for i in range(cfg["num_hidden_layers"]):
        L = f"{p}.encoder.layer.{i}"
        lin = lambda t, n: t @ w[f"{L}.{n}.weight"].T + w[f"{L}.{n}.bias"]  # noqa: E731
        q, k, v = lin(x, "attention.self.query"), lin(x, "attention.self.key"), lin(x, "attention.self.value")
        ctx = np.zeros_like(x)
        for hh in range(heads):
            s = slice(hh * hd, (hh + 1) * hd)
            sc = q[:, s] @ k[:, s].T / math.sqrt(hd)
            sc = np.exp(sc - sc.max(-1, keepdims=True))
            sc /= sc.sum(-1, keepdims=True)
            ctx[:, s] = sc @ v[:, s]
        x = layer_norm(x + lin(ctx, "attention.output.dense"), w[f"{L}.attention.output.LayerNorm.weight"], w[f"{L}.attention.output.LayerNorm.bias"], eps)
        u = gelu(lin(x, "intermediate.dense"))
        x = layer_norm(x + lin(u, "output.dense"), w[f"{L}.output.LayerNorm.weight"], w[f"{L}.output.LayerNorm.bias"], eps)
    c = np.tanh(x[0] @ w["classifier.dense.weight"].T + w["classifier.dense.bias"])
    return list(c @ w["classifier.out_proj.weight"].T + w["classifier.out_proj.bias"])


def main() -> int:
    if len(sys.argv) != 2:
        sys.exit(__doc__ or "usage: nli_ref.py <model dir>")
    d = Path(sys.argv[1])
    cfg = json.loads((d / "config.json").read_text(encoding="utf-8"))
    if cfg.get("model_type") != "roberta":
        sys.exit("only roberta checkpoints are supported by this reference")
    w = load(d / "model.safetensors")
    pairs = json.loads(sys.stdin.read(4 << 20))
    if not isinstance(pairs, list) or len(pairs) > 1000:
        sys.exit("bad input")
    json.dump([forward(w, cfg, [int(t) for t in ids]) for ids in pairs], sys.stdout)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
