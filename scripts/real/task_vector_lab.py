#!/usr/bin/env python3
# =============================================================================
# File: scripts/real/task_vector_lab.py  (TEST TOOLING, not shipped; never imported by product code)
# Purpose: L11 of the arena ideas lab. Tests "N models = 1 base + N deltas" (arena ch.07 R5 same-base delta
#          factorization; biollm computer-llm P2 task-vector pools; nexus brainstorm R3 task-vector .nxm composites)
#          on a REAL base/fine-tune pair: SmolLM2-135M (base) and SmolLM2-135M-Instruct.
#          Measures (a) exact delta storage: share of identical BF16 words and order-0 entropy of the XOR of the two
#          bit patterns, versus the entropy of the fine-tune itself; (b) lossy low-rank deltas: how much of the
#          delta's energy rank r keeps, and the end-to-end KL / top-1 agreement of base + rank-r delta against the
#          real fine-tune on real text.
# Inputs: --base DIR --tuned DIR (local safetensors, tokenizer.json in --tuned), --text FILE...
# Output: JSON lines on stdout. Security: local trusted files only, no network, no pickle (CWE-502); file names
#         only in output (CWE-200). Dependencies: numpy, tokenizers 0.22.1 (OSV checked 2026-12-06).
# Attribution: idea from the Arena (arena.ai) arena-nexus-engine research; task arithmetic after Ilharco et al. 2023.
# =============================================================================
import argparse
import json
import os
import struct
import sys

import numpy as np

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from arena_idea_lab import Qwen2, compare, log_softmax  # noqa: E402  (sibling test tool)


def raw_bf16(path):
    """{name: uint16 array} of the raw BF16 bit patterns (bounded header)."""
    with open(path, "rb") as f:
        n = struct.unpack("<Q", f.read(8))[0]
        if n > (64 << 20):
            raise ValueError("header too large")
        hdr = json.loads(f.read(n))
        out = {}
        for k, m in hdr.items():
            if k == "__metadata__" or m["dtype"] != "BF16":
                continue
            s, e = m["data_offsets"]
            f.seek(8 + n + s)
            out[k] = np.frombuffer(f.read(e - s), dtype=np.uint16).reshape(m["shape"])
    return out


def h0(b):
    c = np.bincount(b.ravel(), minlength=256).astype(np.float64)
    p = c[c > 0] / c.sum()
    return float(-(p * np.log2(p)).sum())


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--base", required=True)
    ap.add_argument("--tuned", required=True)
    ap.add_argument("--text", nargs="+", required=True)
    ap.add_argument("--tokens", type=int, default=512)
    a = ap.parse_args()
    rb = raw_bf16(os.path.join(a.base, "model.safetensors"))
    rt = raw_bf16(os.path.join(a.tuned, "model.safetensors"))
    same, total = 0, 0
    hx_hi, hx_lo, ht_hi, ht_lo = [], [], [], []
    for k in rt:
        x = rb[k] ^ rt[k]
        same += int((x == 0).sum())
        total += x.size
        hx_hi.append(h0((x >> 8).astype(np.uint8)) * x.size)
        hx_lo.append(h0((x & 0xFF).astype(np.uint8)) * x.size)
        ht_hi.append(h0((rt[k] >> 8).astype(np.uint8)) * x.size)
        ht_lo.append(h0((rt[k] & 0xFF).astype(np.uint8)) * x.size)
    print(json.dumps({
        "exp": "L11a_exact_delta_storage", "params": total, "identical_words": round(same / total, 4),
        "xor_bits_per_weight_order0": round((sum(hx_hi) + sum(hx_lo)) / total, 3),
        "tuned_bits_per_weight_order0": round((sum(ht_hi) + sum(ht_lo)) / total, 3)}), flush=True)

    base = Qwen2(a.base)
    tuned = Qwen2(a.tuned)
    from tokenizers import Tokenizer

    tok = Tokenizer.from_file(os.path.join(a.tuned, "tokenizer.json"))
    energy = {8: 0.0, 32: 0.0, 128: 0.0}
    dnorm, wnorm = 0.0, 0.0
    svds = {}
    for name in tuned.linear_names:
        d = tuned.w[name] - base.w[name]
        dnorm += float((d * d).sum())
        wnorm += float((tuned.w[name] ** 2).sum())
        u, s, vt = np.linalg.svd(d, full_matrices=False)
        svds[name] = (u, s, vt)
        tot = float((s * s).sum())
        for r in energy:
            energy[r] += float((s[:r] ** 2).sum())
    print(json.dumps({"exp": "L11b_delta_spectrum", "delta_rel_norm": round((dnorm / wnorm) ** 0.5, 4),
                      "energy_kept": {str(r): round(v / dnorm, 4) for r, v in energy.items()}}), flush=True)
    emb_same = bool(np.array_equal(base.emb, tuned.emb))
    for path in a.text:
        ids = tok.encode(open(path, encoding="utf-8", errors="replace").read()).ids[: a.tokens]
        ref = log_softmax(tuned.forward(ids)[:-1])
        label = os.path.basename(path)
        # Arm 0: plain base (how different the fine-tune is at all).
        arms = {"base_only": {n: base.w[n] for n in tuned.linear_names}}
        for r in (8, 32, 128):
            arms[f"base_plus_rank{r}"] = {
                n: base.w[n] + (svds[n][0][:, :r] * svds[n][1][:r]) @ svds[n][2][:r] for n in tuned.linear_names}
        for arm, W in arms.items():
            # Norms and embeddings come from the tuned model, so only the linear layers differ between arms.
            lp = log_softmax(tuned.forward(ids, weights=W)[:-1])
            print(json.dumps({"exp": "L11c_low_rank_delta_end_to_end", "text": label, "arm": arm,
                              "embeddings_identical": emb_same, **compare(ref, lp, ids)}), flush=True)


if __name__ == "__main__":
    main()
