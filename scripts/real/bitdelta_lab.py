#!/usr/bin/env python3
# =============================================================================
# File: scripts/real/bitdelta_lab.py  (TEST TOOLING, not shipped; never imported by product code)
# Purpose: benchmark gate for roadmap RTM-11 (1-bit delta models over a shared base, after BitDelta, Liu et al.
#          2024, arXiv 2402.10193). Before any loader work, measure on a REAL base / fine-tune pair
#          (SmolLM2-135M and SmolLM2-135M-Instruct) how close "base + sign(delta) x scale" gets to the real
#          fine-tune end to end (KL, top-1 agreement, perplexity on held-out text), for four scale choices:
#            bitdelta         one scale per matrix = mean |delta| (the paper's initialisation)
#            bitdelta_rows    one scale per output row = row mean |delta|
#            *_calib          scales fitted to real activations: alpha = <X D, X S> / ||X S||^2 using the Gram
#                             matrix G = X^T X of each linear layer's input, captured from the fine-tune on a
#                             separate calibration text (a closed-form stand-in for the paper's scale distillation)
#          plus "base_only" (no delta) as the floor. Storage per arm is reported in bits per delta weight.
# Inputs: --base DIR --tuned DIR (local safetensors + tokenizer.json in --tuned), --calib FILE, --text FILE...
# Output: JSON lines on stdout (file base names only, CWE-200).
# Security: local trusted files only, no network, no pickle (CWE-502); header size bounded by the shared loader
#           (CWE-400). Dependencies: numpy 2.3.5, tokenizers 0.22.1 (same pins as task_vector_lab.py).
# Attribution: BitDelta (Liu et al., 2024); forward pass from arena_idea_lab.py (Arena arena-nexus-engine idea lab).
# =============================================================================
import argparse
import json
import math
import os
import sys

import numpy as np

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from arena_idea_lab import Qwen2, compare, log_softmax  # noqa: E402  (sibling test tool)


def capture_grams(m, ids):
    """Teacher-forced forward of `m` that returns {linear weight name: X^T X} of each linear layer's input."""
    grams = {}
    T = len(ids)
    pos = np.arange(T)
    x = m.emb[ids].astype(np.float32)
    mask = np.triu(np.full((T, T), -np.inf, dtype=np.float32), 1)
    g = m.H // m.KV
    W = m.w

    def gram(names, inp):
        G = (inp.astype(np.float64).T @ inp.astype(np.float64))
        for n in names:
            grams[n] = G

    for i in range(m.L):
        p = f"model.layers.{i}."
        h = m.rms(x, W[p + "input_layernorm.weight"])
        gram([p + f"self_attn.{n}_proj.weight" for n in "qkv"], h)
        q = h @ W[p + "self_attn.q_proj.weight"].T + W.get(p + "self_attn.q_proj.bias", 0.0)
        k = h @ W[p + "self_attn.k_proj.weight"].T + W.get(p + "self_attn.k_proj.bias", 0.0)
        v = h @ W[p + "self_attn.v_proj.weight"].T + W.get(p + "self_attn.v_proj.bias", 0.0)
        q = m.rope(q.reshape(T, m.H, m.D), pos)
        k = m.rope(k.reshape(T, m.KV, m.D), pos)
        v = v.reshape(T, m.KV, m.D)
        out = np.empty((T, m.H, m.D), dtype=np.float32)
        for hh in range(m.H):
            s = (q[:, hh, :] @ k[:, hh // g, :].T) / math.sqrt(m.D) + mask
            s -= s.max(-1, keepdims=True)
            pr = np.exp(s)
            pr /= pr.sum(-1, keepdims=True)
            out[:, hh, :] = pr @ v[:, hh // g, :]
        o_in = out.reshape(T, -1)
        gram([p + "self_attn.o_proj.weight"], o_in)
        x = x + o_in @ W[p + "self_attn.o_proj.weight"].T
        h = m.rms(x, W[p + "post_attention_layernorm.weight"])
        gram([p + "mlp.gate_proj.weight", p + "mlp.up_proj.weight"], h)
        a = h @ W[p + "mlp.gate_proj.weight"].T
        b = h @ W[p + "mlp.up_proj.weight"].T
        d_in = (a / (1 + np.exp(-a))) * b
        gram([p + "mlp.down_proj.weight"], d_in)
        x = x + d_in @ W[p + "mlp.down_proj.weight"].T
    return grams


def arms_for(base, tuned, grams):
    """{arm: {name: weight}} and {arm: bits per delta weight}."""
    arms = {"base_only": {}, "bitdelta": {}, "bitdelta_rows": {}, "bitdelta_calib": {}, "bitdelta_rows_calib": {}}
    n_w, n_rows, n_mats = 0, 0, 0
    for n in tuned.linear_names:
        B = base.w[n].astype(np.float64)
        D = tuned.w[n].astype(np.float64) - B
        S = np.sign(D)
        S[S == 0] = 1.0
        n_w += D.size
        n_rows += D.shape[0]
        n_mats += 1
        arms["base_only"][n] = base.w[n]
        arms["bitdelta"][n] = (B + np.abs(D).mean() * S).astype(np.float32)
        arms["bitdelta_rows"][n] = (B + np.abs(D).mean(1, keepdims=True) * S).astype(np.float32)
        G = grams[n]
        SG = S @ G
        # Per matrix: alpha = sum_r s_r G d_r / sum_r s_r G s_r (least squares in activation space).
        den = float((SG * S).sum())
        alpha = float((SG * D).sum()) / den if den > 0 else float(np.abs(D).mean())
        arms["bitdelta_calib"][n] = (B + alpha * S).astype(np.float32)
        den_r = (SG * S).sum(1, keepdims=True)
        alpha_r = np.where(den_r > 0, (SG * D).sum(1, keepdims=True) / np.maximum(den_r, 1e-30),
                           np.abs(D).mean(1, keepdims=True))
        arms["bitdelta_rows_calib"][n] = (B + alpha_r * S).astype(np.float32)
    bits = {"base_only": 0.0,
            "bitdelta": 1 + 16 * n_mats / n_w, "bitdelta_calib": 1 + 16 * n_mats / n_w,
            "bitdelta_rows": 1 + 16 * n_rows / n_w, "bitdelta_rows_calib": 1 + 16 * n_rows / n_w}
    return arms, bits, n_w


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--base", required=True)
    ap.add_argument("--tuned", required=True)
    ap.add_argument("--calib", required=True, help="calibration text (not used for evaluation)")
    ap.add_argument("--text", nargs="+", required=True)
    ap.add_argument("--tokens", type=int, default=512)
    a = ap.parse_args()
    if not 16 <= a.tokens <= 4096:  # SECURITY: bounded work (CWE-400)
        raise SystemExit("--tokens must be 16..4096")
    from tokenizers import Tokenizer

    base, tuned = Qwen2(a.base), Qwen2(a.tuned)
    tok = Tokenizer.from_file(os.path.join(a.tuned, "tokenizer.json"))
    read = lambda p: tok.encode(open(p, encoding="utf-8", errors="replace").read()).ids[: a.tokens]  # noqa: E731
    grams = capture_grams(tuned, read(a.calib))
    arms, bits, n_w = arms_for(base, tuned, grams)
    print(json.dumps({"exp": "RTM-11_storage", "delta_weights": n_w, "bf16_bits": 16,
                      "bits_per_delta_weight": {k: round(v, 4) for k, v in bits.items()},
                      "calib_text": os.path.basename(a.calib)}), flush=True)
    for path in a.text:
        ids = read(path)
        ref = log_softmax(tuned.forward(ids)[:-1])
        for arm, W in arms.items():
            # Norms and embeddings come from the fine-tune, so only the linear layers differ between arms.
            lp = log_softmax(tuned.forward(ids, weights={**tuned.w, **W})[:-1])
            print(json.dumps({"exp": "RTM-11_end_to_end", "text": os.path.basename(path), "arm": arm,
                              **compare(ref, lp, ids)}), flush=True)


if __name__ == "__main__":
    main()
