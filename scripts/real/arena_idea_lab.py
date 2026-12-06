#!/usr/bin/env python3
# =============================================================================
# File: scripts/real/arena_idea_lab.py  (TEST TOOLING, not shipped; never imported by product code)
# Purpose: small, falsifiable cloud experiments for the "possible but not yet concrete" ideas found in the
#          arena-nexus-engine research (catalogue: docs/research/arena-ideas-catalog.md). Each experiment runs on
#          REAL weights and REAL text through a plain numpy reference forward pass of Qwen2.5-0.5B-Instruct, so
#          the numbers say something about trained models rather than synthetic Gaussians.
# Experiments (ids from the catalogue):
#   L1 exact duplicate keys (NX-17)              L2 attention mass concentration / sparse V reads (NX-19, EXP-M4)
#   L3 center-radius page bounds (R4, NX-12)      L4 sign-bit scores and random-projection sketches (EXP-M3, R2)
#   L5 KV precision end to end (NX-08, NX-18)     L6 Hadamard rotation before 4-bit weights (EXP-N2, llm-next M1)
#   L7 online vs two-pass softmax bits (NX-04)    L8 prompt-lookup draft acceptance (NX-13)
#   L9 uncertainty signals for escalation (EXP-E4, EXP-S5, R1)   L10 page-size classes (EXP-M6, R6)
# Inputs: --model DIR (safetensors + tokenizer.json, trusted local files fetched by scripts/real/fetch_models.py),
#         --text FILE ... (local text files). Output: one JSON object per experiment on stdout.
# Security: reads local files only (no network); safetensors header parsed as JSON with size bounds (CWE-20,
#           CWE-400); no pickle/eval (CWE-502); output carries file names only, never absolute paths (CWE-200).
# Dependencies: numpy (bench venv) and tokenizers 0.22.1 (Hugging Face, Rust-based; OSV checked 2026-12-06).
# Attribution: experiment ideas from the Arena (arena.ai) research workspace arena-nexus-engine; Qwen2 forward
#              follows the published Qwen2 architecture (Apache-2.0 model card).
# =============================================================================
import argparse
import json
import math
import os
import struct
import sys
import time

import numpy as np

MAX_HEADER = 64 << 20  # SECURITY: refuse absurd safetensors headers (CWE-400)


def load_safetensors(path):
    """Returns {name: float32 array} for a BF16/F32 safetensors file. Trusted local file, bounds-checked header."""
    with open(path, "rb") as f:
        n = struct.unpack("<Q", f.read(8))[0]
        if n > MAX_HEADER:
            raise ValueError("safetensors header too large")
        hdr = json.loads(f.read(n))
        base = 8 + n
        out = {}
        for name, meta in hdr.items():
            if name == "__metadata__":
                continue
            s, e = meta["data_offsets"]
            f.seek(base + s)
            raw = f.read(e - s)
            if meta["dtype"] == "BF16":
                a = (np.frombuffer(raw, dtype=np.uint16).astype(np.uint32) << 16).view(np.float32)
            elif meta["dtype"] == "F32":
                a = np.frombuffer(raw, dtype=np.float32).copy()
            else:
                raise ValueError("unsupported dtype")
            out[name] = a.reshape(meta["shape"])
    return out


class Qwen2:
    """Plain numpy Qwen2/Llama forward (q/k/v biases optional, tied embeddings) (teacher-forced, full sequence). Hooks let experiments alter KV or weights."""

    def __init__(self, model_dir):
        cfg = json.load(open(os.path.join(model_dir, "config.json")))
        self.cfg = cfg
        self.w = load_safetensors(os.path.join(model_dir, "model.safetensors"))
        self.L = cfg["num_hidden_layers"]
        self.H = cfg["num_attention_heads"]
        self.KV = cfg["num_key_value_heads"]
        self.D = cfg["hidden_size"] // self.H
        self.eps = cfg["rms_norm_eps"]
        self.theta = cfg["rope_theta"]
        self.emb = self.w["model.embed_tokens.weight"]
        self.linear_names = [
            f"model.layers.{i}.{p}.weight"
            for i in range(self.L)
            for p in ("self_attn.q_proj", "self_attn.k_proj", "self_attn.v_proj", "self_attn.o_proj",
                      "mlp.gate_proj", "mlp.up_proj", "mlp.down_proj")
        ]

    def rms(self, x, g):
        return x / np.sqrt((x * x).mean(-1, keepdims=True) + self.eps) * g

    def rope(self, x, pos):
        d = self.D
        inv = self.theta ** (-np.arange(0, d, 2, dtype=np.float64) / d)
        ang = np.outer(pos, inv)
        cos = np.cos(ang).astype(np.float32)[:, None, :]
        sin = np.sin(ang).astype(np.float32)[:, None, :]
        x1, x2 = x[..., : d // 2], x[..., d // 2:]
        return np.concatenate([x1 * cos - x2 * sin, x2 * cos + x1 * sin], -1)

    def forward(self, ids, kv_fn=None, weights=None, capture=None):
        """Returns logits [T, vocab]. kv_fn(layer, k, v) -> (k, v) after RoPE; weights overrides linear weights;
        capture (dict) receives q/k/v per layer when given."""
        W = weights or self.w
        T = len(ids)
        pos = np.arange(T)
        x = self.emb[ids].astype(np.float32)
        mask = np.triu(np.full((T, T), -np.inf, dtype=np.float32), 1)
        g = self.H // self.KV
        for i in range(self.L):
            p = f"model.layers.{i}."
            h = self.rms(x, self.w[p + "input_layernorm.weight"])
            q = h @ W[p + "self_attn.q_proj.weight"].T + self.w.get(p + "self_attn.q_proj.bias", 0.0)
            k = h @ W[p + "self_attn.k_proj.weight"].T + self.w.get(p + "self_attn.k_proj.bias", 0.0)
            v = h @ W[p + "self_attn.v_proj.weight"].T + self.w.get(p + "self_attn.v_proj.bias", 0.0)
            q = self.rope(q.reshape(T, self.H, self.D), pos)
            k = self.rope(k.reshape(T, self.KV, self.D), pos)
            v = v.reshape(T, self.KV, self.D)
            if kv_fn is not None:
                k, v = kv_fn(i, k, v)
            if capture is not None:
                capture[i] = (q.copy(), k.copy(), v.copy())
            out = np.empty((T, self.H, self.D), dtype=np.float32)
            for hh in range(self.H):
                kh = k[:, hh // g, :]
                s = (q[:, hh, :] @ kh.T) / math.sqrt(self.D) + mask
                s -= s.max(-1, keepdims=True)
                pr = np.exp(s)
                pr /= pr.sum(-1, keepdims=True)
                out[:, hh, :] = pr @ v[:, hh // g, :]
            x = x + out.reshape(T, -1) @ W[p + "self_attn.o_proj.weight"].T
            h = self.rms(x, self.w[p + "post_attention_layernorm.weight"])
            a = h @ W[p + "mlp.gate_proj.weight"].T
            b = h @ W[p + "mlp.up_proj.weight"].T
            x = x + ((a / (1 + np.exp(-a))) * b) @ W[p + "mlp.down_proj.weight"].T
        x = self.rms(x, self.w["model.norm.weight"])
        return x @ self.emb.T


def log_softmax(z):
    z = z - z.max(-1, keepdims=True)
    return z - np.log(np.exp(z).sum(-1, keepdims=True))


def compare(ref_lp, lp, ids):
    """Mean KL(ref||variant) per token, top-1 agreement, and perplexity of both on the text."""
    kl = (np.exp(ref_lp) * (ref_lp - lp)).sum(-1)
    tgt = np.array(ids[1:])
    nll_ref = -ref_lp[np.arange(len(tgt)), tgt].mean()
    nll = -lp[np.arange(len(tgt)), tgt].mean()
    return {
        "kl_mean": float(kl.mean()),
        "kl_p99": float(np.quantile(kl, 0.99)),
        "top1_agree": float((ref_lp.argmax(-1) == lp.argmax(-1)).mean()),
        "ppl_ref": float(math.exp(nll_ref)),
        "ppl": float(math.exp(nll)),
    }


def emit(obj):
    print(json.dumps(obj), flush=True)


# ------------------------------------------------------------------ attention-geometry experiments (L1-L4, L7)

def attn_probs(q, k, D):
    s = (q @ k.T) / math.sqrt(D)
    T = s.shape[0]
    s = s + np.triu(np.full((T, k.shape[0]), -np.inf, dtype=np.float32), 1 + k.shape[0] - T)
    s -= s.max(-1, keepdims=True)
    p = np.exp(s)
    return p / p.sum(-1, keepdims=True), s


def geometry(model, cap, label, rng):
    D, g = model.D, model.H // model.KV
    T = cap[0][0].shape[0]
    qs = np.arange(T // 2, T)  # later queries see long contexts
    dup_keys = 0
    cover = {0.9: [], 0.99: [], 0.999: []}
    bound_skip = []
    sign_recall, proj_recall, sign_mass = [], [], []
    online_identical, online_maxdiff = 0, 0.0
    n_online = 0
    PAGE = 16
    for i in range(model.L):
        q, k, v = cap[i]
        for kh in range(model.KV):
            K = k[:, kh, :]
            # L1: exact duplicate key vectors (after RoPE) within one head's cache.
            dup_keys += K.shape[0] - np.unique(np.ascontiguousarray(K).view(np.uint32), axis=0).shape[0]
        for hh in range(model.H):
            K = k[:, hh // g, :]
            Q = q[qs, hh, :]
            p = np.zeros((len(qs), T), dtype=np.float32)
            s_full = (Q @ K.T) / math.sqrt(D)
            for r, t in enumerate(qs):
                s = s_full[r, : t + 1]
                e = np.exp(s - s.max())
                p[r, : t + 1] = e / e.sum()
            # L2: smallest number of keys holding x of the mass, as a share of visible keys.
            ps = -np.sort(-p, axis=1)
            cs = np.cumsum(ps, axis=1)
            vis = qs + 1
            for thr in cover:
                need = (cs < thr).sum(1) + 1
                cover[thr].append(float((need / vis).mean()))
            # L3: per 16-token page, centre c and radius r; exact upper bound q.c + |q| r. A page is skippable with a
            # guarantee when page_size * exp(bound - true_max) summed over skipped pages stays below 1e-3.
            npg = T // PAGE
            Kp = K[: npg * PAGE].reshape(npg, PAGE, D)
            c = Kp.mean(1)
            rad = np.sqrt(((Kp - c[:, None, :]) ** 2).sum(-1)).max(1)
            qn = np.sqrt((Q * Q).sum(-1))
            ub = (Q @ c.T + qn[:, None] * rad[None, :]) / math.sqrt(D)
            for r, t in enumerate(qs):
                full_pages = (t + 1) // PAGE
                if full_pages < 4:
                    continue
                m = s_full[r, : t + 1].max()
                w = PAGE * np.exp(np.minimum(ub[r, :full_pages] - m, 0))
                order = np.argsort(w)
                ok = np.cumsum(w[order]) / max(1.0, float(np.exp(s_full[r, : t + 1] - m).sum())) < 1e-3
                bound_skip.append(ok.sum() / full_pages)
            # L4: top-8 recall by sign-bit dot (Hamming) and by a 16-dim Gaussian random projection.
            sq, sk = np.sign(Q), np.sign(K)
            hs = sq @ sk.T
            P = rng.standard_normal((D, 16)).astype(np.float32)
            ps_ = (Q @ P) @ (K @ P).T
            for r, t in enumerate(qs[::8]):
                rr = r * 8
                true_top = set(np.argsort(-s_full[rr, : t + 1])[:8])
                st = set(np.argsort(-hs[rr, : t + 1])[:8])
                pt = set(np.argsort(-ps_[rr, : t + 1])[:8])
                sign_recall.append(len(true_top & st) / 8)
                proj_recall.append(len(true_top & pt) / 8)
                # mass captured if only the top quarter of keys by sign score were read
                cand = np.argsort(-hs[rr, : t + 1])[: max(1, (t + 1) // 4)]
                sign_mass.append(float(p[rr, cand].sum()))
            # L7: online softmax in tiles of 64 versus two-pass, float32, on 4 queries.
            V = v[:, hh // g, :]
            for t in qs[-4:]:
                s = s_full[t - qs[0], : t + 1].astype(np.float32)
                e = np.exp(s - s.max())
                ref = (e / e.sum()) @ V[: t + 1]
                m, l, acc = np.float32(-np.inf), np.float32(0), np.zeros(D, np.float32)
                for a in range(0, t + 1, 64):
                    blk = s[a: a + 64]
                    m2 = max(m, blk.max())
                    sc = np.float32(np.exp(m - m2)) if np.isfinite(m) else np.float32(0)
                    eb = np.exp(blk - m2)
                    l = l * sc + eb.sum()
                    acc = acc * sc + eb @ V[a: a + len(blk)]
                    m = m2
                out = acc / l
                n_online += 1
                online_identical += int(np.array_equal(out.view(np.uint32), ref.view(np.uint32)))
                online_maxdiff = max(online_maxdiff, float(np.abs(out - ref).max() / (np.abs(ref).max() + 1e-12)))
    emit({"exp": "L1_exact_duplicate_keys", "text": label, "tokens": T, "duplicate_key_vectors": int(dup_keys),
          "key_vectors": int(T * model.L * model.KV)})
    emit({"exp": "L2_mass_concentration", "text": label, "queries": int(len(qs)),
          "share_of_visible_keys_for_mass": {str(k): round(float(np.mean(v)), 4) for k, v in cover.items()}})
    emit({"exp": "L3_center_radius_page_bounds", "text": label, "page": PAGE,
          "share_of_pages_skippable_with_guarantee_1e-3": round(float(np.mean(bound_skip)), 4)})
    emit({"exp": "L4_cheap_score_filters", "text": label,
          "top8_recall_sign_bits": round(float(np.mean(sign_recall)), 4),
          "top8_recall_random_projection_16": round(float(np.mean(proj_recall)), 4),
          "mass_in_top_quarter_by_sign_bits": round(float(np.mean(sign_mass)), 4)})
    emit({"exp": "L7_online_vs_two_pass_softmax", "text": label, "cases": n_online,
          "bit_identical": online_identical, "max_rel_diff": online_maxdiff})


# ------------------------------------------------------------------ end-to-end experiments (L5, L6)

def q_int(x, bits, axis=-1):
    """Symmetric per-vector absmax quantize/dequantize along axis."""
    lim = 2 ** (bits - 1) - 1
    s = np.abs(x).max(axis, keepdims=True) / lim
    s[s == 0] = 1
    return np.clip(np.round(x / s), -lim - 1, lim) * s


def kv_variants(model, ids, ref_lp, label, calib_means):
    variants = {
        "f16": lambda i, k, v: (k.astype(np.float16).astype(np.float32), v.astype(np.float16).astype(np.float32)),
        "int8": lambda i, k, v: (q_int(k, 8), q_int(v, 8)),
        "int8_centered_keys": lambda i, k, v: (q_int(k - calib_means[i], 8), q_int(v, 8)),
        "int4": lambda i, k, v: (q_int(k, 4), q_int(v, 4)),
        "int4_centered_keys": lambda i, k, v: (q_int(k - calib_means[i], 4), q_int(v, 4)),
    }
    for name, fn in variants.items():
        lp = log_softmax(model.forward(ids, kv_fn=fn)[:-1])
        emit({"exp": "L5_kv_precision", "text": label, "variant": name, **compare(ref_lp, lp, ids)})


def hadamard(n):
    h = np.array([[1.0]], dtype=np.float32)
    while h.shape[0] < n:
        h = np.block([[h, h], [h, -h]])
    return h / math.sqrt(n)


def q4_blocks(w, block=32):
    o, i = w.shape
    b = w.reshape(o, i // block, block)
    d = np.abs(b).max(-1, keepdims=True) / 7.0
    d[d == 0] = 1
    return (np.clip(np.round(b / d), -8, 7) * d).reshape(o, i)


def weight_rotation(model, ids, ref_lp, label, rng):
    n = 64
    Hm = hadamard(n)
    plain, rot = {}, {}
    err_plain, err_rot = 0.0, 0.0
    for name in model.linear_names:
        w = model.w[name]
        o, i = w.shape
        signs = rng.choice([-1.0, 1.0], size=i).astype(np.float32)
        # Block-diagonal randomized Hadamard along the input dimension: R = diag(signs) . blockdiag(H64).
        def rotate(m):
            m = m * signs[None, :]
            return (m.reshape(o, i // n, n) @ Hm).reshape(o, i)

        def unrotate(m):
            m = (m.reshape(o, i // n, n) @ Hm.T).reshape(o, i)
            return m * signs[None, :]

        qp = q4_blocks(w)
        qr = unrotate(q4_blocks(rotate(w)))
        plain[name], rot[name] = qp, qr
        err_plain += float(((qp - w) ** 2).sum())
        err_rot += float(((qr - w) ** 2).sum())
    for arm, W in (("q4_blocks32", plain), ("q4_blocks32_hadamard64", rot)):
        lp = log_softmax(model.forward(ids, weights=W)[:-1])
        emit({"exp": "L6_hadamard_before_4bit", "text": label, "arm": arm,
              "weight_sq_error_rel": (err_plain if arm == "q4_blocks32" else err_rot) / err_plain,
              **compare(ref_lp, lp, ids)})


# ------------------------------------------------------------------ token-level experiments (L8, L9)

def prompt_lookup(ids, label):
    """Fraction of positions where the longest earlier n-gram match (n=3..1) proposes the true next token,
    and the mean accepted run length for drafts of up to 8 tokens (greedy teacher-forced proxy)."""
    hits, proposals, runs = 0, 0, []
    for t in range(8, len(ids) - 1):
        prop = None
        for n in (3, 2, 1):
            key = tuple(ids[t - n + 1: t + 1])
            for s in range(t - n, -1, -1):
                if tuple(ids[s: s + n]) == key and s + n <= t:
                    prop = s + n
                    break
            if prop is not None:
                break
        if prop is None:
            continue
        proposals += 1
        run = 0
        while run < 8 and prop + run <= t and t + 1 + run < len(ids) and ids[prop + run] == ids[t + 1 + run]:
            run += 1
        hits += int(run > 0)
        runs.append(run)
    emit({"exp": "L8_prompt_lookup_drafts", "text": label, "positions": len(ids) - 9,
          "proposal_rate": round(proposals / max(1, len(ids) - 9), 4),
          "first_token_acceptance": round(hits / max(1, proposals), 4),
          "mean_accepted_of_8": round(float(np.mean(runs)) if runs else 0.0, 3)})


def auroc(score, label):
    order = np.argsort(score)
    r = np.empty(len(score))
    r[order] = np.arange(1, len(score) + 1)
    pos = label.sum()
    neg = len(label) - pos
    return float((r[label == 1].sum() - pos * (pos + 1) / 2) / max(1, pos * neg))


def uncertainty(ref_lp, ids, label):
    """How well cheap signals flag wrong greedy predictions (the escalation/ask-for-help trigger)."""
    tgt = np.array(ids[1:])
    wrong = (ref_lp.argmax(-1) != tgt).astype(int)
    p = np.exp(ref_lp)
    ent = -(p * ref_lp).sum(-1)
    top2 = -np.sort(-p, axis=-1)[:, :2]
    margin = top2[:, 0] - top2[:, 1]
    emit({"exp": "L9_escalation_signals", "text": label, "error_rate": round(float(wrong.mean()), 4),
          "auroc_entropy": round(auroc(ent, wrong), 4), "auroc_low_margin": round(auroc(-margin, wrong), 4),
          "auroc_low_top1_prob": round(auroc(-top2[:, 0], wrong), 4)})


# ------------------------------------------------------------------ allocation simulation (L10)

def page_classes(rng):
    """Internal fragmentation of KV pages for request lengths drawn from a lognormal chat mix, comparing one fixed
    page size against power-of-two and Fibonacci size classes (buddy-style rounding of the last page)."""
    lens = np.clip(rng.lognormal(mean=6.3, sigma=1.1, size=20000), 8, 32768).astype(int)
    fib = [16, 32, 48, 80, 128, 208, 336, 544, 880, 1424]
    pow2 = [16, 32, 64, 128, 256, 512, 1024]

    def waste(classes, big):
        tot, used = 0, 0
        for L in lens:
            full = (L // big) * big
            rem = L - full
            cap = full + (min(c for c in classes if c >= rem) if rem else 0)
            tot += cap
            used += L
        return 1 - used / tot

    emit({"exp": "L10_page_size_classes", "requests": int(len(lens)), "median_tokens": int(np.median(lens)),
          "waste_fixed_16": round(waste([16], 16), 4), "waste_fixed_256": round(waste([256], 256), 4),
          "waste_pow2_16_to_1024": round(waste(pow2, 1024), 4),
          "waste_fibonacci_16_to_1424": round(waste(fib, 1424), 4)})


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--model", required=True)
    ap.add_argument("--text", nargs="+", required=True)
    ap.add_argument("--tokens", type=int, default=768)
    ap.add_argument("--seed", type=int, default=20261206)
    ap.add_argument("--skip", default="", help="comma list of experiments to skip, e.g. L6")
    a = ap.parse_args()
    if not 32 <= a.tokens <= 4096:
        sys.exit("--tokens must be 32..4096")
    skip = set(a.skip.split(",")) if a.skip else set()
    from tokenizers import Tokenizer  # local file only, no network

    tok = Tokenizer.from_file(os.path.join(a.model, "tokenizer.json"))
    rng = np.random.default_rng(a.seed)
    t0 = time.time()
    model = Qwen2(a.model)
    # Sanity check of the reference forward: a well-known completion.
    sid = tok.encode("The capital of France is").ids
    nxt = tok.decode([int(model.forward(sid)[-1].argmax())])
    emit({"exp": "L0_reference_forward_check", "prompt": "The capital of France is", "next": nxt,
          "load_s": round(time.time() - t0, 1)})
    texts = []
    for path in a.text:
        ids = tok.encode(open(path, encoding="utf-8", errors="replace").read()).ids[: a.tokens]
        texts.append((os.path.basename(path), ids))
    # Calibration means for centred keys come from the OTHER text (no peeking at the evaluated sequence).
    caps = {}
    for label, ids in texts:
        cap = {}
        t1 = time.time()
        ref_lp = log_softmax(model.forward(ids, capture=cap)[:-1])
        caps[label] = (ids, cap, ref_lp)
        emit({"exp": "L0_reference_pass", "text": label, "tokens": len(ids),
              "ppl": compare(ref_lp, ref_lp, ids)["ppl_ref"], "seconds": round(time.time() - t1, 1)})
    for n, (label, (ids, cap, ref_lp)) in enumerate(caps.items()):
        other = list(caps.values())[(n + 1) % len(caps)][1]
        means = {i: other[i][1].mean(0, keepdims=True) for i in other}
        if "L1" not in skip:
            geometry(model, cap, label, rng)
        if "L5" not in skip:
            kv_variants(model, ids, ref_lp, label, means)
        if "L6" not in skip:
            weight_rotation(model, ids, ref_lp, label, rng)
        prompt_lookup(ids, label)
        uncertainty(ref_lp, ids, label)
    page_classes(rng)


if __name__ == "__main__":
    main()
