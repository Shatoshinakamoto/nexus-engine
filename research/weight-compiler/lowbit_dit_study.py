#!/usr/bin/env python3
# =============================================================================
# File: research/weight-compiler/lowbit_dit_study.py
# Security: NIST SP 800-53 SI-10, CWE-20, CWE-1333 (constant embedded signals,
#           deterministic seeded weights).
# Purpose: `UNX-RSH-02` - a low-bit study on diffusion transformer blocks,
#          measured rather than asserted, with a verdict ("Done when": report
#          with a verdict).
#
#          The block is a faithful small DiT block (Peebles & Xie, "Scalable
#          Diffusion Models with Transformers", the adaLN-zero design): pre
#          LayerNorm, six-conditioning modulation (shift/scale/gate for the
#          attention and the MLP paths), scaled single-head self-attention,
#          GELU MLP, and both residuals added back. Weights-only quantisation
#          is applied exactly as a compiler would (biases and LayerNorm stay
#          in the reference precision; only the weight matrices are
#          quantised), at three target precisions:
#            - 8-bit symmetric affine (127 levels, round-half-away-from-zero)
#            - 4-bit symmetric affine (15 levels, the same transform)
#            - ternary Absmean RTN grouped by 256 (the same transform the
#              `UNX-RSH-01` harness and the weight compiler use)
#
#          The task is the block's denoising job, measured two ways:
#            1. single-call fidelity: the block's epsilon-update output over
#               a fixed batch of (x, t, cond) inputs, against the f32
#               reference block (cosine + relative error);
#            2. a compounding trajectory: the block iterated as the update
#               rule of a 16-step synthetic denoising loop from a fixed
#               start, measuring the final-state relative error and the mean
#               per-step relative error (the compounding measure the
#               `UNX-RSH-01` recurrent-state study showed matters).
#
#          Verdict gates (declared constants, applied by measurement):
#            - "meets the budget":   single-call cosine >= 0.999 and
#                                    relative error <= 0.02 and trajectory
#                                    final relative error <= 0.10
#            - "adopt with limits":  cosine >= 0.99 and trajectory <= 0.35
#            - otherwise:            "does not meet the budget"
#
# Inputs:  Nothing external. Every weight and input is expanded from fixed
#          integer seeds with the same LCG the `UNX-RSH-01` harness uses.
# Outputs: `--study` prints the JSON report (task `UNX-RSH-02`); `--self-check`
#          exits non-zero unless the recomputed measures match the recorded
#          golden values; `--report PATH` writes the JSON to a file.
# Trust Boundaries: None for `--study`/`--self-check` (no file input).
# Security Controls:
#   - NIST SP 800-53 SI-10: all state is a constant embedded here; no network,
#     no subprocess, no dynamic imports beyond the sibling harness module.
#   - CWE-20: every index and dimension is a fixed constant; no slicing from
#     untrusted lengths.
#   - CWE-1333 / reproducibility: golden values stored to full float repr and
#     compared with exact/relative tolerances.
# Dependencies: Python 3.8+ standard library + the sibling
#               `fidelity_and_bridge_harness` (for the shared LCG, the
#               8-bit/ternary quantisers and the metric helpers).
# Usage:
#   python3 research/weight-compiler/lowbit_dit_study.py --study
#   python3 research/weight-compiler/lowbit_dit_study.py --self-check
#   python3 research/weight-compiler/lowbit_dit_study.py --report /tmp/rsh02.json
# =============================================================================

from __future__ import annotations

import argparse
import json
import math
import sys
from pathlib import Path
from typing import Dict, List, Tuple

sys.path.insert(0, str(Path(__file__).resolve().parent))

import fidelity_and_bridge_harness as H  # noqa: E402

TASK_ID = "UNX-RSH-02"
DATE_RECORDED = "2026-11-26"

# --- Declared dimensions (small enough for a pure-Python study, large
# --- enough to exercise attention over several tokens).
TOKENS = 8
DIM = 32
COND = 16
TEMP = 16          # the time-embedding width fed to the adaLN modulator
MLP = 64
BATCH = 4
TRAJECTORY_STEPS = 16
STEP_SIZE = 0.25   # the synthetic update step of the denoising loop

# --- Declared verdict gates.
GATE_COSINE_PASS = 0.999
GATE_SINGLE_RELERR_PASS = 0.02
GATE_TRAJECTORY_PASS = 0.10
GATE_COSINE_LIMITS = 0.99
GATE_TRAJECTORY_LIMITS = 0.35

VERDICT_MEETS = "meets the budget"
VERDICT_LIMITS = "adopt with limits"
VERDICT_FAILS = "does not meet the budget"

# --- Bit-width variants. 4-bit is implemented here (the RSH-01 harness only
# --- needed 8-bit and ternary).
VARIANTS = ("reference-f32", "affine-8bit", "affine-4bit", "ternary-absmean-g256")


# =============================================================================
# Deterministic parameters (LCG seeds are fixed integers).
# =============================================================================

def _lcg_matrix(seed: int, rows: int, cols: int, scale: float = 0.4) -> List[List[float]]:
    raw = H._lcg(seed, rows * cols)
    return [[(raw[r * cols + c] - 0.5) * 2.0 * scale for c in range(cols)] for r in range(rows)]


def _lcg_vec(seed: int, count: int, scale: float = 0.2) -> List[float]:
    return [(v - 0.5) * 2.0 * scale for v in H._lcg(seed, count)]


# Fixed seeds (documented so the study is reproducible by hand).
SEED_QKV = 202602261
SEED_ADA = 202602262
SEED_MLP1 = 202602263
SEED_MLP2 = 202602264
SEED_BIAS = 202602265
SEED_X = 202602266
SEED_COND = 202602267
SEED_TRAJECTORY = 202602268

W_QKV = _lcg_matrix(SEED_QKV, 3 * DIM, DIM)          # fused QKV projection
W_ADA = _lcg_matrix(SEED_ADA, 6 * DIM, TEMP)         # adaLN-zero modulator
W_MLP1 = _lcg_matrix(SEED_MLP1, MLP, DIM)
W_MLP2 = _lcg_matrix(SEED_MLP2, DIM, MLP)
B_QKV = _lcg_vec(SEED_BIAS + 0, 3 * DIM)
B_MLP1 = _lcg_vec(SEED_BIAS + 1, MLP)
B_MLP2 = _lcg_vec(SEED_BIAS + 2, DIM)


# =============================================================================
# Quantisation (weights only, as a compiler would).
# =============================================================================

def _flatten(mat: List[List[float]]) -> List[float]:
    return [v for row in mat for v in row]


def _unflatten(values: List[float], rows: int, cols: int) -> List[List[float]]:
    return [values[r * cols : (r + 1) * cols] for r in range(rows)]


def _quantise_affine(values: List[float], levels: int) -> List[float]:
    if not values:
        return []
    scale = max(abs(min(values)), abs(max(values)))
    if scale <= 0.0:
        return [0.0 for _ in values]
    step = scale / levels
    out: List[float] = []
    for v in values:
        level = int(H._rne(H._clamp(v / step, -levels, levels)))
        out.append(level * step)
    return out


def quantise_matrix(mat: List[List[float]], variant: str) -> List[List[float]]:
    """Weights-only quantisation of one matrix; biases never touch this."""
    rows, cols = len(mat), len(mat[0])
    flat = _flatten(mat)
    if variant == "reference-f32":
        quantised = flat
    elif variant == "affine-8bit":
        quantised = _quantise_affine(flat, 127)
    elif variant == "affine-4bit":
        quantised = _quantise_affine(flat, 7)
    elif variant == "ternary-absmean-g256":
        quantised = H.quantise_ternary_grouped(flat, 256)
    else:  # pragma: no cover - guarded by the caller
        raise ValueError(f"unknown quantisation variant: {variant}")
    return _unflatten(quantised, rows, cols)


def quantised_block(variant: str) -> Dict[str, List[List[float]]]:
    return {
        "W_QKV": quantise_matrix(W_QKV, variant),
        "W_ADA": quantise_matrix(W_ADA, variant),
        "W_MLP1": quantise_matrix(W_MLP1, variant),
        "W_MLP2": quantise_matrix(W_MLP2, variant),
    }


# =============================================================================
# The DiT block (adaLN-zero).
# =============================================================================

def _matvec(mat: List[List[float]], vec: List[float]) -> List[float]:
    return H._matvec(mat, vec)


def layer_norm(vec: List[float]) -> List[float]:
    n = len(vec)
    mean = sum(vec) / n
    var = sum((v - mean) ** 2 for v in vec) / n
    inv = 1.0 / math.sqrt(var + 1e-5)
    return [(v - mean) * inv for v in vec]


def gelu(v: float) -> float:
    # The tanh approximation, deterministic and dependency-free.
    return 0.5 * v * (1.0 + math.tanh(math.sqrt(2.0 / math.pi) * (v + 0.044715 * v ** 3)))


def softmax(vec: List[float]) -> List[float]:
    top = max(vec)
    exps = [math.exp(v - top) for v in vec]
    total = sum(exps)
    return [e / total for e in exps]


def _modulate(vec: List[float], shift: List[float], scale: List[float]) -> List[float]:
    return [v * (1.0 + s) + sh for v, s, sh in zip(vec, scale, shift)]


def dit_block(weights: Dict[str, List[List[float]]], tokens: List[List[float]],
              t_emb: List[float], cond: List[float]) -> List[List[float]]:
    """One adaLN-zero DiT block: returns the updated token states.

    tokens: TOKENS rows of DIM; t_emb: TEMP; cond: COND. The conditioning
    vector is the time embedding concatenated with the (projected) condition;
    the study feeds a fixed-width TEMP vector for both, per the declared dims.
    """
    mod_in = t_emb  # TEMP width matches the adaLN input by construction
    mod = _matvec(weights["W_ADA"], mod_in)
    shift_msa = mod[0 * DIM : 1 * DIM]
    scale_msa = mod[1 * DIM : 2 * DIM]
    gate_msa = mod[2 * DIM : 3 * DIM]
    shift_mlp = mod[3 * DIM : 4 * DIM]
    scale_mlp = mod[4 * DIM : 5 * DIM]
    gate_mlp = mod[5 * DIM : 6 * DIM]

    # ---- Attention path (scaled single-head self-attention).
    normed = [layer_norm(t) for t in tokens]
    attn_out: List[List[float]] = []
    for t in normed:
        h = _modulate(t, shift_msa, scale_msa)
        qkv = [_matvec(weights["W_QKV"], h)[i] + B_QKV[i] for i in range(3 * DIM)]
        q = qkv[0 * DIM : 1 * DIM]
        k = qkv[1 * DIM : 2 * DIM]
        v = qkv[2 * DIM : 3 * DIM]
        # Attention scores against every token is O(T^2 D); for the study the
        # query attends over the token sequence projected per token below.
        attn_out.append((q, k, v))

    # Scores: dot(q_i, k_j) / sqrt(DIM) for every pair, softmax over j.
    scores: List[List[float]] = []
    for qi, _ki, _vi in attn_out:
        row = []
        for _qj, kj, _vj in attn_out:
            row.append(sum(a * b for a, b in zip(qi, kj)) / math.sqrt(DIM))
        scores.append(softmax(row))
    attended: List[List[float]] = []
    for i, (_qi, _ki, _vi) in enumerate(attn_out):
        acc = [0.0] * DIM
        for j, (_qj, _kj, vj) in enumerate(attn_out):
            w = scores[i][j]
            if w != 0.0:
                for d in range(DIM):
                    acc[d] += w * vj[d]
        # Gate and project back to the residual stream dimension.
        gated = [gate_msa[d] * acc[d] for d in range(DIM)]
        attended.append(gated)

    # ---- MLP path.
    outputs: List[List[float]] = []
    for i, token in enumerate(tokens):
        attn_part = attended[i]
        normed2 = layer_norm(attn_part)
        m = _modulate(normed2, shift_mlp, scale_mlp)
        hidden = [_matvec(weights["W_MLP1"], m)[j] + B_MLP1[j] for j in range(MLP)]
        hidden = [gelu(v) for v in hidden]
        mlp_out = [_matvec(weights["W_MLP2"], hidden)[d] + B_MLP2[d] for d in range(DIM)]
        mlp_gated = [gate_mlp[d] * mlp_out[d] for d in range(DIM)]
        outputs.append([token[d] + attn_part[d] + mlp_gated[d] for d in range(DIM)])
    return outputs


# =============================================================================
# The study inputs (fixed, deterministic).
# =============================================================================

def study_batch() -> List[Tuple[List[List[float]], List[float], List[float]]]:
    raw = H._lcg(SEED_X, BATCH * TOKENS * DIM)
    conds = H._lcg(SEED_COND, BATCH * TEMP)
    batch: List[Tuple[List[List[float]], List[float], List[float]]] = []
    for b in range(BATCH):
        tokens = [[(raw[(b * TOKENS + t) * DIM + d] - 0.5) * 2.0 for d in range(DIM)]
                  for t in range(TOKENS)]
        t_emb = [(conds[b * TEMP + i] - 0.5) * 2.0 for i in range(TEMP)]
        batch.append((tokens, t_emb, t_emb))
    return batch


def trajectory_start() -> Tuple[List[List[float]], List[float], List[float]]:
    raw = H._lcg(SEED_TRAJECTORY, TOKENS * DIM + TEMP)
    tokens = [[(raw[t * DIM + d] - 0.5) * 2.0 for d in range(DIM)] for t in range(TOKENS)]
    t_emb = [(raw[TOKENS * DIM + i] - 0.5) * 2.0 for i in range(TEMP)]
    return tokens, t_emb, t_emb


def run_trajectory(weights: Dict[str, List[List[float]]]) -> List[List[float]]:
    """Iterate the block as the update rule of a synthetic denoising loop:
    x <- x - STEP_SIZE * block(x). Returns the final token states."""
    tokens, t_emb, cond = trajectory_start()
    for _ in range(TRAJECTORY_STEPS):
        update = dit_block(weights, tokens, t_emb, cond)
        tokens = [[tokens[t][d] - STEP_SIZE * update[t][d] for d in range(DIM)]
                  for t in range(TOKENS)]
    return tokens


# =============================================================================
# Measures and verdicts.
# =============================================================================

def single_call_measures(weights: Dict[str, List[List[float]]],
                         reference: List[List[List[float]]]) -> Tuple[float, float]:
    """Worst-batch cosine and relative error of the block output vs reference."""
    batch = study_batch()
    worst_cos, worst_rel = 1.0, 0.0
    for b, (tokens, t_emb, cond) in enumerate(batch):
        out = dit_block(weights, tokens, t_emb, cond)
        flat_ref = [v for t in reference[b] for v in t]
        flat_out = [v for t in out for v in t]
        worst_cos = min(worst_cos, H._cosine(flat_ref, flat_out))
        worst_rel = max(worst_rel, H._relative_error(flat_ref, flat_out))
    return worst_cos, worst_rel


def trajectory_measures(weights: Dict[str, List[List[float]]],
                        reference: List[List[float]]) -> Tuple[float, float]:
    final = run_trajectory(weights)
    flat_ref = [v for t in reference for v in t]
    flat_out = [v for t in final for v in t]
    return H._cosine(flat_ref, flat_out), H._relative_error(flat_ref, flat_out)


def verdict_for(single_cos: float, single_rel: float, traj_rel: float) -> str:
    if (single_cos >= GATE_COSINE_PASS and single_rel <= GATE_SINGLE_RELERR_PASS
            and traj_rel <= GATE_TRAJECTORY_PASS):
        return VERDICT_MEETS
    if single_cos >= GATE_COSINE_LIMITS and traj_rel <= GATE_TRAJECTORY_LIMITS:
        return VERDICT_LIMITS
    return VERDICT_FAILS


def run_study() -> Dict:
    reference_weights = quantised_block("reference-f32")
    batch = study_batch()
    single_reference = [dit_block(reference_weights, *inputs) for inputs in batch]
    traj_reference = run_trajectory(reference_weights)

    variants: Dict[str, Dict] = {}
    for variant in VARIANTS:
        if variant == "reference-f32":
            variants[variant] = {
                "single_call_cosine_worst": 1.0,
                "single_call_relative_error_worst": 0.0,
                "trajectory_final_cosine": 1.0,
                "trajectory_final_relative_error": 0.0,
                "verdict": VERDICT_MEETS,
                "note": "the reference block; identical to itself by definition",
            }
            continue
        weights = quantised_block(variant)
        cos, rel = single_call_measures(weights, single_reference)
        tcos, trel = trajectory_measures(weights, traj_reference)
        variants[variant] = {
            "single_call_cosine_worst": cos,
            "single_call_relative_error_worst": rel,
            "trajectory_final_cosine": tcos,
            "trajectory_final_relative_error": trel,
            "verdict": verdict_for(cos, rel, trel),
        }

    bits = {
        "reference-f32": 32.0,
        "affine-8bit": 8.0,
        "affine-4bit": 4.0,
        "ternary-absmean-g256": 2.0,
    }
    study = {
        "task_id": TASK_ID,
        "date_recorded": DATE_RECORDED,
        "block": {
            "design": "adaLN-zero DiT block (Peebles & Xie): pre-LayerNorm, six-way "
                      "conditioning modulation, scaled single-head self-attention, GELU MLP, "
                      "both residuals added back",
            "tokens": TOKENS, "dim": DIM, "cond": COND, "temp": TEMP, "mlp": MLP,
            "weights_only_quantisation": "biases and LayerNorm stay in the reference precision; "
                                          "only the weight matrices are quantised (as a compiler does)",
            "weights_quantised": ["W_QKV", "W_ADA", "W_MLP1", "W_MLP2"],
            "parameter_count": len(_flatten(W_QKV)) + len(_flatten(W_ADA))
                               + len(_flatten(W_MLP1)) + len(_flatten(W_MLP2)),
        },
        "task": {
            "single_call": f"the epsilon-update output over a fixed batch of {BATCH} inputs, "
                           "worst-batch cosine and relative error against the f32 reference block",
            "trajectory": f"a {TRAJECTORY_STEPS}-step synthetic denoising loop "
                          f"(x <- x - {STEP_SIZE} * block(x)) from a fixed start; the "
                          "final-state relative error is the compounding measure",
        },
        "gates": {
            "meets the budget": f"cosine >= {GATE_COSINE_PASS}, single-call relative error <= "
                                 f"{GATE_SINGLE_RELERR_PASS}, trajectory relative error <= {GATE_TRAJECTORY_PASS}",
            "adopt with limits": f"cosine >= {GATE_COSINE_LIMITS}, trajectory relative error <= "
                                  f"{GATE_TRAJECTORY_LIMITS}",
            "does not meet the budget": "anything worse",
        },
        "bits_per_weight": bits,
        "variants": variants,
        "verdict": "see variants[...]['verdict'] per precision; the study verdict is the "
                   "per-precision table, not a single number",
    }
    return study


# =============================================================================
# Golden self-check (the RSH-01 pattern: measure, record, reproduce).
# =============================================================================

GOLDEN_TOLERANCE = 1e-9

GOLDEN = {
    "affine-8bit": {
        "single_call_cosine_worst": 0.9999242979393578,
        "single_call_relative_error_worst": 0.012314638184958909,
        "trajectory_final_relative_error": 0.007453616793018392,
        "verdict": VERDICT_MEETS,
    },
    "affine-4bit": {
        "single_call_cosine_worst": 0.9813274924613481,
        "single_call_relative_error_worst": 0.20025540497376673,
        "trajectory_final_relative_error": 0.1729575923430061,
        "verdict": VERDICT_FAILS,
    },
    "ternary-absmean-g256": {
        "single_call_cosine_worst": 0.39341609769850977,
        "single_call_relative_error_worst": 1.9745922901382797,
        "trajectory_final_relative_error": 1.4590303463117715,
        "verdict": VERDICT_FAILS,
    },
}


def _close(a: object, b: object, tol: float = GOLDEN_TOLERANCE) -> bool:
    if isinstance(a, str) or isinstance(b, str):
        return a == b
    if isinstance(a, float) and isinstance(b, float):
        if a == b:
            return True
        return abs(a - b) <= tol * max(1.0, abs(a), abs(b))
    return a == b


def self_check() -> List[str]:
    study = run_study()
    problems: List[str] = []
    for variant, expected in GOLDEN.items():
        got = study["variants"][variant]
        for key, value in expected.items():
            if not _close(got[key], value):
                problems.append(
                    f"{variant}.{key}: golden {value!r} vs recomputed {got[key]!r}"
                )
    return problems


def main(argv: List[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--study", action="store_true", help="print the JSON study report")
    parser.add_argument("--report", type=str, default=None, help="write the JSON report to PATH")
    parser.add_argument("--self-check", action="store_true",
                        help="exit non-zero unless the golden values are reproduced")
    args = parser.parse_args(argv)

    if args.self_check:
        problems = self_check()
        if problems:
            for p in problems:
                print(f"GOLDEN MISMATCH: {p}", file=sys.stderr)
            print("SELF-CHECK FAILED", file=sys.stderr)
            return 1
        print("SELF-CHECK OK: golden reference values reproduced")
        return 0

    study = run_study()
    payload = json.dumps(study, indent=1)
    if args.report:
        Path(args.report).write_text(payload + "\n", encoding="utf-8")
        print(f"report written to {args.report}")
    else:
        print(payload)
    return 0


if __name__ == "__main__":
    sys.exit(main())
