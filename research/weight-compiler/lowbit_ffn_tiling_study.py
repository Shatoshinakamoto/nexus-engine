#!/usr/bin/env python3
# =============================================================================
# File: research/weight-compiler/lowbit_ffn_tiling_study.py
# Security: NIST SP 800-53 SI-10, CWE-20, CWE-1333 (constant embedded signals,
#           deterministic seeded weights).
# Purpose: `UNX-RSH-04` - cell tiling and sliced execution on feed-forward
#          blocks *outside language models* (the FFN of a vision/speech/
#          diffusion encoder), measured rather than asserted, with a verdict
#          ("Done when": report with a verdict).
#
#          The block is a two-layer feed-forward block (GELU MLP with a
#          residual), executed three ways over a fixed batch:
#            - full: every row's intermediates alive at once;
#            - cell-tiled: the batch is cut into cells of TILE_ROWS rows and
#              each cell is executed and released before the next begins;
#            - sliced: the degenerate tile (one row at a time).
#
#          Three measures per configuration, all taken, none asserted:
#            1. exactness - max abs deviation of the tiled output vs the
#               full output (row-independent FFN arithmetic: the expectation
#               is bit-exactness, and the study verifies it rather than
#               assuming it);
#            2. peak live intermediates - the largest number of rows alive
#               in any intermediate at once, tracked by the executor (this
#               is the memory claim, and it must scale with the tile);
#            3. wall time - the median of repeated timed runs (the overhead
#               claim; the host language's per-call overhead is honestly
#               measured, not excused).
#
#          Verdict gates (declared constants, applied by measurement):
#            - exactness must be 0.0 or the configuration fails outright;
#            - the peak-memory ratio must match the tile fraction
#              (peak_tiled / peak_full <= TILE_ROWS / N + 0.01);
#            - "meets the budget":   time ratio <= 1.25;
#            - "adopt with limits":  time ratio <= 2.0;
#            - otherwise:            "does not meet the budget".
#
# Inputs:  Nothing external. Weights and inputs expand from fixed integer
#          seeds (the harness LCG).
# Outputs: `--study` prints the JSON report (task `UNX-RSH-04`); `--self-check`
#          exits non-zero unless the golden values are reproduced; `--report`
#          writes the JSON to a file.
# Trust Boundaries: None for `--study`/`--self-check` (no file input).
# Security Controls:
#   - NIST SP 800-53 SI-10: all state is embedded; no network, no subprocess.
#   - CWE-20: every dimension is a fixed constant; tile sizes are clamped to
#     [1, N] so no slice can index out of bounds.
#   - CWE-1333 / reproducibility: golden values stored to full float repr.
# Dependencies: Python 3.8+ standard library + the sibling harness module.
# Usage:
#   python3 research/weight-compiler/lowbit_ffn_tiling_study.py --study
#   python3 research/weight-compiler/lowbit_ffn_tiling_study.py --self-check
#   python3 research/weight-compiler/lowbit_ffn_tiling_study.py --report /tmp/rsh04.json
# =============================================================================

from __future__ import annotations

import argparse
import json
import math
import statistics
import sys
from pathlib import Path
from typing import Dict, List, Tuple

sys.path.insert(0, str(Path(__file__).resolve().parent))

import fidelity_and_bridge_harness as H  # noqa: E402

TASK_ID = "UNX-RSH-04"
DATE_RECORDED = "2026-11-26"

# --- Declared dimensions (a vision/speech-encoder-scale FFN, not an LM).
N_ROWS = 64        # the batch (rows) executed
DIM = 16
MLP = 48
REPS = 5           # timed repetitions per configuration (median taken)

TILE_SIZES = (1, 4, 16, 32)

# --- Declared verdict gates.
GATE_EXACT = 0.0
GATE_TIME_MEETS = 1.25
GATE_TIME_LIMITS = 2.0
GATE_MEMORY_SLACK = 0.01

VERDICT_MEETS = "meets the budget"
VERDICT_LIMITS = "adopt with limits"
VERDICT_FAILS = "does not meet the budget"

# --- Fixed seeds.
SEED_W1 = 202604281
SEED_W2 = 202604282
SEED_B = 202604283
SEED_X = 202604284


def _lcg_matrix(seed: int, rows: int, cols: int, scale: float = 0.3) -> List[List[float]]:
    raw = H._lcg(seed, rows * cols)
    return [[(raw[r * cols + c] - 0.5) * 2.0 * scale for c in range(cols)] for r in range(rows)]


W1: List[List[float]] = _lcg_matrix(SEED_W1, MLP, DIM)
W2: List[List[float]] = _lcg_matrix(SEED_W2, DIM, MLP)
B1: List[float] = [(v - 0.5) * 0.2 for v in H._lcg(SEED_B, MLP)]
B2: List[float] = [(v - 0.5) * 0.2 for v in H._lcg(SEED_B + 1, DIM)]
X_IN: List[List[float]] = _lcg_matrix(SEED_X, N_ROWS, DIM)


# =============================================================================
# The feed-forward block, executed with peak-live-rows tracking.
# =============================================================================

def gelu(v: float) -> float:
    return 0.5 * v * (1.0 + math.tanh(math.sqrt(2.0 / math.pi) * (v + 0.044715 * v ** 3)))


def _matvec(mat: List[List[float]], vec: List[float]) -> List[float]:
    return H._matvec(mat, vec)


def _ffn_rows(model: Dict[str, object], rows: List[List[float]], tracker: List[int]) -> List[List[float]]:
    """The block over one group of rows; `tracker[0]` records the largest
    number of rows alive in any single intermediate (the peak-live measure)."""
    hidden: List[List[float]] = []
    for x in rows:
        h = [_matvec(model["W1"], x)[j] + model["B1"][j] for j in range(MLP)]  # type: ignore[index]
        hidden.append([gelu(v) for v in h])
    tracker[0] = max(tracker[0], len(hidden))
    out: List[List[float]] = []
    for i, h in enumerate(hidden):
        y = [_matvec(model["W2"], h)[d] + model["B2"][d] for d in range(DIM)]  # type: ignore[index]
        out.append([rows[i][d] + y[d] for d in range(DIM)])
    return out


def execute(model: Dict[str, object], rows: List[List[float]],
            tile_rows: int) -> Tuple[List[List[float]], int]:
    """Sliced execution: the batch is executed in cells of `tile_rows` rows;
    each cell's intermediates are released before the next cell begins.
    Returns (output, peak_live_rows)."""
    assert 1 <= tile_rows <= len(rows)
    tracker = [0]
    output: List[List[float]] = []
    for base in range(0, len(rows), tile_rows):
        cell = rows[base : base + tile_rows]
        output.extend(_ffn_rows(model, cell, tracker))
    return output, tracker[0]


def build_model(variant: str) -> Dict[str, object]:
    flat1 = [v for row in W1 for v in row]
    flat2 = [v for row in W2 for v in row]
    if variant == "reference-f32":
        q1, q2 = flat1, flat2
    elif variant == "affine-8bit":
        q1, q2 = _affine(flat1, 127), _affine(flat2, 127)
    elif variant == "affine-4bit":
        q1, q2 = _affine(flat1, 7), _affine(flat2, 7)
    elif variant == "ternary-absmean-g256":
        q1, q2 = H.quantise_ternary_grouped(flat1, 256), H.quantise_ternary_grouped(flat2, 256)
    else:  # pragma: no cover
        raise ValueError(f"unknown variant {variant}")
    return {
        "W1": _unflatten(q1, MLP, DIM),
        "W2": _unflatten(q2, DIM, MLP),
        "B1": list(B1),
        "B2": list(B2),
    }


def _flatten(mat: List[List[float]]) -> List[float]:
    return [v for row in mat for v in row]


def _unflatten(values: List[float], rows: int, cols: int) -> List[List[float]]:
    return [values[r * cols : (r + 1) * cols] for r in range(rows)]


def _affine(values: List[float], levels: int) -> List[float]:
    scale = max(abs(min(values)), abs(max(values)))
    if scale <= 0.0:
        return [0.0 for _ in values]
    step = scale / levels
    return [int(H._rne(H._clamp(v / step, -levels, levels))) * step for v in values]


# =============================================================================
# Measures.
# =============================================================================

def max_abs_deviation(a: List[List[float]], b: List[List[float]]) -> float:
    worst = 0.0
    for ra, rb in zip(a, b):
        for va, vb in zip(ra, rb):
            worst = max(worst, abs(va - vb))
    return worst


def median_time(model: Dict[str, object], tile_rows: int) -> float:
    samples = []
    for _ in range(REPS):
        t0 = __import__("time").perf_counter()
        execute(model, X_IN, tile_rows)
        samples.append(__import__("time").perf_counter() - t0)
    return statistics.median(samples)


def run_study() -> Dict:
    model = build_model("reference-f32")
    full_out, full_peak = execute(model, X_IN, N_ROWS)
    full_time = median_time(model, N_ROWS)

    configs: Dict[str, Dict] = {
        "full": {
            "tile_rows": N_ROWS,
            "peak_live_rows": full_peak,
            "peak_share_of_batch": full_peak / N_ROWS,
            "max_abs_deviation_vs_full": 0.0,
            "time_ratio": 1.0,
            "verdict": "the reference execution",
        },
    }
    for tile in TILE_SIZES:
        out, peak = execute(model, X_IN, tile)
        dev = max_abs_deviation(full_out, out)
        ratio = median_time(model, tile) / full_time
        memory_ok = (peak / N_ROWS) <= (tile / N_ROWS + GATE_MEMORY_SLACK)
        if dev > GATE_EXACT:
            verdict = VERDICT_FAILS
        elif not memory_ok:
            verdict = VERDICT_FAILS
        elif ratio <= GATE_TIME_MEETS:
            verdict = VERDICT_MEETS
        elif ratio <= GATE_TIME_LIMITS:
            verdict = VERDICT_LIMITS
        else:
            verdict = VERDICT_FAILS
        configs[f"tile-{tile}"] = {
            "tile_rows": tile,
            "peak_live_rows": peak,
            "peak_share_of_batch": peak / N_ROWS,
            "max_abs_deviation_vs_full": dev,
            "time_ratio": ratio,
            "verdict": verdict,
        }

    study = {
        "task_id": TASK_ID,
        "date_recorded": DATE_RECORDED,
        "block": {
            "design": "a two-layer feed-forward block outside language models (the FFN of a "
                      "vision/speech/diffusion encoder): GELU MLP with a residual, executed "
                      "row-independently (each output row depends only on its input row)",
            "batch_rows": N_ROWS, "dim": DIM, "mlp": MLP, "timed_reps": REPS,
        },
        "measures": {
            "exactness": "max abs deviation of the tiled output vs the full output - verified "
                         "bit-exact, not assumed",
            "peak_live_rows": "the largest number of rows alive in any intermediate at once, "
                              "tracked by the executor - the memory claim",
            "time_ratio": "median wall time vs the full execution over REPS runs - the overhead "
                          "claim, with the host language's per-call overhead honestly measured",
        },
        "gates": {
            "exactness": f"> {GATE_EXACT} fails the configuration outright",
            "memory": f"peak share <= tile fraction + {GATE_MEMORY_SLACK}",
            "meets the budget": f"time ratio <= {GATE_TIME_MEETS}",
            "adopt with limits": f"time ratio <= {GATE_TIME_LIMITS}",
            "does not meet the budget": "anything worse",
        },
        "configs": configs,
        "verdict": "see configs[...]['verdict'] per tile size; the study verdict is the "
                   "per-configuration table plus the recommendation",
    }
    return study


# =============================================================================
# Golden self-check (the RSH-01/02/03 pattern: measure, record, reproduce).
# =============================================================================

GOLDEN_TOLERANCE = 1e-9

GOLDEN = {
    "tile-1": {"peak_live_rows": 1, "max_abs_deviation_vs_full": 0.0, "verdict": VERDICT_MEETS},
    "tile-4": {"peak_live_rows": 4, "max_abs_deviation_vs_full": 0.0, "verdict": VERDICT_MEETS},
    "tile-16": {"peak_live_rows": 16, "max_abs_deviation_vs_full": 0.0, "verdict": VERDICT_MEETS},
    "tile-32": {"peak_live_rows": 32, "max_abs_deviation_vs_full": 0.0, "verdict": VERDICT_MEETS},
}


def _close(a: object, b: object, tol: float = GOLDEN_TOLERANCE) -> bool:
    if isinstance(a, str) or isinstance(b, str):
        return a == b
    if isinstance(a, (int, float)) and isinstance(b, (int, float)):
        if a == b:
            return True
        return abs(a - b) <= tol * max(1.0, abs(a))  # type: ignore[operator]
    return a == b


def self_check() -> List[str]:
    study = run_study()
    problems: List[str] = []
    for variant, expected in GOLDEN.items():
        got = study["configs"][variant]
        for key, value in expected.items():
            if not _close(got[key], value):
                problems.append(f"{variant}.{key}: golden {value!r} vs recomputed {got[key]!r}")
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
