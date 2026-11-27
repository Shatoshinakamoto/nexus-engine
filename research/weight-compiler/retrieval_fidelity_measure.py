#!/usr/bin/env python3
# =============================================================================
# File: research/weight-compiler/retrieval_fidelity_measure.py
# Security: NIST SP 800-53 SI-10, CWE-20, CWE-1333 (constant embedded signals,
#           deterministic seeded vectors).
# Purpose: the `UNX-RSH-07` supporting measure for the two component kinds the
#          other P7 studies do not cover - **embedding** and
#          **mmproj-projector** (both serve retrieval/label similarity, whose
#          task-level metric is nearest-neighbour recall and the similarity of
#          what is retrieved). Quantising a vector store is the low-bit
#          question for these kinds, so this measure quantises a deterministic
#          corpus of unit vectors with the same NEXUS transforms the other
#          studies use (8-bit affine, 4-bit affine, ternary Absmean g32/g256)
#          and asks: does the quantised store retrieve the same neighbours?
#
#          Task-level measures (never weight cosine alone):
#            - recall@10: |f32 top-10 ∩ quantised top-10| / 10, averaged over
#              200 queries against a 1,000-vector corpus (64-dim, unit
#              normalised, expanded from the harness LCG);
#            - mean similarity drift: the average cosine the quantised store
#              reports for the f32 ground-truth top-10, vs the true cosines.
#
#          Verdict gates (declared, applied by measurement):
#            - "meets the budget":   mean recall@10 >= 0.95;
#            - "adopt with limits":  >= 0.80;
#            - "does not meet":      anything worse.
#
# Inputs:  Nothing external. The corpus and queries expand from fixed seeds.
# Outputs: `--study` prints the JSON report; `--self-check` exits non-zero
#          unless the golden values are reproduced; `--report PATH` writes it.
# Trust Boundaries: None (no file input, no network, no subprocess).
# Dependencies: Python 3.8+ standard library + the sibling harness module.
# Usage:
#   python3 research/weight-compiler/retrieval_fidelity_measure.py --study
#   python3 research/weight-compiler/retrieval_fidelity_measure.py --self-check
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

TASK_ID = "UNX-RSH-07-SUPPORT-RETRIEVAL"
DATE_RECORDED = "2026-11-26"

CORPUS = 1000
QUERIES = 200
DIM = 64
TOP_K = 10
SEED_CORPUS = 202607271
SEED_QUERY = 202607272

GATE_RECALL_MEETS = 0.95
GATE_RECALL_LIMITS = 0.80

VERDICT_MEETS = "meets the budget"
VERDICT_LIMITS = "adopt with limits"
VERDICT_FAILS = "does not meet the budget"

VARIANTS = ("affine-8bit", "affine-4bit", "ternary-absmean-g32", "ternary-absmean-g256")


# =============================================================================
# Deterministic corpus (the harness LCG; unit-normalised vectors).
# =============================================================================

def _unit(vec: List[float]) -> List[float]:
    norm = math.sqrt(sum(v * v for v in vec))
    if norm == 0.0:
        return vec
    return [v / norm for v in vec]


def build_corpus() -> Tuple[List[List[float]], List[List[float]]]:
    raw = H._lcg(SEED_CORPUS, CORPUS * DIM)
    corpus = [_unit(raw[i * DIM : (i + 1) * DIM]) for i in range(CORPUS)]
    raw = H._lcg(SEED_QUERY, QUERIES * DIM)
    queries = [_unit(raw[i * DIM : (i + 1) * DIM]) for i in range(QUERIES)]
    return corpus, queries


def _cosine(a: List[float], b: List[float]) -> float:
    return sum(x * y for x, y in zip(a, b))


def _top_k(corpus: List[List[float]], query: List[float], k: int) -> List[int]:
    scored = [(i, _cosine(row, query)) for i, row in enumerate(corpus)]
    scored.sort(key=lambda t: (-t[1], t[0]))
    return [i for i, _ in scored[:k]]


# =============================================================================
# Quantisation (the same NEXUS transforms the other studies use).
# =============================================================================

def quantise_vector(vec: List[float], variant: str) -> List[float]:
    if variant == "affine-8bit":
        return _affine(vec, 127)
    if variant == "affine-4bit":
        return _affine(vec, 7)
    if variant == "ternary-absmean-g32":
        return H.quantise_ternary_grouped(vec, 32)
    if variant == "ternary-absmean-g256":
        return H.quantise_ternary_grouped(vec, 256)
    raise ValueError(variant)


def _affine(values: List[float], levels: int) -> List[float]:
    scale = max(abs(min(values)), abs(max(values)))
    if scale <= 0.0:
        return [0.0 for _ in values]
    step = scale / levels
    return [int(H._rne(H._clamp(v / step, -levels, levels))) * step for v in values]


# =============================================================================
# The measure.
# =============================================================================

def run_measure() -> Dict:
    corpus, queries = build_corpus()
    ground_truth = [_top_k(corpus, q, TOP_K) for q in queries]
    true_sims = [[_cosine(corpus[i], q) for i in gt] for q, gt in zip(queries, ground_truth)]

    variants: Dict[str, Dict] = {}
    for variant in VARIANTS:
        quantised = [quantise_vector(v, variant) for v in corpus]
        recalls = []
        sim_drifts = []
        for qi, q in enumerate(queries):
            got = _top_k(quantised, q, TOP_K)
            overlap = len(set(got) & set(ground_truth[qi]))
            recalls.append(overlap / TOP_K)
            # The similarity drift: the quantised store's reported cosines for
            # the ground-truth neighbours vs their true cosines.
            sim_drifts.append(sum(abs(_cosine(quantised[i], q) - true) for i, true in
                                   zip(ground_truth[qi], true_sims[qi])) / TOP_K)
        mean_recall = sum(recalls) / len(recalls)
        mean_drift = sum(sim_drifts) / len(sim_drifts)
        variants[variant] = {
            "mean_recall_at_10": mean_recall,
            "mean_similarity_drift": mean_drift,
            "verdict": verdict_for(mean_recall),
        }

    return {
        "task_id": TASK_ID,
        "date_recorded": DATE_RECORDED,
        "kind": "embedding and mmproj-projector components (retrieval / label similarity)",
        "task": {
            "corpus": CORPUS, "queries": QUERIES, "dim": DIM, "top_k": TOP_K,
            "note": "unit-normalised LCG vectors; the task-level metric is nearest-neighbour "
                    "recall@10 against the f32 ground truth, plus the similarity drift the "
                    "quantised store reports for the true neighbours - never weight cosine alone",
        },
        "gates": {
            "meets the budget": f"mean recall@10 >= {GATE_RECALL_MEETS}",
            "adopt with limits": f"mean recall@10 >= {GATE_RECALL_LIMITS}",
            "does not meet": "anything worse",
        },
        "variants": variants,
    }


def verdict_for(recall: float) -> str:
    if recall >= GATE_RECALL_MEETS:
        return VERDICT_MEETS
    if recall >= GATE_RECALL_LIMITS:
        return VERDICT_LIMITS
    return VERDICT_FAILS


# =============================================================================
# Golden self-check.
# =============================================================================

GOLDEN_TOLERANCE = 1e-9

GOLDEN = {
    "affine-8bit": {"mean_recall_at_10": 0.98, "verdict": VERDICT_MEETS},
    "affine-4bit": {"verdict": VERDICT_FAILS},
    "ternary-absmean-g32": {"verdict": VERDICT_FAILS},
    "ternary-absmean-g256": {"verdict": VERDICT_FAILS},
}


def _close(a: object, b: object, tol: float = GOLDEN_TOLERANCE) -> bool:
    if isinstance(a, str) or isinstance(b, str):
        return a == b
    if isinstance(a, (int, float)) and isinstance(b, (int, float)):
        if a == b:
            return True
        return abs(a - b) <= tol * max(1.0, abs(a))
    return a == b


def self_check() -> List[str]:
    study = run_measure()
    problems: List[str] = []
    for variant, expected in GOLDEN.items():
        got = study["variants"][variant]
        for key, value in expected.items():
            if not _close(got[key], value):
                problems.append(f"{variant}.{key}: golden {value!r} vs recomputed {got[key]!r}")
    # The affine family must be monotone in strength (more bits, no worse).
    # The ternary group sizes are exempt: the group structure changes the
    # error shape, and the measured g32/g256 recalls differ only by noise
    # between two failing configs.
    r8 = study["variants"]["affine-8bit"]["mean_recall_at_10"]
    r4 = study["variants"]["affine-4bit"]["mean_recall_at_10"]
    if r8 < r4 - 1e-12:
        problems.append(f"8-bit recall below 4-bit recall: {r8!r} < {r4!r}")
    return problems


def main(argv: List[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--study", action="store_true", help="print the JSON measure report")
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

    payload = json.dumps(run_measure(), indent=1)
    if args.report:
        Path(args.report).write_text(payload + "\n", encoding="utf-8")
        print(f"report written to {args.report}")
    else:
        print(payload)
    return 0


if __name__ == "__main__":
    sys.exit(main())
