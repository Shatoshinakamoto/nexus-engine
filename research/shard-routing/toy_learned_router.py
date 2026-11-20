#!/usr/bin/env python3
"""Toy learned weight-shard routing experiment, not model conversion or inference.

The inputs/weights are deliberately synthetic and structured to contain eight
specialist directions. A linear softmax classifier learns from dense teacher
outputs on separate calibration samples; held-out evaluation computes only its
chosen matrix rows. Full dense and oracle outputs are computed for measurement,
not included in the deployed-path multiply-add estimate. This is a research
fixture, not evidence of real model quality, speed, or 600B feasibility.
Security: Fixed matrix/sample limits and seed validation bound CPU/memory
(CWE-20, CWE-400). No network, filesystem reads, or model weights are required.
"""
from __future__ import annotations

import argparse
import json
import math
import random
from typing import Sequence

FEATURES = 32
SHARDS = 8
ROWS_PER_SHARD = 16
MAX_SAMPLES = 1000


def _matrix(seed: int) -> list[list[list[float]]]:
    rng = random.Random(seed)
    return [
        [[(1.0 + 0.1 * rng.random()) if feature == shard else rng.uniform(-0.01, 0.01)
          for feature in range(FEATURES)] for _ in range(ROWS_PER_SHARD)]
        for shard in range(SHARDS)
    ]


def _samples(seed: int, count: int) -> list[list[float]]:
    rng = random.Random(seed)
    examples = []
    for _ in range(count):
        domain = rng.randrange(SHARDS)
        x = [rng.uniform(-0.02, 0.02) for _ in range(FEATURES)]
        x[domain] = rng.uniform(1.0, 2.0)
        examples.append(x)
    return examples


def _project(shard: Sequence[Sequence[float]], x: Sequence[float]) -> list[float]:
    return [sum(w * value for w, value in zip(row, x)) for row in shard]


def _scores(matrix: Sequence[Sequence[Sequence[float]]], x: Sequence[float]) -> list[float]:
    return [sum(v * v for v in _project(shard, x)) for shard in matrix]


def _top(scores: Sequence[float], k: int) -> list[int]:
    return sorted(range(len(scores)), key=lambda i: (-scores[i], i))[:k]


def _train(matrix: list[list[list[float]]], samples: list[list[float]]) -> list[list[float]]:
    # Teacher labels are the shard with greatest squared dense-output energy.
    labels = [_top(_scores(matrix, x), 1)[0] for x in samples]
    weights = [[0.0] * FEATURES for _ in range(SHARDS)]
    for _ in range(8):
        for x, label in zip(samples, labels):
            logits = [sum(w * value for w, value in zip(row, x)) for row in weights]
            maximum = max(logits)
            exp = [math.exp(v - maximum) for v in logits]
            denominator = sum(exp)
            for shard in range(SHARDS):
                gradient = (1.0 if shard == label else 0.0) - exp[shard] / denominator
                for feature in range(FEATURES):
                    weights[shard][feature] += 0.15 * gradient * x[feature]
    return weights


def run_experiment(seed: int = 7, train_count: int = 256, test_count: int = 128, k: int = 1) -> dict:
    """Run bounded deterministic toy calibration and held-out evaluation."""
    for name, value in (("seed", seed), ("train_count", train_count), ("test_count", test_count), ("k", k)):
        if not isinstance(value, int) or isinstance(value, bool):
            raise ValueError(f"{name} must be an integer")
    if not 0 <= seed <= 2**32 - 3 or not 1 <= train_count <= MAX_SAMPLES or not 1 <= test_count <= MAX_SAMPLES or not 1 <= k <= SHARDS:
        raise ValueError("invalid seed, sample count or selection budget")
    matrix = _matrix(seed)
    router = _train(matrix, _samples(seed + 1, train_count))
    heldout = _samples(seed + 2, test_count)
    total_energy = learned_error = oracle_error = fixed_error = 0.0
    exact_top1 = 0
    executed_rows = 0
    for x in heldout:
        # Dense output is measured only for evaluation; the routed path below
        # recomputes just the chosen shards, using the same weights.
        dense = [_project(shard, x) for shard in matrix]
        teacher_scores = [sum(v * v for v in row) for row in dense]
        predicted_scores = [sum(w * value for w, value in zip(row, x)) for row in router]
        chosen = _top(predicted_scores, k)
        oracle = _top(teacher_scores, k)
        exact_top1 += int(chosen[0] == oracle[0])
        chosen_outputs = {i: _project(matrix[i], x) for i in chosen}
        executed_rows += sum(len(values) for values in chosen_outputs.values())
        for i, ref in enumerate(dense):
            output = chosen_outputs.get(i, [0.0] * ROWS_PER_SHARD)
            total_energy += sum(v * v for v in ref)
            learned_error += sum((a - b) ** 2 for a, b in zip(ref, output))
            if i not in oracle:
                oracle_error += sum(v * v for v in ref)
            if i >= k:
                fixed_error += sum(v * v for v in ref)
    dense_macs = SHARDS * ROWS_PER_SHARD * FEATURES
    router_macs = SHARDS * FEATURES
    selected_macs = k * ROWS_PER_SHARD * FEATURES
    return {
        "status": "synthetic_research_only", "seed": seed,
        "train_samples": train_count, "heldout_samples": test_count,
        "matrix_shape": [SHARDS * ROWS_PER_SHARD, FEATURES],
        "shards": SHARDS, "selected_shards_per_sample": k,
        "heldout_top1_agreement_with_dense_teacher": exact_top1 / test_count,
        "learned_relative_squared_error": learned_error / total_energy,
        "oracle_relative_squared_error": oracle_error / total_energy,
        "fixed_shards_relative_squared_error": fixed_error / total_energy,
        "selected_rows_actually_computed_for_routed_path": executed_rows,
        "dense_matrix_multiply_adds_per_sample": dense_macs,
        "selected_matrix_multiply_adds_per_sample": selected_macs,
        "router_multiply_adds_per_sample": router_macs,
        "estimated_combined_multiply_add_ratio": (selected_macs + router_macs) / dense_macs,
        "counting_scope": "one toy matrix plus linear router; excludes all other model work and evaluation-only dense/oracle passes",
        "warning": "structured synthetic data; not a language model, latency benchmark, or evidence of retained knowledge",
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--seed", type=int, default=7)
    parser.add_argument("--train-samples", type=int, default=256)
    parser.add_argument("--heldout-samples", type=int, default=128)
    parser.add_argument("--top-k", type=int, default=1)
    args = parser.parse_args()
    try:
        print(json.dumps(run_experiment(args.seed, args.train_samples, args.heldout_samples, args.top_k), indent=2))
    except ValueError as exc:
        parser.error(str(exc))


if __name__ == "__main__":
    main()
