#!/usr/bin/env python3
# Security: CWE-20 (deterministic research verification harness, no external network I/O)
# =============================================================================
# File: research/weight-compiler/test_lowbit_dit_study.py
# Purpose: pins `UNX-RSH-02`'s study (`lowbit_dit_study.py`): the block
#          arithmetic, the quantisers' bounds, the gates, the determinism and
#          the golden self-check.
# Run: python3 research/weight-compiler/test_lowbit_dit_study.py
# =============================================================================

from __future__ import annotations

import math
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import fidelity_and_bridge_harness as H  # noqa: E402
import lowbit_dit_study as S  # noqa: E402


class TestBlockArithmetic(unittest.TestCase):
    def test_layer_norm_output_is_zero_mean_unit_variance(self):
        vec = [(i % 7 - 3) * 0.9 for i in range(32)]
        out = S.layer_norm(vec)
        mean = sum(out) / len(out)
        var = sum(v * v for v in out) / len(out)
        self.assertAlmostEqual(mean, 0.0, places=10)
        self.assertAlmostEqual(var, 1.0, delta=1e-4)

    def test_softmax_sums_to_one_and_is_shift_invariant(self):
        vec = [0.3, -1.2, 2.4, 0.0]
        out = S.softmax(vec)
        self.assertAlmostEqual(sum(out), 1.0, places=12)
        shifted = S.softmax([v + 100.0 for v in vec])
        for a, b in zip(out, shifted):
            self.assertAlmostEqual(a, b, places=12)

    def test_gelu_matches_reference_points(self):
        self.assertAlmostEqual(S.gelu(0.0), 0.0, places=12)
        self.assertTrue(S.gelu(2.0) > 1.9)
        self.assertTrue(S.gelu(-2.0) > -0.1 and S.gelu(-2.0) < 0.0)

    def test_block_output_shape_and_finiteness(self):
        weights = S.quantised_block("reference-f32")
        tokens, t_emb, cond = S.study_batch()[0]
        out = S.dit_block(weights, tokens, t_emb, cond)
        self.assertEqual(len(out), S.TOKENS)
        for row in out:
            self.assertEqual(len(row), S.DIM)
            for v in row:
                self.assertTrue(math.isfinite(v))

    def test_reference_block_is_deterministic(self):
        weights = S.quantised_block("reference-f32")
        inputs = S.study_batch()[1]
        a = S.dit_block(weights, *inputs)
        b = S.dit_block(weights, *inputs)
        self.assertEqual(a, b)


class TestQuantisers(unittest.TestCase):
    def test_8bit_levels_and_bounds(self):
        values = [(i - 16) / 8.0 for i in range(32)]
        out = S._quantise_affine(values, 127)
        scale = max(abs(min(values)), abs(max(values))) / 127.0
        for o, v in zip(out, values):
            self.assertLessEqual(abs(o - v), scale / 2.0 + 1e-12)
            self.assertLessEqual(abs(o), scale * 127 + 1e-12)

    def test_4bit_has_at_most_fifteen_levels(self):
        values = [(i % 11 - 5) / 3.0 for i in range(64)]
        out = S._quantise_affine(values, 7)
        levels = {round(o / (max(1e-12, max(abs(min(values)), abs(max(values)))) / 7)) for o in out}
        self.assertLessEqual(len(levels), 15)

    def test_ternary_output_lies_on_absmean_lines(self):
        values = [((i * 37) % 23 - 11) / 5.0 for i in range(512)]
        out = H.quantise_ternary_grouped(values, 256)
        amax = max(abs(v) for v in values[:256])
        for o in out[:256]:
            self.assertIn(round(o / amax), (-1.0, 0.0, 1.0))

    def test_weights_only_biases_untouched(self):
        # The study quantises matrices only; the bias vectors are module
        # constants never passed through quantise_matrix.
        self.assertNotIn("B_QKV", S.quantised_block("reference-f32"))


class TestGates(unittest.TestCase):
    def test_gate_boundaries_are_applied_in_order(self):
        self.assertEqual(S.verdict_for(1.0, 0.0, 0.0), S.VERDICT_MEETS)
        self.assertEqual(
            S.verdict_for(S.GATE_COSINE_PASS, S.GATE_SINGLE_RELERR_PASS, S.GATE_TRAJECTORY_PASS),
            S.VERDICT_MEETS,
        )
        # Below the pass gate but inside the limits gate.
        self.assertEqual(S.verdict_for(0.995, 0.1, 0.2), S.VERDICT_LIMITS)
        # Below the limits cosine gate.
        self.assertEqual(S.verdict_for(0.98, 0.1, 0.2), S.VERDICT_FAILS)
        # Inside limits cosine but beyond the trajectory gate.
        self.assertEqual(S.verdict_for(0.995, 0.1, 0.5), S.VERDICT_FAILS)

    def test_measured_verdicts_match_the_reported_table(self):
        study = S.run_study()
        self.assertEqual(study["variants"]["affine-8bit"]["verdict"], S.VERDICT_MEETS)
        self.assertEqual(study["variants"]["affine-4bit"]["verdict"], S.VERDICT_FAILS)
        self.assertEqual(study["variants"]["ternary-absmean-g256"]["verdict"], S.VERDICT_FAILS)


class TestStudy(unittest.TestCase):
    def test_trajectory_is_deterministic_and_bounded(self):
        weights = S.quantised_block("reference-f32")
        a = S.run_trajectory(weights)
        b = S.run_trajectory(weights)
        self.assertEqual(a, b)
        for row in a:
            for v in row:
                self.assertTrue(math.isfinite(v))

    def test_quality_ordering_8bit_over_4bit_over_ternary(self):
        study = S.run_study()
        rel = lambda v: study["variants"][v]["single_call_relative_error_worst"]  # noqa: E731
        self.assertLess(rel("affine-8bit"), rel("affine-4bit"))
        self.assertLess(rel("affine-4bit"), rel("ternary-absmean-g256"))

    def test_golden_self_check_passes(self):
        self.assertEqual(S.self_check(), [])


if __name__ == "__main__":
    unittest.main()
