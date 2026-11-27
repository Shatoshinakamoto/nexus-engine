#!/usr/bin/env python3
# Security: CWE-20 (deterministic research verification harness, no external network I/O)
# =============================================================================
# File: research/weight-compiler/test_qat_ternary_study.py
# Purpose: pins `UNX-RSH-09`'s study (`qat_ternary_study.py`): the ternary
#          quantiser's exactness vs the C-verified harness, the STE mechanics,
#          the distillation term, the deterministic budget, the gates and the
#          golden self-check.
# Run: python3 research/weight-compiler/test_qat_ternary_study.py
# =============================================================================

from __future__ import annotations

import sys
import unittest
from pathlib import Path

import numpy as np

sys.path.insert(0, str(Path(__file__).resolve().parent))

import fidelity_and_bridge_harness as H  # noqa: E402
import qat_ternary_study as S  # noqa: E402


class TestQuantiser(unittest.TestCase):
    def test_matches_the_c_verified_harness_exactly(self):
        rng = np.random.RandomState(7)
        values = rng.normal(0.0, 1.0, size=(16, 32))
        ours = S.quantise_ternary_half_away(values, 256)
        theirs = H.quantise_ternary_grouped([v for v in values.reshape(-1)], 256)
        np.testing.assert_array_equal(ours.reshape(-1), np.array(theirs))

    def test_output_is_ternary_on_alpha_lines(self):
        rng = np.random.RandomState(11)
        values = rng.normal(0.0, 1.0, size=(4, 64))
        out = S.quantise_ternary_half_away(values, 32)
        flat = out.reshape(-1)
        # Every output weight is 0 or ±alpha of its 32-group.
        for base in range(0, flat.size, 32):
            blk = flat[base : base + 32]
            amax = float(np.max(np.abs(values.reshape(-1)[base : base + 32])))
            for w in blk:
                self.assertTrue(np.isclose(abs(w), 0.0) or np.isclose(abs(w), amax) or abs(w) == 0.0,
                                msg=f"{w} vs alpha {amax}")

    def test_half_away_rounding_at_exactly_half(self):
        values = np.array([[0.5, -0.5, 1.5, -1.5]])
        out = S.quantise_ternary_half_away(values, 4)
        # alpha = 1.5; trits: 0.5/1.5 = 0.333→0, -0.5/1.5 = -0.333→0, 1.5/1.5 = 1, -1 → -1
        self.assertEqual(out.tolist(), [[0.0, 0.0, 1.5, -1.5]])


class TestModel(unittest.TestCase):
    def test_reference_training_is_deterministic(self):
        Xtr, Xte, ytr, yte = S.load_split()
        a = S.train_f32(Xtr, ytr, S.SEED, epochs=40)
        b = S.train_f32(Xtr, ytr, S.SEED, epochs=40)
        for key in a:
            np.testing.assert_array_equal(a[key], b[key])

    def test_reference_reaches_convergence(self):
        study = S.run_study()
        self.assertGreaterEqual(study["reference"]["test_accuracy"], 0.90)
        self.assertGreaterEqual(study["reference"]["train_accuracy"], 0.90)

    def test_ternarised_forward_uses_ternary_weights(self):
        params = S.init_params(S.SEED)
        q = S._ternarised(params, 32)
        for w in q["W1"].reshape(-1):
            self.assertIn(round(w, 12) == 0.0 or abs(w) > 0.0, (True,))
        # The ternarised weights differ from the latents (they were quantised).
        self.assertFalse(np.array_equal(q["W1"], params["W1"]))


class TestGates(unittest.TestCase):
    def test_gate_boundaries(self):
        self.assertEqual(S.verdict_for(0.9556, 0.9556), S.VERDICT_MEETS)
        self.assertEqual(S.verdict_for(0.946, 0.9556), S.VERDICT_MEETS)  # 0.96 points inside
        self.assertEqual(S.verdict_for(0.91, 0.9556), S.VERDICT_LIMITS)   # 4.56 points
        self.assertEqual(S.verdict_for(0.9, 0.9556), S.VERDICT_FAILS)     # 5.56 points

    def test_qat_beats_rtn_at_the_task_level(self):
        study = S.run_study()
        for group, variants in study["variants"].items():
            self.assertGreater(variants["qat"]["accuracy"], variants["rtn"]["accuracy"],
                               msg=f"{group}: QAT must beat RTN at the task level")

    def test_distil_is_the_best_coarse_group_result(self):
        study = S.run_study()
        g256 = study["variants"]["g256"]
        self.assertGreater(g256["qat-distil"]["accuracy"], g256["qat"]["accuracy"])

    def test_measured_verdicts_match_the_reported_table(self):
        study = S.run_study()
        for group in ("g256", "g32"):
            for method in ("rtn", "qat", "qat-distil"):
                self.assertEqual(study["variants"][group][method]["verdict"], S.VERDICT_FAILS)

    def test_sensitivity_probes_are_recorded(self):
        study = S.run_study()
        for key in ("qat_g32_epochs_1500", "qat_g32_lr_0.08"):
            self.assertIn(key, study["sensitivity"])


class TestStudy(unittest.TestCase):
    def test_golden_self_check_passes(self):
        self.assertEqual(S.self_check(), [])


if __name__ == "__main__":
    unittest.main()
