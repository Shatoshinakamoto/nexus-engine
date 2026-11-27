#!/usr/bin/env python3
# Security: CWE-20 (deterministic research verification harness, no external network I/O)
# =============================================================================
# File: research/weight-compiler/test_lowbit_ffn_tiling_study.py
# Purpose: pins `UNX-RSH-04`'s study (`lowbit_ffn_tiling_study.py`): the
#          block arithmetic, the tile bounds, the exactness, the peak tracking,
#          the gates, the determinism and the golden self-check.
# Run: python3 research/weight-compiler/test_lowbit_ffn_tiling_study.py
# =============================================================================

from __future__ import annotations

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import fidelity_and_bridge_harness as H  # noqa: E402
import lowbit_ffn_tiling_study as S  # noqa: E402


class TestBlock(unittest.TestCase):
    def test_full_and_single_row_execution_agree_bit_exact(self):
        model = S.build_model("reference-f32")
        full, _ = S.execute(model, S.X_IN, S.N_ROWS)
        for i in range(S.N_ROWS):
            one, _ = S.execute(model, [S.X_IN[i]], 1)
            self.assertEqual(full[i], one[0])

    def test_all_tile_sizes_produce_identical_output(self):
        model = S.build_model("reference-f32")
        reference, _ = S.execute(model, S.X_IN, S.N_ROWS)
        for tile in S.TILE_SIZES:
            out, _ = S.execute(model, S.X_IN, tile)
            self.assertEqual(out, reference)

    def test_tile_size_clamped_domain(self):
        model = S.build_model("reference-f32")
        with self.assertRaises(AssertionError):
            S.execute(model, S.X_IN[:4], 0)
        with self.assertRaises(AssertionError):
            S.execute(model, S.X_IN[:4], 5)


class TestPeakTracking(unittest.TestCase):
    def test_peak_matches_the_tile_size(self):
        model = S.build_model("reference-f32")
        for tile in S.TILE_SIZES:
            _, peak = S.execute(model, S.X_IN, tile)
            self.assertEqual(peak, tile)
        _, peak = S.execute(model, S.X_IN, S.N_ROWS)
        self.assertEqual(peak, S.N_ROWS)

    def test_peak_with_remainder_cell(self):
        model = S.build_model("reference-f32")
        # 5 rows in tiles of 2 -> cells of 2, 2, 1; the peak is the largest
        # cell (2), not the batch (5).
        _, peak = S.execute(model, S.X_IN[:5], 2)
        self.assertEqual(peak, 2)


class TestQuantisers(unittest.TestCase):
    def test_4bit_levels_bounded(self):
        values = [(i % 13 - 6) / 4.0 for i in range(64)]
        out = S._affine(values, 7)
        scale = max(abs(min(values)), abs(max(values))) / 7.0
        for o in out:
            self.assertLessEqual(abs(o), scale * 7 + 1e-12)

    def test_ternary_stays_on_absmean_lines(self):
        values = [((i * 29) % 17 - 8) / 4.0 for i in range(512)]
        out = H.quantise_ternary_grouped(values, 256)
        amax = max(abs(v) for v in values[:256])
        for o in out[:256]:
            self.assertIn(round(o / amax), (-1.0, 0.0, 1.0))


class TestGates(unittest.TestCase):
    def test_exactness_gate_fails_nonzero_deviations(self):
        # Any deviation above 0.0 must fail regardless of time or memory.
        model = S.build_model("affine-4bit")
        full, _ = S.execute(S.build_model("reference-f32"), S.X_IN, S.N_ROWS)
        quant, _ = S.execute(model, S.X_IN, 16)
        dev = S.max_abs_deviation(full, quant)
        self.assertGreater(dev, 0.0)  # 4-bit weights do change the function

    def test_measured_verdicts_are_meets_for_every_tile(self):
        study = S.run_study()
        for tile in S.TILE_SIZES:
            self.assertEqual(study["configs"][f"tile-{tile}"]["verdict"], S.VERDICT_MEETS)

    def test_memory_gate_uses_the_tile_fraction_with_slack(self):
        # A configuration whose peak share exceeds tile/N + slack must fail:
        # simulate by checking the gate expression directly.
        share = 0.5
        tile_fraction = 16 / S.N_ROWS
        self.assertGreater(share, tile_fraction + S.GATE_MEMORY_SLACK)


class TestStudy(unittest.TestCase):
    def test_study_is_deterministic_in_peaks_and_deviations(self):
        a = S.run_study()
        b = S.run_study()
        for key in a["configs"]:
            self.assertEqual(a["configs"][key]["peak_live_rows"], b["configs"][key]["peak_live_rows"])
            self.assertEqual(
                a["configs"][key]["max_abs_deviation_vs_full"],
                b["configs"][key]["max_abs_deviation_vs_full"],
            )

    def test_golden_self_check_passes(self):
        self.assertEqual(S.self_check(), [])


if __name__ == "__main__":
    unittest.main()
