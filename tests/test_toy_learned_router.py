"""Tests for the bounded synthetic shard-router research fixture.
Security: Exercise input and resource limits (CWE-20, CWE-400).
"""
from __future__ import annotations

import importlib.util
import unittest
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / "research/shard-routing/toy_learned_router.py"
SPEC = importlib.util.spec_from_file_location("toy_learned_router", SCRIPT)
assert SPEC is not None and SPEC.loader is not None
router = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(router)


class ToyLearnedRouterTests(unittest.TestCase):
    def test_heldout_teacher_parity_and_cost_on_constructed_specialists(self) -> None:
        report = router.run_experiment(seed=7, train_count=256, test_count=64, k=1)
        self.assertEqual(report, router.run_experiment(seed=7, train_count=256, test_count=64, k=1))
        self.assertEqual(report["status"], "synthetic_research_only")
        self.assertGreater(report["heldout_top1_agreement_with_dense_teacher"], 0.90)
        self.assertLess(report["learned_relative_squared_error"], report["fixed_shards_relative_squared_error"])
        self.assertGreaterEqual(report["learned_relative_squared_error"] + 1e-12, report["oracle_relative_squared_error"])
        self.assertEqual(report["selected_rows_actually_computed_for_routed_path"], 64 * 16)
        self.assertEqual(report["selected_matrix_multiply_adds_per_sample"], 16 * 32)
        self.assertEqual(report["router_multiply_adds_per_sample"], 8 * 32)
        self.assertEqual(report["estimated_combined_multiply_add_ratio"], (512 + 256) / 4096)

    def test_select_all_matches_dense_but_router_adds_overhead(self) -> None:
        report = router.run_experiment(seed=1, train_count=32, test_count=8, k=8)
        self.assertAlmostEqual(report["learned_relative_squared_error"], 0.0)
        self.assertEqual(report["selected_rows_actually_computed_for_routed_path"], 8 * 8 * 16)
        self.assertGreater(report["estimated_combined_multiply_add_ratio"], 1.0)

    def test_invalid_inputs_fail_closed(self) -> None:
        for kwargs in ({"k": 0}, {"k": 9}, {"test_count": 0}, {"train_count": 1001}, {"seed": -1}, {"seed": 2**32}, {"k": True}):
            with self.subTest(kwargs=kwargs), self.assertRaises(ValueError):
                router.run_experiment(**kwargs)


if __name__ == "__main__":
    unittest.main()
