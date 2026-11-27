#!/usr/bin/env python3
# Security: CWE-20 (deterministic research verification harness, no external network I/O)
# =============================================================================
# File: research/weight-compiler/test_retrieval_fidelity_measure.py
# Purpose: pins `UNX-RSH-07`'s supporting retrieval measure
#          (`retrieval_fidelity_measure.py`): the corpus determinism, the
#          ground-truth machinery, the quantisers, the gates and the golden
#          self-check.
# Run: python3 research/weight-compiler/test_retrieval_fidelity_measure.py
# =============================================================================

from __future__ import annotations

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import fidelity_and_bridge_harness as H  # noqa: E402
import retrieval_fidelity_measure as M  # noqa: E402


class TestCorpus(unittest.TestCase):
    def test_corpus_is_deterministic_and_unit_normalised(self):
        a, qa = M.build_corpus()
        b, qb = M.build_corpus()
        self.assertEqual(a, b)
        self.assertEqual(qa, qb)
        for v in a:
            self.assertAlmostEqual(sum(x * x for x in v), 1.0, places=10)
        self.assertEqual(len(a), M.CORPUS)
        self.assertEqual(len(qa), M.QUERIES)

    def test_ground_truth_top_k_is_sorted_by_similarity(self):
        corpus, queries = M.build_corpus()
        q = queries[0]
        top = M._top_k(corpus, q, M.TOP_K)
        sims = [M._cosine(corpus[i], q) for i in top]
        self.assertEqual(sims, sorted(sims, reverse=True))
        # The best neighbour's cosine must beat a random index's.
        self.assertGreater(sims[0], M._cosine(corpus[-1], q))


class TestQuantisers(unittest.TestCase):
    def test_affine_matches_the_shared_transform(self):
        vec = [(i % 9 - 4) / 5.0 for i in range(64)]
        self.assertEqual(M._affine(vec, 127), M.quantise_vector(vec, "affine-8bit"))

    def test_ternary_matches_the_c_verified_harness(self):
        vec = [((i * 37) % 23 - 11) / 7.0 for i in range(64)]
        self.assertEqual(M.quantise_vector(vec, "ternary-absmean-g32"),
                         H.quantise_ternary_grouped(vec, 32))
        self.assertEqual(M.quantise_vector(vec, "ternary-absmean-g256"),
                         H.quantise_ternary_grouped(vec, 256))


class TestGates(unittest.TestCase):
    def test_gate_boundaries(self):
        self.assertEqual(M.verdict_for(1.0), M.VERDICT_MEETS)
        self.assertEqual(M.verdict_for(M.GATE_RECALL_MEETS), M.VERDICT_MEETS)
        self.assertEqual(M.verdict_for(0.9), M.VERDICT_LIMITS)
        self.assertEqual(M.verdict_for(0.7), M.VERDICT_FAILS)

    def test_measured_verdicts_match_the_reported_table(self):
        study = M.run_measure()
        self.assertEqual(study["variants"]["affine-8bit"]["verdict"], M.VERDICT_MEETS)
        self.assertEqual(study["variants"]["affine-4bit"]["verdict"], M.VERDICT_FAILS)
        self.assertEqual(study["variants"]["ternary-absmean-g32"]["verdict"], M.VERDICT_FAILS)
        self.assertEqual(study["variants"]["ternary-absmean-g256"]["verdict"], M.VERDICT_FAILS)

    def test_8bit_recall_above_4bit(self):
        study = M.run_measure()
        self.assertGreater(study["variants"]["affine-8bit"]["mean_recall_at_10"],
                           study["variants"]["affine-4bit"]["mean_recall_at_10"])


class TestStudy(unittest.TestCase):
    def test_golden_self_check_passes(self):
        self.assertEqual(M.self_check(), [])


if __name__ == "__main__":
    unittest.main()
