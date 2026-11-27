#!/usr/bin/env python3
# Security: CWE-20 (deterministic research verification harness, no external network I/O)
# =============================================================================
# File: research/weight-compiler/test_lowbit_asr_study.py
# Purpose: pins `UNX-RSH-03`'s study (`lowbit_asr_study.py`): the embedding
#          construction, the CTC layout, the decode, the metrics, the gates,
#          the determinism and the golden self-check.
# Run: python3 research/weight-compiler/test_lowbit_asr_study.py
# =============================================================================

from __future__ import annotations

import math
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import lowbit_asr_study as S  # noqa: E402


class TestConstruction(unittest.TestCase):
    def test_letter_embeddings_are_orthonormal(self):
        letters = [ch for ch in S.VOCAB if ch != S.SEP]
        for i, a in enumerate(letters):
            self.assertAlmostEqual(sum(v * v for v in S.EMB[a]), 1.0, places=10)
            for b in letters[i + 1:]:
                dot = sum(x * y for x, y in zip(S.EMB[a], S.EMB[b]))
                self.assertLess(abs(dot), 1e-9)

    def test_blank_frame_decodes_blank(self):
        logits = S.ctc_logits(S.quantised_model("reference-f32"),
                              [[0.0] * S.DIM for _ in range(S.FRAMES)])
        self.assertEqual(S.greedy_ctc(logits), "")

    def test_ctc_layout_separates_repeated_letters(self):
        # "BEEF" must survive: every token frame is followed by a blank frame.
        frames = S.utterance_frames(("BEEF",))
        self.assertEqual(len(frames), S.FRAMES)
        seq = ["B", "E", "E", "F"]
        for i, ch in enumerate(seq):
            base = frames[2 * i]
            dot = sum(a * b for a, b in zip(base, S.EMB[ch]))
            self.assertGreater(dot, 0.9)
            self.assertEqual(frames[2 * i + 1], [0.0] * S.DIM)

    def test_reference_model_decodes_every_utterance_exactly(self):
        decoded = S.decode_all(S.quantised_model("reference-f32"))
        self.assertEqual(decoded, S.reference_transcripts())
        self.assertEqual(S.wer_cer(decoded, S.reference_transcripts()), (0.0, 0.0))


class TestMetrics(unittest.TestCase):
    def test_levenshtein_matches_known_distances(self):
        self.assertEqual(S.levenshtein(list("kitten"), list("sitting")), 3)
        self.assertEqual(S.levenshtein(list("abc"), list("abc")), 0)
        self.assertEqual(S.levenshtein(list(""), list("ab")), 2)
        self.assertEqual(S.levenshtein(list("ab"), list("")), 2)

    def test_wer_counts_wrong_words_and_cer_wrong_characters(self):
        refs = ["AB CD", "EF"]
        self.assertEqual(S.wer_cer(["AB CD", "EF"], refs), (0.0, 0.0))
        wer, cer = S.wer_cer(["AB XX", "EF"], refs)
        self.assertAlmostEqual(wer, 1 / 3)
        self.assertAlmostEqual(cer, 2 / 7)

    def test_cer_bounded_dp_cap(self):
        long_a = list("a" * 100)
        long_b = list("b" * 100)
        self.assertEqual(S.levenshtein(long_a, long_b, cap=16), 16)
        # Short inputs are unaffected by the cap.
        self.assertEqual(S.levenshtein(list("ab"), list("ba"), cap=1), 1)


class TestGates(unittest.TestCase):
    def test_gate_boundaries(self):
        self.assertEqual(S.verdict_for(0.0, 0.0), S.VERDICT_MEETS)
        self.assertEqual(S.verdict_for(S.GATE_WER_PASS, S.GATE_CER_PASS), S.VERDICT_MEETS)
        self.assertEqual(S.verdict_for(0.2, 0.2), S.VERDICT_LIMITS)
        self.assertEqual(S.verdict_for(0.5, 0.1), S.VERDICT_FAILS)
        self.assertEqual(S.verdict_for(0.1, 0.5), S.VERDICT_FAILS)

    def test_measured_verdicts_match_the_reported_table(self):
        study = S.run_study()
        self.assertEqual(study["variants"]["affine-8bit"]["verdict"], S.VERDICT_MEETS)
        self.assertEqual(study["variants"]["affine-4bit"]["verdict"], S.VERDICT_MEETS)
        self.assertEqual(study["variants"]["ternary-absmean-g256"]["verdict"], S.VERDICT_FAILS)


class TestStudy(unittest.TestCase):
    def test_decode_is_deterministic_and_finite(self):
        model = S.quantised_model("affine-8bit")
        a = S.decode_all(model)
        b = S.decode_all(model)
        self.assertEqual(a, b)
        frames = S.utterance_frames(S.UTTERANCES[0])
        logits = S.ctc_logits(model, frames)
        for row in logits:
            for v in row:
                self.assertTrue(math.isfinite(v))

    def test_quality_ordering_4bit_at_least_as_good_as_ternary(self):
        study = S.run_study()
        self.assertLessEqual(study["variants"]["affine-4bit"]["wer"],
                             study["variants"]["ternary-absmean-g256"]["wer"])
        self.assertLessEqual(study["variants"]["affine-4bit"]["cer"],
                             study["variants"]["ternary-absmean-g256"]["cer"])

    def test_golden_self_check_passes(self):
        self.assertEqual(S.self_check(), [])


if __name__ == "__main__":
    unittest.main()
