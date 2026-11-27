#!/usr/bin/env python3
# Security: CWE-20 (deterministic research verification harness, no external network I/O)
# =============================================================================
# File: research/weight-compiler/test_lowbit_outside_engine_study.py
# Purpose: pins `UNX-RSH-05`'s study (`lowbit_outside_engine_study.py`): the
#          ggml f16 conversions, the verbatim quantisers, the golden capture,
#          the exact row padding, and the comparison's both-numbers structure.
# Run: python3 research/weight-compiler/test_lowbit_outside_engine_study.py
# =============================================================================

from __future__ import annotations

import struct
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import fidelity_and_bridge_harness as H  # noqa: E402
import lowbit_dit_study as DIT  # noqa: E402
import lowbit_outside_engine_study as S  # noqa: E402


class TestGgmlF16(unittest.TestCase):
    def test_known_values(self):
        self.assertEqual(S.ggml_fp32_to_fp16(0.75), 0x3A00)
        self.assertEqual(S.ggml_fp16_to_fp32(0x3A00), 0.75)
        self.assertEqual(S.ggml_fp32_to_fp16(0.0), 0x0000)
        self.assertEqual(S.ggml_fp16_to_fp32(0x8000), -0.0)
        self.assertEqual(S.ggml_fp32_to_fp16(1.0), 0x3C00)

    def test_round_trip_over_lcg_values(self):
        raw = H._lcg(202605291, 256)
        values = [(v - 0.5) * 2.0 for v in raw] + [0.25, -3.5, 1024.0, 6.1e-5, -0.125]
        for v in values:
            bits = S.ggml_fp32_to_fp16(v)
            self.assertEqual(H.f16_bits_to_f32(bits), S.ggml_fp16_to_fp32(bits))
            # Half-precision rounding loses bits but the value round-trips
            # through f16 within its precision.
            back = S.ggml_fp16_to_fp32(bits)
            self.assertLessEqual(abs(back - v) / max(1e-12, abs(v)), 1e-3)

    def test_subnormal_handled(self):
        # A tiny value below the smallest normal half (6.1e-5): the golden
        # bit-trick path (denormalized_value) must agree with the harness.
        v = 3.05e-5  # half-subnormal territory
        bits = S.ggml_fp32_to_fp16(v)
        self.assertGreater(bits, 0)
        self.assertLess(bits, 0x0400)
        self.assertAlmostEqual(S.ggml_fp16_to_fp32(bits), H.f16_bits_to_f32(bits), places=15)


class TestQuantisers(unittest.TestCase):
    def test_q8_0_block_layout_and_scales(self):
        row = [0.5 * (i - 16) for i in range(32)]
        blocks = S.quantize_row_q8_0_ref(row)
        self.assertEqual(len(blocks), 1)
        d_bits, qs = blocks[0]
        amax = max(abs(v) for v in row)
        self.assertEqual(d_bits, S.ggml_fp32_to_fp16(amax / 127))
        self.assertEqual(len(qs), 32)
        # The amax element is -8.0 (the row spans -8..+7.5), so the top
        # NEGATIVE level is hit exactly; +7.5 lands at 119.
        self.assertIn(-127, qs)
        self.assertEqual(max(qs), 119)

    def test_q4_0_asymmetric_offset_and_clamp(self):
        # A single-sign block never reaches the MIN(15) clamp (the dominant
        # sign is baked into d); a MIXED block with a negative dominant and a
        # positive near-max value does: x/d reaches ~+8 → int8(16.5) → clamp.
        row = [8.0] * 32
        d_bits, qs = S.quantize_row_q4_0_ref(row)[0]
        d = S.ggml_fp16_to_fp32(d_bits)
        self.assertEqual(d, -1.0)  # d = max / -8 = -1 (positive dominant)
        deq = S.dequantize_row_q4_0([(d_bits, qs)])
        # q = int8(-8 + 8.5) = 0 → x0 = 0 - 8 = -8 → -8 * d = 8.0: the offset
        # arithmetic lands the amax element back on 8.0 exactly.
        self.assertEqual(deq[0], -8 * d)
        self.assertEqual(deq[0], 8.0)
        mixed = [7.9 if i % 2 == 0 else -8.0 for i in range(32)]
        _, qs_mixed = S.quantize_row_q4_0_ref(mixed)[0]
        nibbles = [n for b in qs_mixed for n in (b & 0x0F, b >> 4)]
        self.assertIn(15, nibbles)  # the clamp fired
        self.assertTrue(all(n <= 15 for n in nibbles))

    def test_zero_row_quantises_to_an_exact_zero_block(self):
        z = [0.0] * 32
        d_bits, qs = S.quantize_row_q8_0_ref(z)[0]
        self.assertEqual(d_bits, 0)
        self.assertEqual(set(qs), {0})
        self.assertEqual(S.dequantize_row_q8_0([(d_bits, qs)]), [0.0] * 32)
        d4, qs4 = S.quantize_row_q4_0_ref(z)[0]
        # d = max / -8 = 0.0 / -8 = NEGATIVE zero in C (0x8000) - faithfully
        # transcribed; the dequant multiplies exact-zero ints by it.
        self.assertEqual(d4, 0x8000)
        self.assertEqual(set(qs4), {0x88})  # q = int8(0 + 8.5) = 8 → nibble 8
        self.assertEqual(S.dequantize_row_q4_0([(d4, qs4)]), [0.0] * 32)

    def test_row_padding_is_exact(self):
        short = [0.3, -0.7, 1.1] * 5  # 15 values
        padded = S._pad_row(short, 32)
        self.assertEqual(len(padded), 32)
        deq = S.dequantize_row_q8_0(S.quantize_row_q8_0_ref(padded))
        self.assertEqual(deq[15:], [0.0] * 17)  # the pads come back exactly zero

    def test_matrix_quantisation_preserves_shape(self):
        mat = DIT.W_ADA  # 192 x 16 - rows shorter than 32
        for variant in ("q8_0", "q4_0", "tq1_0"):
            q = S.quantise_matrix_outside(mat, variant)
            self.assertEqual(len(q), 192)
            self.assertEqual(len(q[0]), 16)
            for row, orig in zip(q, mat):
                self.assertEqual(len(row), len(orig))


class TestGoldenCapture(unittest.TestCase):
    def test_c_golden_bytes_reproduced(self):
        self.assertEqual(S.golden_checks(), [])

    def test_capture_covers_edge_vectors(self):
        names = {e["name"] for e in S.GOLDEN_CAPTURE}
        self.assertEqual(names, {"lcg", "pos8", "neg8", "zeros"})


class TestComparison(unittest.TestCase):
    def test_same_models_literally(self):
        # The comparison must quantise the SAME matrices the earlier studies
        # measured: the module attributes, imported, not copies of them.
        built = S.dit_variants()
        self.assertEqual(set(built["q4_0"].keys()), {"W_QKV", "W_ADA", "W_MLP1", "W_MLP2"})
        self.assertEqual(built["q8_0"]["W_QKV"], S.quantise_matrix_outside(DIT.W_QKV, "q8_0"))

    def test_both_engines_present_with_bpw(self):
        study = S.run_study()
        for task in ("dit", "asr"):
            engines = {v["engine"] for v in study["comparison"][task]["variants"].values()}
            self.assertEqual(engines, {"nexus", "llama.cpp"})
            for v in study["comparison"][task]["variants"].values():
                self.assertIn("bits_per_weight", v)

    def test_measured_verdicts_match_the_reported_table(self):
        study = S.run_study()
        dit = study["comparison"]["dit"]["variants"]
        self.assertEqual(dit["q8_0"]["verdict"], "meets the budget")
        self.assertEqual(dit["q4_0"]["verdict"], "does not meet the budget")
        self.assertEqual(dit["tq1_0"]["verdict"], "does not meet the budget")
        asr = study["comparison"]["asr"]["variants"]
        self.assertEqual(asr["q8_0"]["verdict"], "meets the budget")
        self.assertEqual(asr["q4_0"]["verdict"], "meets the budget")
        self.assertEqual(asr["tq1_0"]["verdict"], "does not meet the budget")
        self.assertEqual(asr["reference-f32"]["wer"], 0.0)

    def test_golden_self_check_passes(self):
        self.assertEqual(S.self_check(), [])


if __name__ == "__main__":
    unittest.main()
