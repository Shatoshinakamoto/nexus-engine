#!/usr/bin/env python3
"""Tests for `research/weight-compiler/fidelity_and_bridge_harness.py`.

Covers the two roadmap deliverables the harness measures:
  - `UNX-FMT-13`: the lossless GGML `TQ1_0`/`TQ2_0` <-> NEXUS
    `Ternary2BitGrouped` bridge (golden C-captured blocks and bit-exact
    round-trips), mirroring `crates/nexus-ollama/src/ggml_ternary_bridge.rs`.
  - `UNX-RSH-01`: per-modality fidelity measures on deterministic synthetic
    references whose recorded golden values the harness must reproduce.

Security: pure stdlib, no file or network input; malformed GGML blocks must fail
closed (CWE-20).

Run: python3 research/weight-compiler/test_fidelity_and_bridge_harness.py
"""
from __future__ import annotations

import json
import math
import random
import struct
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))

import fidelity_and_bridge_harness as H  # noqa: E402

HARNESS = Path(__file__).with_name("fidelity_and_bridge_harness.py")


class F16CodecTests(unittest.TestCase):
    def test_binary16_matches_the_struct_oracle(self) -> None:
        # `struct`'s 'e' format is the native IEEE-754 binary16 oracle.
        rng = random.Random(20261126)
        for _ in range(2000):
            bits = rng.randrange(0, 0x10000)
            if (bits & 0x7C00) == 0x7C00:
                continue  # inf/nan handled separately below
            want = struct.unpack("<e", struct.pack("<H", bits))[0]
            got = H.f16_bits_to_f32(bits)
            self.assertEqual(got, want, hex(bits))
        for _ in range(2000):
            bits = rng.randrange(0, 0x10000)
            if (bits & 0x7C00) == 0x7C00:
                continue
            v = struct.unpack("<e", struct.pack("<H", bits))[0]
            self.assertEqual(H.f32_to_f16_bits(v), bits, f"{v!r}")

    def test_infinities_and_zero_are_signed(self) -> None:
        self.assertTrue(math.isinf(H.f16_bits_to_f32(0x7C00)))
        self.assertTrue(math.isnan(H.f16_bits_to_f32(0x7C01)))
        self.assertEqual(H.f32_to_f16_bits(float("inf")), 0x7C00)
        self.assertEqual(H.f32_to_f16_bits(float("-inf")), 0xFC00)
        self.assertEqual(H.f32_to_f16_bits(0.0), 0x0000)
        self.assertEqual(H.f32_to_f16_bits(-0.0), 0x8000)
        # Overflow saturates to infinity (Rust `f32_to_f16` behaviour).
        self.assertEqual(H.f32_to_f16_bits(70000.0), 0x7C00)


class GoldenBlockTests(unittest.TestCase):
    """The C-captured golden blocks (gcc-compiled `ggml-quants.c`)."""

    def test_golden_blocks_decode_reencode_and_requantise_bit_exactly(self) -> None:
        study = H.run_bridge_study()
        for ty in ("TQ1_0", "TQ2_0"):
            block = study["golden_blocks"][ty]
            self.assertTrue(block["decode_encode_bit_exact"], ty)
            self.assertTrue(block["requantise_fixed_point"], ty)
            self.assertTrue(block["all_trits_ternary"], ty)
            self.assertEqual(block["block_bytes"], 54 if ty == "TQ1_0" else 66, ty)
            self.assertEqual(block["scale_f32"], 0.75, ty)
            self.assertEqual(block["scale_bits_hex"], "0x3a00", ty)

    def test_decoded_trits_are_exactly_ternary(self) -> None:
        for ty, hx in (("TQ1_0", H.TQ1_0_HEX), ("TQ2_0", H.TQ2_0_HEX)):
            golden = bytes.fromhex(hx)
            unpack = H.unpack_tq1_0_block if ty == "TQ1_0" else H.unpack_tq2_0_block
            trits, d = unpack(golden)
            self.assertEqual(len(trits), 256)
            self.assertTrue(all(t in (-1, 0, 1) for t in trits))
            self.assertTrue(math.isfinite(d) and d > 0)

    def test_malformed_blocks_fail_closed(self) -> None:
        # CWE-20: reserved TQ2_0 2-bit code 0b11 must be rejected. qs[0] with low
        # bits 0b11 means the first decoded element would be the non-ternary +2.
        bad = bytes([0x03]) + bytes.fromhex(H.TQ2_0_HEX)[1:]
        with self.assertRaises(ValueError):
            H.unpack_tq2_0_block(bad)
        # Non-finite f16 scale must be rejected.
        with_nan = bytearray(bytes.fromhex(H.TQ1_0_HEX))
        struct.pack_into("<H", with_nan, 52, 0x7C01)
        with self.assertRaises(ValueError):
            H.unpack_tq1_0_block(bytes(with_nan))
        # Wrong block length must be rejected.
        with self.assertRaises(ValueError):
            H.unpack_tq1_0_block(bytes.fromhex(H.TQ1_0_HEX)[:-1])
        with self.assertRaises(ValueError):
            H.unpack_tq2_0_block(bytes.fromhex(H.TQ2_0_HEX)[:-1])

    def test_quantiser_rejects_non_256_multiple(self) -> None:
        with self.assertRaises(ValueError):
            H.quantize_tq1_0([0.0] * 255)
        with self.assertRaises(ValueError):
            H.quantize_tq2_0([0.0] * 257)

    def test_non_finite_inputs_become_zero_trits(self) -> None:
        blk = [0.0] * 256
        blk[0] = float("nan")
        blk[1] = float("inf")
        raw = H.quantize_tq2_0(blk)
        trits, d = H.unpack_tq2_0_block(raw)
        self.assertEqual(trits[0], 0)
        self.assertEqual(trits[1], 0)

    def test_zero_block_gets_zero_scale_and_zero_trits(self) -> None:
        raw = H.quantize_tq1_0([0.0] * 256)
        trits, d = H.unpack_tq1_0_block(raw)
        self.assertEqual(d, 0.0)
        self.assertTrue(all(t == 0 for t in trits))


class BridgeRoundtripTests(unittest.TestCase):
    def test_matrix_roundtrip_is_bit_exact_and_lossless_for_both_group_sizes(self) -> None:
        study = H.run_bridge_study()
        for key, rep in study["matrix_roundtrip"].items():
            self.assertTrue(rep["reexport_bit_exact"], key)
            self.assertTrue(rep["is_exact_lossless"], key)
            self.assertEqual(rep["max_scale_abs_error"], 0.0, key)
            self.assertEqual(rep["max_dequant_abs_deviation"], 0.0, key)
        self.assertEqual(study["max_dequant_abs_deviation_overall"], 0.0)

    def test_nexus_layout_dequantises_identically_to_ggml(self) -> None:
        rows, cols = 2, 512
        weights = H.build_study_matrix(rows, cols)
        for ty in ("TQ1_0", "TQ2_0"):
            raw = H.quantize_tq1_0(weights) if ty == "TQ1_0" else H.quantize_tq2_0(weights)
            for gs in (128, 256):
                nexus = H.transcode_ggml_to_nexus(ty, raw, rows, cols, gs)
                deq = nexus.dequantize()
                block_bytes = 54 if ty == "TQ1_0" else 66
                unpack = H.unpack_tq1_0_block if ty == "TQ1_0" else H.unpack_tq2_0_block
                expected: list[float] = []
                for blk in range(rows * (cols // 256)):
                    trits, d = unpack(raw[blk * block_bytes : (blk + 1) * block_bytes])
                    expected.extend(H.dequantize_block(trits, d))
                self.assertEqual(len(deq), len(expected))
                self.assertTrue(
                    all(abs(a - b) == 0.0 for a, b in zip(deq, expected)),
                    f"{ty} group {gs}",
                )

    def test_distinct_128_group_scales_refused_when_lossless_required(self) -> None:
        rows, cols = 1, 256
        raw = H.quantize_tq1_0(H.build_study_matrix(rows, cols))
        nexus = H.transcode_ggml_to_nexus("TQ1_0", raw, rows, cols, 128)
        nexus.scales[0] = 0.5
        nexus.scales[1] = 0.25
        with self.assertRaises(ValueError):
            H.transcode_nexus_to_ggml(nexus, "TQ1_0", require_lossless=True)
        back, exact, err = H.transcode_nexus_to_ggml(nexus, "TQ1_0", require_lossless=False)
        self.assertFalse(exact)
        self.assertGreater(err, 0.0)

    def test_density_matches_the_rust_encoding_registry(self) -> None:
        density = H.run_bridge_study()["density"]
        # TQ1_0 = 54*8/256 = 1.6875; TQ2_0 = 66*8/256 = 2.0625.
        self.assertEqual(density["TQ1_0"]["ggml_bits_per_weight"], 1.6875)
        self.assertEqual(density["TQ2_0"]["ggml_bits_per_weight"], 2.0625)
        # `describe_encoding("nexus:ternary-2bit-grouped")` reports 2.25 bpw
        # (group size 128), which these numbers must stay consistent with.
        self.assertEqual(density["TQ1_0"]["nexus_group_128_bits_per_weight"], 2.25)
        self.assertEqual(density["TQ1_0"]["nexus_group_256_bits_per_weight"], 2.125)

    def test_bridge_dimensions_are_validated(self) -> None:
        with self.assertRaises(ValueError):
            H.transcode_ggml_to_nexus("TQ1_0", bytes(54), 1, 128, 256)  # cols % 256 != 0
        with self.assertRaises(ValueError):
            H.transcode_ggml_to_nexus("TQ1_0", bytes(108), 1, 256, 256)  # wrong byte count
        with self.assertRaises(ValueError):
            H.transcode_ggml_to_nexus("TQ1_0", bytes(54), 1, 256, 100)  # bad group size


class Rsh01MeasureTests(unittest.TestCase):
    def setUp(self) -> None:
        self.report = H.run_rsh01_measures()

    def test_measures_exist_per_modality(self) -> None:
        declared = self.report["measures_per_modality"]
        for mod, keys in declared.items():
            got = self.report["measures"][
                {
                    "image": "image_64x64",
                    "video": "video_2x64x64",
                    "speech": "speech_24x16",
                    "recurrent_state": "recurrent_state_d8_t48",
                }[mod]
            ]
            for k in keys:
                self.assertIn(k, got)

    def test_8bit_passes_and_ternary_fails_the_honest_gate(self) -> None:
        for mod in ("image_64x64", "video_2x64x64", "speech_24x16", "recurrent_state_d8_t48"):
            self.assertEqual(self.report["measures"][mod]["verdict_8bit"], "PASS", mod)
            # Page 05 section 11: aggressive quantisation on non-text decoders
            # shows visible or audible damage (and recurrent state drifts);
            # the harness must say so.
            self.assertEqual(self.report["measures"][mod]["verdict_ternary"], "FAIL", mod)

    def test_recurrent_state_study_is_deterministic_and_honest(self) -> None:
        # Same seeds must give the same trajectory metrics twice.
        a = H.run_recurrent_state_study()
        b = H.run_recurrent_state_study()
        self.assertEqual(a, b)
        # The 8-bit state stays inside the gate; ternary drift is recorded,
        # not hidden ("does not meet the budget" is a valid P7 outcome).
        self.assertLessEqual(a["final_state_relative_error_8bit"], 0.01)
        self.assertGreaterEqual(a["final_state_cosine_8bit"], 0.9999)
        self.assertGreater(a["final_state_relative_error_ternary"], 0.01)
        self.assertTrue(math.isfinite(a["final_state_relative_error_ternary"]))

    def test_reference_results_are_reproducible(self) -> None:
        # "Done when": the harness reproduces a reference result.
        self.assertEqual(H.self_check(), [])

    def test_measures_are_finite_and_in_range(self) -> None:
        image = self.report["measures"]["image_64x64"]
        self.assertTrue(0.0 < image["ssim_8bit"] <= 1.0)
        self.assertTrue(math.isfinite(image["psnr_db_8bit"]))
        speech = self.report["measures"]["speech_24x16"]
        self.assertTrue(0.0 <= speech["spectral_convergence_8bit"] < 1.0)


class CliTests(unittest.TestCase):
    def test_self_check_cli_exits_zero(self) -> None:
        completed = subprocess.run(
            [sys.executable, str(HARNESS), "--self-check"],
            check=False, capture_output=True, text=True,
        )
        self.assertEqual(completed.returncode, 0, completed.stdout + completed.stderr)
        self.assertIn("SELF-CHECK OK", completed.stdout)

    def test_report_cli_writes_json(self) -> None:
        with tempfile.TemporaryDirectory(prefix="nexus-harness-") as temp:
            out = Path(temp) / "fmt13_report.json"
            completed = subprocess.run(
                [sys.executable, str(HARNESS), "--report", str(out)],
                check=False, capture_output=True, text=True,
            )
            self.assertEqual(completed.returncode, 0, completed.stdout + completed.stderr)
            report = json.loads(out.read_text(encoding="utf-8"))
            self.assertEqual(report["harness"], "fidelity_and_bridge_harness")
            self.assertIn("verdict", report)
            self.assertIn("measures", report)
            self.assertIn("golden_checks_pass", report)


if __name__ == "__main__":
    unittest.main(verbosity=2)
