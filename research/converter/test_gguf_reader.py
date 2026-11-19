#!/usr/bin/env python3
"""File: research/converter/test_gguf_reader.py
Security: Exercises malformed GGUF input handling (CWE-20).

Purpose: Tests for the GGUF reader/dequantiser. Every container used here is
build by the test itself, so the suite has no external fixtures and runs offline.

Run: python3 research/converter/test_gguf_reader.py
"""

from __future__ import annotations

import struct
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import gguf_reader as G  # noqa: E402


# ---------------------------------------------------------------------------
# Tiny GGUF writer used only by the tests
# ---------------------------------------------------------------------------

def _string(text: str) -> bytes:
    raw = text.encode("utf-8")
    return struct.pack("<Q", len(raw)) + raw


def _kv_str(key: str, value: str) -> bytes:
    return _string(key) + struct.pack("<I", 8) + _string(value)


def _kv_u32(key: str, value: int) -> bytes:
    return _string(key) + struct.pack("<I", 4) + struct.pack("<I", value)


def build_gguf(tensors, metadata=(), alignment=32):
    """tensors: list of (name, dims, type_id, payload_bytes)."""
    header = G.GGUF_MAGIC + struct.pack("<I", 3)
    header += struct.pack("<Q", len(tensors)) + struct.pack("<Q", len(metadata))
    for kv in metadata:
        header += kv
    offset = 0
    data = b""
    infos = b""
    for name, dims, type_id, payload in tensors:
        infos += _string(name) + struct.pack("<I", len(dims))
        for dim in dims:
            infos += struct.pack("<Q", dim)
        infos += struct.pack("<I", type_id) + struct.pack("<Q", offset)
        pad = (-len(payload)) % alignment
        data += payload + b"\x00" * pad
        offset += len(payload) + pad
    body = header + infos
    pad = (-len(body)) % alignment
    return body + b"\x00" * pad + data


def write(tmpdir, name, blob):
    path = Path(tmpdir) / name
    path.write_bytes(blob)
    return path


class ReaderTests(unittest.TestCase):
    def test_parses_header_metadata_and_tensor_table(self):
        blob = build_gguf(
            [("token_embd.weight", (4, 2), G.F32, struct.pack("<8f", *range(8)))],
            metadata=[_kv_str("general.architecture", "llama"), _kv_str("general.name", "tiny"), _kv_u32("general.alignment", 32)],
        )
        with tempfile.TemporaryDirectory() as tmp:
            gguf = G.read_gguf(write(tmp, "tiny.gguf", blob))
        self.assertEqual(gguf.version, 3)
        self.assertEqual(gguf.architecture, "llama")
        self.assertEqual(gguf.name, "tiny")
        self.assertEqual(len(gguf.tensors), 1)
        info = gguf.tensors[0]
        self.assertEqual(info.dims, (4, 2))
        self.assertEqual(info.n_elements, 8)
        self.assertEqual(info.type_name, "F32")

    def test_rejects_non_gguf_and_truncated_files(self):
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(G.GgufError):
                G.read_gguf(write(tmp, "bad.bin", b"NOTGGUF" + b"\x00" * 32))
            good = build_gguf([("w", (64,), G.F32, struct.pack("<64f", *range(64)))])
            with self.assertRaises(G.GgufError):
                G.read_gguf(write(tmp, "cut.gguf", good[: len(good) - 64]))

    def test_f32_and_f16_dequantise_exactly(self):
        f32 = struct.pack("<4f", 0.5, -1.5, 2.25, 0.0)
        f16 = struct.pack("<4e", 0.5, -1.5, 2.25, 0.0)
        self.assertEqual(G.dequantize(f32, G.F32), [0.5, -1.5, 2.25, 0.0])
        self.assertEqual(G.dequantize(f16, G.F16), [0.5, -1.5, 2.25, 0.0])

    def test_q8_0_block_scaling(self):
        payload = struct.pack("<e", 0.5) + struct.pack("<32b", *[1] * 16 + [-2] * 16)
        values = G.dequantize(payload, G.Q8_0)
        self.assertEqual(len(values), 32)
        self.assertEqual(values[0], 0.5)
        self.assertEqual(values[-1], -1.0)

    def test_q4_0_nibble_order(self):
        # 16 bytes of 0x31 -> low nibbles 1, high nibbles 3; d = 1.0
        payload = struct.pack("<e", 1.0) + bytes([0x31] * 16)
        values = G.dequantize(payload, G.Q4_0)
        self.assertEqual(len(values), 32)
        self.assertEqual(values[:16], [-7.0] * 16)   # (1 - 8)
        self.assertEqual(values[16:], [-5.0] * 16)   # (3 - 8)

    def test_q4_k_superblock_layout(self):
        d = struct.pack("<e", 1.0)
        dmin = struct.pack("<e", 0.0)
        # scales: sub-blocks 0-3 => 1, mins 0; bytes 8-11 => low nibble 1 (sub 4-7 => 1)
        scales = bytes([1, 1, 1, 1, 0, 0, 0, 0, 1, 1, 1, 1])
        quants = bytes([0x53] * 128)  # low nibble 3, high nibble 5
        values = G.dequantize(d + dmin + scales + quants, G.Q4_K)
        self.assertEqual(len(values), 256)
        # per 32-byte chunk: 32 low-nibble values, then 32 high-nibble values
        self.assertEqual(values[:32], [3.0] * 32)
        self.assertEqual(values[32:64], [5.0] * 32)
        self.assertEqual(values[64:96], [3.0] * 32)
        self.assertEqual(values[-32:], [5.0] * 32)

    def test_unsupported_type_is_explicit(self):
        with self.assertRaises(G.UnsupportedType):
            G.dequantize(b"\x00" * 210, G.Q6_K)

    def test_describe_reports_quantizability(self):
        blob = build_gguf([
            ("a", (32,), G.Q8_0, struct.pack("<e", 1.0) + bytes(32)),
            ("b", (256,), G.Q6_K, bytes(210)),
        ])
        with tempfile.TemporaryDirectory() as tmp:
            desc = G.read_gguf(write(tmp, "mixed.gguf", blob)).describe()
        self.assertEqual(desc["tensors"], 2)
        self.assertEqual(desc["types"], {"Q8_0": 1, "Q6_K": 1})
        self.assertFalse(desc["quantizable"])
        self.assertEqual(desc["unsupported_types"], ["Q6_K"])


class TernaryTests(unittest.TestCase):
    def test_absmean_thresholds_match_the_definition(self):
        alpha, trits, reconstructed = G.ternary_quantise([1.0, 0.1, -1.0, 0.0])
        self.assertAlmostEqual(alpha, 0.525)
        self.assertEqual(trits, [1, 0, -1, 0])
        self.assertEqual(reconstructed[0], alpha)

    def test_pack_unpack_round_trip(self):
        trits = [1, 0, -1, 1, 0, 0, -1, -1, 1]
        packed = G.pack_trits(trits)
        self.assertEqual(len(packed), 3, "four trits per byte")
        self.assertEqual(G.unpack_trits(packed, len(trits)), trits)

    def test_fidelity_is_one_for_a_perfect_match(self):
        result = G.fidelity([1.0, 2.0], [1.0, 2.0])
        self.assertAlmostEqual(result["cosine"], 1.0, places=5)
        self.assertEqual(result["mse"], 0.0)

    def test_convert_file_reports_sparsity_and_skips(self):
        q8 = struct.pack("<e", 0.25) + struct.pack("<32b", *([4] * 32))
        blob = build_gguf(
            [("w", (32,), G.Q8_0, q8), ("unsupported", (256,), G.Q6_K, bytes(210))],
            metadata=[_kv_str("general.architecture", "llama")],
        )
        with tempfile.TemporaryDirectory() as tmp:
            report = G.convert_file(write(tmp, "m.gguf", blob), max_tensors=4)
        self.assertEqual(report["describe"]["architecture"], "llama")
        self.assertEqual(len(report["tensors"]), 1)
        tensor = report["tensors"][0]
        self.assertEqual(tensor["name"], "w")
        self.assertEqual(tensor["elements"], 32)
        self.assertEqual(tensor["sparsity"], 0.0, "all values are > threshold")
        self.assertEqual(tensor["packed_bytes"], 8)
        self.assertGreater(tensor["fidelity"]["cosine"], 0.99)
        self.assertEqual(report["skipped"], [{"name": "unsupported", "type": "Q6_K"}])


if __name__ == "__main__":
    unittest.main(verbosity=2)
