#!/usr/bin/env python3
# =============================================================================
# File: research/weight-compiler/fidelity_and_bridge_harness.py
# Security: NIST SP 800-53 SI-10, CWE-20, CWE-1333 (constant embedded signals, fail-closed TQ2_0 reserved code rejection).
# Purpose: Research harness for two roadmap deliverables that must be measured,
#          not asserted:
#          1. `UNX-FMT-13` — a study of the lossless bridge between the upstream
#             GGML ternary block types (`TQ1_0` id 34, 54 B / 256 trits, and
#             `TQ2_0` id 35, 66 B / 256 trits) and the NEXUS native
#             `Ternary2BitGrouped` / `GroupedTernaryMatrix` layout (2-bit codes
#             `00`=0, `01`=+1, `10`=-1, f32 group scales, group size 128 or 256).
#             The Rust side of the same bridge is
#             `crates/nexus-ollama/src/ggml_ternary_bridge.rs`; this script
#             reproduces its arithmetic bit for bit in dependency-free Python so
#             the study's numbers are reproducible without a Rust toolchain.
#          2. `UNX-RSH-01` — a fidelity harness for non-text components with
#             measures per modality (image, video, speech), each measured on a
#             deterministic synthetic reference that the harness must reproduce
#             from recorded golden values ("Done when": the harness reproduces a
#             reference result).
# Inputs:  Nothing external by default: every reference signal is generated from
#          fixed integer constants inside this file. The two GGML golden blocks
#          (`TQ1_0_HEX`, `TQ2_0_HEX`) were captured from `ggml-quants.c` compiled
#          with gcc and are embedded as hex.
# Outputs: A JSON fidelity/bridge report (stdout with `--study`, a file with
#          `--report PATH`) and `--self-check`, which exits non-zero unless the
#          recomputed measures match the recorded golden values.
# Trust Boundaries: None for `--study`/`--self-check` (no file input). `--report`
#          writes only inside the path the caller passes.
# Security Controls:
#   - NIST SP 800-53 SI-10: all external-looking state is a constant embedded
#     here; no network, no subprocess, no dynamic imports.
#   - CWE-20: GGML block decode rejects the reserved `TQ2_0` 2-bit code `0b11`
#     and non-finite binary16 scales, mirroring the Rust bridge fail-closed.
#   - CWE-1333 / reproducibility: golden values are stored to full float repr and
#     compared with exact/relative tolerances, never with string truncation.
# Dependencies: Python 3.8+ standard library only (numpy is NOT required).
# Usage:
#   python3 research/weight-compiler/fidelity_and_bridge_harness.py --study
#   python3 research/weight-compiler/fidelity_and_bridge_harness.py --report /tmp/fmt13.json
#   python3 research/weight-compiler/fidelity_and_bridge_harness.py --self-check
# =============================================================================

from __future__ import annotations

import argparse
import json
import math
import struct
import sys
from typing import Dict, List, Optional, Tuple

# -----------------------------------------------------------------------------
# Golden GGML blocks captured from the C reference (ggml-org/llama.cpp
# `ggml-quants.c`, compiled with gcc 12.2.0). Each is one block of 256 ternary
# weights: `TQ1_0` is 54 bytes, `TQ2_0` is 66 bytes. The same hex constants are
# asserted in `crates/nexus-ollama` (Stream 1 of the unified roadmap), so this
# harness and the Rust bridge decode identical bytes.
# -----------------------------------------------------------------------------
TQ1_0_HEX = (
    "456ccf456ccf456ccf456ccf456ccf456ccf456ccf456ccf456ccf456ccf456c94bb3194bb3194bb3194bb3194bb31943092bb30003a"
)
TQ2_0_HEX = (
    "18618618618618618618618618618618618618618618618618618618618618618618618618618618618618618618618618618618618618618618618618618618003a"
)

# NEXUS `TernaryValue` 2-bit codes (crates/nexus-ternary-kernels/src/lib.rs):
# 0b00 = 0, 0b01 = +1, 0b10 = -1. `0b11` decodes to Zero in NEXUS and is the
# reserved code in GGML `TQ2_0` (rejected fail-closed).
NEXUS_CODE_ZERO = 0b00
NEXUS_CODE_POS = 0b01
NEXUS_CODE_NEG = 0b10

POW3 = (1, 3, 9, 27, 81)


# -----------------------------------------------------------------------------
# IEEE-754 binary16 helpers (mirrors `quant.rs` `f16_to_f32` / `f32_to_f16`).
# Every result below is exactly representable in a double, so no rounding error
# is introduced before the explicit f16 rounding step.
# -----------------------------------------------------------------------------
def f16_bits_to_f32(h: int) -> float:
    sign = -1.0 if (h >> 15) & 1 else 1.0
    exp = (h >> 10) & 0x1F
    man = h & 0x3FF
    if exp == 0:
        if man == 0:
            return sign * 0.0
        return sign * man * 2.0 ** -24  # subnormal: man * 2^-10 * 2^-14
    if exp == 31:
        if man == 0:
            return sign * math.inf
        return math.nan
    return sign * (1.0 + man / 1024.0) * 2.0 ** (exp - 15)


def f32_to_f16_bits(value: float) -> int:
    """Round-to-nearest-even f32/double -> binary16 bits (mirrors `f32_to_f16`)."""
    if math.isnan(value):
        return 0x7E00
    sign = 0x8000 if (value < 0.0 or (value == 0.0 and math.copysign(1.0, value) < 0)) else 0
    x = abs(value)
    if math.isinf(x):
        return sign | 0x7C00
    if x == 0.0:
        return sign
    # Decompose into IEEE double exponent/mantissa.
    m, e = math.frexp(x)  # x = m * 2**e with 0.5 <= m < 1
    exp2 = e - 1  # unbiased exponent for the normalised form
    if exp2 >= 16:  # overflow -> infinity
        return sign | 0x7C00
    if exp2 >= -14:  # normal
        # 11-bit significand (10 stored): round the remaining bits RNE.
        val = x * 2.0 ** (10 - exp2)  # in [1024, 2048)
        rounded = _rne(val)
        if rounded >= 2048:  # rounding overflowed into the next exponent
            exp2 += 1
            val = x * 2.0 ** (10 - exp2)
            rounded = _rne(val)
        return sign | ((exp2 + 15) << 10) | (rounded - 1024)
    # Subnormal: value = man * 2^-24.
    val = x * 2.0 ** 24  # in [0, 1024)
    if val >= 1024:  # rounded up into the smallest normal (only possible for exp2 == -15)
        return sign | 0x0400
    rounded = _rne(val)
    return sign | rounded


def _rne(value: float) -> int:
    """Round-to-nearest-even of a non-negative float to an integer."""
    floor_v = math.floor(value)
    frac = value - floor_v
    if frac > 0.5:
        return floor_v + 1
    if frac < 0.5:
        return floor_v
    return floor_v + (floor_v & 1)


# -----------------------------------------------------------------------------
# GGML ternary block codec — mirrors `crates/nexus-ollama/src/ggml_ternary_bridge.rs`
# (`unpack_tq1_0_block`, `unpack_tq2_0_block`, `pack_trits_tq1_0`, `pack_trits_tq2_0`),
# which was verified against the compiled upstream C reference. The u8 wrapping
# multiplication in the `TQ1_0` digit extraction is semantic, not an accident:
# each digit is recovered as `(((p * 3**n) mod 256) * 3) >> 8`.
# -----------------------------------------------------------------------------
def unpack_tq1_0_block(block: bytes) -> Tuple[List[int], float]:
    if len(block) != 54:
        raise ValueError("TQ1_0 block must be 54 bytes")
    (d_bits,) = struct.unpack_from("<H", block, 52)
    d = f16_bits_to_f32(d_bits)
    if not math.isfinite(d):
        raise ValueError("non-finite f16 scale in TQ1_0 block")
    trits: List[int] = [0] * 256
    idx = 0
    for n in range(5):
        for m in range(32):
            q = (block[m] * POW3[n]) & 0xFF
            trits[idx] = ((q * 3) >> 8) - 1
            idx += 1
    for n in range(5):
        for m in range(16):
            q = (block[32 + m] * POW3[n]) & 0xFF
            trits[idx] = ((q * 3) >> 8) - 1
            idx += 1
    for n in range(4):
        for j in range(4):
            q = (block[48 + j] * POW3[n]) & 0xFF
            trits[idx] = ((q * 3) >> 8) - 1
            idx += 1
    return trits, d


def unpack_tq2_0_block(block: bytes) -> Tuple[List[int], float]:
    if len(block) != 66:
        raise ValueError("TQ2_0 block must be 66 bytes")
    (d_bits,) = struct.unpack_from("<H", block, 64)
    d = f16_bits_to_f32(d_bits)
    if not math.isfinite(d):
        raise ValueError("non-finite f16 scale in TQ2_0 block")
    trits: List[int] = [0] * 256
    idx = 0
    for half in range(2):
        base = half * 32
        for _l in range(4):
            for m in range(32):
                xi = (block[base + m] >> (_l * 2)) & 3
                if xi == 3:
                    raise ValueError("invalid reserved trit code 0b11 in TQ2_0 block")
                trits[idx] = xi - 1
                idx += 1
    return trits, d


def _pack5(values: List[int]) -> bytes:
    out = bytearray()
    for group in values:
        q = 0
        for xi in group:
            q = ((q * 3) + xi) & 0xFF
        out.append(((q << 8) + 242) // 243)
    return bytes(out)


def pack_trits_tq1_0(trits: List[int], d_bits: int) -> bytes:
    if len(trits) != 256:
        raise ValueError("TQ1_0 block holds exactly 256 trits")
    out = bytearray()
    # First 160 elements -> 32 bytes (5 trits per byte, stride 32).
    out += _pack5([[trits[m + n * 32] + 1 for n in range(5)] for m in range(32)])
    # Next 80 elements -> 16 bytes (stride 16).
    out += _pack5([[trits[160 + m + n * 16] + 1 for n in range(5)] for m in range(16)])
    # Final 16 elements -> 4 bytes (4 trits then one zero pad trit, stride 4).
    for j in range(4):
        q = 0
        for m in range(4):
            q = ((q * 3) + trits[240 + j + m * 4] + 1) & 0xFF
        q = (q * 3) & 0xFF
        out.append(((q << 8) + 242) // 243)
    out += struct.pack("<H", d_bits)
    return bytes(out)


def pack_trits_tq2_0(trits: List[int], d_bits: int) -> bytes:
    if len(trits) != 256:
        raise ValueError("TQ2_0 block holds exactly 256 trits")
    out = bytearray()
    for half in range(2):
        base = half * 128
        for m in range(32):
            q = 0
            for n in range(4):
                q |= (trits[base + m + n * 32] + 1) << (2 * n)
            out.append(q)
    out += struct.pack("<H", d_bits)
    return bytes(out)


def dequantize_block(trits: List[int], d: float) -> List[float]:
    return [t * d for t in trits]


# -----------------------------------------------------------------------------
# GGML ternary reference quantiser — mirrors `quant.rs` `quantize_tq1_0` /
# `quantize_tq2_0` (upstream `quantize_row_tq1_0_ref` / `quantize_row_tq2_0_ref`).
# Non-finite inputs are sanitised to 0.0 trits (CWE-20); zero-amax blocks emit
# zero trits with a zero scale (CWE-369).
# -----------------------------------------------------------------------------
def _round_half_away(value: float) -> int:
    """Mirrors Rust `f32::round` (half away from zero), used by the reference
    ternary quantiser; `_rne` is reserved for binary16 mantissa rounding."""
    if value >= 0.0:
        return math.floor(value + 0.5)
    return math.ceil(value - 0.5)


def _quant_trit(v: float, id_scale: float) -> int:
    if math.isfinite(v):
        return int(_clamp(float(_round_half_away(v * id_scale)), -1.0, 1.0))
    return 0


def _clamp(v: float, lo: float, hi: float) -> float:
    return lo if v < lo else hi if v > hi else v


def quantize_tq1_0(x: List[float]) -> bytes:
    if len(x) % 256 != 0:
        raise ValueError("TQ1_0 needs a multiple of 256 elements")
    out = bytearray()
    for base in range(0, len(x), 256):
        blk = x[base : base + 256]
        amax = max((abs(v) for v in blk if math.isfinite(v)), default=0.0)
        id_scale = 1.0 / amax if amax > 0.0 else 0.0
        d_bits = f32_to_f16_bits(amax)
        first = [_quant_trit(blk[m + n * 32], id_scale) for m in range(32) for n in range(5)]
        # The Rust encoder packs per byte (5 trits per byte, stride 32), so regroup.
        out += _pack5([[first[m * 5 + n] + 1 for n in range(5)] for m in range(32)])
        second = [_quant_trit(blk[160 + m + n * 16], id_scale) for m in range(16) for n in range(5)]
        out += _pack5([[second[m * 5 + n] + 1 for n in range(5)] for m in range(16)])
        for j in range(4):
            q = 0
            for m in range(4):
                q = ((q * 3) + _quant_trit(blk[240 + j + m * 4], id_scale) + 1) & 0xFF
            q = (q * 3) & 0xFF
            out.append(((q << 8) + 242) // 243)
        out += struct.pack("<H", d_bits)
    return bytes(out)


def quantize_tq2_0(x: List[float]) -> bytes:
    if len(x) % 256 != 0:
        raise ValueError("TQ2_0 needs a multiple of 256 elements")
    out = bytearray()
    for base in range(0, len(x), 256):
        blk = x[base : base + 256]
        amax = max((abs(v) for v in blk if math.isfinite(v)), default=0.0)
        id_scale = 1.0 / amax if amax > 0.0 else 0.0
        d_bits = f32_to_f16_bits(amax)
        for half in range(2):
            base_off = half * 128
            for m in range(32):
                q = 0
                for n in range(4):
                    xi = _quant_trit(blk[base_off + m + n * 32], id_scale) + 1
                    q |= (xi & 3) << (2 * n)
                out.append(q)
        out += struct.pack("<H", d_bits)
    return bytes(out)


# -----------------------------------------------------------------------------
# NEXUS `GroupedTernaryMatrix` model of `ggml_ternary_bridge.rs`
# (`transcode_ggml_ternary_to_nexus` / `transcode_nexus_to_ggml_ternary`).
# Layout: per row, `cols/4` bytes of packed 2-bit codes (code for column c lives
# in byte `c >> 2`, shift `(c & 3) * 2`), followed by a flat f32 scale table with
# one scale per (row, group) — the group size is 128 or 256.
# -----------------------------------------------------------------------------
class GroupedTernaryMatrix:
    def __init__(self, rows: int, cols: int, group_size: int, packed: bytes, scales: List[float]):
        if group_size not in (128, 256):
            raise ValueError("GroupedTernaryMatrix group_size must be 128 or 256")
        if rows <= 0 or cols <= 0 or cols % 256 != 0:
            raise ValueError("GGML ternary superblocks require cols % 256 == 0")
        groups_per_row = cols // group_size
        if len(scales) != rows * groups_per_row:
            raise ValueError("scales length mismatch")
        if len(packed) != rows * (cols // 4):
            raise ValueError("packed byte length mismatch")
        self.rows = rows
        self.cols = cols
        self.group_size = group_size
        self.packed = packed
        self.scales = scales

    def dequantize(self) -> List[float]:
        out: List[float] = []
        for r in range(self.rows):
            row = self.packed[r * (self.cols // 4) : (r + 1) * (self.cols // 4)]
            for g in range(self.cols // self.group_size):
                scale = self.scales[r * (self.cols // self.group_size) + g]
                for c in range(self.group_size):
                    col = g * self.group_size + c
                    code = (row[col >> 2] >> ((col & 3) * 2)) & 3
                    if code == NEXUS_CODE_POS:
                        out.append(scale)
                    elif code == NEXUS_CODE_NEG:
                        out.append(-scale)
                    else:
                        out.append(0.0)
        return out


def trit_to_nexus_code(trit: int) -> int:
    if trit == 0:
        return NEXUS_CODE_ZERO
    if trit == 1:
        return NEXUS_CODE_POS
    if trit == -1:
        return NEXUS_CODE_NEG
    raise ValueError(f"out-of-range GGML trit value {trit} (expected -1, 0, +1)")


def transcode_ggml_to_nexus(ty: str, data: bytes, rows: int, cols: int, group_size: int):
    """Mirrors `transcode_ggml_ternary_to_nexus` (UNX-FMT-13)."""
    block_bytes = 54 if ty == "TQ1_0" else 66
    unpack = unpack_tq1_0_block if ty == "TQ1_0" else unpack_tq2_0_block
    if rows <= 0 or cols <= 0 or cols % 256 != 0:
        raise ValueError("ternary bridge requires non-zero dims and cols % 256 == 0")
    if group_size not in (128, 256):
        raise ValueError("lossless GGML ternary bridge requires group_size 128 or 256")
    superblocks_per_row = cols // 256
    if len(data) != rows * superblocks_per_row * block_bytes:
        raise ValueError("GGML ternary byte size mismatch")
    row_packed_bytes = cols // 4
    packed = bytearray(rows * row_packed_bytes)
    scales: List[float] = []
    for r in range(rows):
        for sb in range(superblocks_per_row):
            blk_idx = r * superblocks_per_row + sb
            trits, scale = unpack(data[blk_idx * block_bytes : (blk_idx + 1) * block_bytes])
            scales.append(scale)
            if group_size == 128:
                scales.append(scale)  # duplicated across the two 128 sub-groups
            col_base = sb * 256
            for offset, trit in enumerate(trits):
                c = col_base + offset
                packed[r * row_packed_bytes + (c >> 2)] |= trit_to_nexus_code(trit) << ((c & 3) * 2)
    return GroupedTernaryMatrix(rows, cols, group_size, bytes(packed), scales)


def transcode_nexus_to_ggml(matrix: GroupedTernaryMatrix, ty: str, require_lossless: bool):
    """Mirrors `transcode_nexus_to_ggml_ternary` (UNX-FMT-13)."""
    block_bytes = 54 if ty == "TQ1_0" else 66
    if matrix.group_size not in (128, 256):
        raise ValueError("group_size must be 128 or 256")
    superblocks_per_row = matrix.cols // 256
    max_scale_abs_error = 0.0
    exact = True
    out = bytearray()
    for r in range(matrix.rows):
        groups_per_row = matrix.cols // matrix.group_size
        for sb in range(superblocks_per_row):
            if matrix.group_size == 256:
                merged = matrix.scales[r * groups_per_row + sb]
            else:
                s0 = matrix.scales[r * groups_per_row + sb * 2]
                s1 = matrix.scales[r * groups_per_row + sb * 2 + 1]
                if s0 != s1:
                    if require_lossless:
                        raise ValueError(
                            f"lossless TQ export refused at row {r} superblock {sb}: "
                            f"distinct 128-group scales ({s0} != {s1})"
                        )
                    exact = False
                    max_scale_abs_error = max(max_scale_abs_error, abs(s0 - s1))
                merged = 0.5 * (s0 + s1)
            if not math.isfinite(merged) or merged < 0.0:
                raise ValueError("GroupedTernaryMatrix contains negative or non-finite scale")
            d_bits = f32_to_f16_bits(merged)
            roundtrip = f16_bits_to_f32(d_bits)
            if matrix.group_size == 256:
                err = abs(roundtrip - merged)
                max_scale_abs_error = max(max_scale_abs_error, err)
                if err != 0.0:
                    exact = False
            row_packed_bytes = matrix.cols // 4
            row = matrix.packed[r * row_packed_bytes : (r + 1) * row_packed_bytes]
            col_base = sb * 256
            trits = [0] * 256
            for offset in range(256):
                c = col_base + offset
                code = (row[c >> 2] >> ((c & 3) * 2)) & 3
                if code == NEXUS_CODE_POS:
                    trits[offset] = 1
                elif code == NEXUS_CODE_NEG:
                    trits[offset] = -1
                else:
                    trits[offset] = 0
            if ty == "TQ1_0":
                out += pack_trits_tq1_0(trits, d_bits)
            else:
                out += pack_trits_tq2_0(trits, d_bits)
    return bytes(out), exact, max_scale_abs_error


# -----------------------------------------------------------------------------
# UNX-FMT-13 bridge study.
# -----------------------------------------------------------------------------
def bits_per_weight_ggml(ty: str) -> float:
    return (54 if ty == "TQ1_0" else 66) * 8.0 / 256.0


def bits_per_weight_nexus(cols_per_row: int, group_size: int) -> float:
    packed = 2.0
    scale_bits = 32.0 / group_size
    return packed + scale_bits


def build_study_matrix(rows: int = 4, cols: int = 256) -> List[float]:
    """Deterministic ternary-pattern matrix (same construction as the Rust
    integration test): row r carries trit pattern ((r*19 + c*11 + 2) % 3) - 1
    scaled by (r + 1) * 0.25."""
    weights: List[float] = []
    for r in range(rows):
        scale = (r + 1.0) * 0.25
        for c in range(cols):
            trit = ((r * 19 + c * 11 + 2) % 3) - 1
            weights.append(float(trit) * scale)
    return weights


def run_bridge_study() -> Dict:
    study: Dict = {"task_id": "UNX-FMT-13", "golden_blocks": {}, "matrix_roundtrip": {}, "density": {}}
    for ty, hex_str in (("TQ1_0", TQ1_0_HEX), ("TQ2_0", TQ2_0_HEX)):
        golden = bytes.fromhex(hex_str)
        unpack = unpack_tq1_0_block if ty == "TQ1_0" else unpack_tq2_0_block
        trits, d = unpack(golden)
        # 1. decode -> re-encode must be bit-identical.
        d_bits = struct.unpack_from("<H", golden, 52 if ty == "TQ1_0" else 64)[0]
        pack = pack_trits_tq1_0 if ty == "TQ1_0" else pack_trits_tq2_0
        repacked = pack(trits, d_bits)
        decode_encode_exact = repacked == golden
        # 2. fixed point: quantise the dequantised floats again -> same bytes.
        deq = dequantize_block(trits, d)
        requant = quantize_tq1_0(deq) if ty == "TQ1_0" else quantize_tq2_0(deq)
        requant_exact = requant == golden
        # 3. decode is ternary: every value is in {-1, 0, +1} x scale.
        ternary_clean = all(t in (-1, 0, 1) for t in trits)
        study["golden_blocks"][ty] = {
            "block_bytes": len(golden),
            "scale_f32": d,
            "scale_bits_hex": f"0x{d_bits:04x}",
            "decode_encode_bit_exact": decode_encode_exact,
            "requantise_fixed_point": requant_exact,
            "all_trits_ternary": ternary_clean,
        }
    # 4. Matrix round-trip through the NEXUS layout, both group sizes.
    rows, cols = 4, 256
    weights = build_study_matrix(rows, cols)
    max_dev_overall = 0.0
    for ty in ("TQ1_0", "TQ2_0"):
        raw = quantize_tq1_0(weights) if ty == "TQ1_0" else quantize_tq2_0(weights)
        for gs in (128, 256):
            nexus = transcode_ggml_to_nexus(ty, raw, rows, cols, gs)
            back, exact, scale_err = transcode_nexus_to_ggml(nexus, ty, require_lossless=True)
            bit_exact = back == raw
            ggml_deq: List[float] = []
            for blk in range(rows * (cols // 256)):
                trits, d = (unpack_tq1_0_block if ty == "TQ1_0" else unpack_tq2_0_block)(
                    raw[blk * (54 if ty == "TQ1_0" else 66) : (blk + 1) * (54 if ty == "TQ1_0" else 66)]
                )
                ggml_deq.extend(dequantize_block(trits, d))
            nexus_deq = nexus.dequantize()
            max_dev = max(abs(a - b) for a, b in zip(ggml_deq, nexus_deq))
            max_dev_overall = max(max_dev_overall, max_dev)
            study["matrix_roundtrip"][f"{ty}->nexus-g{gs}"] = {
                "source_bytes": len(raw),
                "nexus_packed_bytes": len(nexus.packed),
                "nexus_scale_count": len(nexus.scales),
                "reexport_bit_exact": bit_exact,
                "is_exact_lossless": bool(exact and bit_exact and scale_err == 0.0),
                "max_scale_abs_error": scale_err,
                "max_dequant_abs_deviation": max_dev,
            }
    # 5. Density table (bits per weight).
    for ty in ("TQ1_0", "TQ2_0"):
        study["density"][ty] = {
            "ggml_bits_per_weight": bits_per_weight_ggml(ty),
            "nexus_group_256_bits_per_weight": bits_per_weight_nexus(256, 256),
            "nexus_group_128_bits_per_weight": bits_per_weight_nexus(256, 128),
        }
    # Verdict (UNX-FMT-13 "Done when": report).
    golden_ok = all(
        v["decode_encode_bit_exact"] and v["requantise_fixed_point"] and v["all_trits_ternary"]
        for v in study["golden_blocks"].values()
    )
    roundtrip_ok = all(
        v["is_exact_lossless"] and v["max_dequant_abs_deviation"] == 0.0
        for v in study["matrix_roundtrip"].values()
    )
    study["verdict"] = (
        "PASS: the GGML TQ1_0/TQ2_0 <-> NEXUS Ternary2BitGrouped bridge is lossless — "
        "every trit and every f16 superblock scale survives a GGML -> NEXUS -> GGML "
        "transcode bit-for-bit, and dequantised f32 output is identical."
        if golden_ok and roundtrip_ok
        else "FAIL: bridge round-trip is not bit-exact; see matrix_roundtrip fields."
    )
    study["golden_checks_pass"] = golden_ok
    study["roundtrip_checks_pass"] = roundtrip_ok
    study["max_dequant_abs_deviation_overall"] = max_dev_overall
    return study


# -----------------------------------------------------------------------------
# UNX-RSH-01 fidelity measures per modality. All references are deterministic
# synthetic signals built from fixed constants (no numpy). Two candidates are
# measured per modality: an 8-bit uniform quantiser (near-lossless) and the
# ternary Absmean transform (per-group scale, round-to-nearest, exactly the
# weight-compiler's transform applied to signal amplitudes) — the honest
# "what would a native ternary encoding do here" number for the UNX-P7 gate.
# -----------------------------------------------------------------------------
LCG_A, LCG_C, LCG_M = 1103515245, 12345, 2**31


def _lcg(seed: int, count: int) -> List[float]:
    out = []
    x = seed
    for _ in range(count):
        x = (LCG_A * x + LCG_C) % LCG_M
        out.append(x / LCG_M)  # [0, 1)
    return out


def _psnr(ref: List[float], cand: List[float]) -> float:
    mse = sum((a - b) ** 2 for a, b in zip(ref, cand)) / len(ref)
    if mse == 0.0:
        return math.inf
    return 10.0 * math.log10(255.0 * 255.0 / mse)


def _ssim(ref: List[float], cand: List[float], width: int = 64, win: int = 8) -> float:
    """Global mean SSIM over non-overlapping `win x win` uniform windows."""
    l = 255.0
    c1 = (0.01 * l) ** 2
    c2 = (0.03 * l) ** 2
    total = 0.0
    windows = 0
    height = len(ref) // width
    for wy in range(0, height - win + 1, win):
        for wx in range(0, width - win + 1, win):
            mu_x = mu_y = 0.0
            n = win * win
            for dy in range(win):
                base = (wy + dy) * width + wx
                for dx in range(win):
                    mu_x += ref[base + dx]
                    mu_y += cand[base + dx]
            mu_x /= n
            mu_y /= n
            var_x = var_y = cov = 0.0
            for dy in range(win):
                base = (wy + dy) * width + wx
                for dx in range(win):
                    a = ref[base + dx] - mu_x
                    b = cand[base + dx] - mu_y
                    var_x += a * a
                    var_y += b * b
                    cov += a * b
            var_x /= n
            var_y /= n
            cov /= n
            total += ((2 * mu_x * mu_y + c1) * (2 * cov + c2)) / (
                (mu_x * mu_x + mu_y * mu_y + c1) * (var_x + var_y + c2)
            )
            windows += 1
    return total / windows


def _image_reference(width: int = 64, height: int = 64) -> List[float]:
    """Deterministic 8-bit-style luma reference: smooth sinusoids plus fixed LCG
    texture, clamped to [0, 255]."""
    noise = _lcg(0x4E455855, width * height)  # seed "NEXU"
    ref = []
    for y in range(height):
        for x in range(width):
            v = (
                128.0
                + 70.0 * math.sin(2.0 * math.pi * x / 32.0) * math.cos(2.0 * math.pi * y / 16.0)
                + 24.0 * (noise[y * width + x] - 0.5)
            )
            ref.append(_clamp(v, 0.0, 255.0))
    return ref


def quantise_uniform_8bit(values: List[float]) -> List[float]:
    return [float(round(v)) for v in values]


def quantise_affine_8bit(values: List[float]) -> List[float]:
    """Symmetric min/max affine 8-bit quantisation for signed weights (the
    per-tensor transform a compiler would use before dequantising back)."""
    if not values:
        return []
    lo, hi = min(values), max(values)
    scale = max(abs(lo), abs(hi))
    if scale <= 0.0:
        return [0.0 for _ in values]
    step = scale / 127.0
    out: List[float] = []
    for v in values:
        level = int(_rne(_clamp(v / step, -127.0, 127.0)))
        out.append(level * step)
    return out


def quantise_ternary_grouped(values: List[float], group: int = 256) -> List[float]:
    """Absmean RTN ternary transform, per contiguous group (weight-compiler
    transform applied to amplitudes)."""
    out: List[float] = []
    for base in range(0, len(values), group):
        blk = values[base : base + group]
        amax = max((abs(v) for v in blk), default=0.0)
        alpha = amax if amax > 0 else 1.0
        for v in blk:
            trit = int(_rne(_clamp(v / alpha, -1.0, 1.0)))
            out.append(float(trit) * alpha)
    return out


def _dft_magnitudes(frame: List[float], bins: List[int]) -> List[float]:
    n = len(frame)
    mags = []
    for k in bins:
        re = sum(frame[t] * math.cos(2.0 * math.pi * k * t / n) for t in range(n))
        im = sum(frame[t] * math.sin(2.0 * math.pi * k * t / n) for t in range(n))
        mags.append(math.hypot(re, im))
    return mags


def _speech_reference(frames: int = 24, n: int = 64, bins: int = 16) -> List[List[float]]:
    """Deterministic magnitude spectrogram: each frame is a sum of 4 sines with
    fixed amplitudes and a phase that advances per frame (a steady 'tone stack'),
    measured with a plain DFT at `bins` linearly spaced bin indexes."""
    bin_idx = [1 + 2 * b for b in range(bins)]
    spec: List[List[float]] = []
    for f in range(frames):
        phase = 0.7 * f
        frame = [
            0.9 * math.sin(2.0 * math.pi * 3.0 * t / n + phase)
            + 0.5 * math.sin(2.0 * math.pi * 7.0 * t / n + 1.1 + 0.31 * f)
            + 0.25 * math.sin(2.0 * math.pi * 13.0 * t / n + 2.2 + 0.13 * f)
            + 0.12 * math.sin(2.0 * math.pi * 21.0 * t / n + 0.4)
            for t in range(n)
        ]
        spec.append(_dft_magnitudes(frame, bin_idx))
    return spec


def _spectral_convergence(ref: List[List[float]], cand: List[List[float]]) -> float:
    num = math.sqrt(sum((a - b) ** 2 for rf, cf in zip(ref, cand) for a, b in zip(rf, cf)))
    den = math.sqrt(sum(a * a for rf in ref for a in rf))
    if den == 0.0:
        return 0.0
    return num / den


def _log_spectral_distance(ref: List[List[float]], cand: List[List[float]]) -> float:
    total = 0.0
    for rf, cf in zip(ref, cand):
        total += sum(
            (20.0 * math.log10(max(a, 1e-10) / 1e-10) - 20.0 * math.log10(max(b, 1e-10) / 1e-10)) ** 2
            for a, b in zip(rf, cf)
        ) / len(rf)
    return math.sqrt(total / len(ref))


def run_rsh01_measures() -> Dict:
    out: Dict = {"task_id": "UNX-RSH-01", "measures": {}, "measures_per_modality": {
        "image": [
            "psnr_db_8bit", "ssim_8bit", "psnr_db_ternary", "ssim_ternary",
            "verdict_8bit", "verdict_ternary",
        ],
        "video": [
            "frame_average_psnr_db_8bit", "frame_average_psnr_db_ternary",
            "verdict_8bit", "verdict_ternary",
        ],
        "speech": [
            "spectral_convergence_8bit", "log_spectral_distance_db_8bit",
            "spectral_convergence_ternary", "log_spectral_distance_db_ternary",
            "verdict_8bit", "verdict_ternary",
        ],
    }}
    # --- Image ------------------------------------------------------------
    ref = _image_reference()
    cand8 = quantise_uniform_8bit(ref)
    cand_t = quantise_ternary_grouped(ref, group=256)
    image = {
        "psnr_db_8bit": _psnr(ref, cand8),
        "ssim_8bit": _ssim(ref, cand8),
        "psnr_db_ternary": _psnr(ref, cand_t),
        "ssim_ternary": _ssim(ref, cand_t),
    }
    image["verdict_8bit"] = "PASS" if image["psnr_db_8bit"] >= 40.0 and image["ssim_8bit"] >= 0.99 else "FAIL"
    # Page 05 section 11: aggressive quantisation on image decoders shows visible
    # damage; a ternary-encoded image failing this gate is the expected honest
    # result that keeps non-text components passthrough until UNX-P7 measures them.
    image["verdict_ternary"] = (
        "PASS" if image["psnr_db_ternary"] >= 30.0 and image["ssim_ternary"] >= 0.90 else "FAIL"
    )
    out["measures"]["image_64x64"] = image

    # --- Video (frame-average PSNR over 2 deterministic frames) ------------
    base = _image_reference()
    frame0 = base
    frame1 = [
        _clamp(
            128.0
            + 70.0 * math.sin(2.0 * math.pi * x / 32.0) * math.cos(2.0 * math.pi * y / 16.0 + 0.4)
            + 24.0 * (n - 0.5),
            0.0,
            255.0,
        )
        for y in range(64)
        for x, n in zip(range(64), _lcg(0x56494445, 64))
    ]
    video = {
        "frame0_psnr_db_8bit": _psnr(frame0, quantise_uniform_8bit(frame0)),
        "frame1_psnr_db_8bit": _psnr(frame1, quantise_uniform_8bit(frame1)),
        "frame0_psnr_db_ternary": _psnr(frame0, quantise_ternary_grouped(frame0)),
        "frame1_psnr_db_ternary": _psnr(frame1, quantise_ternary_grouped(frame1)),
    }
    video["frame_average_psnr_db_8bit"] = 0.5 * (video["frame0_psnr_db_8bit"] + video["frame1_psnr_db_8bit"])
    video["frame_average_psnr_db_ternary"] = 0.5 * (video["frame0_psnr_db_ternary"] + video["frame1_psnr_db_ternary"])
    video["verdict_8bit"] = "PASS" if video["frame_average_psnr_db_8bit"] >= 40.0 else "FAIL"
    video["verdict_ternary"] = "PASS" if video["frame_average_psnr_db_ternary"] >= 30.0 else "FAIL"
    out["measures"]["video_2x64x64"] = video

    # --- Speech (magnitude spectrogram) ------------------------------------
    ref_spec = _speech_reference()
    flat = [v for row in ref_spec for v in row]
    spec8 = quantise_uniform_8bit(flat)
    spect = quantise_ternary_grouped(flat, group=16)  # per frame-column groups
    spec8_2d = [spec8[i * 16 : (i + 1) * 16] for i in range(len(ref_spec))]
    spect_2d = [spect[i * 16 : (i + 1) * 16] for i in range(len(ref_spec))]
    speech = {
        "spectral_convergence_8bit": _spectral_convergence(ref_spec, spec8_2d),
        "log_spectral_distance_db_8bit": _log_spectral_distance(ref_spec, spec8_2d),
        "spectral_convergence_ternary": _spectral_convergence(ref_spec, spect_2d),
        "log_spectral_distance_db_ternary": _log_spectral_distance(ref_spec, spect_2d),
    }
    speech["verdict_8bit"] = (
        "PASS" if speech["spectral_convergence_8bit"] <= 0.05 and speech["log_spectral_distance_db_8bit"] <= 1.0 else "FAIL"
    )
    speech["verdict_ternary"] = (
        "PASS" if speech["spectral_convergence_ternary"] <= 0.35 and speech["log_spectral_distance_db_ternary"] <= 6.0 else "FAIL"
    )
    out["measures"]["speech_24x16"] = speech

    # --- Recurrent state (`UNX-P7` component kind "recurrent state", AG-adjacent) ---
    # A deterministic linear-tanh recurrent cell h[t+1] = tanh(W_rec h[t] + W_in x[t])
    # rolled T steps from the same inputs with reference, 8-bit-affine and ternary
    # (absmean) weights. Measures how far the quantised STATE TRAJECTORY drifts,
    # which is the quality question for SSM/RNN-style components: small weight
    # errors compound over time, so weight-space PSNR does not answer it.
    out["measures"]["recurrent_state_d8_t48"] = run_recurrent_state_study()
    out["measures_per_modality"]["recurrent_state"] = [
        "final_state_relative_error_8bit", "final_state_cosine_8bit",
        "mean_step_relative_error_8bit", "final_state_relative_error_ternary",
        "final_state_cosine_ternary", "mean_step_relative_error_ternary",
        "verdict_8bit", "verdict_ternary",
    ]
    return out


def _matvec(mat: List[List[float]], vec: List[float]) -> List[float]:
    return [sum(row[i] * vec[i] for i in range(len(vec))) for row in mat]


def _relative_error(ref: List[float], cand: List[float]) -> float:
    denom = math.sqrt(sum(v * v for v in ref))
    if denom <= 0.0:
        return 0.0
    return math.sqrt(sum((a - b) ** 2 for a, b in zip(ref, cand))) / denom


def _cosine(a: List[float], b: List[float]) -> float:
    na = math.sqrt(sum(v * v for v in a))
    nb = math.sqrt(sum(v * v for v in b))
    if na <= 0.0 or nb <= 0.0:
        return 0.0
    return sum(x * y for x, y in zip(a, b)) / (na * nb)


def run_recurrent_state_study(
    dim: int = 8, inputs_dim: int = 4, steps: int = 48
) -> Dict:
    """State-trajectory fidelity of a quantised linear-tanh recurrent cell
    (`UNX-P7` recurrent-state study; the same gates style as the other
    modalities: an aggressive transform that drifts the state fails honestly)."""
    # Deterministic weights in a stable range (spectral behaviour kept mild so
    # tanh neither saturates flat nor explodes for the REFERENCE rollout).
    rec_vals = [2.0 * (v - 0.5) * 0.6 for v in _lcg(0x52524331, dim * dim)]   # seed "RRC1"
    in_vals = [2.0 * (v - 0.5) * 0.5 for v in _lcg(0x52494E31, dim * inputs_dim)]  # seed "RIN1"
    w_rec_ref = [rec_vals[i * dim : (i + 1) * dim] for i in range(dim)]
    w_in_ref = [in_vals[i * inputs_dim : (i + 1) * inputs_dim] for i in range(dim)]

    def rollout(w_rec, w_in):
        h = [0.0] * dim
        traj = []
        for t in range(steps):
            x = [2.0 * (v - 0.5) for v in _lcg(0x58495345 + t, inputs_dim)]  # seed "XISE"+t
            pre = [
                hv + wv
                for hv, wv in zip(_matvec(w_rec, h), _matvec(w_in, x))
            ]
            h = [math.tanh(p) for p in pre]
            traj.append(list(h))
        return traj

    def flatten(m):
        return [v for row in m for v in row]

    def unflatten(v, rows, cols):
        return [v[r * cols : (r + 1) * cols] for r in range(rows)]

    ref_traj = rollout(w_rec_ref, w_in_ref)

    # Candidates: 8-bit affine and absmean ternary (whole-matrix groups), the
    # two transforms the bridge study prices.
    w_rec_8 = unflatten(quantise_affine_8bit(flatten(w_rec_ref)), dim, dim)
    w_in_8 = unflatten(quantise_affine_8bit(flatten(w_in_ref)), dim, inputs_dim)
    w_rec_t = unflatten(quantise_ternary_grouped(flatten(w_rec_ref), group=dim * dim), dim, dim)
    w_in_t = unflatten(quantise_ternary_grouped(flatten(w_in_ref), group=dim * inputs_dim), dim, inputs_dim)

    traj8 = rollout(w_rec_8, w_in_8)
    trajt = rollout(w_rec_t, w_in_t)

    def metrics(traj):
        finals_ref, finals_c = ref_traj[-1], traj[-1]
        mean_step = sum(_relative_error(r, c) for r, c in zip(ref_traj, traj)) / steps
        return {
            "final_state_relative_error": _relative_error(finals_ref, finals_c),
            "final_state_cosine": _cosine(finals_c, finals_ref),
            "mean_step_relative_error": mean_step,
        }

    m8, mt = metrics(traj8), metrics(trajt)
    # State-fidelity gate: a component encoding keeps recurrent state when the
    # final state stays within 1% relative error and 0.9999 cosine of the
    # reference after the rollout.
    def verdict(m):
        return "PASS" if m["final_state_relative_error"] <= 0.01 and m["final_state_cosine"] >= 0.9999 else "FAIL"

    out_rec = {
        "cell": f"linear-tanh {dim}x{inputs_dim}x{steps}",
        **{f"{k}_8bit": v for k, v in m8.items()},
        **{f"{k}_ternary": v for k, v in mt.items()},
    }
    out_rec["verdict_8bit"] = verdict(m8)
    out_rec["verdict_ternary"] = verdict(mt)
    return out_rec


# -----------------------------------------------------------------------------
# Golden reference results (recorded 2026-11-26 from this harness itself; the
# "Done when" of UNX-RSH-01 is that the harness reproduces a reference result).
# A `--self-check` that drifts from these values exits non-zero.
# -----------------------------------------------------------------------------
GOLDEN: Dict = {
    "bridge": {
        "TQ1_0": {
            "scale_f32": 0.75
        },
        "TQ2_0": {
            "scale_f32": 0.75
        },
        "max_dequant_abs_deviation_overall": 0.0
    },
    "measures": {
        "image_64x64": {
            "psnr_db_8bit": 58.911263567554315,
            "ssim_8bit": 0.9999672536206841,
            "psnr_db_ternary": 11.16590083356185,
            "ssim_ternary": 0.5165426333558867,
            "verdict_8bit": "PASS",
            "verdict_ternary": "FAIL"
        },
        "video_2x64x64": {
            "frame0_psnr_db_8bit": 58.911263567554315,
            "frame1_psnr_db_8bit": 59.08337095272191,
            "frame0_psnr_db_ternary": 11.16590083356185,
            "frame1_psnr_db_ternary": 11.24777268960424,
            "frame_average_psnr_db_8bit": 58.99731726013811,
            "frame_average_psnr_db_ternary": 11.206836761583045,
            "verdict_8bit": "PASS",
            "verdict_ternary": "FAIL"
        },
        "speech_24x16": {
            "spectral_convergence_8bit": 0.0075065573702943695,
            "log_spectral_distance_db_8bit": 0.08990860208250971,
            "spectral_convergence_ternary": 0.45647962455986474,
            "log_spectral_distance_db_ternary": 75.98858512688389,
            "verdict_8bit": "PASS",
            "verdict_ternary": "FAIL"
        },
        "recurrent_state_d8_t48": {
            "cell": "linear-tanh 8x4x48",
            "final_state_relative_error_8bit": 0.0056216475673353675,
            "final_state_cosine_8bit": 0.9999846146301534,
            "mean_step_relative_error_8bit": 0.006393490245227552,
            "final_state_relative_error_ternary": 0.4102040184006932,
            "final_state_cosine_ternary": 0.918119682127993,
            "mean_step_relative_error_ternary": 0.7764257487206323,
            "verdict_8bit": "PASS",
            "verdict_ternary": "FAIL"
        }
    }
}
GOLDEN_TOLERANCE = 1e-9


def _close(a: object, b: object, tol: float = GOLDEN_TOLERANCE) -> bool:
    if isinstance(a, str) or isinstance(b, str):
        return a == b
    if a is None or b is None:
        return a is b
    if math.isinf(a) and math.isinf(b):
        return math.copysign(1, a) == math.copysign(1, b)
    return abs(a - b) <= tol * max(1.0, abs(a), abs(b))


def compute_golden() -> Dict:
    """Runs the full study once and returns the values to embed in GOLDEN."""
    study = run_bridge_study()
    measures = run_rsh01_measures()
    bridge = {
        ty: {"scale_f32": study["golden_blocks"][ty]["scale_f32"]} for ty in ("TQ1_0", "TQ2_0")
    }
    bridge["max_dequant_abs_deviation_overall"] = study["max_dequant_abs_deviation_overall"]
    return {"bridge": bridge, "measures": measures["measures"]}


def self_check() -> List[str]:
    problems: List[str] = []
    study = run_bridge_study()
    measures = run_rsh01_measures()
    for ty in ("TQ1_0", "TQ2_0"):
        got = study["golden_blocks"][ty]["scale_f32"]
        want = GOLDEN["bridge"][ty]["scale_f32"]
        if not _close(got, want):
            problems.append(f"{ty} golden scale drifted: got {got!r}, want {want!r}")
    if not _close(study["max_dequant_abs_deviation_overall"], GOLDEN["bridge"]["max_dequant_abs_deviation_overall"]):
        problems.append("bridge max_dequant_abs_deviation_overall drifted from golden")
    for mod, got_vals in measures["measures"].items():
        want_vals = GOLDEN["measures"].get(mod, {})
        for key, want in want_vals.items():
            got = got_vals.get(key)
            if not _close(got, want):
                problems.append(f"{mod}.{key} drifted: got {got!r}, want {want!r}")
    if not study["golden_checks_pass"]:
        problems.append("bridge golden-block checks failed (decode/re-encode or fixed point)")
    if not study["roundtrip_checks_pass"]:
        problems.append("bridge matrix round-trip is not lossless")
    return problems


# -----------------------------------------------------------------------------
# CLI
# -----------------------------------------------------------------------------
def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description=(
            "UNX-FMT-13 ternary bridge study + UNX-RSH-01 per-modality fidelity "
            "harness (stdlib only; no numpy required)"
        )
    )
    parser.add_argument("--study", action="store_true", help="print the full report as JSON")
    parser.add_argument("--report", type=str, default=None, metavar="PATH", help="write the report JSON to PATH")
    parser.add_argument("--self-check", action="store_true", help="recompute and compare against the recorded golden values")
    args = parser.parse_args(argv)

    if args.self_check:
        problems = self_check()
        if problems:
            for p in problems:
                sys.stderr.write(f"SELF-CHECK FAIL: {p}\n")
            return 1
        sys.stdout.write("SELF-CHECK OK: golden reference values reproduced\n")
        if not args.study and args.report is None:
            return 0

    report = {"harness": "fidelity_and_bridge_harness", "date_recorded": "2026-11-26"}
    report.update(run_bridge_study())
    report.update(run_rsh01_measures())
    payload = json.dumps(report, indent=2, sort_keys=True)
    if args.report:
        with open(args.report, "w", encoding="utf-8") as fh:
            fh.write(payload + "\n")
        sys.stdout.write(f"report written to {args.report}\n")
    if args.study or args.report is None:
        sys.stdout.write(payload + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
