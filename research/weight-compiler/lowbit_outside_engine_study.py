#!/usr/bin/env python3
# =============================================================================
# File: research/weight-compiler/lowbit_outside_engine_study.py
# Security: NIST SP 800-53 SI-10, CWE-20, CWE-1333 (constant embedded signals,
#           deterministic seeded weights).
# Purpose: `UNX-RSH-05` - a comparison with an outside low-bit engine on the
#          same model, same task, BOTH numbers ("Done when": same model, same
#          task, both numbers).
#
#          The outside engine is `ggml-org/llama.cpp` (pinned commit
#          `6d8a8886fa44a4a404c58ace93052ea680193981`): its reference
#          quantisers `quantize_row_q8_0_ref` / `quantize_row_q4_0_ref` and
#          their dequantisers are transcribed **verbatim** (bit tricks and
#          C casts included), compiled from
#          `golden_capture_rsh05.c` with gcc, and captured over deterministic
#          vectors - the Python replication below must reproduce those bytes
#          **bit-exactly** (the FMT-13 golden-block discipline). The same
#          engine's ternary blocks `TQ1_0`/`TQ2_0` ride the already
#          C-verified codec in `fidelity_and_bridge_harness.py`.
#
#          The comparison then runs BOTH engines' quantisers over the SAME
#          models and tasks as the earlier studies, weights-only:
#            - the `UNX-RSH-02` adaLN-zero DiT block: single-call fidelity
#              (worst-batch cosine + relative error) and the 16-step
#              compounding trajectory, with the RSH-02 verdict gates;
#            - the `UNX-RSH-03` constructed CTC speech recogniser: greedy
#              decode, WER/CER by bounded Levenshtein, with the RSH-03 gates.
#          Ours: per-tensor affine 8-bit / 4-bit and ternary Absmean g256.
#          Theirs: Q8_0 (8.5 bpw), Q4_0 (4.5 bpw), TQ1_0 (1.6875 bpw) - each
#          with **per-block-of-32 (or -256) scales**, which is the honest
#          difference the comparison exposes; bits per weight are reported
#          beside every fidelity number.
#
# Inputs:  Nothing external at run time. Vectors expand from fixed integer
#          seeds (the harness LCG); the golden capture is embedded below.
# Outputs: `--study` prints the JSON report (task `UNX-RSH-05`); `--self-check`
#          exits non-zero unless the golden values are reproduced;
#          `--report PATH` writes the JSON to a file.
# Trust Boundaries: None for `--study`/`--self-check` (no file input).
# Security Controls:
#   - NIST SP 800-53 SI-10: all state is embedded; no network, no subprocess,
#     no dynamic imports beyond the sibling study modules.
#   - CWE-20: dimensions are fixed constants; row padding is clamped and
#     exact (zero rows quantise to zero blocks and dequantise back to zero).
#   - CWE-1333 / reproducibility: golden values stored to full float repr.
# Dependencies: Python 3.8+ standard library + the sibling modules
#               (`fidelity_and_bridge_harness`, `lowbit_dit_study`,
#               `lowbit_asr_study` - the SAME models, literally).
# Usage:
#   python3 research/weight-compiler/lowbit_outside_engine_study.py --study
#   python3 research/weight-compiler/lowbit_outside_engine_study.py --self-check
#   python3 research/weight-compiler/lowbit_outside_engine_study.py --report /tmp/rsh05.json
# =============================================================================

from __future__ import annotations

import argparse
import json
import math
import struct
import sys
from pathlib import Path
from typing import Dict, List, Tuple

sys.path.insert(0, str(Path(__file__).resolve().parent))

import fidelity_and_bridge_harness as H  # noqa: E402
import lowbit_asr_study as ASR  # noqa: E402
import lowbit_dit_study as DIT  # noqa: E402

TASK_ID = "UNX-RSH-05"
DATE_RECORDED = "2026-11-26"

# The outside engine: ggml-org/llama.cpp at the pinned commit (the same tree
# the golden capture below was compiled from).
OUTSIDE_ENGINE = "ggml-org/llama.cpp"
OUTSIDE_COMMIT = "6d8a8886fa44a4a404c58ace93052ea680193981"

GOLDEN_CAPTURE = [
    {
        "name": "lcg",
        "vector_bits": [3212062175,1062031516,1061604656,1055468312,1063761796,1051482752,3193798104,1058155922,3208771486,1063274308,3204544680,3208964209,3182687408,1043224160,3204215920,1058536436,1043327288,3211227607,1064547082,3202927522,3203781766,1060181482,1054331556,1060976818,3208384154,1062236362,1058633162,3189222484,3203945482,3206925895,3194215784,3204590773,3208386774,3179107728,3205356266,3209564350,1049864012,3211305852,1041581344,3174910960,1056901688,1060890432,1061504620,1060372662,3204722628,3212576309,3204300438,3209228269,3184450120,3206430187,3201622368,1062506694,3206202050,1062493454,1033380720,3204988607,1061736320,3208132954,1062659392,1051897316,3210855380,3212588595,3183620192,1063251530],
        "q4_0_d_bits": [12193,12258],
        "q4_0_qs": [144,15,255,76,79,235,198,237,34,255,212,114,71,57,100,77,114,55,84,241,58,241,153,72,236,46,254,190,20,0,116,242],
        "q4_0_dequant_bits": [3212058624,1062575104,1062575104,1056186368,1062575104,1052186624,3195281408,1058575360,3208058880,1062575104,3203670016,3208058880,3186892800,1039409152,3203670016,1058575360,1039409152,3212058624,1062575104,3203670016,3203670016,1060575232,1056186368,1060575232,3208058880,1062575104,1058575360,3186892800,3203670016,3206059008,3195281408,3203670016,3208458240,3187425280,3204202496,3210524672,1048330240,3210524672,1039941632,0,1056718848,1060974592,1060974592,1060974592,3204202496,3212591104,3204202496,3208458240,3187425280,3206391808,3200069632,1063041024,3206391808,1063041024,1039941632,3204202496,1060974592,3208458240,1063041024,1052585984,3210524672,3212591104,3187425280,1063041024],
        "q8_0_d_bits": [8113,8178],
        "q8_0_qs": [-127,107,103,61,121,45,-29,76,-101,117,-67,-102,-12,23,-66,79,23,-120,127,-61,-64,92,56,98,-98,108,80,-20,-65,-86,-30,-68,-95,-8,-71,-104,37,-117,19,-6,64,95,99,91,-67,-127,-64,-101,-13,-80,-54,107,-78,107,10,-69,101,-93,108,45,-114,-127,-12,113],
        "q8_0_dequant_bits": [3212063680,1062059712,1061555648,1055561344,1063823936,1051528832,3193900288,1058153216,3208787264,1063319872,3204502720,3208913280,3182991360,1043392256,3204305152,1058531264,1043392256,3211181568,1064580032,3203044992,3203801088,1060169472,1054301184,1060925568,3208409216,1062185728,1058657280,3189363712,3204053120,3206897024,3194404352,3204628736,3208426368,3179167744,3205302144,3209597952,1049820416,3211290240,1041692160,3175002112,1056849920,1060942720,1061463424,1060422016,3204781440,3212592000,3204333568,3209207424,3184432128,3206473728,3201730048,1062504832,3206213376,1062504832,1033824256,3205041792,1061723776,3208166016,1062635008,1051903232,3210899712,3212592000,3183390720,1063285888],
    },
    {
        "name": "pos8",
        "vector_bits": [1090519040,1090519040,1090519040,1090519040,1090519040,1090519040,1090519040,1090519040,1090519040,1090519040,1090519040,1090519040,1090519040,1090519040,1090519040,1090519040,1090519040,1090519040,1090519040,1090519040,1090519040,1090519040,1090519040,1090519040,1090519040,1090519040,1090519040,1090519040,1090519040,1090519040,1090519040,1090519040,1090519040,1090519040,1090519040,1090519040,1090519040,1090519040,1090519040,1090519040,1090519040,1090519040,1090519040,1090519040,1090519040,1090519040,1090519040,1090519040,1090519040,1090519040,1090519040,1090519040,1090519040,1090519040,1090519040,1090519040,1090519040,1090519040,1090519040,1090519040,1090519040,1090519040,1090519040,1090519040],
        "q4_0_d_bits": [48128,48128],
        "q4_0_qs": [0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0],
        "q4_0_dequant_bits": [1090519040,1090519040,1090519040,1090519040,1090519040,1090519040,1090519040,1090519040,1090519040,1090519040,1090519040,1090519040,1090519040,1090519040,1090519040,1090519040,1090519040,1090519040,1090519040,1090519040,1090519040,1090519040,1090519040,1090519040,1090519040,1090519040,1090519040,1090519040,1090519040,1090519040,1090519040,1090519040,1090519040,1090519040,1090519040,1090519040,1090519040,1090519040,1090519040,1090519040,1090519040,1090519040,1090519040,1090519040,1090519040,1090519040,1090519040,1090519040,1090519040,1090519040,1090519040,1090519040,1090519040,1090519040,1090519040,1090519040,1090519040,1090519040,1090519040,1090519040,1090519040,1090519040,1090519040,1090519040],
        "q8_0_d_bits": [11272,11272],
        "q8_0_qs": [127,127,127,127,127,127,127,127,127,127,127,127,127,127,127,127,127,127,127,127,127,127,127,127,127,127,127,127,127,127,127,127,127,127,127,127,127,127,127,127,127,127,127,127,127,127,127,127,127,127,127,127,127,127,127,127,127,127,127,127,127,127,127,127],
        "q8_0_dequant_bits": [1090518016,1090518016,1090518016,1090518016,1090518016,1090518016,1090518016,1090518016,1090518016,1090518016,1090518016,1090518016,1090518016,1090518016,1090518016,1090518016,1090518016,1090518016,1090518016,1090518016,1090518016,1090518016,1090518016,1090518016,1090518016,1090518016,1090518016,1090518016,1090518016,1090518016,1090518016,1090518016,1090518016,1090518016,1090518016,1090518016,1090518016,1090518016,1090518016,1090518016,1090518016,1090518016,1090518016,1090518016,1090518016,1090518016,1090518016,1090518016,1090518016,1090518016,1090518016,1090518016,1090518016,1090518016,1090518016,1090518016,1090518016,1090518016,1090518016,1090518016,1090518016,1090518016,1090518016,1090518016],
    },
    {
        "name": "neg8",
        "vector_bits": [3238002688,3238002688,3238002688,3238002688,3238002688,3238002688,3238002688,3238002688,3238002688,3238002688,3238002688,3238002688,3238002688,3238002688,3238002688,3238002688,3238002688,3238002688,3238002688,3238002688,3238002688,3238002688,3238002688,3238002688,3238002688,3238002688,3238002688,3238002688,3238002688,3238002688,3238002688,3238002688,3238002688,3238002688,3238002688,3238002688,3238002688,3238002688,3238002688,3238002688,3238002688,3238002688,3238002688,3238002688,3238002688,3238002688,3238002688,3238002688,3238002688,3238002688,3238002688,3238002688,3238002688,3238002688,3238002688,3238002688,3238002688,3238002688,3238002688,3238002688,3238002688,3238002688,3238002688,3238002688],
        "q4_0_d_bits": [15360,15360],
        "q4_0_qs": [0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0],
        "q4_0_dequant_bits": [3238002688,3238002688,3238002688,3238002688,3238002688,3238002688,3238002688,3238002688,3238002688,3238002688,3238002688,3238002688,3238002688,3238002688,3238002688,3238002688,3238002688,3238002688,3238002688,3238002688,3238002688,3238002688,3238002688,3238002688,3238002688,3238002688,3238002688,3238002688,3238002688,3238002688,3238002688,3238002688,3238002688,3238002688,3238002688,3238002688,3238002688,3238002688,3238002688,3238002688,3238002688,3238002688,3238002688,3238002688,3238002688,3238002688,3238002688,3238002688,3238002688,3238002688,3238002688,3238002688,3238002688,3238002688,3238002688,3238002688,3238002688,3238002688,3238002688,3238002688,3238002688,3238002688,3238002688,3238002688],
        "q8_0_d_bits": [11272,11272],
        "q8_0_qs": [-127,-127,-127,-127,-127,-127,-127,-127,-127,-127,-127,-127,-127,-127,-127,-127,-127,-127,-127,-127,-127,-127,-127,-127,-127,-127,-127,-127,-127,-127,-127,-127,-127,-127,-127,-127,-127,-127,-127,-127,-127,-127,-127,-127,-127,-127,-127,-127,-127,-127,-127,-127,-127,-127,-127,-127,-127,-127,-127,-127,-127,-127,-127,-127],
        "q8_0_dequant_bits": [3238001664,3238001664,3238001664,3238001664,3238001664,3238001664,3238001664,3238001664,3238001664,3238001664,3238001664,3238001664,3238001664,3238001664,3238001664,3238001664,3238001664,3238001664,3238001664,3238001664,3238001664,3238001664,3238001664,3238001664,3238001664,3238001664,3238001664,3238001664,3238001664,3238001664,3238001664,3238001664,3238001664,3238001664,3238001664,3238001664,3238001664,3238001664,3238001664,3238001664,3238001664,3238001664,3238001664,3238001664,3238001664,3238001664,3238001664,3238001664,3238001664,3238001664,3238001664,3238001664,3238001664,3238001664,3238001664,3238001664,3238001664,3238001664,3238001664,3238001664,3238001664,3238001664,3238001664,3238001664],
    },
    {
        "name": "zeros",
        "vector_bits": [0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0],
        "q4_0_d_bits": [32768,32768],
        "q4_0_qs": [136,136,136,136,136,136,136,136,136,136,136,136,136,136,136,136,136,136,136,136,136,136,136,136,136,136,136,136,136,136,136,136],
        "q4_0_dequant_bits": [2147483648,2147483648,2147483648,2147483648,2147483648,2147483648,2147483648,2147483648,2147483648,2147483648,2147483648,2147483648,2147483648,2147483648,2147483648,2147483648,2147483648,2147483648,2147483648,2147483648,2147483648,2147483648,2147483648,2147483648,2147483648,2147483648,2147483648,2147483648,2147483648,2147483648,2147483648,2147483648,2147483648,2147483648,2147483648,2147483648,2147483648,2147483648,2147483648,2147483648,2147483648,2147483648,2147483648,2147483648,2147483648,2147483648,2147483648,2147483648,2147483648,2147483648,2147483648,2147483648,2147483648,2147483648,2147483648,2147483648,2147483648,2147483648,2147483648,2147483648,2147483648,2147483648,2147483648,2147483648],
        "q8_0_d_bits": [0,0],
        "q8_0_qs": [0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0],
        "q8_0_dequant_bits": [0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0],
    },
]


# =============================================================================
# ggml's f16 conversions, transcribed verbatim (bit tricks over f32 ops; the
# f32 arithmetic is emulated exactly via struct round-trips, which give the
# correctly rounded f32 result of each op because the f64 intermediates are
# exact for these operand shapes).
# =============================================================================

_SCALE_TO_INF = struct.unpack("<f", struct.pack("<I", 0x77800000))[0]  # 0x1.0p+112f
_SCALE_TO_ZERO = struct.unpack("<f", struct.pack("<I", 0x08800000))[0]  # 0x1.0p-110f
_EXP_SCALE = struct.unpack("<f", struct.pack("<I", 0x7800000))[0]  # 0x1.0p-112f


def _f32_add(a: float, b: float) -> float:
    """The correctly rounded f32 result of a + b (both f32-exact)."""
    return struct.unpack("<f", struct.pack("<f", a + b))[0]


def _f32_mul(a: float, b: float) -> float:
    """The correctly rounded f32 result of a * b (exact in f64)."""
    return struct.unpack("<f", struct.pack("<f", a * b))[0]


def fp32_to_bits(f: float) -> int:
    return struct.unpack("<I", struct.pack("<f", f))[0]


def fp32_from_bits(w: int) -> float:
    return struct.unpack("<f", struct.pack("<I", w & 0xFFFFFFFF))[0]


def ggml_fp32_to_fp16(f: float) -> int:
    """ggml_compute_fp32_to_fp16, verbatim (ggml/src/ggml-impl.h)."""
    base = _f32_mul(_f32_mul(abs(f), _SCALE_TO_INF), _SCALE_TO_ZERO)
    w = fp32_to_bits(f)
    shl1_w = (w + w) & 0xFFFFFFFF
    sign = w & 0x80000000
    bias = shl1_w & 0xFF000000
    if bias < 0x71000000:
        bias = 0x71000000
    base = _f32_add(fp32_from_bits((bias >> 1) + 0x07800000), base)
    bits = fp32_to_bits(base)
    exp_bits = (bits >> 13) & 0x00007C00
    mantissa_bits = bits & 0x00000FFF
    nonsign = exp_bits + mantissa_bits
    if shl1_w > 0xFF000000:
        return (sign >> 16) | 0x7E00
    return (sign >> 16) | nonsign


def ggml_fp16_to_fp32(h: int) -> float:
    """ggml_compute_fp16_to_fp32, verbatim (ggml/src/ggml-impl.h)."""
    w = (h & 0xFFFF) << 16
    sign = w & 0x80000000
    two_w = (w + w) & 0xFFFFFFFF
    exp_offset = 0xE0 << 23
    normalized_value = _f32_mul(fp32_from_bits((two_w >> 4) + exp_offset), _EXP_SCALE)
    magic_mask = 126 << 23
    magic_bias = 0.5
    denormalized_value = _f32_add(fp32_from_bits((two_w >> 17) | magic_mask), -magic_bias)
    denormalized_cutoff = 1 << 27
    if two_w < denormalized_cutoff:
        result = sign | fp32_to_bits(denormalized_value)
    else:
        result = sign | fp32_to_bits(normalized_value)
    return fp32_from_bits(result)


def _roundf(x: float) -> int:
    """C roundf: round half away from zero."""
    return int(math.floor(abs(x) + 0.5)) * (1 if x >= 0 else -1)


# =============================================================================
# The reference quantisers, transcribed verbatim (ggml/src/ggml-quants.c).
# =============================================================================

QK4_0 = 32
QK8_0 = 32
Q4_0_BLOCK_BYTES = 2 + QK4_0 // 2   # 18
Q8_0_BLOCK_BYTES = 2 + QK8_0        # 34
Q4_0_BPW = Q4_0_BLOCK_BYTES * 8 / QK4_0   # 4.5
Q8_0_BPW = Q8_0_BLOCK_BYTES * 8 / QK8_0   # 8.5
TQ1_0_BPW = 54 * 8 / 256                  # 1.6875


def quantize_row_q4_0_ref(x: List[float]) -> List[Tuple[int, bytes]]:
    """Verbatim: blocks of 32, d = max / -8 (signed), q = min(15, int8(x/d + 8.5))."""
    assert len(x) % QK4_0 == 0
    blocks: List[Tuple[int, bytes]] = []
    nb = len(x) // QK4_0
    for i in range(nb):
        amax = 0.0
        vmax = 0.0
        for j in range(QK4_0):
            v = x[i * QK4_0 + j]
            if amax < abs(v):
                amax = abs(v)
                vmax = v
        d = vmax / -8
        id_ = 1.0 / d if d else 0.0
        d_bits = ggml_fp32_to_fp16(d)
        qs = bytearray(QK4_0 // 2)
        for j in range(QK4_0 // 2):
            x0 = x[i * QK4_0 + j] * id_
            x1 = x[i * QK4_0 + QK4_0 // 2 + j] * id_
            xi0 = min(15, int(int8_trunc(x0 + 8.5)))
            xi1 = min(15, int(int8_trunc(x1 + 8.5)))
            qs[j] = xi0 | (xi1 << 4)
        blocks.append((d_bits, bytes(qs)))
    return blocks


def int8_trunc(v: float) -> int:
    """The C (int8_t) cast: truncation toward zero, then the wrap the C
    standard leaves undefined but gcc two's-complements (the inputs here are
    within [0, 16.5] before MIN(15), so the wrap never triggers)."""
    t = int(v)  # Python int() truncates toward zero, like the C cast
    if t > 127:
        t -= 256
    elif t < -128:
        t += 256
    return t


def dequantize_row_q4_0(blocks: List[Tuple[int, bytes]]) -> List[float]:
    out: List[float] = [0.0] * (len(blocks) * QK4_0)
    for i, (d_bits, qs) in enumerate(blocks):
        d = ggml_fp16_to_fp32(d_bits)
        for j in range(QK4_0 // 2):
            x0 = (qs[j] & 0x0F) - 8
            x1 = (qs[j] >> 4) - 8
            out[i * QK4_0 + j] = x0 * d
            out[i * QK4_0 + j + QK4_0 // 2] = x1 * d
    return out


def quantize_row_q8_0_ref(x: List[float]) -> List[Tuple[int, List[int]]]:
    """Verbatim: blocks of 32, d = amax / 127, q = roundf(x/d)."""
    assert len(x) % QK8_0 == 0
    blocks: List[Tuple[int, List[int]]] = []
    nb = len(x) // QK8_0
    for i in range(nb):
        amax = 0.0
        for j in range(QK8_0):
            amax = max(amax, abs(x[i * QK8_0 + j]))
        d = amax / 127
        id_ = 1.0 / d if d else 0.0
        d_bits = ggml_fp32_to_fp16(d)
        qs = [_roundf(x[i * QK8_0 + j] * id_) for j in range(QK8_0)]
        blocks.append((d_bits, qs))
    return blocks


def dequantize_row_q8_0(blocks: List[Tuple[int, List[int]]]) -> List[float]:
    out: List[float] = []
    for d_bits, qs in blocks:
        d = ggml_fp16_to_fp32(d_bits)
        out.extend(q * d for q in qs)
    return out


# =============================================================================
# Golden capture verification (the C-compiled bytes must match bit-exactly).
# =============================================================================

def _vector_from_bits(bits: List[int]) -> List[float]:
    return [fp32_from_bits(b) for b in bits]


def golden_checks() -> List[str]:
    """Re-quantise and de-quantise every captured vector; every byte and every
    dequantised bit must match the C capture exactly."""
    problems: List[str] = []
    for entry in GOLDEN_CAPTURE:
        v = _vector_from_bits(entry["vector_bits"])
        q4 = quantize_row_q4_0_ref(v)
        if [d for d, _ in q4] != entry["q4_0_d_bits"]:
            problems.append(f"{entry['name']}: q4_0 scale bits differ")
        if [b for _, q in q4 for b in q] != list(entry["q4_0_qs"]):
            problems.append(f"{entry['name']}: q4_0 nibble bytes differ")
        dq4 = dequantize_row_q4_0(q4)
        if [fp32_to_bits(x) for x in dq4] != list(entry["q4_0_dequant_bits"]):
            problems.append(f"{entry['name']}: q4_0 dequantised bits differ")
        q8 = quantize_row_q8_0_ref(v)
        if [d for d, _ in q8] != entry["q8_0_d_bits"]:
            problems.append(f"{entry['name']}: q8_0 scale bits differ")
        if [q for _, qs in q8 for q in qs] != list(entry["q8_0_qs"]):
            problems.append(f"{entry['name']}: q8_0 quants differ")
        dq8 = dequantize_row_q8_0(q8)
        if [fp32_to_bits(x) for x in dq8] != list(entry["q8_0_dequant_bits"]):
            problems.append(f"{entry['name']}: q8_0 dequantised bits differ")
        # The harness f16 helper must agree with ggml's bit trick on every
        # captured scale.
        for d_bits in (entry["q4_0_d_bits"] + entry["q8_0_d_bits"]):
            if H.f16_bits_to_f32(d_bits) != ggml_fp16_to_fp32(d_bits):
                problems.append(f"{entry['name']}: harness f16 disagrees at {d_bits:#06x}")
    return problems


# =============================================================================
# Matrix quantisation (per row, weights-only; rows zero-padded to the block
# multiple - the pads quantise to zero and dequantise back to exactly zero).
# =============================================================================

def _pad_row(row: List[float], multiple: int) -> List[float]:
    out = list(row)
    while len(out) % multiple != 0:
        out.append(0.0)
    return out


def _unpad(values: List[float], length: int) -> List[float]:
    return values[:length]


def quantise_matrix_outside(mat: List[List[float]], variant: str) -> List[List[float]]:
    """Quantise each row with the outside engine's blocks and dequantise back
    to f32 (weights-only quantisation as a compiler would apply it)."""
    block = {"q8_0": QK8_0, "q4_0": QK4_0, "tq1_0": 256, "tq2_0": 256}[variant]
    out: List[List[float]] = []
    for row in mat:
        padded = _pad_row(row, block)
        if variant == "q8_0":
            dq = dequantize_row_q8_0(quantize_row_q8_0_ref(padded))
        elif variant == "q4_0":
            dq = dequantize_row_q4_0(quantize_row_q4_0_ref(padded))
        else:
            dq = _tq_dequant_row(padded, variant)
        out.append(_unpad(dq, len(row)))
    return out


def _tq_dequant_row(padded: List[float], variant: str) -> List[float]:
    out: List[float] = []
    for base in range(0, len(padded), 256):
        blk = padded[base : base + 256]
        data = H.quantize_tq1_0(blk) if variant == "tq1_0" else H.quantize_tq2_0(blk)
        trits, d = H.unpack_tq1_0_block(data) if variant == "tq1_0" else H.unpack_tq2_0_block(data)
        out.extend(H.dequantize_block(trits, d))
    return out


def quantise_matrix_ours(mat: List[List[float]], variant: str) -> List[List[float]]:
    """The NEXUS per-tensor transforms (the RSH-02/03 variants), per matrix."""
    rows, cols = len(mat), len(mat[0])
    flat = [v for row in mat for v in row]
    if variant == "affine-8bit":
        q = DIT._quantise_affine(flat, 127)
    elif variant == "affine-4bit":
        q = DIT._quantise_affine(flat, 7)
    elif variant == "ternary-absmean-g256":
        q = H.quantise_ternary_grouped(flat, 256)
    else:
        raise ValueError(variant)
    return [q[r * cols : (r + 1) * cols] for r in range(rows)]


OUTSIDE_VARIANTS = ("q8_0", "q4_0", "tq1_0")
OURS_VARIANTS = ("affine-8bit", "affine-4bit", "ternary-absmean-g256")

BPW = {
    "affine-8bit": 8.0,
    "q8_0": Q8_0_BPW,
    "affine-4bit": 4.0,
    "q4_0": Q4_0_BPW,
    "ternary-absmean-g256": 2.0,
    "tq1_0": TQ1_0_BPW,
}


# =============================================================================
# Task 1: the RSH-02 DiT block (same model, same task).
# =============================================================================

def dit_variants() -> Dict[str, Dict[str, List[List[float]]]]:
    names = ["W_QKV", "W_ADA", "W_MLP1", "W_MLP2"]
    mats = {n: getattr(DIT, n) for n in names}
    built: Dict[str, Dict[str, List[List[float]]]] = {}
    for v in OURS_VARIANTS:
        built[v] = {n: quantise_matrix_ours(mats[n], v) for n in names}
    for v in OUTSIDE_VARIANTS:
        built[v] = {n: quantise_matrix_outside(mats[n], v) for n in names}
    return built


def run_dit_comparison() -> Dict:
    reference_weights = {n: [row[:] for row in mats] for n, mats in
                         {name: getattr(DIT, name) for name in ["W_QKV", "W_ADA", "W_MLP1", "W_MLP2"]}.items()}
    batch = DIT.study_batch()
    single_reference = [DIT.dit_block(reference_weights, *inputs) for inputs in batch]
    traj_reference = DIT.run_trajectory(reference_weights)

    variants: Dict[str, Dict] = {}
    for v, weights in dit_variants().items():
        cos, rel = DIT.single_call_measures(weights, single_reference)
        tcos, trel = DIT.trajectory_measures(weights, traj_reference)
        variants[v] = {
            "engine": "nexus" if v in OURS_VARIANTS else "llama.cpp",
            "bits_per_weight": BPW[v],
            "single_call_cosine_worst": cos,
            "single_call_relative_error_worst": rel,
            "trajectory_final_relative_error": trel,
            "verdict": DIT.verdict_for(cos, rel, trel),
        }
    return {
        "model": "the UNX-RSH-02 adaLN-zero DiT block (the same module, imported)",
        "task": "single-call epsilon-update fidelity over the fixed batch + the 16-step "
                "compounding trajectory (the UNX-RSH-02 tasks and gates)",
        "variants": variants,
    }


# =============================================================================
# Task 2: the RSH-03 CTC recogniser (same model, same task).
# =============================================================================

def asr_variants() -> Dict[str, Dict[str, List[List[float]]]]:
    names = ["W_HEAD", "W_ATTN", "W_MLP1", "W_MLP2"]
    mats = {n: getattr(ASR, n) for n in names}
    built: Dict[str, Dict[str, List[List[float]]]] = {}
    for v in OURS_VARIANTS:
        built[v] = {n: quantise_matrix_ours(mats[n], v) for n in names}
    for v in OUTSIDE_VARIANTS:
        built[v] = {n: quantise_matrix_outside(mats[n], v) for n in names}
    return built


def run_asr_comparison() -> Dict:
    refs = ASR.reference_transcripts()
    variants: Dict[str, Dict] = {}
    for v, weights in asr_variants().items():
        decoded = ASR.decode_all(weights)
        wer, cer = ASR.wer_cer(decoded, refs)
        variants[v] = {
            "engine": "nexus" if v in OURS_VARIANTS else "llama.cpp",
            "bits_per_weight": BPW[v],
            "decoded": decoded,
            "wer": wer,
            "cer": cer,
            "verdict": ASR.verdict_for(wer, cer),
        }
    # The reference row proves the comparison rides the same construction.
    reference_decoded = ASR.decode_all(ASR.quantised_model("reference-f32"))
    rwer, rcer = ASR.wer_cer(reference_decoded, refs)
    variants["reference-f32"] = {
        "engine": "nexus",
        "bits_per_weight": 32.0,
        "decoded": reference_decoded,
        "wer": rwer,
        "cer": rcer,
        "verdict": "the construction proof (must be 0/0)",
    }
    return {
        "model": "the UNX-RSH-03 constructed CTC speech recogniser (the same module, imported)",
        "task": "greedy CTC decode of the same three utterances, WER/CER by bounded Levenshtein "
                "(the UNX-RSH-03 task and gates)",
        "variants": variants,
    }


# =============================================================================
# The study.
# =============================================================================

def run_study() -> Dict:
    golden_problems = golden_checks()
    dit = run_dit_comparison()
    asr = run_asr_comparison()
    return {
        "task_id": TASK_ID,
        "date_recorded": DATE_RECORDED,
        "outside_engine": {
            "engine": OUTSIDE_ENGINE,
            "commit": OUTSIDE_COMMIT,
            "capture": "quantize_row_q4_0_ref / dequantize_row_q4_0 / quantize_row_q8_0_ref / "
                       "dequantize_row_q8_0 and ggml's f16 conversions transcribed verbatim into "
                       "golden_capture_rsh05.c, compiled with gcc, captured over deterministic "
                       "vectors (the harness LCG + constant edge vectors: the MIN(15) clamp, the "
                       "negative dominant sign, the all-zero block) - the Python replication must "
                       "match every captured byte and every dequantised bit",
            "golden_checks_pass": not golden_problems,
            "golden_problems": golden_problems,
            "variants": {
                "q8_0": "32-weight blocks, one f16 scale each, d = amax/127, q = roundf(x/d) - 8.5 bpw",
                "q4_0": "32-weight blocks, one f16 scale each, d = max/-8, q = min(15, int8(x/d + 8.5)), "
                        "asymmetric offset 8 - 4.5 bpw",
                "tq1_0": "256-trit blocks, one f16 scale, 5-trit packing - 1.6875 bpw",
            },
        },
        "comparison": {
            "note": "same model, same task, both numbers - the quantisers ride the same modules "
                    "the earlier studies measured; rows shorter than a block are zero-padded "
                    "(exact: zero pads quantise to zero and dequantise back to zero)",
            "dit": dit,
            "asr": asr,
        },
        "verdict": "see comparison.dit.variants and comparison.asr.variants - both engines' "
                   "numbers side by side per task",
    }


# =============================================================================
# Golden self-check.
# =============================================================================

GOLDEN_TOLERANCE = 1e-9

GOLDEN = {
    "golden_checks_pass": True,
    "dit": {
        "q8_0": {"verdict": "meets the budget"},
        "q4_0": {"verdict": "does not meet the budget"},
        "tq1_0": {"verdict": "does not meet the budget"},
        "affine-4bit": {"verdict": "does not meet the budget"},
    },
    "asr": {
        "q8_0": {"verdict": "meets the budget"},
        "q4_0": {"verdict": "meets the budget"},
        "tq1_0": {"verdict": "does not meet the budget"},
    },
}


def _close(a: object, b: object, tol: float = GOLDEN_TOLERANCE) -> bool:
    if isinstance(a, str) or isinstance(b, str):
        return a == b
    if isinstance(a, (int, float)) and isinstance(b, (int, float)):
        if a == b:
            return True
        return abs(a - b) <= tol * max(1.0, abs(a))
    return a == b


def self_check() -> List[str]:
    study = run_study()
    problems: List[str] = []
    if study["outside_engine"]["golden_checks_pass"] is not GOLDEN["golden_checks_pass"]:
        problems.append("the C golden byte check failed")
    for task, expected in (("dit", GOLDEN["dit"]), ("asr", GOLDEN["asr"])):
        for variant, keys in expected.items():
            got = study["comparison"][task]["variants"][variant]
            for key, value in keys.items():
                if not _close(got[key], value):
                    problems.append(f"{task}.{variant}.{key}: golden {value!r} vs {got[key]!r}")
    return problems


def main(argv: List[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--study", action="store_true", help="print the JSON study report")
    parser.add_argument("--report", type=str, default=None, help="write the JSON report to PATH")
    parser.add_argument("--self-check", action="store_true",
                        help="exit non-zero unless the golden values are reproduced")
    args = parser.parse_args(argv)

    if args.self_check:
        problems = self_check()
        if problems:
            for p in problems:
                print(f"GOLDEN MISMATCH: {p}", file=sys.stderr)
            print("SELF-CHECK FAILED", file=sys.stderr)
            return 1
        print("SELF-CHECK OK: golden reference values reproduced")
        return 0

    study = run_study()
    payload = json.dumps(study, indent=1)
    if args.report:
        Path(args.report).write_text(payload + "\n", encoding="utf-8")
        print(f"report written to {args.report}")
    else:
        print(payload)
    return 0


if __name__ == "__main__":
    sys.exit(main())
