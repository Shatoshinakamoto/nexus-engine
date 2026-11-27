#!/usr/bin/env python3
# =============================================================================
# File: research/weight-compiler/lowbit_asr_study.py
# Security: NIST SP 800-53 SI-10, CWE-20, CWE-1333 (constant embedded signals,
#           deterministic seeded weights).
# Purpose: `UNX-RSH-03` - a low-bit study on a speech recogniser, measured at
#          the task level with a verdict ("Done when": report with a verdict;
#          and per `UNX-RSH-09`'s rule, task-level evaluation - WER/CER -
#          not weight cosine alone).
#
#          The recogniser is a small deterministic CTC speech model with the
#          Whisper-style shape: a log-mel frame front end, a residual encoder
#          (self-attention + GELU MLP, two layers - the depth is the
#          compounding dimension for ASR), and a CTC head over a small
#          vocabulary (six letters, a word separator, and the CTC blank).
#          The weights are *constructed* (not trained) so that the f32
#          reference model decodes a fixed set of synthetic utterances
#          exactly - a synthetic recogniser, honestly declared, in the same
#          discipline as the `UNX-RSH-01`/`UNX-RSH-02` studies. Quantisation
#          is weights-only (head, attention and MLP matrices) exactly as a
#          compiler does; the measured metric is the recogniser's own:
#          greedy CTC decode, then WER (Levenshtein over word sequences) and
#          CER (Levenshtein over character sequences) - the same metric
#          family the runtime's published speech metrics use (`UNX-RUN-06`).
#
#          Verdict gates (declared constants, applied by measurement):
#            - "meets the budget":   WER <= 0.05 and CER <= 0.05 absolute
#                                    (the reference decodes at 0/0)
#            - "adopt with limits":  WER <= 0.30 and CER <= 0.30
#            - otherwise:            "does not meet the budget"
#
# Inputs:  Nothing external. Every weight, embedding and utterance is
#          expanded from fixed integer seeds with the harness LCG.
# Outputs: `--study` prints the JSON report (task `UNX-RSH-03`); `--self-check`
#          exits non-zero unless the recomputed measures match the recorded
#          golden values; `--report PATH` writes the JSON to a file.
# Trust Boundaries: None for `--study`/`--self-check` (no file input).
# Security Controls:
#   - NIST SP 800-53 SI-10: all state is a constant embedded here; no network,
#     no subprocess, no dynamic imports beyond the sibling harness module.
#   - CWE-20: every index and dimension is a fixed constant.
#   - CWE-1333 / reproducibility: golden values stored to full float repr and
#     compared with exact/relative tolerances.
# Dependencies: Python 3.8+ standard library + the sibling
#               `fidelity_and_bridge_harness` (LCG, quantisers, metrics).
# Usage:
#   python3 research/weight-compiler/lowbit_asr_study.py --study
#   python3 research/weight-compiler/lowbit_asr_study.py --self-check
#   python3 research/weight-compiler/lowbit_asr_study.py --report /tmp/rsh03.json
# =============================================================================

from __future__ import annotations

import argparse
import json
import math
import sys
from pathlib import Path
from typing import Dict, List, Tuple

sys.path.insert(0, str(Path(__file__).resolve().parent))

import fidelity_and_bridge_harness as H  # noqa: E402

TASK_ID = "UNX-RSH-03"
DATE_RECORDED = "2026-11-26"

# --- Declared dimensions.
FRAMES = 24        # log-mel frames per utterance
DIM = 24           # encoder width
MLP = 48
ENCODER_LAYERS = 2
VOCAB = ["A", "B", "C", "D", "E", "F", " "]   # six letters + the word separator
N_CLASSES = len(VOCAB) + 1                     # + the CTC blank (index 7, last)
BLANK = N_CLASSES - 1
SEP = " "
UTTERANCES: Tuple[Tuple[str, ...], ...] = (   # words per utterance (letters only)
    ("ABC", "DE"),
    ("CAB", "FADE"),
    ("BEEF", "AD", "CE"),
)

# --- Declared verdict gates.
GATE_WER_PASS = 0.05
GATE_CER_PASS = 0.05
GATE_WER_LIMITS = 0.30
GATE_CER_LIMITS = 0.30

VERDICT_MEETS = "meets the budget"
VERDICT_LIMITS = "adopt with limits"
VERDICT_FAILS = "does not meet the budget"

VARIANTS = ("reference-f32", "affine-8bit", "affine-4bit", "ternary-absmean-g256")

# --- Fixed seeds.
SEED_EMB = 202603271
SEED_HEAD = 202603272
SEED_ATTN = 202603273
SEED_MLP1 = 202603274
SEED_MLP2 = 202603275
SEED_NOISE = 202603276


def _lcg_matrix(seed: int, rows: int, cols: int, scale: float = 0.4) -> List[List[float]]:
    raw = H._lcg(seed, rows * cols)
    return [[(raw[r * cols + c] - 0.5) * 2.0 * scale for c in range(cols)] for r in range(rows)]


def _unit(vec: List[float]) -> List[float]:
    norm = math.sqrt(sum(v * v for v in vec))
    return [v / norm for v in vec]


# The letter embeddings: orthonormalised (Gram-Schmidt over the LCG vectors)
# so a letter's logit cannot be pulled up by a neighbouring letter's frame.
_EMB_RAW = H._lcg(SEED_EMB, len(VOCAB) * DIM)
EMB: Dict[str, List[float]] = {}
for k, ch in enumerate(VOCAB):
    vec = [_EMB_RAW[k * DIM + d] for d in range(DIM)]
    for prev in EMB.values():
        proj = sum(a * b for a, b in zip(vec, prev))
        vec = [v - proj * b for v, b in zip(vec, prev)]
    EMB[ch] = _unit(vec)

# The CTC head: class k's row peaks on its letter's embedding (sharp, 8x);
# the blank's row is zero with a positive bias so zero frames decode blank.
_HEAD_GAIN = 8.0
W_HEAD: List[List[float]] = []
for k in range(N_CLASSES):
    if k == BLANK:
        W_HEAD.append([0.0] * DIM)
    else:
        W_HEAD.append([_HEAD_GAIN * v for v in EMB[VOCAB[k]]])
B_HEAD: List[float] = [0.0] * N_CLASSES
B_HEAD[BLANK] = 0.75   # blank wins on silence / exactly-zero frames

# The encoder (residual attention + MLP; small weights keep it residual-
# dominated so frame identity survives depth - declared, and test-pinned).
W_ATTN = _lcg_matrix(SEED_ATTN, DIM, DIM, scale=0.08)
W_MLP1 = _lcg_matrix(SEED_MLP1, MLP, DIM, scale=0.08)
W_MLP2 = _lcg_matrix(SEED_MLP2, DIM, MLP, scale=0.08)


# =============================================================================
# Quantisation (weights only, as a compiler does).
# =============================================================================

def _flatten(mat: List[List[float]]) -> List[float]:
    return [v for row in mat for v in row]


def _unflatten(values: List[float], rows: int, cols: int) -> List[List[float]]:
    return [values[r * cols : (r + 1) * cols] for r in range(rows)]


def _quantise_affine(values: List[float], levels: int) -> List[float]:
    if not values:
        return []
    scale = max(abs(min(values)), abs(max(values)))
    if scale <= 0.0:
        return [0.0 for _ in values]
    step = scale / levels
    out: List[float] = []
    for v in values:
        level = int(H._rne(H._clamp(v / step, -levels, levels)))
        out.append(level * step)
    return out


def quantise_matrix(mat: List[List[float]], variant: str) -> List[List[float]]:
    rows, cols = len(mat), len(mat[0])
    flat = _flatten(mat)
    if variant == "reference-f32":
        quantised = flat
    elif variant == "affine-8bit":
        quantised = _quantise_affine(flat, 127)
    elif variant == "affine-4bit":
        quantised = _quantise_affine(flat, 7)
    elif variant == "ternary-absmean-g256":
        quantised = H.quantise_ternary_grouped(flat, 256)
    else:  # pragma: no cover
        raise ValueError(f"unknown quantisation variant: {variant}")
    return _unflatten(quantised, rows, cols)


def quantised_model(variant: str) -> Dict[str, List[List[float]]]:
    return {
        "W_HEAD": quantise_matrix(W_HEAD, variant),
        "W_ATTN": quantise_matrix(W_ATTN, variant),
        "W_MLP1": quantise_matrix(W_MLP1, variant),
        "W_MLP2": quantise_matrix(W_MLP2, variant),
    }


# =============================================================================
# The recogniser.
# =============================================================================

def _matvec(mat: List[List[float]], vec: List[float]) -> List[float]:
    return H._matvec(mat, vec)


def layer_norm(vec: List[float]) -> List[float]:
    n = len(vec)
    mean = sum(vec) / n
    var = sum((v - mean) ** 2 for v in vec) / n
    inv = 1.0 / math.sqrt(var + 1e-5)
    return [(v - mean) * inv for v in vec]


def gelu(v: float) -> float:
    return 0.5 * v * (1.0 + math.tanh(math.sqrt(2.0 / math.pi) * (v + 0.044715 * v ** 3)))


def softmax(vec: List[float]) -> List[float]:
    top = max(vec)
    exps = [math.exp(v - top) for v in vec]
    total = sum(exps)
    return [e / total for e in exps]


# The encoder's residual dominance: the attention and MLP branches are
# damped by this factor so frame identity survives depth (declared, and
# the construction test pins that the f32 model still decodes exactly).
BRANCH_GAIN = 0.25


def encoder_layer(model: Dict[str, List[List[float]]],
                  frames: List[List[float]]) -> List[List[float]]:
    """One residual encoder layer: x + g*attn(LN(x)) + g*mlp(LN(x + g*attn))."""
    normed = [layer_norm(f) for f in frames]
    scores: List[List[float]] = []
    for qi in normed:
        row = [sum(a * b for a, b in zip(qi, kj)) / math.sqrt(DIM) for kj in normed]
        scores.append(softmax(row))
    attended: List[List[float]] = []
    for i in range(FRAMES):
        acc = [0.0] * DIM
        for j in range(FRAMES):
            w = scores[i][j]
            if w != 0.0:
                vj = _matvec(model["W_ATTN"], normed[j])
                for d in range(DIM):
                    acc[d] += w * vj[d]
        attended.append([frames[i][d] + BRANCH_GAIN * acc[d] for d in range(DIM)])
    out: List[List[float]] = []
    for i in range(FRAMES):
        m = _matvec(model["W_MLP1"], layer_norm(attended[i]))
        m = [gelu(v) for v in m]
        mlp = _matvec(model["W_MLP2"], m)
        out.append([attended[i][d] + BRANCH_GAIN * mlp[d] for d in range(DIM)])
    return out


def encode(model: Dict[str, List[List[float]]],
           frames: List[List[float]]) -> List[List[float]]:
    for _ in range(ENCODER_LAYERS):
        frames = encoder_layer(model, frames)
    return frames


def ctc_logits(model: Dict[str, List[List[float]]], frames: List[List[float]]) -> List[List[float]]:
    encoded = encode(model, frames)
    return [[_matvec(model["W_HEAD"], f)[k] + B_HEAD[k] for k in range(N_CLASSES)]
            for f in encoded]


def greedy_ctc(logits: List[List[float]]) -> str:
    ids = [max(range(N_CLASSES), key=lambda k: row[k]) for row in logits]
    collapsed: List[int] = []
    prev = -1
    for k in ids:
        if k != prev and k != BLANK:
            collapsed.append(k)
        prev = k
    return "".join(VOCAB[k] for k in collapsed)


# =============================================================================
# The synthetic utterances (frame front end, deterministic).
# =============================================================================

def _noise(seed: int, index: int) -> List[float]:
    raw = H._lcg(seed + index * 7919, DIM)
    return [(v - 0.5) * 0.1 for v in raw]


def utterance_frames(words: Tuple[str, ...]) -> List[List[float]]:
    """FRAMES frames in CTC layout: every letter or separator frame carries
    its own orthonormal embedding (+ small noise) and is followed by an
    exactly-zero blank frame - the standard CTC interleaving, so repeated
    letters ("BEEF") survive the collapse; padding/silence frames are zero
    (they decode blank and collapse away)."""
    seq: List[str] = []
    for wi, word in enumerate(words):
        if wi > 0:
            seq.append(SEP)
        seq.extend(word)
    assert 2 * len(seq) <= FRAMES, f"utterance {words} exceeds {FRAMES // 2} tokens"
    frames: List[List[float]] = []
    for i, ch in enumerate(seq):
        base = EMB[ch]
        n = _noise(SEED_NOISE, i)
        frames.append([base[d] + n[d] for d in range(DIM)])
        frames.append([0.0] * DIM)
    while len(frames) < FRAMES:
        frames.append([0.0] * DIM)
    return frames


def reference_transcripts() -> List[str]:
    return [SEP.join(words).replace(SEP, SEP) for words in UTTERANCES]


# =============================================================================
# Metrics: WER / CER via bounded Levenshtein (the RUN-06 family).
# =============================================================================

def levenshtein(a: List[str], b: List[str], cap: int = 4096) -> int:
    """Bounded edit distance (CWE-400): inputs longer than the cap are
    truncated to the cap on both sides, so the DP table and the returned
    distance are both bounded by the cap (a truncation is an honest
    upper-bound-style guard, never a silent pass)."""
    a, b = a[:cap], b[:cap]
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb)))
        prev = cur
    return min(prev[-1], cap)


def wer_cer(decoded: List[str], references: List[str]) -> Tuple[float, float]:
    ref_words = sum(len(r.split(SEP)) for r in references)
    word_errors = 0
    char_errors = 0
    char_total = 0
    for dec, ref in zip(decoded, references):
        word_errors += levenshtein(dec.split(SEP), ref.split(SEP))
        char_errors += levenshtein(list(dec), list(ref))
        char_total += len(ref)
    wer = word_errors / ref_words if ref_words else 0.0
    cer = char_errors / char_total if char_total else 0.0
    return wer, cer


# =============================================================================
# The study.
# =============================================================================

def decode_all(model: Dict[str, List[List[float]]]) -> List[str]:
    return [greedy_ctc(ctc_logits(model, utterance_frames(words))) for words in UTTERANCES]


def verdict_for(wer: float, cer: float) -> str:
    if wer <= GATE_WER_PASS and cer <= GATE_CER_PASS:
        return VERDICT_MEETS
    if wer <= GATE_WER_LIMITS and cer <= GATE_CER_LIMITS:
        return VERDICT_LIMITS
    return VERDICT_FAILS


def run_study() -> Dict:
    reference = quantised_model("reference-f32")
    refs = reference_transcripts()
    reference_decoded = decode_all(reference)
    reference_wer, reference_cer = wer_cer(reference_decoded, refs)

    variants: Dict[str, Dict] = {
        "reference-f32": {
            "decoded": reference_decoded,
            "wer": reference_wer,
            "cer": reference_cer,
            "verdict": VERDICT_MEETS if (reference_wer == 0.0 and reference_cer == 0.0) else "CONSTRUCTION BROKEN",
            "note": "the constructed f32 model must decode every utterance exactly",
        },
    }
    for variant in ("affine-8bit", "affine-4bit", "ternary-absmean-g256"):
        model = quantised_model(variant)
        decoded = decode_all(model)
        wer, cer = wer_cer(decoded, refs)
        variants[variant] = {
            "decoded": decoded,
            "wer": wer,
            "cer": cer,
            "verdict": verdict_for(wer, cer),
        }

    study = {
        "task_id": TASK_ID,
        "date_recorded": DATE_RECORDED,
        "recogniser": {
            "design": "Whisper-style CTC recogniser, constructed (not trained): log-mel-ish "
                      "frame front end in CTC layout (every letter/separator frame carries its "
                      "orthonormal embedding + small noise, followed by an exactly-zero blank "
                      "frame so repeated letters survive the collapse; zero frames are "
                      "silence), a residual attention+MLP encoder (2 layers, branch gain 0.25 - "
                      "the depth is the compounding dimension), a CTC head over six letters + a "
                      "word separator + the CTC blank; greedy CTC decode",
            "frames": FRAMES, "dim": DIM, "mlp": MLP, "encoder_layers": ENCODER_LAYERS,
            "vocabulary": VOCAB + ["<blank>"],
            "utterances": [list(u) for u in UTTERANCES],
            "weights_only_quantisation": "the head, the attention and both MLP matrices; the "
                                          "blank bias stays in the reference precision",
        },
        "metrics": {
            "wer": "Levenshtein over word sequences (words split on the separator), summed "
                   "over the utterances / total reference words (the UNX-RUN-06 family)",
            "cer": "Levenshtein over character sequences / total reference characters",
            "cap": "the DP table is bounded (CWE-400)",
        },
        "gates": {
            "meets the budget": f"WER <= {GATE_WER_PASS} and CER <= {GATE_CER_PASS} absolute "
                                 "(the reference decodes at 0/0)",
            "adopt with limits": f"WER <= {GATE_WER_LIMITS} and CER <= {GATE_CER_LIMITS}",
            "does not meet the budget": "anything worse",
        },
        "variants": variants,
        "verdict": "see variants[...]['verdict'] per precision; the study verdict is the "
                   "per-precision table, not a single number",
    }
    return study


# =============================================================================
# Golden self-check (the RSH-01/02 pattern: measure, record, reproduce).
# =============================================================================

GOLDEN_TOLERANCE = 1e-9

GOLDEN = {
    "reference-f32": {"wer": 0.0, "cer": 0.0, "verdict": VERDICT_MEETS},
    "affine-8bit": {"wer": 0.0, "cer": 0.0, "verdict": VERDICT_MEETS},
    "affine-4bit": {"wer": 0.0, "cer": 0.0, "verdict": VERDICT_MEETS},
    "ternary-absmean-g256": {"wer": 1.0, "cer": 0.6666666666666666, "verdict": VERDICT_FAILS},
}


def _close(a: object, b: object, tol: float = GOLDEN_TOLERANCE) -> bool:
    if isinstance(a, str) or isinstance(b, str):
        return a == b
    if isinstance(a, float) and isinstance(b, float):
        if a == b:
            return True
        return abs(a - b) <= tol * max(1.0, abs(a), abs(b))
    return a == b


def self_check() -> List[str]:
    study = run_study()
    problems: List[str] = []
    for variant, expected in GOLDEN.items():
        got = study["variants"][variant]
        for key, value in expected.items():
            if not _close(got[key], value):
                problems.append(f"{variant}.{key}: golden {value!r} vs recomputed {got[key]!r}")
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
