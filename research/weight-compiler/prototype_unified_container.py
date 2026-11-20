#!/usr/bin/env python3
"""Toy proof of a single safetensors-compatible Nexus artifact, NOT a model compiler.

A bounded F32 matrix, row/group-packed ternary approximation, graph JSON, and a
small explanatory manifest share one valid safetensors file. This experimental
schema is not .nexus v1 or a finalized v2, and cannot run a language model.
Security: bound inputs, reject non-finite values (CWE-400/CWE-20), and create
rather than overwrite the destination (CWE-73).
Dependencies: numpy, safetensors (research/weight-compiler/requirements.txt).
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

import numpy as np
from safetensors.numpy import save

MAX_ELEMENTS = 4096
MAX_GRAPH_BYTES = 16 * 1024
MAX_GROUP_SIZE = 1024


def grouped_ternary(matrix: np.ndarray, group_size: int) -> tuple[np.ndarray, np.ndarray]:
    """Return grouped 2-bit row-aligned codes and F32 absmean scales.

    Code layout follows the current Rust grouped kernel: 00 zero, 01 +1,
    10 -1; low bits first, with unused end-of-row bits zero. Ties are rounded
    away from zero like Rust's f64::round. No learned routing is implied.
    """
    if not isinstance(matrix, np.ndarray) or matrix.dtype != np.float32 or matrix.ndim != 2:
        raise ValueError("expected a two-dimensional float32 ndarray")
    rows, cols = matrix.shape
    if rows == 0 or cols == 0 or matrix.size > MAX_ELEMENTS:
        raise ValueError("matrix must be nonempty and within the toy element limit")
    if not isinstance(group_size, int) or isinstance(group_size, bool) or not 1 <= group_size <= MAX_GROUP_SIZE:
        raise ValueError("invalid group size")
    if not np.isfinite(matrix).all():
        raise ValueError("matrix contains non-finite values")
    groups = (cols + group_size - 1) // group_size
    scales = np.zeros((rows, groups), dtype=np.float32)
    packed = np.zeros((rows, (cols + 3) // 4), dtype=np.uint8)
    for row in range(rows):
        for group in range(groups):
            begin = group * group_size
            end = min(begin + group_size, cols)
            values = matrix[row, begin:end].astype(np.float64)
            alpha = float(np.abs(values).sum() / (end - begin))
            scales[row, group] = alpha
            if alpha == 0:
                continue
            inv_alpha = 1.0 / alpha
            for column in range(begin, end):
                value = float(matrix[row, column]) * inv_alpha
                quant = min(1, int(np.floor(abs(value) + 0.5)))
                code = 0 if quant == 0 else 1 if value > 0 else 2
                packed[row, column // 4] |= np.uint8(code << (2 * (column % 4)))
    return packed, scales


def build_toy_artifact(path: Path, matrix: np.ndarray, graph: Any, group_size: int = 3) -> None:
    """Create a new toy artifact; reject existing output and never change source.

    The file is intentionally size-bounded and kept in memory. It is not a
    streaming writer, immutable graph store, integrity verifier, or inference
    engine. Do not use with real models or sensitive graph contents.
    """
    packed, scales = grouped_ternary(matrix, group_size)
    graph_buffer = bytearray()
    encoder = json.JSONEncoder(sort_keys=True, separators=(",", ":"), allow_nan=False)
    for part in encoder.iterencode(graph):
        # Check character count before encoding to avoid duplicating a huge string.
        if len(part) > MAX_GRAPH_BYTES - len(graph_buffer):
            raise ValueError("graph exceeds toy byte limit")
        encoded = part.encode("utf-8")
        if len(encoded) > MAX_GRAPH_BYTES - len(graph_buffer):
            raise ValueError("graph exceeds toy byte limit")
        graph_buffer.extend(encoded)
    graph_bytes = bytes(graph_buffer)
    source = np.ascontiguousarray(matrix, dtype=np.float32)
    manifest = {
        "schema": "nexus-safetensors-toy/0",
        "status": "experimental-not-executable",
        "logical_tensor": {
            "shape": list(source.shape),
            "source_key": "source.weight",
            "source_dtype": "F32",
            "source_sha256": hashlib.sha256(source.tobytes(order="C")).hexdigest(),
            "source_row_chunks": [[r, r + 1] for r in range(source.shape[0])],
            "ternary_codes_key": "nexus.ternary.codes",
            "ternary_scales_key": "nexus.ternary.scales",
            "group_size": group_size,
            "packing": "row-aligned-2bit-low-first-00-zero-01-positive-10-negative",
        },
        "context_graph_key": "nexus.context.graph",
    }
    manifest_bytes = json.dumps(manifest, sort_keys=True, separators=(",", ":")).encode("utf-8")
    tensors = {
        "source.weight": source,
        "nexus.ternary.codes": packed,
        "nexus.ternary.scales": scales,
        "nexus.context.graph": np.frombuffer(graph_bytes, dtype=np.uint8),
        "nexus.manifest": np.frombuffer(manifest_bytes, dtype=np.uint8),
    }
    payload = save(tensors, metadata={"nexus.schema": "nexus-safetensors-toy/0", "nexus.manifest": "nexus.manifest"})
    # Exclusive creation: a test cannot silently overwrite a user's model.
    with Path(path).open("xb") as out:
        out.write(payload)
