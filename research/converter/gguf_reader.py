#!/usr/bin/env python3
"""File: research/converter/gguf_reader.py

Purpose: Dependency-free GGUF reader and dequantiser — the ingestion half of the
NEXUS converter (roadmap N2). Ollama model blobs are quantised GGUF files, so
this is what lets the engine read a model the user already downloaded instead of
requiring a fresh safetensors export.

Supported tensor types
    F32, F16, BF16, Q8_0, Q4_0, Q4_K
Unsupported (raise UnsupportedType with an explicit message)
    Q4_1, Q5_0, Q5_1, Q5_K, Q6_K, IQ*

Everything here is standard library only, so it runs anywhere the rest of the
Python tooling runs.

Security: read-only, all offsets are bounds-checked against the file size, and
tensor counts are capped before allocation (CWE-400 / CWE-787 style guards).
"""

from __future__ import annotations

import struct
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, Iterator, List, Sequence, Tuple

GGUF_MAGIC = b"GGUF"
MAX_TENSORS = 200_000
MAX_DIMS = 4

# ggml tensor type ids
F32, F16, Q4_0, Q4_1, Q5_0, Q5_1, Q8_0 = 0, 1, 2, 3, 6, 7, 8
Q2_K, Q3_K, Q4_K, Q5_K, Q6_K, Q8_K, BF16 = 10, 11, 12, 13, 14, 15, 30

TYPE_NAMES = {
    F32: "F32", F16: "F16", BF16: "BF16",
    Q4_0: "Q4_0", Q4_1: "Q4_1", Q5_0: "Q5_0", Q5_1: "Q5_1", Q8_0: "Q8_0",
    Q2_K: "Q2_K", Q3_K: "Q3_K", Q4_K: "Q4_K", Q5_K: "Q5_K", Q6_K: "Q6_K", Q8_K: "Q8_K",
}

SUPPORTED = {F32, F16, BF16, Q8_0, Q4_0, Q4_K}

# Elements per block, and bytes per block, for the quantised formats.
BLOCK = {
    F32: (1, 4),
    F16: (1, 2),
    BF16: (1, 2),
    Q8_0: (32, 34),
    Q4_0: (32, 18),
    Q4_K: (256, 144),
}

# GGUF metadata value types
META = {0: "u8", 1: "i8", 2: "u16", 3: "i16", 4: "u32", 5: "i32", 6: "f32",
        7: "bool", 8: "string", 9: "array", 10: "u64", 11: "i64", 12: "f64"}

META_FIXED = {
    "u8": ("<B", 1), "i8": ("<b", 1), "u16": ("<H", 2), "i16": ("<h", 2),
    "u32": ("<I", 4), "i32": ("<i", 4), "f32": ("<f", 4), "f64": ("<d", 8),
    "u64": ("<Q", 8), "i64": ("<q", 8), "bool": ("<B", 1),
}


class GgufError(ValueError):
    """Raised when a file is not a readable GGUF container."""


class UnsupportedType(GgufError):
    """Raised for quantisation formats the converter cannot dequantise yet."""


@dataclass
class TensorInfo:
    name: str
    dims: Tuple[int, ...]
    ggml_type: int
    offset: int

    @property
    def type_name(self) -> str:
        return TYPE_NAMES.get(self.ggml_type, f"type{self.ggml_type}")

    @property
    def n_elements(self) -> int:
        total = 1
        for dim in self.dims:
            total *= dim
        return total

    @property
    def n_bytes(self) -> int:
        block_elems, block_bytes = BLOCK[self.ggml_type]
        if self.n_elements % block_elems:
            raise GgufError(f"{self.name}: {self.n_elements} elements is not a multiple of {block_elems}")
        return (self.n_elements // block_elems) * block_bytes


@dataclass
class GgufFile:
    path: Path
    version: int
    metadata: Dict[str, object] = field(default_factory=dict)
    tensors: List[TensorInfo] = field(default_factory=list)
    data_offset: int = 0

    # ---- convenience -----------------------------------------------------
    @property
    def architecture(self) -> str:
        return str(self.metadata.get("general.architecture", "unknown"))

    @property
    def name(self) -> str:
        return str(self.metadata.get("general.name", self.path.stem))

    def tensor(self, name: str) -> TensorInfo:
        for info in self.tensors:
            if info.name == name:
                return info
        raise KeyError(name)

    def describe(self) -> Dict[str, object]:
        by_type: Dict[str, int] = {}
        elements = 0
        for info in self.tensors:
            by_type[info.type_name] = by_type.get(info.type_name, 0) + 1
            elements += info.n_elements
        return {

            "name": self.name,
            "architecture": self.architecture,
            "version": self.version,
            "tensors": len(self.tensors),
            "elements": elements,
            "types": by_type,
            "quantizable": all(info.ggml_type in SUPPORTED for info in self.tensors),
            "unsupported_types": sorted(
                {info.type_name for info in self.tensors if info.ggml_type not in SUPPORTED}
            ),
        }


class _Reader:
    """Bounds-checked little-endian cursor over the file contents."""

    def __init__(self, data: bytes):
        self.data = data
        self.pos = 0

    def take(self, n: int) -> bytes:
        if n < 0 or self.pos + n > len(self.data):
            raise GgufError(f"truncated GGUF: wanted {n} bytes at offset {self.pos}")
        chunk = self.data[self.pos:self.pos + n]
        self.pos += n
        return chunk

    def unpack(self, fmt: str):
        size = struct.calcsize(fmt)
        return struct.unpack(fmt, self.take(size))[0]

    def u32(self) -> int:
        return self.unpack("<I")

    def u64(self) -> int:
        return self.unpack("<Q")

    def string(self) -> str:
        length = self.u64()
        if length > 1 << 24:
            raise GgufError(f"implausible string length {length}")
        return self.take(length).decode("utf-8", errors="replace")

    def value(self, vtype: int):
        name = META.get(vtype)
        if name is None:
            raise GgufError(f"unknown metadata value type {vtype}")
        if name in META_FIXED:
            fmt, _ = META_FIXED[name]
            raw = self.unpack(fmt)
            return bool(raw) if name == "bool" else raw
        if name == "string":
            return self.string()
        if name == "array":
            inner = self.u32()
            count = self.u64()
            if count > 1 << 24:
                raise GgufError(f"implausible array length {count}")
            return [self.value(inner) for _ in range(count)]
        raise GgufError(f"unhandled metadata value type {name}")


def read_gguf(path: str | Path) -> GgufFile:
    """Parse a GGUF container (metadata + tensor table; no data copied)."""
    path = Path(path)
    data = path.read_bytes()
    reader = _Reader(data)

    if reader.take(4) != GGUF_MAGIC:
        raise GgufError(f"{path} is not a GGUF file (bad magic)")
    version = reader.u32()
    if version not in (2, 3):
        raise GgufError(f"unsupported GGUF version {version}")

    tensor_count = reader.u64()
    kv_count = reader.u64()
    if tensor_count > MAX_TENSORS:
        raise GgufError(f"refusing {tensor_count} tensors (cap {MAX_TENSORS})")

    metadata: Dict[str, object] = {}
    for _ in range(kv_count):
        key = reader.string()
        metadata[key] = reader.value(reader.u32())

    tensors: List[TensorInfo] = []
    for _ in range(tensor_count):
        name = reader.string()
        n_dims = reader.u32()
        if not 1 <= n_dims <= MAX_DIMS:
            raise GgufError(f"{name}: implausible rank {n_dims}")
        dims = tuple(reader.u64() for _ in range(n_dims))
        ggml_type = reader.u32()
        offset = reader.u64()
        tensors.append(TensorInfo(name=name, dims=dims, ggml_type=ggml_type, offset=offset))

    alignment = int(metadata.get("general.alignment", 32) or 32)
    if alignment <= 0 or alignment & (alignment - 1):
        raise GgufError(f"invalid alignment {alignment}")
    data_offset = (reader.pos + alignment - 1) // alignment * alignment

    for info in tensors:
        if info.ggml_type in BLOCK:
            if data_offset + info.offset + info.n_bytes > len(data):
                raise GgufError(f"{info.name}: tensor data falls outside the file")

    return GgufFile(path=path, version=version, metadata=metadata, tensors=tensors, data_offset=data_offset)


def _f16(raw: bytes) -> float:
    return struct.unpack("<e", raw)[0]


def _bf16(raw: bytes) -> float:
    return struct.unpack("<f", b"\x00\x00" + raw)[0]


def dequantize(raw: bytes, ggml_type: int) -> List[float]:
    """Dequantise a tensor payload into float32 values."""
    if ggml_type == F32:
        return list(struct.unpack(f"<{len(raw) // 4}f", raw))
    if ggml_type == F16:
        return [_f16(raw[i:i + 2]) for i in range(0, len(raw), 2)]
    if ggml_type == BF16:
        return [_bf16(raw[i:i + 2]) for i in range(0, len(raw), 2)]
    if ggml_type == Q8_0:
        out: List[float] = []
        for block in range(0, len(raw), 34):
            scale = _f16(raw[block:block + 2])
            quants = struct.unpack("<32b", raw[block + 2:block + 34])
            out.extend(q * scale for q in quants)
        return out
    if ggml_type == Q4_0:
        # block_q4_0: d (f16) + 16 bytes; low nibbles are values 0..15 of the
        # block, high nibbles are values 16..31 (llama.cpp dequantize_row_q4_0).
        out = []
        for block in range(0, len(raw), 18):
            scale = _f16(raw[block:block + 2])
            quants = raw[block + 2:block + 18]
            if len(quants) < 16:
                raise GgufError("truncated Q4_0 block")
            out.extend(((byte & 0x0F) - 8) * scale for byte in quants)
            out.extend(((byte >> 4) - 8) * scale for byte in quants)
        return out
    if ggml_type == Q4_K:
        return _dequantize_q4_k(raw)
    raise UnsupportedType(
        f"{TYPE_NAMES.get(ggml_type, ggml_type)} is not supported yet "
        "(supported: F32, F16, BF16, Q8_0, Q4_0, Q4_K)"
    )


def _dequantize_q4_k(raw: bytes) -> List[float]:
    """Q4_K super-blocks: 256 values in 144 bytes.

    Layout per super-block: d (f16), dmin (f16), 12 bytes of packed 6-bit
    scales/mins, then 128 bytes of 4-bit quants. Each of the 8 sub-blocks has a
    32-value range; value = d*scale*q - dmin*min.
    """
    out: List[float] = []
    for base in range(0, len(raw), 144):
        block = raw[base:base + 144]
        if len(block) < 144:
            raise GgufError("truncated Q4_K block")
        d = _f16(block[0:2])
        dmin = _f16(block[2:4])
        scales = block[4:16]
        quants = block[16:144]

        # get_scale_min_k4: 8 sub-blocks of 6-bit scale/min pairs.
        scale = [0] * 8
        mins = [0] * 8
        for j in range(4):
            scale[j] = scales[j] & 0x3F
            mins[j] = scales[j + 4] & 0x3F
        for j in range(4, 8):
            scale[j] = (scales[j + 4] & 0x0F) | ((scales[j - 4] >> 6) << 4)
            mins[j] = (scales[j + 4] >> 4) | ((scales[j] >> 6) << 4)

        # Four 32-byte chunks: low nibbles → sub-block 2k, high → sub-block 2k+1.
        for chunk in range(4):
            group = quants[chunk * 32:(chunk + 1) * 32]
            lo_index = 2 * chunk
            hi_index = lo_index + 1
            out.extend(d * scale[lo_index] * (byte & 0x0F) - dmin * mins[lo_index] for byte in group)
            out.extend(d * scale[hi_index] * (byte >> 4) - dmin * mins[hi_index] for byte in group)
    return out


def tensor_values(gguf: GgufFile, name: str) -> List[float]:
    """Dequantise one named tensor from a parsed container."""
    info = gguf.tensor(name)
    data = gguf.path.read_bytes()
    start = gguf.data_offset + info.offset
    return dequantize(data[start:start + info.n_bytes], info.ggml_type)


def iter_tensors(gguf: GgufFile, limit: int | None = None) -> Iterator[Tuple[TensorInfo, List[float]]]:
    """Yield (info, values) pairs, skipping formats that cannot be dequantised."""
    data = gguf.path.read_bytes()
    count = 0
    for info in gguf.tensors:
        if info.ggml_type not in SUPPORTED:
            continue
        if limit is not None and count >= limit:
            return
        start = gguf.data_offset + info.offset
        yield info, dequantize(data[start:start + info.n_bytes], info.ggml_type)
        count += 1


# ---------------------------------------------------------------------------
# Ternary quantisation (Absmean) + fidelity report
# ---------------------------------------------------------------------------

def ternary_quantise(values: Sequence[float]) -> Tuple[float, List[int], List[float]]:
    """Absmean ternary quantisation.

    Returns (alpha, trits, reconstructed) where trit ∈ {-1, 0, +1} and
    reconstructed = alpha * trit.
    """
    if not values:
        raise GgufError("cannot quantise an empty tensor")
    mean_abs = sum(abs(v) for v in values) / len(values)
    alpha = mean_abs if mean_abs > 0 else 1.0
    threshold = 0.5 * alpha
    trits: List[int] = []
    reconstructed: List[float] = []
    for value in values:
        if value > threshold:
            trit = 1
        elif value < -threshold:
            trit = -1
        else:
            trit = 0
        trits.append(trit)
        reconstructed.append(alpha * trit)
    return alpha, trits, reconstructed


def fidelity(values: Sequence[float], reconstructed: Sequence[float]) -> Dict[str, float]:
    """Cosine similarity and MSE between the source and ternary tensors."""
    if len(values) != len(reconstructed):
        raise GgufError("fidelity: length mismatch")
    dot = sum(a * b for a, b in zip(values, reconstructed))
    norm_a = sum(a * a for a in values) ** 0.5
    norm_b = sum(b * b for b in reconstructed) ** 0.5
    cosine = dot / (norm_a * norm_b) if norm_a and norm_b else 0.0
    mse = sum((a - b) ** 2 for a, b in zip(values, reconstructed)) / len(values)
    return {"cosine": round(cosine, 6), "mse": round(mse, 8)}


def pack_trits(trits: Sequence[int]) -> bytes:
    """Pack trits 4-per-byte as 2-bit codes (0 = 0, 1 = +1, 2 = -1)."""
    out = bytearray()
    code_map = {0: 0, 1: 1, -1: 2}
    for index in range(0, len(trits), 4):
        byte = 0
        for slot in range(4):
            if index + slot < len(trits):
                byte |= code_map[trits[index + slot]] << (slot * 2)
        out.append(byte)
    return bytes(out)


def unpack_trits(data: bytes, count: int) -> List[int]:
    """Inverse of pack_trits (used by tests and the runtime self-check)."""
    inverse = {0: 0, 1: 1, 2: -1}
    out: List[int] = []
    for byte in data:
        for slot in range(4):
            if len(out) >= count:
                return out
            out.append(inverse[(byte >> (slot * 2)) & 0b11])
    return out


def convert_tensor(gguf: GgufFile, name: str) -> Dict[str, object]:
    """Dequantise one tensor and describe its ternary conversion."""
    info = gguf.tensor(name)
    values = tensor_values(gguf, name)
    alpha, trits, reconstructed = ternary_quantise(values)
    packed = pack_trits(trits)
    zeros = sum(1 for t in trits if t == 0)
    return {
        "name": name,
        "dims": list(info.dims),
        "source_type": info.type_name,
        "elements": len(values),
        "alpha": round(alpha, 8),
        "sparsity": round(zeros / len(trits), 6),
        "packed_bytes": len(packed),
        "compression_ratio": round((info.n_bytes or 1) / max(len(packed), 1), 3),
        "fidelity": fidelity(values, reconstructed),
    }


def convert_file(path: str | Path, max_tensors: int = 4) -> Dict[str, object]:
    """Inspect a GGUF file and report what a ternary conversion would cost."""
    gguf = read_gguf(path)
    report: Dict[str, object] = {
        "file": str(path),
        "describe": gguf.describe(),
        "tensors": [],
        "skipped": [],
    }
    for info in gguf.tensors:
        if info.ggml_type not in SUPPORTED:
            report["skipped"].append({"name": info.name, "type": info.type_name})
            continue
        if len(report["tensors"]) >= max_tensors:
            continue
        report["tensors"].append(convert_tensor(gguf, info.name))
    return report
