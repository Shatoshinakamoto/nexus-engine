#!/usr/bin/env python3
"""Standard benchmark metrics file (BENCH-4) - Python twin of crates/nexus-ollama/src/bench_metrics.rs.

Purpose:
    Every benchmark harness writes the same machine-readable file, so scripts/bench_archive.py reads the numbers
    directly instead of guessing them from text or needing a hand-written --metrics file.

Format (schema "nexus-bench-metrics/1"):
    {"schema": "...", "harness": "benchmark-native", "metrics": [{"name", "value", "unit", "context"}, ...]}
    Standard names: tokens_in, tokens_out, ttft_ms, decode_tokens_per_s, total_tokens_per_s, itl_ms_p50,
    itl_ms_p95, peak_ram_bytes, bytes_read, read_gib_per_s, wall_s, energy_j, joules_per_token.

Security:
    - CWE-20 / CWE-117: names and units are 1-48 characters of [A-Za-z0-9_./%-]; context is printable text cut to
      160 characters, so a row cannot forge report lines.
    - CWE-400: at most 500 rows; non-finite values are dropped.
    - CWE-73: the file is created new (O_EXCL), never overwriting an earlier result.

Dependencies: Python standard library only. Load it by file path (importlib) so `python3 -I` keeps working.
"""
from __future__ import annotations

import json
import math
import os
import re

SCHEMA = "nexus-bench-metrics/1"
MAX_ROWS = 500
_LABEL = re.compile(r"[A-Za-z0-9_./%-]{1,48}")


def label_ok(s: object) -> bool:
    """True for a valid metric name or unit."""
    return isinstance(s, str) and _LABEL.fullmatch(s) is not None


def clean_context(s: object) -> str:
    """Printable text only, at most 160 characters (CWE-117)."""
    return "".join(c for c in str(s) if c.isprintable())[:160]


class BenchMetrics:
    """Rows collected by one harness run."""

    def __init__(self, harness: str) -> None:
        ok = label_ok(harness) and "/" not in harness and ".." not in harness
        self.harness = harness if ok else "harness"
        self.metrics: list[dict] = []

    def push(self, name: str, value: float, unit: str = "", context: str = "") -> bool:
        """Add a row; False (nothing added) for a bad label, a non-number, a non-finite value or a full set."""
        if not label_ok(name) or not (unit == "" or label_ok(unit)) or len(self.metrics) >= MAX_ROWS:
            return False
        if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value):
            return False
        self.metrics.append({"name": name, "value": float(value), "unit": unit, "context": clean_context(context)})
        return True

    def as_dict(self) -> dict:
        return {"schema": SCHEMA, "harness": self.harness, "metrics": list(self.metrics)}

    def write_new(self, path: str) -> None:
        """Write to a new file; raises FileExistsError when it exists (never overwrites, CWE-73)."""
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o644)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(self.as_dict(), f, indent=2, allow_nan=False)
            f.write("\n")


def read_rows(obj: object) -> list[dict] | None:
    """The checked rows of a parsed standard metrics file, or None when `obj` is not one."""
    if not isinstance(obj, dict) or obj.get("schema") != SCHEMA or not isinstance(obj.get("metrics"), list):
        return None
    m = BenchMetrics(str(obj.get("harness", "harness")))
    for r in obj["metrics"][:MAX_ROWS]:
        if isinstance(r, dict):
            m.push(r.get("name"), r.get("value"), r.get("unit", "") or "", r.get("context", ""))
    return m.metrics
