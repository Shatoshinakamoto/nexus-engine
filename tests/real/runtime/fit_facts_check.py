#!/usr/bin/env python3
"""Checks nexus-fit's header-only model facts against the engine's own numbers (roadmap RTM-2).

Purpose: the fit predictor and fit cards size models from the GGUF header alone. This harness
loads each model once with ``nexus-runtime bench --json`` and compares:
  * ``resident_bytes`` (nexus-fit) with ``disk_footprint_bytes`` (engine: the model's size in the
    engine's own layout after transcoding; ``estimated_ram_footprint_bytes`` is the tier plan's
    budgeted share and is lower when the plan streams layers, so it is reported but not judged), and
  * ``kv_bytes_per_token x positions`` (nexus-fit) with ``kv_cache_bytes`` (engine), where
    positions = prompt tokens + generated tokens - 1 (the last sampled token is never fed).
Pass bar from the plan: both within 5 % on every model.

Inputs: model files named on the command line; release binaries. Output: JSON on stdout with
model base names only (no paths, CWE-200). Binaries run with argument lists, no shell (CWE-78),
with a timeout (CWE-400). Standard library only.

Usage:
    python3 -I tests/real/runtime/fit_facts_check.py --bin target/release MODEL.gguf...
"""
from __future__ import annotations

import argparse
import json
import subprocess
import sys
from pathlib import Path


def run_json(args: list[str]) -> object:
    """Runs a binary (no shell) and parses its stdout as JSON."""
    p = subprocess.run(args, capture_output=True, text=True, timeout=1800, check=True)
    return json.loads(p.stdout)


def pct(a: float, b: float) -> float | None:
    """Signed percent difference of a from b (None when b is 0)."""
    return None if not b else round((a - b) / b * 100, 2)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--bin", required=True, type=Path)
    ap.add_argument("--tokens", type=int, default=16, choices=range(2, 257))
    ap.add_argument("models", nargs="+", type=Path)
    a = ap.parse_args()
    rows, ok = [], True
    for m in a.models:
        fit = run_json([str(a.bin / "nexus-fit"), "--bw-gbs", "30", "--json", str(m)])
        f = (fit["models"] if isinstance(fit, dict) else fit)[0]
        b = run_json([str(a.bin / "nexus-runtime"), "bench", "--json", "--tokens", str(a.tokens),
                      "--prompt", "Once upon a time, in a small village by the sea, there lived", str(m)])
        positions = b["prompt_tokens"] + max(b["generated_tokens"], 1) - 1
        res_err = pct(f["resident_bytes"], b["disk_footprint_bytes"])
        kv_err = pct(f["kv_bytes_per_token"] * positions, b["kv_cache_bytes"])
        good = all(e is not None and abs(e) <= 5.0 for e in (res_err, kv_err))
        ok &= good
        rows.append({"model": m.name, "arch": f.get("arch"), "resident_fit": f["resident_bytes"],
                     "resident_engine": b["disk_footprint_bytes"], "resident_err_pct": res_err,
                     "tier_plan_ram": b["estimated_ram_footprint_bytes"], "streamed_layers": b["streamed_layers"],
                     "kv_per_token_fit": f["kv_bytes_per_token"], "positions": positions,
                     "kv_engine": b["kv_cache_bytes"], "kv_err_pct": kv_err, "within_5pct": good})
    print(json.dumps({"rows": rows, "all_within_5pct": ok}, indent=1))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
