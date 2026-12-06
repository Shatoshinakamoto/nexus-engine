#!/usr/bin/env python3
"""Real-model check of the RTM-5 / RTM-7 CPU kernel modes (docs/roadmap/RUNTIME-METHODS-PLAN.md).

Purpose
    Runs native NEXUS generation on real GGUF models under each ``NEXUS_CPU_KERNELS`` mode
    (classic, exact, fast, int8) and reports decode tok/s and whether the greedy token ids
    equal the classic kernels' ids. ``exact`` must be token-for-token identical (bit-identical
    kernels); ``fast`` and ``int8`` may drift and are reported, not required to match.
    Also records the batched-width cost on one model per mode.

Trust boundaries / security
    Model files chosen by the operator are untrusted and parsed only by the Rust runtime.
    Subprocesses get argument lists (no shell, CWE-78), a timeout (CWE-400) and an explicit
    environment copy with only ``NEXUS_CPU_KERNELS`` changed. Output names models by base
    name only (CWE-200).

Usage
    python3 -I tests/real/runtime/cpu_kernels_real.py --models DIR --runtime target/release/nexus-runtime --out r.json
"""
from __future__ import annotations

import argparse
import json
import os
import statistics
import subprocess
import sys
from pathlib import Path

MODES = ("classic", "exact", "fast", "int8")
PROMPT = "Once upon a time there was a little robot who"
WORDS = "the quick brown fox jumps over the lazy dog and".split()


def bench(runtime: Path, model: Path, mode: str, tokens: int, prompt: str, timeout: int) -> dict:
    """One native `bench` run under a kernel mode; returns the parsed JSON report."""
    env = dict(os.environ)
    env["NEXUS_CPU_KERNELS"] = mode
    # SECURITY: argument list, no shell (CWE-78); bounded (CWE-400).
    p = subprocess.run([str(runtime), "bench", str(model), "--tokens", str(tokens), "--prompt", prompt, "--json"],
                       capture_output=True, text=True, timeout=timeout, check=True, env=env)
    return json.loads(p.stdout)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--models", required=True, type=Path)
    ap.add_argument("--runtime", required=True, type=Path)
    ap.add_argument("--out", required=True, type=Path)
    ap.add_argument("--tokens", type=int, default=64)
    ap.add_argument("--reps", type=int, default=2)
    ap.add_argument("--width-model", default="qwen2.5-0.5b-instruct-q8_0.gguf")
    ap.add_argument("--timeout", type=int, default=1200)
    a = ap.parse_args()
    if not (2 <= a.tokens <= 512 and 1 <= a.reps <= 10):
        print("argument out of range", file=sys.stderr)
        return 2
    # Skip duplicate quantisations of the same model and the 7B MoE (slow on small VMs):
    # every Q8_0 / transcoded K-quant path uses the same kernel.
    skip = ("smollm2-135m-instruct-q4_k_m", "qwen2.5-0.5b-instruct-q4_k_m", "granite-4.0-h-tiny")
    models = sorted(p for p in a.models.rglob("*.gguf")
                    if p.is_file() and not any(k in p.name.lower() for k in skip))
    rows, failures = [], []
    for m in models:
        ids = {}
        row = {"model": m.name}
        for mode in MODES:
            rates = []
            for _ in range(a.reps):
                d = bench(a.runtime, m, mode, a.tokens, PROMPT, a.timeout)
                g = d.get("generated_token_ids", [])
                dec = (d["total_ms"] - d["ttft_ms"]) / 1000.0
                if len(g) > 1 and dec > 0:
                    rates.append((len(g) - 1) / dec)
                ids[mode] = g
            row[mode] = round(statistics.median(rates), 2) if rates else None
        for mode in MODES[1:]:
            same = ids[mode] == ids["classic"]
            row[f"{mode}_same_tokens"] = same
            if mode == "exact" and not same:
                failures.append(f"{m.name}: exact mode changed the greedy tokens")
        base = row["classic"] or 0
        row["speedup"] = {mode: (round(row[mode] / base, 2) if base and row[mode] else None) for mode in MODES[1:]}
        rows.append(row)
        print(f"{m.name:<40} " + "  ".join(f"{mode} {row[mode]}" for mode in MODES)
              + f"  exact_same={row['exact_same_tokens']} fast_same={row['fast_same_tokens']} int8_same={row['int8_same_tokens']}")
    width = {}
    wm = next((p for p in models if p.name == a.width_model), None)
    if wm is not None:
        for mode in MODES:
            curve = []
            for b in (1, 2, 4, 8, 16, 32):
                prompt = " ".join((WORDS * 8)[:b])
                t = statistics.median(bench(a.runtime, wm, mode, 1, prompt, a.timeout)["ttft_ms"] for _ in range(3))
                curve.append({"prompt_tokens": b, "ttft_ms": round(t, 1)})
            width[mode] = curve
            print(f"width {mode:<8} " + "  ".join(f"B={c['prompt_tokens']}:{c['ttft_ms']}ms" for c in curve))
    a.out.parent.mkdir(parents=True, exist_ok=True)
    a.out.write_text(json.dumps({"tokens": a.tokens, "reps": a.reps, "models": rows, "width": width,
                                 "failures": failures}, indent=2))
    for f in failures:
        print("FAIL:", f)
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
