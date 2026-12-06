#!/usr/bin/env python3
"""Real-model A/B of the transposed 8-way hsum in the ``exact`` Q8_0 kernels (RTM-5/RTM-6).

Purpose
    Runs native NEXUS ``bench`` on real GGUF models with ``NEXUS_EXACT_TRANSPOSED_HSUM`` on
    (default ``1`` = 8 blocks per sum in decode, 8 items in batched passes), ``rows`` (8 rows
    per sum in decode) and off (``0``), under ``NEXUS_CPU_KERNELS=exact``. Reports decode tok/s on a short
    prompt, prompt-processing time (time to first token) on a long prompt, and whether the
    greedy token ids are equal. The two paths are bit-identical by construction, so any token
    difference is a failure (exit 1).

Trust boundaries / security
    Model files are chosen by the operator and parsed only by the Rust runtime. Subprocesses
    get argument lists (no shell, CWE-78), a timeout (CWE-400) and an environment copy with
    only the two kernel variables changed. Output names models by base name only (CWE-200).

Usage
    python3 -I tests/real/runtime/exact_hsum_ab.py --models DIR --runtime target/release/nexus-runtime --out r.json
"""
from __future__ import annotations

import argparse
import json
import os
import statistics
import subprocess
import sys
from pathlib import Path

SHORT = "Once upon a time there was a little robot who"
WORDS = "the quick brown fox jumps over the lazy dog and then it ran far away".split()


def bench(runtime: Path, model: Path, setting: str, tokens: int, prompt: str, timeout: int) -> dict:
    """One native `bench` run with one `NEXUS_EXACT_TRANSPOSED_HSUM` setting; returns the JSON report."""
    env = dict(os.environ)
    env["NEXUS_CPU_KERNELS"] = "exact"
    env["NEXUS_EXACT_TRANSPOSED_HSUM"] = setting
    # SECURITY: argument list, no shell (CWE-78); bounded by a timeout (CWE-400).
    p = subprocess.run([str(runtime), "bench", str(model), "--tokens", str(tokens), "--prompt", prompt, "--json"],
                       capture_output=True, text=True, timeout=timeout, check=True, env=env)
    return json.loads(p.stdout)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--models", required=True, type=Path)
    ap.add_argument("--runtime", required=True, type=Path)
    ap.add_argument("--out", required=True, type=Path)
    ap.add_argument("--tokens", type=int, default=48)
    ap.add_argument("--long-words", type=int, default=400)
    ap.add_argument("--reps", type=int, default=3)
    ap.add_argument("--timeout", type=int, default=1800)
    ap.add_argument("--settings", default="0,1,rows", help="comma list from 0, 1, rows; the first is the baseline")
    ap.add_argument("--no-prefill", action="store_true", help="skip the long-prompt timing")
    a = ap.parse_args()
    # SECURITY: range checks on every numeric argument (CWE-20).
    if not (2 <= a.tokens <= 512 and 16 <= a.long_words <= 4000 and 1 <= a.reps <= 10):
        print("argument out of range", file=sys.stderr)
        return 2
    settings = [x.strip() for x in a.settings.split(",")]
    # SECURITY: allow-list of setting values (CWE-20).
    if not settings or any(x not in ("0", "1", "rows") for x in settings):
        print("--settings must be a comma list of 0, 1, rows", file=sys.stderr)
        return 2
    skip = ("smollm2-135m-instruct-q4_k_m", "qwen2.5-0.5b-instruct-q4_k_m", "granite-4.0-h-tiny", "-f16")
    models = sorted(p for p in a.models.rglob("*.gguf")
                    if p.is_file() and not any(k in p.name.lower() for k in skip))
    long_prompt = " ".join((WORDS * (a.long_words // len(WORDS) + 1))[:a.long_words])
    rows, failures = [], []
    for m in models:
        row = {"model": m.name}
        ids_by = {}
        # Rounds alternate the settings so slow drift (heat, other load) hits every setting alike.
        rates = {k: [] for k in settings}
        ttfts = {k: [] for k in settings}
        for _ in range(a.reps):
            for key in settings:
                d = bench(a.runtime, m, key, a.tokens, SHORT, a.timeout)
                g = d.get("generated_token_ids", [])
                dec = (d["total_ms"] - d["ttft_ms"]) / 1000.0
                if len(g) > 1 and dec > 0:
                    rates[key].append((len(g) - 1) / dec)
                ids_by[key] = g
                if not a.no_prefill:
                    lp = bench(a.runtime, m, key, 2, long_prompt, a.timeout)
                    ttfts[key].append(lp["ttft_ms"])
                    row["long_prompt_tokens"] = lp.get("prompt_tokens")
        base = settings[0]
        for key in settings:
            row[f"decode_tps_{key}"] = round(statistics.median(rates[key]), 2) if rates[key] else None
            if ttfts[key]:
                row[f"prefill_ms_{key}"] = round(statistics.median(ttfts[key]), 1)
            if key != base and row[f"decode_tps_{key}"] and row[f"decode_tps_{base}"]:
                row[f"decode_speedup_{key}"] = round(row[f"decode_tps_{key}"] / row[f"decode_tps_{base}"], 2)
            if key != base and ttfts[key] and ttfts[base]:
                row[f"prefill_speedup_{key}"] = round(row[f"prefill_ms_{base}"] / row[f"prefill_ms_{key}"], 2)
        same = all(ids_by[k] == ids_by[base] for k in settings)
        row["same_tokens"] = same
        if not same:
            failures.append(f"{m.name}: a hsum setting changed the greedy tokens")
        print(f"{m.name:<40} " + "  ".join(
            f"[{k}] decode {row[f'decode_tps_{k}']} tok/s" + (f" prefill {row.get(f'prefill_ms_{k}')} ms" if ttfts[k] else "")
            for k in settings) + f"  same={same}", flush=True)
        rows.append(row)
        print(f"{m.name:<40} decode {row['decode_tps_off']} -> {row['decode_tps_on']} tok/s  "
              f"prefill({row['long_prompt_tokens']} tok) {row['prefill_ms_off']} -> {row['prefill_ms_on']} ms  "
              f"same={same}", flush=True)
    a.out.parent.mkdir(parents=True, exist_ok=True)
    a.out.write_text(json.dumps({"settings": settings, "tokens": a.tokens, "reps": a.reps, "long_words": a.long_words,
                                 "models": rows, "failures": failures}, indent=2))
    for f in failures:
        print("FAIL:", f)
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
