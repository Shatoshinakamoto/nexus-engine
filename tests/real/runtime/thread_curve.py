#!/usr/bin/env python3
"""Matvec thread curve on real models (MDC-2): decode and prompt speed for 1..N threads.

Purpose
    Runs native NEXUS ``bench`` on real GGUF models once per ``NEXUS_MATVEC_THREADS`` value
    (default ``1,2,4,8,<cpus>,topology``) and reports decode tok/s on a short prompt and
    time to first token on a long prompt, plus whether the greedy token ids are equal.
    Row sharding never changes the numbers computed, so any token difference is a failure
    (exit 1). The curve decides whether the default (min(CPUs, 8)) should move to the
    topology default (physical cores minus one on machines with more than 4).

Trust boundaries / security
    Model files are chosen by the operator and parsed only by the Rust runtime. Subprocesses
    get argument lists (no shell, CWE-78), a timeout (CWE-400) and an environment copy with
    only NEXUS_MATVEC_THREADS changed. Thread values are allow-listed (1..64 or ``topology``,
    CWE-20). Output names models by base name only (CWE-200).

Usage
    python3 -I tests/real/runtime/thread_curve.py --models DIR --runtime target/release/nexus-runtime --out r.json
    python3 -I tests/real/runtime/thread_curve.py ... --threads 1,4,8,11,12,16,24,topology --reps 3
    python3 -I tests/real/runtime/thread_curve.py ... --threads default,eco --reps 3     # RTM-14 Eco check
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


def bench(runtime: Path, model: Path, threads: str, tokens: int, prompt: str, timeout: int) -> dict:
    """One native `bench` run with one `NEXUS_MATVEC_THREADS` value; returns the JSON report."""
    env = dict(os.environ)
    env.pop("NEXUS_ECO", None)
    if threads in ("default", "eco"):
        # `default` = engine default (min(CPUs, 8)); `eco` = RTM-14 bandwidth-knee threads.
        env.pop("NEXUS_MATVEC_THREADS", None)
        if threads == "eco":
            env["NEXUS_ECO"] = "1"
    else:
        env["NEXUS_MATVEC_THREADS"] = threads
    # SECURITY: argument list, no shell (CWE-78); bounded by a timeout (CWE-400).
    p = subprocess.run([str(runtime), "bench", str(model), "--tokens", str(tokens), "--prompt", prompt, "--json"],
                       capture_output=True, text=True, timeout=timeout, check=True, env=env)
    return json.loads(p.stdout)


def valid_threads(v: str) -> bool:
    """Allow-list: an integer 1..64 or `topology`, `default`, `eco` (CWE-20)."""
    return v in ("topology", "default", "eco") or (v.isdigit() and 1 <= int(v) <= 64)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--models", required=True, type=Path)
    ap.add_argument("--runtime", required=True, type=Path)
    ap.add_argument("--out", required=True, type=Path)
    ap.add_argument("--threads", default="", help="comma list of 1..64, topology, default, eco; default 1,2,4,8,<cpus>,topology")
    ap.add_argument("--tokens", type=int, default=48)
    ap.add_argument("--long-words", type=int, default=400)
    ap.add_argument("--reps", type=int, default=3)
    ap.add_argument("--timeout", type=int, default=1800)
    ap.add_argument("--no-prefill", action="store_true", help="skip the long-prompt timing")
    a = ap.parse_args()
    # SECURITY: range checks on every numeric argument (CWE-20).
    if not (2 <= a.tokens <= 512 and 16 <= a.long_words <= 4000 and 1 <= a.reps <= 10):
        print("argument out of range", file=sys.stderr)
        return 2
    cpus = min(os.cpu_count() or 1, 64)
    if a.threads:
        settings = [x.strip() for x in a.threads.split(",") if x.strip()]
    else:
        settings = sorted({n for n in (1, 2, 4, 8, cpus) if n <= cpus}, key=int)
        settings = [str(n) for n in settings] + ["topology"]
    if not settings or not all(valid_threads(x) for x in settings):
        print("--threads must be a comma list of 1..64, topology, default or eco", file=sys.stderr)
        return 2
    # Same skip list as the other kernel harnesses: K-quant and F16 copies duplicate the Q8_0 rows.
    skip = ("smollm2-135m-instruct-q4_k_m", "qwen2.5-0.5b-instruct-q4_k_m", "granite-4.0-h-tiny", "-f16")
    models = sorted(p for p in a.models.rglob("*.gguf")
                    if p.is_file() and not any(k in p.name.lower() for k in skip))
    long_prompt = " ".join((WORDS * (a.long_words // len(WORDS) + 1))[:a.long_words])
    rows, failures = [], []
    for m in models:
        row = {"model": m.name}
        ids_by = {}
        rates = {k: [] for k in settings}
        ttfts = {k: [] for k in settings}
        joules = {k: [] for k in settings}
        # Rounds alternate the settings so slow drift (heat, other load) hits every setting alike.
        for _ in range(a.reps):
            for key in settings:
                d = bench(a.runtime, m, key, a.tokens, SHORT, a.timeout)
                g = d.get("generated_token_ids", [])
                dec = (d["total_ms"] - d["ttft_ms"]) / 1000.0
                if len(g) > 1 and dec > 0:
                    rates[key].append((len(g) - 1) / dec)
                ids_by[key] = g
                if d.get("joules_per_token") is not None:
                    joules[key].append(d["joules_per_token"])
                if not a.no_prefill:
                    lp = bench(a.runtime, m, key, 2, long_prompt, a.timeout)
                    ttfts[key].append(lp["ttft_ms"])
                    row["long_prompt_tokens"] = lp.get("prompt_tokens")
        for key in settings:
            row[f"decode_tps_{key}"] = round(statistics.median(rates[key]), 2) if rates[key] else None
            if ttfts[key]:
                row[f"prefill_ms_{key}"] = round(statistics.median(ttfts[key]), 1)
            # RTM-14: energy per token where the OS counter is readable; absent = not measured.
            if joules[key]:
                row[f"joules_per_token_{key}"] = round(statistics.median(joules[key]), 4)
        base = settings[0]
        same = all(ids_by[k] == ids_by[base] for k in settings)
        row["same_tokens"] = same
        if not same:
            failures.append(f"{m.name}: a thread count changed the greedy tokens")
        print(f"{m.name:<40} " + "  ".join(
            f"[{k}] {row[f'decode_tps_{k}']} tok/s" + (f" / {row.get(f'prefill_ms_{k}')} ms" if ttfts[k] else "")
            for k in settings) + f"  same={same}", flush=True)
        rows.append(row)
    a.out.parent.mkdir(parents=True, exist_ok=True)
    a.out.write_text(json.dumps({"threads": settings, "cpus": cpus, "tokens": a.tokens, "reps": a.reps,
                                 "long_words": a.long_words, "models": rows, "failures": failures}, indent=2))
    for f in failures:
        print("FAIL:", f)
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
