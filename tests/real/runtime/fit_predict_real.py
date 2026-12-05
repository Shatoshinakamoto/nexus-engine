#!/usr/bin/env python3
"""Real-model check of the RTM-1..3 fit predictor (docs/roadmap/RUNTIME-METHODS-PLAN.md).

Purpose
    Tests the claim behind "Auto" model recommendation: ONE short memory-bandwidth
    probe plus a model file's header predicts the native engine's decode speed on
    this machine, once a single per-machine efficiency ``eta`` is calibrated on any
    one model. Also measures the "parallel width" cost curve (time of one batched
    pass over B prompt tokens versus one decode step), which decides whether
    speculation and parallel prompts can pay off on this machine.

How
    1. ``nexus-fit --json --ctx C`` on every GGUF under ``--models`` (bandwidth probe +
       header-only facts; no tensor data read).
    2. ``nexus-runtime bench MODEL --tokens N --json`` (real native generation) for each
       model, ``--reps`` times; decode tok/s = (generated - 1) / (total - ttft).
    3. eta_i = measured_i / roofline_i. Leave-one-out: calibrate eta on model j, predict
       every other model i, report |error|.
    4. Width curve on ``--width-model``: TTFT for prompts of B = 1..64 tokens.

Inputs / trust boundaries
    Model files chosen by the operator (untrusted; parsed only by the bounded Rust
    readers). Binaries given by path. No network access. Subprocesses get an argument
    list (never a shell string, CWE-78) and a timeout (CWE-400).

Outputs
    JSON written to ``--out`` and a summary on stdout. No secrets or user paths in
    output: models are reported by base name (CWE-200 / CWE-532).

Usage
    python3 -I tests/real/runtime/fit_predict_real.py --models DIR \\
        --runtime target/release/nexus-runtime --fit target/release/nexus-fit --out results.json
"""
from __future__ import annotations

import argparse
import json
import statistics
import subprocess
import sys
from pathlib import Path

PROMPT = "Once upon a time there was a little robot who"
WORDS = "the quick brown fox jumps over the lazy dog and".split()


def run_json(cmd: list[str], timeout: int) -> dict:
    """Runs ``cmd`` (argument list, no shell) and parses its stdout as JSON."""
    # SECURITY: no shell=True; fixed argument list (CWE-78). Bounded runtime (CWE-400).
    p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, check=True)
    return json.loads(p.stdout)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--models", required=True, type=Path)
    ap.add_argument("--runtime", required=True, type=Path)
    ap.add_argument("--fit", required=True, type=Path)
    ap.add_argument("--out", required=True, type=Path)
    ap.add_argument("--tokens", type=int, default=64)
    ap.add_argument("--reps", type=int, default=2)
    ap.add_argument("--ctx", type=int, default=64)
    ap.add_argument("--width-model", default="qwen2.5-0.5b-instruct-q8_0.gguf")
    ap.add_argument("--timeout", type=int, default=1200)
    a = ap.parse_args()
    # SECURITY: allow-list ranges for numeric inputs (CWE-20).
    if not (2 <= a.tokens <= 512 and 1 <= a.reps <= 10 and 1 <= a.ctx <= 1 << 20):
        print("argument out of range", file=sys.stderr)
        return 2

    models = sorted(p for p in a.models.rglob("*.gguf") if p.is_file() and not p.name.startswith("mmproj"))
    fit = run_json([str(a.fit), "--json", "--ctx", str(a.ctx), *map(str, models)], a.timeout)
    facts = {m["model"]: m for m in fit["models"]}
    print(f"probe: {fit['read_bandwidth_gbs']} GB/s, knee {fit['thread_knee']} threads, cores {fit['cores']}")

    rows = []
    for p in models:
        f = facts.get(p.name)
        if f is None:
            continue
        rates, ttfts = [], []
        for _ in range(a.reps):
            d = run_json([str(a.runtime), "bench", str(p), "--tokens", str(a.tokens), "--prompt", PROMPT, "--json"], a.timeout)
            g = len(d.get("generated_token_ids", []))
            dec_s = (d["total_ms"] - d["ttft_ms"]) / 1000.0
            if g > 1 and dec_s > 0:
                rates.append((g - 1) / dec_s)
                ttfts.append(d["ttft_ms"])
        if not rates:
            print(f"{p.name}: no decode tokens, skipped")
            continue
        measured = statistics.median(rates)
        eta = measured / f["roofline_tok_s"]
        rows.append({"model": p.name, "params": f["params"], "resident_bytes": f["resident_bytes"],
                     "active_bytes_per_token": f["active_bytes_per_token"], "moe": f["moe_used_of_total"],
                     "roofline_tok_s": f["roofline_tok_s"], "measured_tok_s": round(measured, 2),
                     "runs_tok_s": [round(r, 2) for r in rates], "ttft_ms": [round(t) for t in ttfts],
                     "eta": round(eta, 4)})
        print(f"{p.name:<44} roofline {f['roofline_tok_s']:>7.2f}  measured {measured:>6.2f}  eta {eta:.3f}")

    # Leave-one-out: does one model's eta predict the others? Only models whose weights the
    # engine runs as Q8_0 (zero-copy Q8_0 or transcoded K-quants) share one kernel; F16 is
    # a different kernel and is reported separately.
    q8 = [r for r in rows if "f16" not in r["model"].lower()]
    loo = []
    for cal in q8:
        errs = [abs(cal["eta"] * o["roofline_tok_s"] - o["measured_tok_s"]) / o["measured_tok_s"]
                for o in q8 if o is not cal]
        if errs:
            loo.append({"calibrated_on": cal["model"], "median_abs_err": round(statistics.median(errs), 4),
                        "max_abs_err": round(max(errs), 4)})
    etas = [r["eta"] for r in q8]
    summary = {"eta_q8_median": round(statistics.median(etas), 4) if etas else None,
               "eta_q8_min": min(etas, default=None), "eta_q8_max": max(etas, default=None)}
    print("eta (Q8 kernel) median", summary["eta_q8_median"], "range", summary["eta_q8_min"], "-", summary["eta_q8_max"])
    for l in loo:
        print(f"  calibrate on {l['calibrated_on']:<40} median |err| {l['median_abs_err']:.1%}  max {l['max_abs_err']:.1%}")

    # Width curve: one batched pass over B prompt tokens versus a single decode step.
    width = []
    wm = next((p for p in models if p.name == a.width_model), None)
    if wm is not None:
        for b in (1, 2, 4, 8, 16, 32, 64):
            prompt = " ".join((WORDS * 8)[:b])
            ts = []
            for _ in range(3):
                d = run_json([str(a.runtime), "bench", str(wm), "--tokens", "1", "--prompt", prompt, "--json"], a.timeout)
                ts.append(d["ttft_ms"])
            width.append({"prompt_tokens": d.get("prompt_tokens"), "ttft_ms_median": round(statistics.median(ts), 1)})
        base = width[0]["ttft_ms_median"]
        for w in width:
            w["cost_vs_single"] = round(w["ttft_ms_median"] / base, 2)
            print(f"  width {w['prompt_tokens']:>3}: {w['ttft_ms_median']:>7.1f} ms  = {w['cost_vs_single']}x one step")

    out = {"probe": {k: fit[k] for k in ("read_bandwidth_gbs", "bandwidth_by_threads_gbs", "thread_knee", "cores",
                                          "ram_total_bytes", "ram_available_bytes", "layout")},
           "ctx": a.ctx, "tokens": a.tokens, "reps": a.reps, "models": rows, "leave_one_out": loo,
           "summary": summary, "width_curve": width}
    a.out.parent.mkdir(parents=True, exist_ok=True)
    a.out.write_text(json.dumps(out, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
