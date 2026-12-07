#!/usr/bin/env python3
"""Real check for the predict-then-confirm recommender (roadmap RTM-3 + arena AR-19).

Purpose:
    1. Make signed machine and model fit cards, and three `nexus-runtime bench` runs per model
       turned into signed measured cards (``nexus-fit --card ...``).
    2. For each discovery set, run ``nexus-fit --recommend`` with only the discovery models'
       measured cards and compare every prediction with the measured median decode speed
       (point error and whether the measurement falls inside the 80 % interval).
    3. Freeze a confirmation plan (baseline = first discovery model, nominee = recommender's
       pick), run fresh paired benches, and run ``nexus-fit --confirm`` honestly and with four
       tampered inputs that must all keep the baseline.

Inputs:  model files named on the command line (read by the release binaries only), the
         release binaries folder. Outputs: a work folder of cards and bench JSON plus a
         ``summary.json``; nothing else is written.
Security (CWE-78, CWE-22, CWE-200):
    - Binaries are run with argument lists, never through a shell.
    - Model names are reduced to an allow-listed key; the summary holds no paths.
    - The signing key is the user's own ``.nxu`` key that ``nexus-fit --sign`` already uses.
Dependencies: Python 3 standard library only.

Usage:
    python3 -I tests/real/runtime/fit_recommend_real.py --bin target/release --work out \
        --model smol_q8=PATH --model qwen_q8=PATH --model qwen35_q8=PATH ... \
        --discovery smol_q8,qwen_q8 --discovery qwen_q8 --reps 3
"""
from __future__ import annotations

import argparse
import json
import re
import statistics
import subprocess
import sys
from pathlib import Path

PROMPT = "Once upon a time, in a small village by the sea, there lived"
KEY_RE = re.compile(r"^[a-z0-9_]{1,32}$")  # SECURITY: allow-listed model keys (CWE-20)


def run(args: list[str], out: Path | None = None) -> str:
    """Runs a binary with an argument list (no shell, CWE-78); optionally saves stdout."""
    p = subprocess.run(args, capture_output=True, text=True, timeout=3600)
    if out is not None:
        out.write_text(p.stdout)
    if p.returncode not in (0, 3):  # 3 = confirm kept the baseline (a valid outcome)
        sys.exit(f"command failed ({p.returncode}): {Path(args[0]).name} {p.stderr.strip()[-300:]}")
    return p.stdout


def bench_card(b: Path, work: Path, key: str, model: str, tag: str, reps: int) -> Path:
    """Runs `reps` benches and writes a signed measured card from them."""
    benches = []
    for r in range(reps):
        f = work / f"bench_{tag}_{key}_{r}.json"
        run([str(b / "nexus-runtime"), "bench", "--json", "--tokens", "48", "--prompt", PROMPT, model], f)
        benches += ["--bench", str(f)]
    card = work / f"{tag}_{key}.json"
    run([str(b / "nexus-fit"), "--card", "measured", "--model", model, *benches, "--sign", "--out", str(card)])
    return card


def median_decode(card: Path) -> float | None:
    """Median decode tok/s of a measured card, same formula as fit_card.rs."""
    runs = json.loads(card.read_text())["card"]["body"]["runs"]
    v = [(r["generated_tokens"] - 1) * 1e6 / (r["total_us"] - r["ttft_us"])
         for r in runs if r["generated_tokens"] > 1 and r["total_us"] > r["ttft_us"]]
    return statistics.median(v) if v else None


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--bin", required=True, type=Path)
    ap.add_argument("--work", required=True, type=Path)
    ap.add_argument("--model", action="append", required=True, help="KEY=PATH")
    ap.add_argument("--discovery", action="append", required=True, help="comma-separated keys")
    ap.add_argument("--reps", type=int, default=3, choices=range(1, 11))
    ap.add_argument("--floor-tps", type=float, default=20.0)
    a = ap.parse_args()
    models = {}
    for m in a.model:
        k, _, p = m.partition("=")
        if not KEY_RE.match(k) or not p:
            sys.exit("--model takes key=path with key [a-z0-9_]")
        models[k] = p
    a.work.mkdir(parents=True, exist_ok=True)
    fit = str(a.bin / "nexus-fit")
    run([fit, "--card", "machine", "--sign", "--out", str(a.work / "machine.json")])
    sha, measured = {}, {}
    for k, p in models.items():
        mc = a.work / f"model_{k}.json"
        run([fit, "--card", "model", "--sign", "--model", p, "--out", str(mc)])
        sha[json.loads(mc.read_text())["card"]["body"]["model_sha256"]] = k
        measured[k] = median_decode(bench_card(a.bin, a.work, k, p, "measured", a.reps))
    knobs = ["--speed", "0.8", "--quality", "0.6", "--memory", "0.3", "--floor-tps", str(a.floor_tps)]
    base = ["--recommend", "--with-card", str(a.work / "machine.json")]
    base += sum((["--with-card", str(a.work / f"model_{k}.json")] for k in models), [])
    summary = {"prompt": PROMPT, "reps": a.reps, "measured_tok_s": measured, "sets": []}
    for d in a.discovery:
        disc = [k for k in d.split(",") if k in models]
        cards = sum((["--with-card", str(a.work / f"measured_{k}.json")] for k in disc), [])
        r = json.loads(run([fit, *base, *cards, *knobs]))
        rows, errs = [], []
        for p in r["predictions"]:
            k, m = sha[p["model_sha256"]], measured[sha[p["model_sha256"]]]
            err = None if not m else round((p["tok_s"] - m) / m * 100, 1)
            if err is not None and k not in disc:
                errs.append(abs(err))
            rows.append({"model": k, "pred": p["tok_s"], "p10": p["tok_s_p10"], "p90": p["tok_s_p90"],
                         "measured": m, "err_pct": err, "in_80": bool(m and p["tok_s_p10"] <= m <= p["tok_s_p90"]),
                         "p_fast_enough": p["p_fast_enough"], "eligible": p["eligible"], "eta": p["eta"]})
        summary["sets"].append({"discovery": disc, "observations": r["observations"], "rows": rows,
                                "shortlist": [sha[s] for s in r["shortlist"]],
                                "heldout_mean_abs_err_pct": round(statistics.mean(errs), 1) if errs else None,
                                "heldout_max_abs_err_pct": max(errs) if errs else None})
    # AR-19 frozen confirmation on the first discovery set.
    disc = summary["sets"][0]["discovery"]
    bkey = disc[0]
    bsha = next(s for s, k in sha.items() if k == bkey)
    cards = sum((["--with-card", str(a.work / f"measured_{k}.json")] for k in disc), [])
    r = json.loads(run([fit, *base, *cards, *knobs, "--plan-baseline", bsha, "--pairs", "3"]))
    plan = a.work / "plan.json"
    plan.write_text(json.dumps(r["plan"], indent=1))
    psha, nkey = r["plan_sha256"], sha[r["plan"]["nominee_sha256"]]
    pairs = []
    for i in range(3):
        bc = bench_card(a.bin, a.work, bkey, models[bkey], f"conf{i}", 1)
        nc = bench_card(a.bin, a.work, nkey, models[nkey], f"conf{i}", 1)
        pairs.append((bc, nc))
    pa = sum((["--pair", f"{b},{n}"] for b, n in pairs), [])
    tampered = a.work / "plan_tampered.json"
    tampered.write_text(plan.read_text().replace('"margin_bps": 500', '"margin_bps": 0'))
    cases = {
        "honest": [fit, "--confirm", str(plan), "--plan-sha", psha, *pa],
        "short": [fit, "--confirm", str(plan), "--plan-sha", psha, *pa[:4]],
        "reuse_discovery": [fit, "--confirm", str(plan), "--plan-sha", psha,
                            "--pair", f"{a.work / f'measured_{bkey}.json'},{pairs[0][1]}", *pa[2:]],
        "edited_plan": [fit, "--confirm", str(tampered), "--plan-sha", psha, *pa],
        "swapped": [fit, "--confirm", str(plan), "--plan-sha", psha,
                    *sum((["--pair", f"{n},{b}"] for b, n in pairs), [])],
    }
    summary["confirm"] = {"baseline": bkey, "nominee": nkey,
                          "cases": {c: json.loads(run(v)) for c, v in cases.items()}}
    tamper_ok = all(summary["confirm"]["cases"][c]["decision"] == "keep-baseline"
                    for c in ("short", "reuse_discovery", "edited_plan", "swapped"))
    summary["tamper_cases_keep_baseline"] = tamper_ok
    (a.work / "summary.json").write_text(json.dumps(summary, indent=1))
    print(json.dumps({"sets": [{k: s[k] for k in ("discovery", "shortlist", "heldout_mean_abs_err_pct",
                                                   "heldout_max_abs_err_pct")} for s in summary["sets"]],
                      "in_80": sum(r["in_80"] for s in summary["sets"] for r in s["rows"]),
                      "rows": sum(len(s["rows"]) for s in summary["sets"]),
                      "honest": summary["confirm"]["cases"]["honest"]["decision"],
                      "tamper_cases_keep_baseline": tamper_ok}, indent=1))
    return 0 if tamper_ok else 1


if __name__ == "__main__":
    sys.exit(main())
