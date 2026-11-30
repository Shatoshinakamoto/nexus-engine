#!/usr/bin/env python3 -I
"""tests/real/production/live_grow_models.py -- grow real GGUF models and measure them. TEST TOOLING.

Purpose: end-to-end evidence for `nexus-runtime grow` on real models: for each base it builds
  * moe-rep:   MoE with 4 copies of the base FFN (function-preserving sparse up-cycling),
  * widen-rep: Net2Net widening, the base twice at weight 0.5 (function-preserving),
  * depth:     SOLAR-style depth up-scaling, layers [0, 0.8n) + [0.2n, n),
  * moe-mix / widen-mix (when --pair is given): the base plus a second same-shape model,
then runs `live_grow_quality.py` (llama.cpp perplexity + one greedy prompt) on the parents and every grown model.
Function-preserving growth must stay within 2 % of its parent's perplexity (RR-GROW-FP); the others are reported.
Inputs: argv[1] = nexus-runtime binary; `--base NAME=PATH` (repeatable); `--pair NAME=PATH` (second model for the
        first base, same architecture and tokenizer); `--work DIR` (outputs; must be empty or missing); `--python`
        (interpreter with llama-cpp-python 0.3.16).
Outputs: JSON lines (grow reports and quality records) on stdout; exit 1 if a grow fails, a model fails to score or a
        function-preserving model is more than 2 % off its parent.
Trust boundary: local files only; the binary and llama.cpp parse untrusted model bytes; no network; argument lists,
        no shell (CWE-78).
Dependencies: Python standard library; llama-cpp-python for the quality step.
"""
import argparse
import json
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))


def gguf_block_count(path):
    """Reads `<arch>.block_count` from a GGUF header via the grow-scan command (no parser duplicated here)."""
    out = subprocess.run([A.binary, "grow-scan", path, "--target-b", "0"], capture_output=True, text=True, check=True)
    return json.loads(out.stdout)["models"][0]["layers"]


def grow(name, plan):
    pp = os.path.join(A.work, name + ".plan.json")
    out = os.path.join(A.work, name + ".gguf")
    with open(pp, "w", encoding="utf-8") as f:
        json.dump(plan, f)
    r = subprocess.run([A.binary, "grow", "--plan", pp, "--out", out], capture_output=True, text=True)
    rec = {"grow": name, "rc": r.returncode}
    if r.returncode == 0:
        rep = json.loads(r.stdout)
        rec.update({k: rep[k] for k in ("method", "architecture", "base_parameters", "output_parameters", "layers",
                                         "experts", "passthrough_tensors", "scaled_tensors", "reencoded_tensors",
                                         "function_preserving", "output_bytes", "output_sha256", "seconds")})
    else:
        rec["error"] = r.stderr.strip()[-300:]
    print(json.dumps(rec), flush=True)
    return out if r.returncode == 0 else None, rec


def main():
    global A
    ap = argparse.ArgumentParser()
    ap.add_argument("binary")
    ap.add_argument("--base", action="append", required=True)
    ap.add_argument("--pair")
    ap.add_argument("--work", required=True)
    ap.add_argument("--python", default=sys.executable)
    A = ap.parse_args()
    A.binary = os.path.abspath(A.binary)
    A.work = os.path.abspath(A.work)
    os.makedirs(A.work, exist_ok=True)
    if os.listdir(A.work):
        print(json.dumps({"error": "--work must be empty"}))
        return 2
    failed = 0
    scored = []  # (name, path, parent name or None, function preserving)
    for i, item in enumerate(A.base):
        name, _, path = item.partition("=")
        path = os.path.abspath(path)
        scored.append((name, path, None, False))
        n = gguf_block_count(path)
        plans = {
            f"{name}-moe-rep": {"method": "moe", "base": path, "experts": [path] * 4, "experts_per_token": 2},
            f"{name}-widen-rep": {"method": "widen", "base": path,
                                  "ffn_sources": [{"model": path, "weight": 0.5}, {"model": path, "weight": 0.5}]},
            f"{name}-depth": {"method": "depth", "base": path, "segments": [
                {"model": path, "from": 0, "to": int(n * 0.8)}, {"model": path, "from": int(n * 0.2), "to": n}]},
        }
        if i == 0 and A.pair:
            pname, _, ppath = A.pair.partition("=")
            ppath = os.path.abspath(ppath)
            scored.append((pname, ppath, None, False))
            plans[f"{name}+{pname}-moe-mix"] = {"method": "moe", "base": path, "experts": [path, ppath],
                                                "experts_per_token": 2}
            plans[f"{name}+{pname}-widen-mix"] = {"method": "widen", "base": path, "ffn_sources": [
                {"model": path, "weight": 0.5}, {"model": ppath, "weight": 0.5}]}
        for g, plan in plans.items():
            out, rec = grow(g, plan)
            if out is None:
                # A refused method for this architecture is a finding, not a crash (e.g. moe for gemma).
                if "supports" not in rec.get("error", ""):
                    failed += 1
                continue
            scored.append((g, out, name, rec["function_preserving"]))
    args = [A.python, "-I", os.path.join(HERE, "live_grow_quality.py")]
    for n_, p_, _, _ in scored:
        args += ["--model", f"{n_}={p_}"]
    q = subprocess.run(args, capture_output=True, text=True)
    ppl = {}
    for line in q.stdout.splitlines():
        print(line, flush=True)
        try:
            d = json.loads(line)
        except ValueError:
            continue
        if "perplexity" in d:
            ppl[d["name"]] = d["perplexity"]
        else:
            failed += 1
    for n_, _, parent, fp in scored:
        if fp and parent in ppl and n_ in ppl:
            rel = abs(ppl[n_] - ppl[parent]) / ppl[parent]
            ok = rel <= 0.02
            print(json.dumps({"check": "RR-GROW-FP", "model": n_, "parent": parent, "relative_ppl_change": round(rel, 5),
                              "pass": ok}), flush=True)
            failed += 0 if ok else 1
    print(json.dumps({"summary": {"models_scored": len(ppl), "failures": failed}}), flush=True)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
