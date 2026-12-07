#!/usr/bin/env python3
"""NXLLM N1 fidelity report: convert one GGUF with several policies and measure each result.

Purpose: the NXLLM-ROADMAP N1 exit gate asks for "one GGUF -> ternary conversion with a
committed report": weight cosine and MSE from the compiler, an end-to-end perplexity delta and
decode tokens/second at a fixed context, for the source file and every converted file.

How it works:
1. `nexus-ollama compile <gguf> --policy <p>` for each policy (q8_0, q4_0, ternary-hybrid,
   ternary-all by default) into a fresh temporary folder; its JSON summary carries the mean
   weight cosine, mean MSE and sizes.
2. `nexus-runtime nxn perplexity --model <file> --text <eval> --max-tokens N` for the source
   GGUF (the baseline) and each converted file: perplexity over the same tokens, gate off.
3. `nexus-runtime run <file> --max-tokens T --temp 0 --json`: decode tok/s =
   (generated - 1) / ((total_ms - ttft_ms) / 1000), median of --reps runs.
4. Writes one JSON report and a Markdown table; converted files are deleted with the
   temporary folder (no weights are kept or committed).

Inputs: a local GGUF, the two binaries, an evaluation text (trusted, local files).
Outputs: --out-json and --out-md files. Only file names (never full paths) are written
(CWE-200).

Security: every child process gets an argument list, never a shell (CWE-78), and a timeout
(CWE-400); numeric options are range-checked (CWE-20); output files are created new and
never overwritten (CWE-73).

Dependencies: Python 3 standard library only.
"""
from __future__ import annotations

import argparse
import json
import statistics
import subprocess
import tempfile
from pathlib import Path

POLICIES = ["q8_0", "q4_0", "ternary-hybrid", "ternary-all"]
PROMPT = "Write a short story about a lighthouse keeper who finds a message in a bottle."


def sh(args: list[str], timeout: int = 3600) -> str:
    """Run a child process (argument list, no shell) and return stdout; raise on failure."""
    # SECURITY: no shell, bounded runtime (CWE-78, CWE-400).
    r = subprocess.run(args, capture_output=True, text=True, timeout=timeout, check=False)
    if r.returncode != 0:
        raise RuntimeError(f"{Path(args[0]).name} failed ({r.returncode}): {r.stderr.strip()[-400:]}")
    return r.stdout


def perplexity(rt: Path, model: Path, text: Path, tokens: int) -> dict:
    """Perplexity and ms/token of `model` over the first `tokens` tokens of `text`."""
    return json.loads(sh([str(rt), "nxn", "perplexity", "--model", str(model), "--text", str(text),
                          "--max-tokens", str(tokens)]))


def decode(rt: Path, model: Path, tokens: int, reps: int) -> dict:
    """Median decode tok/s (TTFT excluded) over `reps` greedy runs of `tokens` new tokens."""
    rates, ttft = [], []
    for _ in range(reps):
        d = json.loads(sh([str(rt), "run", str(model), "--prompt", PROMPT, "--max-tokens", str(tokens),
                           "--temp", "0", "--json"]))
        span = (float(d["total_ms"]) - float(d["ttft_ms"])) / 1000.0
        rates.append((int(d["generated_tokens"]) - 1) / span if span > 0 else 0.0)
        ttft.append(float(d["ttft_ms"]))
    return {"decode_tok_s": round(statistics.median(rates), 2), "runs": [round(r, 2) for r in rates],
            "ttft_ms_median": round(statistics.median(ttft), 1)}


def main() -> None:
    """Parse arguments, convert and measure, write the JSON and Markdown reports."""
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("gguf", type=Path)
    ap.add_argument("--runtime", type=Path, required=True, help="nexus-runtime binary")
    ap.add_argument("--compiler", type=Path, required=True, help="nexus-ollama binary")
    ap.add_argument("--text", type=Path, required=True, help="evaluation text (<= 64 KiB)")
    ap.add_argument("--policies", default=",".join(POLICIES))
    ap.add_argument("--ppl-tokens", type=int, default=512)
    ap.add_argument("--decode-tokens", type=int, default=128)
    ap.add_argument("--reps", type=int, default=3)
    ap.add_argument("--out-json", type=Path, required=True)
    ap.add_argument("--out-md", type=Path, required=True)
    a = ap.parse_args()
    # SECURITY: allow-list checks on every option (CWE-20).
    policies = [p.strip() for p in a.policies.split(",") if p.strip()]
    if not policies or any(p not in POLICIES + ["f16"] for p in policies):
        raise SystemExit(f"policies must come from {POLICIES + ['f16']}")
    if not (2 <= a.ppl_tokens <= 4096 and 2 <= a.decode_tokens <= 1024 and 1 <= a.reps <= 10):
        raise SystemExit("ppl-tokens 2..4096, decode-tokens 2..1024, reps 1..10")
    for out in (a.out_json, a.out_md):
        if out.exists():
            # SECURITY: never overwrite an earlier report (CWE-73).
            raise SystemExit(f"{out.name} exists; choose a new name")

    rows = []
    base_ppl = perplexity(a.runtime, a.gguf, a.text, a.ppl_tokens)
    rows.append({"variant": "source GGUF", "file": a.gguf.name, "bytes": a.gguf.stat().st_size,
                 "cosine": None, "mse": None, "perplexity": base_ppl["perplexity"], "ppl_tokens": base_ppl["tokens"],
                 **decode(a.runtime, a.gguf, a.decode_tokens, a.reps)})
    print(json.dumps(rows[-1]), flush=True)
    with tempfile.TemporaryDirectory(prefix="nxllm-fid-") as tmp:
        for pol in policies:
            out = Path(tmp) / f"{a.gguf.stem}.{pol}.nexus"
            summ = json.loads(sh([str(a.compiler), "compile", str(a.gguf), "--output", str(out), "--policy", pol]))
            rep = summ["conversion_report"]
            ppl = perplexity(a.runtime, out, a.text, a.ppl_tokens)
            rows.append({"variant": pol, "file": out.name, "bytes": out.stat().st_size,
                         "cosine": rep["mean_cosine_similarity"], "mse": rep["mean_mse"],
                         "ternary_tensors": rep["ternary_tensor_count"], "perplexity": ppl["perplexity"],
                         "ppl_tokens": ppl["tokens"], **decode(a.runtime, out, a.decode_tokens, a.reps)})
            out.unlink()
            print(json.dumps(rows[-1]), flush=True)
    for r in rows:
        r["ppl_delta_pct"] = round(100.0 * (r["perplexity"] / base_ppl["perplexity"] - 1.0), 2)
    report = {"source": a.gguf.name, "eval_text": a.text.name, "ppl_tokens": a.ppl_tokens,
              "decode_tokens": a.decode_tokens, "reps": a.reps, "rows": rows}
    a.out_json.write_text(json.dumps(report, indent=1), encoding="utf-8")
    lines = [f"Source `{a.gguf.name}`, perplexity over the first {base_ppl['tokens']} tokens of `{a.text.name}`, "
             f"decode tok/s = median of {a.reps} greedy runs of {a.decode_tokens} tokens (TTFT excluded).", "",
             "| Variant | Size (MB) | Mean weight cosine | Mean MSE | Perplexity | Delta vs source | Decode tok/s |",
             "| --- | ---: | ---: | ---: | ---: | ---: | ---: |"]
    for r in rows:
        cos = "-" if r["cosine"] is None else f"{r['cosine']:.4f}"
        mse = "-" if r["mse"] is None else f"{r['mse']:.3g}"
        lines.append(f"| {r['variant']} | {r['bytes'] / 1e6:.0f} | {cos} | {mse} | {r['perplexity']:.3f} | "
                     f"{r['ppl_delta_pct']:+.2f}% | {r['decode_tok_s']:.1f} |")
    a.out_md.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print("\n".join(lines))


if __name__ == "__main__":
    main()
