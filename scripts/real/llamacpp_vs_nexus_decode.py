#!/usr/bin/env python3
"""Same-file decode speed: NEXUS runtime vs llama.cpp (NXLLM-ROADMAP N3 exit gate).

Purpose: measure decode tokens per second of `nexus-runtime run <model.gguf>` and of
`llama-bench` on the SAME GGUF file with the SAME thread count, so the NXLLM N3 bullet
"tok/s within reach of llama.cpp at identical quantisation" has a real, archived number.

Inputs (trusted, local): paths to GGUF files, the nexus-runtime binary and the llama-bench
binary given on the command line. Output: JSON lines on stdout, one per model, and an
optional --out JSON file.

How decode speed is computed:
- NEXUS: from `run --json` telemetry, decode tok/s = (generated_tokens - 1) /
  ((total_ms - ttft_ms) / 1000). TTFT holds load + prefill + first token, so it is left out.
- llama.cpp: `llama-bench -p 0 -n N -t T -r R -o json`, field avg_ts (tg test).
Both use greedy decoding and a fixed token count; the median of --reps runs is reported.

Security: subprocesses are started with argument lists (no shell, CWE-78); paths are not
interpolated into a shell. Output holds no user or host names (CWE-200): model paths are
reduced to file names. Timeouts bound every child (CWE-400).

Dependencies: Python 3 standard library only.
"""
from __future__ import annotations

import argparse
import json
import statistics
import subprocess
from pathlib import Path

PROMPT = "Write a short story about a lighthouse keeper who finds a message in a bottle."


def nexus_decode(binary: Path, model: Path, tokens: int, threads: int) -> dict:
    """Run NEXUS once and return decode tok/s plus TTFT.

    Args:
        binary: nexus-runtime executable.
        model: GGUF file (run directly, no conversion).
        tokens: number of new tokens (greedy, no stop).
        threads: worker threads, passed through NEXUS_MATVEC_THREADS / RAYON_NUM_THREADS.
    Returns: dict with decode_tok_s, ttft_ms, generated.
    """
    env = {"NEXUS_MATVEC_THREADS": str(threads), "RAYON_NUM_THREADS": str(threads), "PATH": "/usr/bin:/bin"}
    # SECURITY: argument list, no shell (CWE-78); bounded runtime (CWE-400).
    r = subprocess.run([str(binary), "run", str(model), "--prompt", PROMPT, "--max-tokens", str(tokens),
                        "--temp", "0", "--json"], capture_output=True, text=True, timeout=1800, check=True, env=env)
    d = json.loads(r.stdout)
    gen = int(d["generated_tokens"])
    decode_s = (float(d["total_ms"]) - float(d["ttft_ms"])) / 1000.0
    return {"decode_tok_s": (gen - 1) / decode_s if decode_s > 0 else 0.0, "ttft_ms": d["ttft_ms"], "generated": gen}


def llama_decode(binary: Path, model: Path, tokens: int, threads: int, reps: int) -> dict:
    """Run llama-bench text-generation test and return its average tok/s."""
    # SECURITY: argument list, no shell (CWE-78); bounded runtime (CWE-400).
    r = subprocess.run([str(binary), "-m", str(model), "-p", "0", "-n", str(tokens), "-t", str(threads),
                        "-r", str(reps), "-o", "json"], capture_output=True, text=True, timeout=1800, check=True)
    rows = json.loads(r.stdout)
    tg = [row for row in rows if int(row.get("n_gen", 0)) > 0][0]
    return {"decode_tok_s": float(tg["avg_ts"]), "stddev": float(tg.get("stddev_ts", 0.0)),
            "build": f'{tg.get("build_number")}-{tg.get("build_commit")}'}


def main() -> None:
    """Parse arguments, run both engines per model, print and save JSON."""
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("models", nargs="+", type=Path, help="GGUF files")
    ap.add_argument("--nexus-bin", type=Path, required=True)
    ap.add_argument("--llama-bench", type=Path, required=True)
    ap.add_argument("--tokens", type=int, default=128)
    ap.add_argument("--threads", type=int, default=4)
    ap.add_argument("--reps", type=int, default=3)
    ap.add_argument("--out", type=Path)
    a = ap.parse_args()
    # SECURITY: allow-list ranges for numeric inputs (CWE-20).
    if not (1 <= a.tokens <= 4096 and 1 <= a.threads <= 256 and 1 <= a.reps <= 20):
        raise SystemExit("tokens 1..4096, threads 1..256, reps 1..20")
    results = []
    for m in a.models:
        runs = [nexus_decode(a.nexus_bin, m, a.tokens, a.threads) for _ in range(a.reps)]
        nx = statistics.median(r["decode_tok_s"] for r in runs)
        ll = llama_decode(a.llama_bench, m, a.tokens, a.threads, a.reps)
        row = {"model": m.name, "tokens": a.tokens, "threads": a.threads, "reps": a.reps,
               "nexus_decode_tok_s": round(nx, 2), "nexus_runs": [round(r["decode_tok_s"], 2) for r in runs],
               "llamacpp_decode_tok_s": round(ll["decode_tok_s"], 2), "llamacpp_stddev": round(ll["stddev"], 2),
               "llamacpp_build": ll["build"], "nexus_vs_llamacpp": round(nx / ll["decode_tok_s"], 3)}
        print(json.dumps(row), flush=True)
        results.append(row)
    if a.out:
        a.out.write_text(json.dumps(results, indent=1), encoding="utf-8")


if __name__ == "__main__":
    main()
