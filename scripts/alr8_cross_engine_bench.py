#!/usr/bin/env python3
"""
File: scripts/alr8_cross_engine_bench.py
Purpose: ALR-8 cross-engine benchmark harness (`docs/roadmap/ALTERNATIVE-RUNTIMES-PLAN.md`).
         Drives identical deterministic prompts across any OpenAI-compatible or Engine Protocol v1
         endpoint (`native` vs `alternative` engines such as `engines/python/server.py` or Ollama),
         labels each run as `native` or `alternative` (ALR-D7), and writes structured JSON results.
Security:
  - CWE-918 (SSRF): restricts target URLs strictly to loopback (`127.0.0.1`, `localhost`, `::1`).
  - CWE-400: enforces bounded HTTP timeouts and response sizes.
"""
from __future__ import annotations

import argparse
import json
import os
import statistics
import sys
import time
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

PROMPTS = [
    "Summarize the role of SHA-256 Merkle roots in chunked model partitions in one sentence.",
    "Explain why random reads should avoid spinning HDDs in two short bullet points.",
    "Write a single-line Rust function signature for checking a byte slice length.",
]


def assert_loopback(url: str) -> None:
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme not in ("http", "https") or parsed.hostname not in ("127.0.0.1", "localhost", "::1"):
        raise ValueError(f"Refused non-loopback endpoint (CWE-918): {url}")


def bench_endpoint(base_url: str, label: str, kind: str, model: str, timeout_s: float, token: str = "") -> dict:
    assert_loopback(base_url)
    base = base_url.rstrip("/")
    latencies_ms = []
    token_counts = []
    errors = []
    headers = {"Content-Type": "application/json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"

    for idx, prompt in enumerate(PROMPTS):
        t0 = time.perf_counter()
        payload = json.dumps({
            "model": model,
            "messages": [{"role": "user", "content": prompt}],
            "max_tokens": 64,
            "stream": False,
        }).encode("utf-8")
        req = urllib.request.Request(
            f"{base}/v1/chat/completions",
            data=payload,
            headers=headers,
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=timeout_s) as resp:
                raw = resp.read(256 * 1024).decode("utf-8", errors="replace")
                dt_ms = (time.perf_counter() - t0) * 1000.0
                data = json.loads(raw)
                text = ""
                if isinstance(data.get("choices"), list) and data["choices"]:
                    msg = data["choices"][0].get("message") or {}
                    text = msg.get("content", "")
                latencies_ms.append(round(dt_ms, 3))
                token_counts.append(max(1, len(text.split())))
        except Exception as exc:  # noqa: BLE001
            errors.append({"prompt_index": idx, "error": str(exc)})

    return {
        "engine_name": label,
        "engine_kind": kind,  # "native" | "alternative" (ALR-D7)
        "endpoint": base,
        "model": model,
        "prompts_total": len(PROMPTS),
        "prompts_ok": len(latencies_ms),
        "errors": errors,
        "latency_ms_median": round(statistics.median(latencies_ms), 3) if latencies_ms else None,
        "latency_ms_all": latencies_ms,
        "approx_tokens_total": sum(token_counts),
    }


def main() -> int:
    ap = argparse.ArgumentParser(description="Benchmark the same prompts on different engines")
    ap.add_argument("--endpoint", help="Loopback base URL (e.g. http://127.0.0.1:18091); required unless --matrix is set")
    ap.add_argument("--label", help="Engine label; required unless --matrix is set")
    ap.add_argument("--kind", choices=["native", "alternative"], help="Required unless --matrix is set")
    ap.add_argument("--model", default="reference-echo", help="Model name")
    ap.add_argument("--timeout", type=float, default=15.0)
    ap.add_argument("--token-env", default="", help="Env var holding Bearer token (never pass token on CLI)")
    ap.add_argument("--out", help="Optional JSON output path")
    # ALR-8 matrix: a JSON file holding a list of engine specs. Each spec has
    #   {"endpoint": "...", "label": "...", "kind": "native"|"alternative", "model_format": "...", "device": "..."}
    # The matrix runs every spec in order and writes a combined JSON plus an
    # optional bench_metrics-compatible metrics file for the benchmark archive.
    ap.add_argument("--matrix", help="Path to a JSON matrix spec file (ALR-8 matrix sweep)")
    ap.add_argument("--metrics-out", help="Write a bench_metrics-style file for the benchmark archive (ALR-8 gate)")
    args = ap.parse_args()

    if args.matrix:
        return _run_matrix(args)

    if not args.endpoint or not args.label or args.kind is None:
        ap.error("--endpoint, --label and --kind are required unless --matrix is set")

    tok = os.environ.get(args.token_env, "") if args.token_env else ""
    result = {
        "schema": "nexus.alr8.bench.v1",
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "run": bench_endpoint(args.endpoint, args.label, args.kind, args.model, args.timeout, tok),
    }
    text = json.dumps(result, indent=2)
    if args.out:
        out_path = Path(args.out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(text + "\n", encoding="utf-8")
    print(text)
    return 0 if result["run"]["prompts_ok"] == len(PROMPTS) else 1


def _run_matrix(args: argparse.Namespace) -> int:
    """ALR-8 matrix sweep: run each engine spec, collect runs, write combined output.

    SECURITY (CWE-918): assert_loopback runs inside bench_endpoint for every
    spec, so no matrix row can point the harness at a non-loopback host.
    CWE-400: response size cap and per-request timeout are the same as single-endpoint mode.
    """
    matrix_path = Path(args.matrix)
    if not matrix_path.is_file():
        print(f"matrix file not found: {matrix_path}", file=sys.stderr)
        return 2

    specs: list[dict] = json.loads(matrix_path.read_text(encoding="utf-8"))
    if not isinstance(specs, list):
        print("matrix file must contain a JSON list of spec objects", file=sys.stderr)
        return 2

    runs: list[dict] = []
    all_ok = True
    for spec in specs:
        endpoint = spec.get("endpoint", args.endpoint)
        label = spec.get("label", spec.get("engine", "unlabelled"))
        kind = spec.get("kind", "alternative")
        model = spec.get("model", args.model)
        model_format = spec.get("model_format", "")
        device = spec.get("device", "")
        tok = os.environ.get(args.token_env, "") if args.token_env else ""
        try:
            run = bench_endpoint(endpoint, label, kind, model, args.timeout, tok)
        except ValueError as e:
            # Non-loopback host: record the refusal, don't crash the whole matrix.
            print(f"REFUSED (CWE-918): {label} @ {endpoint}: {e}", file=sys.stderr)
            run = {
                "engine_name": label,
                "engine_kind": kind,
                "model_format": model_format,
                "device": device,
                "prompts_total": 0,
                "prompts_ok": 0,
                "errors": [{"prompt_index": 0, "error": str(e)}],
            }
            all_ok = False
            runs.append(run)
            continue
        run["model_format"] = model_format
        run["device"] = device
        if run["prompts_ok"] < len(PROMPTS):
            all_ok = False
        runs.append(run)

    combined = {
        "schema": "nexus.alr8.matrix.v1",
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "runs": runs,
        "all_ok": all_ok,
    }
    text = json.dumps(combined, indent=2)
    if args.out:
        out_path = Path(args.out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(text + "\n", encoding="utf-8")
    print(text)

    # ALR-8 gate: write a bench_metrics-compatible file for the archive so
    # the sibling thread's `bench_archive.py` can ingest the matrix results.
    if args.metrics_out:
        _write_matrix_metrics(args.metrics_out, runs)

    return 0 if all_ok else 1


def _write_matrix_metrics(metrics_out: str, runs: list[dict]) -> None:
    """Write a standard `bench_metrics` file summarising the matrix.

    Uses the standard name `wall_s` per cell and the ALR-D7 label
    (`engine_kind`) so the archive can distinguish native vs alternative runs.
    CWE-20: `engine_kind` and `device` are free-text from the spec; they are
    kept as `context` (cleaned by `bench_metrics.clean_context`) rather than
    as a metric name, so they cannot inject a new metric row.
    """
    # Load bench_metrics from its file path (CWE-427 — never import by name
    # from the current directory, same rule the archive itself follows).
    import importlib.util
    spec_path = Path(__file__).parent / "bench_metrics.py"
    spec = importlib.util.spec_from_file_location("bench_metrics", spec_path)
    bm = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(bm)

    m = bm.BenchMetrics("alr8-matrix")
    for run in runs:
        context = f"{run.get('engine_kind','?')}:{run.get('device','?')}"
        if run.get("latency_ms_median") is not None:
            m.push("latency_ms_median", run["latency_ms_median"], "ms", context)
        if run.get("prompts_ok") is not None:
            m.push("prompts_ok", float(run["prompts_ok"]), "", context)

    out_path = Path(metrics_out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    m.write_new(str(out_path))


if __name__ == "__main__":
    raise SystemExit(main())
