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
    ap.add_argument("--endpoint", required=True, help="Loopback base URL (e.g. http://127.0.0.1:18091)")
    ap.add_argument("--label", required=True, help="Engine label (e.g. python-reference, nexus-runtime)")
    ap.add_argument("--kind", choices=["native", "alternative"], required=True, help="Whose engine it is: the NEXUS runtime (native) or another one (alternative)")
    ap.add_argument("--model", default="reference-echo", help="Model name")
    ap.add_argument("--timeout", type=float, default=15.0)
    ap.add_argument("--token-env", default="", help="Env var holding Bearer token (never pass token on CLI)")
    ap.add_argument("--out", help="Optional JSON output path")
    args = ap.parse_args()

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


if __name__ == "__main__":
    raise SystemExit(main())
