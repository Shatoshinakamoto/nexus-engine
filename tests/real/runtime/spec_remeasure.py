#!/usr/bin/env python3
"""RTM-18: re-measure speculative decoding on real GGUF models after the faster CPU kernels.

Purpose
    The batched Q8_0 kernel (RTM-6) made verifying several tokens in one pass much cheaper, which
    should change whether speculation pays on CPU. For each model and prompt this runs greedy
    generation with speculation off, prompt lookup at draft lengths k = 2, 4, 8, and early exit
    (default depth, draft 4), with auto-off disabled so raw speed is measured. It reports decode
    tok/s (time after the first token), acceptance, and whether the tokens equal the plain run.
    Speculation is verified greedily, so any token difference is a failure (exit 1).

Trust boundaries / security
    Models are operator-chosen local files parsed only by the Rust runtime. Prompts are fixed strings
    and two repository files. Subprocesses get argument lists (no shell, CWE-78), a timeout
    (CWE-400) and an environment copy with only the speculation variables set. Output names
    models by base name only (CWE-200). No network.

Usage
    python3 -I tests/real/runtime/spec_remeasure.py --models DIR --runtime target/release/nexus-runtime --out r.json
"""
from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
PROMPTS = {
    "story": "Write a short story about a lighthouse keeper who finds a message in a bottle.",
    "facts": "List five facts about the planet Mars.",
    "code_copy": (ROOT / "crates/nexus-weightpack/src/rans.rs").read_text(encoding="utf-8")[:2500]
    + "\n// Repeat the function above exactly:\n",
    "doc_summary": (ROOT / "docs/features/kv-store.md").read_text(encoding="utf-8")[:2500] + "\n\nSummary:",
}
# (label, NEXUS_SPECULATIVE, NEXUS_SPEC_DRAFT or None)
MODES = [("off", "", None), ("lookup-k2", "prompt-lookup", "2"), ("lookup-k4", "prompt-lookup", "4"),
         ("lookup-k8", "prompt-lookup", "8"), ("early-exit-k4", "early-exit", "4")]


def run(runtime: Path, model: Path, prompt: str, spec: str, draft: str | None, tokens: int, timeout: int) -> dict:
    """One greedy `run` with the given speculation settings; returns the parsed JSON report."""
    env = dict(os.environ, NEXUS_SPECULATIVE=spec, NEXUS_SPEC_AUTO_OFF="0")
    env.pop("NEXUS_SPEC_DRAFT", None)
    if draft is not None:
        env["NEXUS_SPEC_DRAFT"] = draft
    # SECURITY: argument list, no shell (CWE-78); bounded by a timeout (CWE-400).
    r = subprocess.run([str(runtime), "run", str(model), "--prompt", prompt, "--max-tokens", str(tokens),
                        "--temp", "0", "--json"], capture_output=True, text=True, timeout=timeout, check=True, env=env)
    return json.loads(r.stdout)


def decode_tps(r: dict) -> float:
    """Tokens per second after the first token (excludes prompt processing)."""
    dec = (r["total_ms"] - r["ttft_ms"]) / 1000.0
    n = r.get("generated_tokens", len(r.get("token_ids", [])))
    return (n - 1) / dec if n > 1 and dec > 0 else 0.0


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--models", required=True, type=Path)
    ap.add_argument("--runtime", required=True, type=Path)
    ap.add_argument("--out", required=True, type=Path)
    ap.add_argument("--tokens", type=int, default=96)
    ap.add_argument("--timeout", type=int, default=1800)
    a = ap.parse_args()
    # SECURITY: range check (CWE-20).
    if not 8 <= a.tokens <= 1024:
        print("--tokens out of range", file=sys.stderr)
        return 2
    models = sorted(p for p in a.models.rglob("*.gguf") if p.is_file())
    rows, failures = [], []
    for m in models:
        for pname, prompt in PROMPTS.items():
            base = run(a.runtime, m, prompt, "", None, a.tokens, a.timeout)
            base_tps = decode_tps(base)
            for label, spec, draft in MODES[1:]:
                r = run(a.runtime, m, prompt, spec, draft, a.tokens, a.timeout)
                s = r.get("speculative") or {}
                same = r["token_ids"] == base["token_ids"]
                tps = decode_tps(r)
                row = {"model": m.name, "prompt": pname, "mode": label, "same_tokens": same,
                       "decode_tps_off": round(base_tps, 2), "decode_tps": round(tps, 2),
                       "speed_vs_off": round(tps / base_tps, 3) if base_tps else None,
                       "proposed": s.get("proposed", 0), "accepted": s.get("accepted", 0),
                       "acceptance": round(s.get("accepted", 0) / max(s.get("proposed", 0), 1), 3)}
                rows.append(row)
                if not same:
                    failures.append(f"{m.name} {pname} {label}: tokens differ from plain decoding")
                print(json.dumps(row), flush=True)
    a.out.parent.mkdir(parents=True, exist_ok=True)
    a.out.write_text(json.dumps({"tokens": a.tokens, "rows": rows, "failures": failures}, indent=2))
    for f in failures:
        print("FAIL:", f)
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
