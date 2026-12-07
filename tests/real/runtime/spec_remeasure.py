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
import statistics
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
         ("lookup-k8", "prompt-lookup", "8"), ("early-exit-k4", "early-exit", "4"),
         # RTM-6: adaptive draft length (NEXUS_SPEC_ADAPTIVE=1) with 8 as the upper bound.
         ("lookup-adaptive", "prompt-lookup", "8")]


def run(runtime: Path, model: Path, prompt: str, spec: str, draft: str | None, tokens: int, timeout: int,
        label: str = "") -> dict:
    """One greedy `run` with the given speculation settings; returns the parsed JSON report."""
    env = dict(os.environ, NEXUS_SPECULATIVE=spec, NEXUS_SPEC_AUTO_OFF="0",
               NEXUS_SPEC_ADAPTIVE="1" if label == "lookup-adaptive" else "0")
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
    ap.add_argument("--reps", type=int, default=1, help="repetitions; decode tok/s is the median")
    ap.add_argument("--modes", default=",".join(m[0] for m in MODES[1:]),
                    help="comma list of mode labels to run besides off")
    a = ap.parse_args()
    # SECURITY: range check (CWE-20).
    if not 8 <= a.tokens <= 1024 or not 1 <= a.reps <= 9:
        print("--tokens or --reps out of range", file=sys.stderr)
        return 2
    labels = {m[0] for m in MODES[1:]}
    wanted = [x.strip() for x in a.modes.split(",") if x.strip()]
    # SECURITY: mode labels from an allow-list (CWE-20).
    if not wanted or any(x not in labels for x in wanted):
        print(f"--modes must be from {sorted(labels)}", file=sys.stderr)
        return 2
    modes = [m for m in MODES[1:] if m[0] in wanted]
    models = sorted(p for p in a.models.rglob("*.gguf") if p.is_file())
    rows, failures = [], []
    for m in models:
        for pname, prompt in PROMPTS.items():
            # Rounds alternate plain and every mode so drift hits all settings alike; medians reported.
            tps = {"off": []}
            tps.update({lab: [] for lab, _, _ in modes})
            ids, spec = {}, {}
            for _ in range(a.reps):
                base = run(a.runtime, m, prompt, "", None, a.tokens, a.timeout)
                tps["off"].append(decode_tps(base))
                ids["off"] = base["token_ids"]
                for label, sp, draft in modes:
                    r = run(a.runtime, m, prompt, sp, draft, a.tokens, a.timeout, label)
                    tps[label].append(decode_tps(r))
                    if r["token_ids"] != ids["off"]:
                        failures.append(f"{m.name} {pname} {label}: tokens differ from plain decoding")
                    ids[label] = r["token_ids"]
                    spec[label] = r.get("speculative") or {}
            base_tps = statistics.median(tps["off"])
            for label, _, _ in modes:
                s = spec[label]
                t = statistics.median(tps[label])
                row = {"model": m.name, "prompt": pname, "mode": label, "reps": a.reps,
                       "same_tokens": ids[label] == ids["off"],
                       "decode_tps_off": round(base_tps, 2), "decode_tps": round(t, 2),
                       "speed_vs_off": round(t / base_tps, 3) if base_tps else None,
                       "proposed": s.get("proposed", 0), "accepted": s.get("accepted", 0),
                       "acceptance": round(s.get("accepted", 0) / max(s.get("proposed", 0), 1), 3)}
                rows.append(row)
                print(json.dumps(row), flush=True)
    a.out.parent.mkdir(parents=True, exist_ok=True)
    a.out.write_text(json.dumps({"tokens": a.tokens, "reps": a.reps, "rows": rows, "failures": failures}, indent=2))
    for f in failures:
        print("FAIL:", f)
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
