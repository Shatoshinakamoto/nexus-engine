"""AR-07 real check: Gemma 4 E2B with and without sliding-window KV page reclamation.

Purpose: measure the KV memory NEXUS_KV_SWA_RECLAIM=1 frees on a real sliding-window model and confirm the greedy
tokens are unchanged. Runs `nexus-runtime run --json` twice (reclaim off, on) on the same long prompt.
Usage: python3 scripts/real/ar07_swa_reclaim_real.py MODEL.gguf PROMPT_CHARS NEW_TOKENS
Inputs: a Gemma 4 GGUF (read only); the prompt is the start of docs/features/serving-runtime.md.
Output: one JSON line per run and a summary line; exit 1 if tokens differ or memory did not shrink.
Security: argument list, no shell (CWE-78); counts bounded (CWE-400); no network.
"""
import json
import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
BIN = ROOT / "target/release/nexus-runtime"


def main() -> int:
    model = sys.argv[1]
    chars = max(100, min(40000, int(sys.argv[2])))
    new = max(1, min(256, int(sys.argv[3])))
    prompt = (ROOT / "docs/features/serving-runtime.md").read_text(encoding="utf-8")[:chars] + \
        "\n\nSummarise the text above in one sentence."
    rows = {}
    for mode in ("0", "1"):
        env = dict(os.environ, NEXUS_KV_SWA_RECLAIM=mode)
        r = subprocess.run([str(BIN), "run", model, "--prompt", prompt, "--max-tokens", str(new), "--temp", "0", "--json"],
                           capture_output=True, text=True, timeout=3600, check=True, env=env)
        d = json.loads(r.stdout)
        row = {k: d.get(k) for k in ("prompt_tokens", "generated_tokens", "ttft_ms", "total_ms", "kv_cache_bytes")}
        row["reclaim"] = mode
        row["ids"] = d.get("token_ids")
        if not row["ids"]:
            raise SystemExit("run --json gave no token_ids; refusing a vacuous comparison")
        print(json.dumps(row), flush=True)
        rows[mode] = row
    same = rows["0"]["ids"] == rows["1"]["ids"]
    ratio = rows["1"]["kv_cache_bytes"] / max(1, rows["0"]["kv_cache_bytes"])
    print(json.dumps({"same_tokens": same, "kv_ratio_on_vs_off": round(ratio, 4),
                      "time_ratio_on_vs_off": round(rows["1"]["total_ms"] / max(1e-9, rows["0"]["total_ms"]), 3)}))
    return 0 if same and ratio < 1.0 else 1


if __name__ == "__main__":
    sys.exit(main())
