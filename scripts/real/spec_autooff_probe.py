"""scripts/real/spec_autooff_probe.py -- AR-10 measurement: does speculation ever cost speed when drafts fail?

Purpose: decide whether a zero-acceptance auto-off for speculative decoding is worth building (owner rule: build
only what a benchmark shows helps). For each model and prompt, runs greedy generation with speculation off,
`prompt-lookup` and `early-exit`, and prints tok/s, acceptance and the speed ratio vs off as JSON lines.
If some prompts are slower with speculation on AND have low acceptance, auto-off would recover that loss.
Usage: python3 -I scripts/real/spec_autooff_probe.py MODEL_DIR...   (env NEXUS_BIN_DIR optional)
Security: runs only repo-built binaries on local models; prompts are fixed strings and repo files; no network.
"""
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
BIN = Path(os.environ.get("NEXUS_BIN_DIR", ROOT / "target/release"))
PROMPTS = {
    "story": "Write a short story about a lighthouse keeper who finds a message in a bottle.",
    "facts": "List five facts about the planet Mars.",
    "code_copy": (ROOT / "crates/nexus-weightpack/src/rans.rs").read_text(encoding="utf-8")[:2500]
    + "\n// Repeat the function above exactly:\n",
    "doc_summary": (ROOT / "docs/features/kv-store.md").read_text(encoding="utf-8")[:2500] + "\n\nSummary:",
}
MODES = ["off", "prompt-lookup", "early-exit"]


def run(nexus: Path, prompt: str, mode: str) -> dict:
    env = dict(os.environ, NEXUS_SPECULATIVE=mode if mode != "off" else "")
    r = subprocess.run([str(BIN / "nexus-runtime"), "run", str(nexus), "--prompt", prompt, "--max-tokens", "96",
                        "--temp", "0", "--json"], capture_output=True, text=True, timeout=1800, check=True, env=env)
    return json.loads(r.stdout)


def main() -> None:
    with tempfile.TemporaryDirectory(prefix="spec-probe-") as d:
        for mdir in map(Path, sys.argv[1:]):
            nexus = Path(d) / f"{mdir.name}.nexus"
            subprocess.run([str(BIN / "nexus-ollama"), "compile", str(mdir), "--output", str(nexus), "--policy",
                            "f16"], check=True, capture_output=True, timeout=1800)
            for name, p in PROMPTS.items():
                base = run(nexus, p, "off")
                for mode in MODES[1:]:
                    r = run(nexus, p, mode)
                    s = r.get("speculative", {})
                    print(json.dumps({
                        "model": mdir.name, "prompt": name, "mode": mode,
                        "same_tokens": r["token_ids"] == base["token_ids"],
                        "tok_s_off": round(base["tokens_per_sec"], 2), "tok_s": round(r["tokens_per_sec"], 2),
                        "speed_vs_off": round(r["tokens_per_sec"] / max(base["tokens_per_sec"], 1e-9), 3),
                        "proposed": s.get("proposed", 0), "accepted": s.get("accepted", 0),
                        "acceptance": round(s.get("accepted", 0) / max(s.get("proposed", 0), 1), 3),
                    }), flush=True)
            nexus.unlink()


if __name__ == "__main__":
    main()
