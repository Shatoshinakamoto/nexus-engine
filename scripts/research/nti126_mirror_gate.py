#!/usr/bin/env python3
"""NTI-126 gate: `nexus get` and word search through a Hugging Face mirror (HF_ENDPOINT), same SHA-256 checks.

Purpose: end-to-end check for plan row NTI-126 (docs/roadmap/NATIVE-TOOLS-INTEGRATION-PLAN.md):
  1. HF_ENDPOINT=https://hf-mirror.com `nexus get nomic-ai/nomic-embed-text-v1.5-GGUF@Q2_K --yes`: the tool says it
     uses the mirror, exits 0, and the file's SHA-256 equals the LFS oid read here from huggingface.co itself.
     (hf-mirror.com answers clients outside its region with a 308 to huggingface.co; the tool follows that within
     the Hub's own hosts, so this cell exercises routing + redirect checks + hash check, not the mirror's bytes.)
  2. Word search through the mirror lists rows.
  3. Refused mirror values (IP literal, LM Studio's proxy, plain http) are reported and the real Hub is used.
Inputs: --nexus (the built `nexus` binary), --out (results folder). Outputs: <out>/*.log and summary.json.

Security: the tool runs with a throwaway HOME and no terminal; only public endpoints are contacted; logs have the
home path replaced; no credentials exist or are sent. Standard library only.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import subprocess
import sys
import tempfile
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
MIRROR = "https://hf-mirror.com"


def sha256(path: str) -> str:
    """SHA-256 of a file, read in 1 MiB blocks."""
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for b in iter(lambda: f.read(1 << 20), b""):
            h.update(b)
    return h.hexdigest()


def run(nexus: str, home: str, args: list[str], out: str, name: str, endpoint: str | None) -> tuple[int, str]:
    """Runs `nexus get ARGS` with HOME=home, HF_ENDPOINT=endpoint and no terminal; logs to <out>/<name>.log."""
    env = {"HOME": home, "PATH": "/usr/bin:/bin", "LANG": "C.UTF-8"}
    for k in ("HTTPS_PROXY", "https_proxy", "SSL_CERT_FILE", "REQUESTS_CA_BUNDLE"):
        if k in os.environ:
            env[k] = os.environ[k]
    if endpoint is not None:
        env["HF_ENDPOINT"] = endpoint
    p = subprocess.run([nexus, "get", *args], env=env, stdin=subprocess.DEVNULL, capture_output=True, text=True,
                       timeout=1800)
    text = (p.stdout + p.stderr).replace(home, "<home>")
    with open(os.path.join(out, name + ".log"), "w", encoding="utf-8") as f:
        f.write(f"$ HF_ENDPOINT={endpoint} nexus get " + " ".join(args) + "\n" + text + f"\n[exit {p.returncode}]\n")
    return p.returncode, text


def main() -> int:
    """Runs the cells and writes summary.json; exit 0 = every check passed."""
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--nexus", default=os.path.join(ROOT, "claude-rust", "target", "debug", "nexus"))
    ap.add_argument("--out", required=True)
    a = ap.parse_args()
    os.makedirs(a.out, exist_ok=True)
    home = tempfile.mkdtemp(prefix="nti126-home-")
    lib = os.path.join(home, ".cache", "nexus", "models")
    c: dict[str, object] = {}

    code, text = run(a.nexus, home, ["nomic-ai/nomic-embed-text-v1.5-GGUF@Q2_K", "--yes"], a.out, "1-mirror-get", MIRROR)
    path = os.path.join(lib, "hf", "nomic-ai", "nomic-embed-text-v1.5-GGUF", "nomic-embed-text-v1.5.Q2_K.gguf")
    req = urllib.request.Request("https://huggingface.co/api/models/nomic-ai/nomic-embed-text-v1.5-GGUF/tree/main",
                                 headers={"User-Agent": "nexus-gate"})
    with urllib.request.urlopen(req, timeout=60) as r:  # SECURITY: fixed https host, verified TLS
        tree = json.load(r)
    want = next(f["lfs"]["oid"] for f in tree if f["path"] == "nomic-embed-text-v1.5.Q2_K.gguf")
    c["mirror_announced"] = "through the mirror https://hf-mirror.com" in text
    c["mirror_get_exit_0"] = code == 0
    c["sha256_matches_hub"] = os.path.isfile(path) and sha256(path) == want

    code, text = run(a.nexus, home, ["nomic", "embed", "gguf"], a.out, "2-mirror-search", MIRROR)
    c["mirror_search_lists_rows"] = code == 0 and "nomic-ai/nomic-embed-text-v1.5-GGUF" in text

    refused = {"3-ip": "https://10.1.2.3", "3-lmstudio": "https://model.lmstudio.ai", "3-http": "http://hf-mirror.com"}
    ok = True
    for name, ep in refused.items():
        code, text = run(a.nexus, home, ["nomic", "embed", "gguf"], a.out, name, ep)
        ok = ok and "HF_ENDPOINT ignored" in text and "through the mirror" not in text and code == 0
    c["bad_mirrors_refused_hub_used"] = ok

    passed = all(v for v in c.values() if isinstance(v, bool))
    s = {"verdict": "pass" if passed else "fail", "checks": c, "sha256": want}
    with open(os.path.join(a.out, "summary.json"), "w", encoding="utf-8") as f:
        json.dump(s, f, indent=2)
    print(json.dumps(s, indent=2))
    return 0 if passed else 1


if __name__ == "__main__":
    sys.exit(main())
