#!/usr/bin/env python3
"""NTI-129 gate: real `nexus get` downloads with digest checks, plus the refusals.

Purpose: end-to-end check for plan row NTI-129 (docs/roadmap/NATIVE-TOOLS-INTEGRATION-PLAN.md, `nexus get`):
  1. `nexus get nomic-ai/nomic-embed-text-v1.5-GGUF@Q2_K --yes` downloads the Q2_K GGUF into a throwaway home's
     NEXUS library; the file's SHA-256 must equal the LFS SHA-256 Hugging Face lists for it.
  2. `nexus get ollama:all-minilm:22m --yes` pulls by name from the Ollama registry; the file's SHA-256 must equal
     the manifest's model-layer digest.
  3. Without a terminal and without --yes nothing is downloaded (exit 1).
  4. A word search prints rows and stops without a terminal (exit 0).
  5. Bad targets are refused with exit 2 (http address, other host, ollama words).
Inputs: --nexus (the built `nexus` binary), --out (results folder).
Outputs: <out>/summary.json and one <step>.log per step (the throwaway home is replaced by <home>).
Security: argument lists only, no shell (CWE-78); the child gets HOME set to a new temporary folder so the
          person's real library is never touched; stdin is /dev/null (no terminal). Hashes are recomputed here.
Exit code: 0 pass, 1 fail.
"""

import argparse
import hashlib
import json
import os
import subprocess
import sys
import tempfile
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


def sha256(path):
    """SHA-256 of a file, read in 1 MiB blocks."""
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for b in iter(lambda: f.read(1 << 20), b""):
            h.update(b)
    return h.hexdigest()


def get_json(url, accept="application/json"):
    """One public GET (Hugging Face / Ollama registry), JSON answer."""
    req = urllib.request.Request(url, headers={"Accept": accept, "User-Agent": "nexus-gate"})
    with urllib.request.urlopen(req, timeout=60) as r:
        return json.loads(r.read().decode())


def run(nexus, home, args, out, name):
    """Runs `nexus get ARGS` with HOME=home and no terminal; writes <out>/<name>.log; returns (code, text)."""
    env = {"HOME": home, "PATH": "/usr/bin:/bin", "LANG": "C.UTF-8"}
    for k in ("HTTPS_PROXY", "https_proxy", "SSL_CERT_FILE", "REQUESTS_CA_BUNDLE"):
        if k in os.environ:
            env[k] = os.environ[k]
    p = subprocess.run([nexus, "get", *args], env=env, stdin=subprocess.DEVNULL, capture_output=True, text=True,
                       timeout=1800)
    text = (p.stdout + p.stderr).replace(home, "<home>")
    with open(os.path.join(out, name + ".log"), "w") as f:
        f.write("$ nexus get " + " ".join(args) + "\n" + text + f"\n[exit {p.returncode}]\n")
    return p.returncode, text


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--nexus", default=os.path.join(ROOT, "claude-rust", "target", "debug", "nexus"))
    ap.add_argument("--out", required=True)
    a = ap.parse_args()
    os.makedirs(a.out, exist_ok=True)
    home = tempfile.mkdtemp(prefix="nti129-home-")
    lib = os.path.join(home, ".cache", "nexus", "models")
    c = {}

    # 1. Hugging Face GGUF by owner/model@quant.
    code, _ = run(a.nexus, home, ["nomic-ai/nomic-embed-text-v1.5-GGUF@Q2_K", "--yes"], a.out, "1-hf")
    path = os.path.join(lib, "hf", "nomic-ai", "nomic-embed-text-v1.5-GGUF", "nomic-embed-text-v1.5.Q2_K.gguf")
    tree = get_json("https://huggingface.co/api/models/nomic-ai/nomic-embed-text-v1.5-GGUF/tree/main")
    want = next(f["lfs"]["oid"] for f in tree if f["path"] == "nomic-embed-text-v1.5.Q2_K.gguf")
    c["hf_exit_0"] = code == 0
    c["hf_sha256_matches_lfs"] = os.path.isfile(path) and sha256(path) == want
    c["hf_sha256"] = want

    # 2. Ollama pull by name.
    code, _ = run(a.nexus, home, ["ollama:all-minilm:22m", "--yes"], a.out, "2-ollama")
    man = get_json("https://registry.ollama.ai/v2/library/all-minilm/manifests/22m",
                   "application/vnd.docker.distribution.manifest.v2+json")
    layer = next(l for l in man["layers"] if l["mediaType"].endswith("ollama.image.model"))
    odir = os.path.join(lib, "ollama", "library", "all-minilm")
    files = [os.path.join(odir, f) for f in os.listdir(odir)] if os.path.isdir(odir) else []
    c["ollama_exit_0"] = code == 0
    c["ollama_sha256_matches_layer"] = any(f.endswith(".gguf") and "sha256:" + sha256(f) == layer["digest"] for f in files)

    # 3. No terminal, no --yes: nothing downloaded.
    code, text = run(a.nexus, home, ["nomic-ai/nomic-embed-text-v1.5-GGUF@Q3_K_S"], a.out, "3-no-yes")
    c["no_yes_refused"] = code == 1 and "--yes" in text and not os.path.exists(
        os.path.join(lib, "hf", "nomic-ai", "nomic-embed-text-v1.5-GGUF", "nomic-embed-text-v1.5.Q3_K_S.gguf"))

    # 4. Word search lists rows and stops.
    code, text = run(a.nexus, home, ["nomic", "embed", "gguf"], a.out, "4-search")
    c["search_lists_rows"] = code == 0 and "nomic-ai/nomic-embed-text-v1.5-GGUF" in text

    # 5. Refusals.
    bad = [["http://huggingface.co/a/b"], ["https://evil.example/a/b"], ["ollama:two words"], ["a/b", "--source", "lmstudio"]]
    codes = [run(a.nexus, home, b, a.out, f"5-bad-{i}")[0] for i, b in enumerate(bad)]
    c["bad_targets_exit_2"] = all(x == 2 for x in codes)
    c["bad_codes"] = codes

    ok = all(v for v in c.values() if isinstance(v, bool))
    s = {"verdict": "pass" if ok else "fail", "checks": c}
    with open(os.path.join(a.out, "summary.json"), "w") as f:
        json.dump(s, f, indent=2)
    print(json.dumps(s, indent=2))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
