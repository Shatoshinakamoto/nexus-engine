#!/usr/bin/env python3
"""
File: scripts/research/nti33_shelf_build.py

Purpose: builds the curated model shelf (plan NTI-33) for NEXUS Desktop's Models › Discover page:
claude-rust/core/model-shelf/model-shelf.json. Each entry names one exact file (or split set) of a public,
non-gated Hugging Face repository at a pinned commit, with its size and the Hub's SHA-256 per file, so the
shelf renders with no network and a download from it is checked against fixed hashes. Prints the SHA-256 of the
written file; claude-rust/core/src/hub_shelf.rs pins that digest (MODEL_SHELF_SHA256), so the app refuses an
edited shelf.

Inputs: the ENTRIES list below (reviewed by hand: licence apache-2.0 or MIT only); the public Hub API
(https://huggingface.co/api/models/...; no token, nothing personal sent).
Outputs: the JSON file; its SHA-256 on stdout.
Security: https only to huggingface.co (urllib default certificate checks, CWE-295); answers are type-checked;
repo ids and file names are matched against the same allow-list patterns the app uses (CWE-20, CWE-22); gated
or non-permissive repositories are refused (licence routing, LIC rows).
Dependencies: Python 3 standard library only.
Usage: python3 scripts/research/nti33_shelf_build.py [--out PATH]
"""
import argparse
import hashlib
import json
import re
import sys
import urllib.request

REPO = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,95}/[A-Za-z0-9][A-Za-z0-9._-]{0,95}$")
FILE = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9._+=@-]{0,199}$")
LICENCES = {"apache-2.0", "mit"}

# (repo, file name or split-set prefix, task, family, params in billions, why it is on the shelf)
ENTRIES = [
    ("Qwen/Qwen2.5-0.5B-Instruct-GGUF", "qwen2.5-0.5b-instruct-q4_k_m.gguf", "chat", "qwen2.5", 0.5, "Smallest useful chat model; runs on any PC."),
    ("HuggingFaceTB/SmolLM2-1.7B-Instruct-GGUF", "smollm2-1.7b-instruct-q4_k_m.gguf", "chat", "smollm2", 1.7, "Small, fully open chat model."),
    ("Qwen/Qwen2.5-1.5B-Instruct-GGUF", "qwen2.5-1.5b-instruct-q4_k_m.gguf", "chat", "qwen2.5", 1.5, "Fast everyday chat on laptops."),
    ("Qwen/Qwen2.5-Coder-1.5B-Instruct-GGUF", "qwen2.5-coder-1.5b-instruct-q4_k_m.gguf", "code", "qwen2.5-coder", 1.5, "Small coding helper."),
    ("unsloth/Phi-4-mini-instruct-GGUF", "Phi-4-mini-instruct-Q4_K_M.gguf", "chat", "phi4", 3.8, "MIT-licensed reasoning-focused small model."),
    ("Qwen/Qwen3-4B-GGUF", "Qwen3-4B-Q4_K_M.gguf", "chat", "qwen3", 4.0, "Thinking and non-thinking modes in 4B."),
    ("Qwen/Qwen2.5-Coder-7B-Instruct-GGUF", "qwen2.5-coder-7b-instruct-q4_k_m.gguf", "code", "qwen2.5-coder", 7.6, "Strong local coding model for 16 GB PCs."),
    ("Qwen/Qwen2.5-7B-Instruct-GGUF", "qwen2.5-7b-instruct-q4_k_m-0000", "chat", "qwen2.5", 7.6, "General 7B chat; split GGUF set."),
    ("Qwen/Qwen3-8B-GGUF", "Qwen3-8B-Q4_K_M.gguf", "chat", "qwen3", 8.2, "General 8B with thinking mode."),
    ("ibm-granite/granite-3.3-8b-instruct-GGUF", "granite-3.3-8b-instruct-Q4_K_M.gguf", "chat", "granite", 8.2, "Apache-licensed 8B tuned for tools and RAG."),
    ("Qwen/Qwen3-14B-GGUF", "Qwen3-14B-Q4_K_M.gguf", "chat", "qwen3", 14.8, "Higher quality for 32 GB PCs."),
    ("Qwen/Qwen2.5-Coder-14B-Instruct-GGUF", "qwen2.5-coder-14b-instruct-q4_k_m.gguf", "code", "qwen2.5-coder", 14.7, "Best coding quality for 32 GB PCs."),
    ("Qwen/Qwen3-30B-A3B-GGUF", "Qwen3-30B-A3B-Q4_K_M.gguf", "chat", "qwen3-moe", 30.5, "Mixture of experts: 3B active, fast for its size."),
    ("Qwen/Qwen3-32B-GGUF", "Qwen3-32B-Q4_K_M.gguf", "chat", "qwen3", 32.8, "Large dense model for 64 GB PCs."),
    ("nomic-ai/nomic-embed-text-v1.5-GGUF", "nomic-embed-text-v1.5.Q8_0.gguf", "embedding", "nomic-bert", 0.14, "Embeddings for search and catdb."),
]


def get(url):
    with urllib.request.urlopen(url, timeout=60) as r:  # SECURITY: https, default certificate checks.
        return json.load(r)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default="claude-rust/core/model-shelf/model-shelf.json")
    a = ap.parse_args()
    out = []
    for repo, name, task, family, params, why in ENTRIES:
        assert REPO.match(repo), repo
        info = get(f"https://huggingface.co/api/models/{repo}")
        lic = ((info.get("cardData") or {}).get("license") or "").lower()
        if info.get("gated") or lic not in LICENCES:
            sys.exit(f"{repo}: gated or licence {lic!r} not on the shelf allow-list")
        commit = info.get("sha")
        assert isinstance(commit, str) and re.fullmatch(r"[0-9a-f]{40}", commit), repo
        tree = get(f"https://huggingface.co/api/models/{repo}/tree/{commit}?recursive=true")
        if name.endswith(".gguf"):
            files = [f for f in tree if f.get("path") == name]
        else:
            files = sorted((f for f in tree if f.get("path", "").startswith(name) and f["path"].endswith(".gguf")), key=lambda f: f["path"])
        if not files:
            sys.exit(f"{repo}: {name} not found")
        rows = []
        for f in files:
            assert FILE.match(f["path"]), f["path"]
            sha = (f.get("lfs") or {}).get("oid")
            assert isinstance(sha, str) and re.fullmatch(r"[0-9a-f]{64}", sha), f["path"]
            rows.append({"path": f["path"], "size": int(f["size"]), "sha256": sha})
        label = re.search(r"(?i)(q4_k_m|q8_0|f16|bf16)", rows[0]["path"]).group(1).upper()
        out.append({
            "id": f"{repo}:{label}",
            "repo": repo,
            "revision": commit,
            "label": label,
            "task": task,
            "family": family,
            "paramsB": params,
            "license": lic,
            "why": why,
            "sizeBytes": sum(r["size"] for r in rows),
            "files": rows,
        })
    doc = {
        "about": "NEXUS curated model shelf (plan NTI-33). Built by scripts/research/nti33_shelf_build.py; pinned by "
                 "SHA-256 in claude-rust/core/src/hub_shelf.rs. Do not edit by hand.",
        "version": 1,
        "built": "2026-12-12",
        "entries": out,
    }
    text = json.dumps(doc, indent=1, sort_keys=False) + "\n"
    with open(a.out, "w", encoding="utf-8") as fh:
        fh.write(text)
    print(hashlib.sha256(text.encode()).hexdigest())


if __name__ == "__main__":
    main()
