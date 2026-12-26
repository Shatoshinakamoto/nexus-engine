#!/usr/bin/env python3
# =============================================================================
# File: scripts/unx-gen-github-fixtures.py
# Purpose: Builds real-file header fixtures for the four remaining fingerprint
#          families of UNX-DET-03 (page 04 section 5) from pinned GitHub
#          revisions. The original scripts/unx-fetch-headers.py fetches only from
#          huggingface.co, which is unreachable from some build sandboxes; the
#          GitHub REST API is reachable, so this script fetches the SAME kind of
#          header-only fixture (safetensors: the 8-byte length plus the JSON
#          header; never the weights) from pinned GitHub commits and writes it in
#          the exact fixture format unx-fetch-headers.py produces.
#
# Inputs:  GitHub API responses for pinned commits (untrusted).
# Outputs: tests/fixtures/unx-headers/<id>.json and a merge into SOURCES.json.
# Trust boundary: Every byte from the network. Nothing is executed, unpickled or
#          rendered; only safetensors headers are parsed, as data.
# Security controls (mirror unx-fetch-headers.py):
#   - Pinned commit SHAs so a fixture cannot silently change (SLSA source
#     integrity, NIST SP 800-161); the SHA-256 of the header bytes is recorded.
#   - Byte caps decided before reading: a fetched blob over 64 MiB is refused
#     (CWE-400, CWE-770); the safetensors header over 16 MiB is refused.
#   - The JSON parser refuses duplicate keys (CWE-436).
#   - Only https://api.github.com URLs are built (CWE-918); TLS verified.
#   - Header metadata values are dropped; only key names are kept (CWE-200).
#   - Output names come from the fixed table, not from the network (CWE-22).
# Dependencies: Python 3 standard library only.
# Usage:   python3 -I scripts/unx-gen-github-fixtures.py [--dry-run]
# =============================================================================
"""Generate real-file header fixtures for the model fingerprint tests from pinned GitHub commits."""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import struct
import sys
import urllib.parse
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "tests" / "fixtures" / "unx-headers"

MAX_BLOB = 64 * 1024 * 1024
MAX_SAFETENSORS_HEADER = 16 * 1024 * 1024
TIMEOUT_S = 60
API = "https://api.github.com"

# Each source: fixture id, repo (owner/name), pinned commit SHA, path, licence,
# purpose, and the fingerprint it is the real-file fixture for. Adding a source:
# add a row, run the script, review the fixture diff, and document it in
# docs/qa/unx-det03-table-confirmations.md.
GITHUB_SOURCES = [
    (
        "textual-inversion-embedding",
        "nArn0/sdxl-embedding-converter",
        "7f08540b604262389c724cd32c297fbb54676563",
        "test/test-input.safetensors",
        "mit",
        "textual-inversion embedding, A1111 single-embedding safetensors form "
        "(one rank-2 tensor keyed by the token; UNX-DET-03 family 1)",
    ),
    (
        "upscaler-esrgan-legacy",
        "gqgs/upscalejs",
        "4ead647b5dbb9d031e96d59d8a4d373722e38547",
        "scripts/models/2xHFA2kShallowESRGAN.safetensors",
        "mit",
        "residual-dense upscaler, ESRGAN legacy model.N.sub.M.RDB1.conv layout "
        "(UNX-DET-03 family 2)",
    ),
]


class Truncated(Exception):
    """The fetched prefix ended before the structure did."""


def api_get(url: str) -> dict:
    """GET a GitHub API URL with TLS verified and a fixed User-Agent (CWE-918)."""
    req = urllib.request.Request(url, headers={"User-Agent": "nexus-engine-fixture-fetch",
                                               "Accept": "application/vnd.github+json"})
    with urllib.request.urlopen(req, timeout=TIMEOUT_S) as resp:
        return json.loads(resp.read().decode("utf-8"))


def no_duplicates(pairs):
    out = {}
    for k, v in pairs:
        if k in out:
            raise ValueError(f"duplicate key in header: {k!r}")
        out[k] = v
    return out


def fetch_blob(repo: str, rev: str, path: str) -> bytes:
    """Fetch the full bytes of a pinned GitHub file via the git blob API.

    SECURITY: the blob is capped before it is read into memory (CWE-400); only
    https://api.github.com URLs are built (CWE-918).
    """
    # Resolve the blob SHA at the pinned commit through the contents API.
    contents_url = "{}/repos/{}/contents/{}?ref={}".format(
        API, urllib.parse.quote(repo, safe="/"),
        urllib.parse.quote(path, safe="/"), rev)
    meta = api_get(contents_url)
    size = int(meta["size"])
    if size > MAX_BLOB:
        raise ValueError(f"{path} is {size} bytes, over the {MAX_BLOB} cap")
    sha = meta["sha"]
    blob_url = "{}/repos/{}/git/blobs/{}".format(API, urllib.parse.quote(repo, safe="/"), sha)
    blob = api_get(blob_url)
    if blob.get("encoding") != "base64":
        raise ValueError(f"unexpected blob encoding for {path}")
    data = base64.b64decode(blob["content"])
    if len(data) != size:
        raise ValueError(f"blob size mismatch for {path}")
    return data


def safetensors_fixture(data: bytes, entry: dict) -> dict:
    n = struct.unpack("<Q", data[:8])[0]
    if n > MAX_SAFETENSORS_HEADER:
        raise ValueError(f"header of {n} bytes is over the cap")
    raw = data[8:8 + n]
    if len(raw) != n:
        raise Truncated()
    header = json.loads(raw.decode("utf-8"), object_pairs_hook=no_duplicates)
    meta = header.pop("__metadata__", {}) or {}
    tensors = {}
    for name, t in header.items():
        tensors[name] = [str(t["dtype"]), [int(d) for d in t["shape"]]]
    return {
        "source": entry,
        "format": "safetensors",
        "header_bytes": n,
        "header_sha256": hashlib.sha256(raw).hexdigest(),
        # SECURITY: values dropped; key names only (CWE-200, UNX-SR-11).
        "metadata_keys": sorted(meta.keys()),
        "metadata": {k: meta[k] for k in ("format",) if k in meta},
        "tensors": dict(sorted(tensors.items())),
    }


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--dry-run", action="store_true", help="list what would be fetched")
    args = ap.parse_args()
    OUT.mkdir(parents=True, exist_ok=True)

    sources_path = OUT / "SOURCES.json"
    existing = json.loads(sources_path.read_text()) if sources_path.is_file() else {
        "schema_version": 1, "task_id": "UNX-DET-03", "sources": []}
    known_ids = {s["id"] for s in existing["sources"]}

    failures = 0
    for fid, repo, rev, path, lic, why in GITHUB_SOURCES:
        entry = {
            "id": fid, "repo_id": repo, "revision": rev, "path": path,
            "license": lic, "purpose": why, "source_host": "github",
        }
        if args.dry_run:
            print(f"would fetch {fid}: {repo}@{rev[:8]} {path}")
            continue
        try:
            data = fetch_blob(repo, rev, path)
            fx = safetensors_fixture(data, entry)
        except Exception as e:  # noqa: BLE001 - report and continue with the next source
            failures += 1
            print(f"FAIL {fid}: {type(e).__name__}: {e}", file=sys.stderr)
            continue
        (OUT / f"{fid}.json").write_text(
            json.dumps(fx, indent=1, sort_keys=False) + "\n", encoding="utf-8")
        if fid not in known_ids:
            existing["sources"].append(entry)
            known_ids.add(fid)
        print(f"ok   {fid}: {len(fx['tensors'])} tensors, header {fx['header_bytes']} bytes")

    if not args.dry_run:
        sources_path.write_text(
            json.dumps(existing, indent=1) + "\n", encoding="utf-8")
    print(f"passed {len(GITHUB_SOURCES) - failures}, failed {failures}")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
