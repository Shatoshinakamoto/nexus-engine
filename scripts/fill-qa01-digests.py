#!/usr/bin/env python3
# =============================================================================
# File: scripts/fill-qa01-digests.py
# Purpose: Fills the per-file `sha256` fields of the UNX-QA-01 test corpus
#          (registry/unx-test-corpus.json) from the pinned Hugging Face
#          revisions, so every corpus file has a content digest, not only a size.
# Inputs:  registry/unx-test-corpus.json (repo ids, pinned revision shas, file
#          names); the Hugging Face model API and file endpoints (network, only
#          when this script is run on purpose - UNX-D7).
# Outputs: the same JSON file with `sha256` filled (or `--check` only reports).
# Trust boundary: everything the Hub returns is untrusted data. Only fields the
#          corpus already names are read; nothing returned is executed.
# Security controls:
#   - CWE-494 / NIST SI-7: LFS files take the Hub's LFS sha256 for the pinned
#     revision (the git-lfs pointer digest of the exact bytes); small non-LFS
#     files are downloaded at the pinned revision and hashed locally with SHA-256.
#   - CWE-400: non-LFS downloads are capped (8 MiB) and streamed; requests time out.
#   - CWE-20: digests must match ^[0-9a-f]{64}$ and the reported size must equal
#     the corpus size, otherwise the file stays null and the run fails.
#   - CWE-22: repo ids and file names are taken from the committed corpus only
#     and URL-quoted; no local path is built from them.
#   - TLS verification stays on (urllib defaults); no credentials are sent.
# Dependencies: Python 3.9+ standard library only.
# =============================================================================
"""Fill per-file SHA-256 digests in the model test corpus from pinned revisions."""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
import urllib.parse
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CORPUS = ROOT / 'registry' / 'unx-test-corpus.json'
HEX64 = re.compile(r'^[0-9a-f]{64}$')
SMALL_CAP = 8 * 1024 * 1024  # SECURITY: cap on a non-LFS download (CWE-400)
UA = {'User-Agent': 'nexus-engine-corpus-digests/1'}  # generic client name, no personal data


def get_json(url: str) -> dict:
    """GET a JSON document with a timeout. Raises on HTTP errors."""
    req = urllib.request.Request(url, headers=UA)
    with urllib.request.urlopen(req, timeout=60) as r:  # SECURITY: TLS verified by default
        return json.loads(r.read(4 * 1024 * 1024))


def sha256_small(repo: str, rev: str, name: str) -> tuple[str, int]:
    """Download one small file at the pinned revision and hash it locally.

    Returns (hex digest, byte count). Raises ValueError past SMALL_CAP.
    """
    url = (f'https://huggingface.co/{urllib.parse.quote(repo)}/resolve/'
           f'{urllib.parse.quote(rev)}/{urllib.parse.quote(name)}')
    req = urllib.request.Request(url, headers=UA)
    h, n = hashlib.sha256(), 0
    with urllib.request.urlopen(req, timeout=120) as r:
        while True:
            chunk = r.read(1 << 16)
            if not chunk:
                break
            n += len(chunk)
            if n > SMALL_CAP:
                raise ValueError('non-LFS file over the cap')
            h.update(chunk)
    return h.hexdigest(), n


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--check', action='store_true', help='report only, do not write')
    args = ap.parse_args()
    corpus = json.loads(CORPUS.read_text(encoding='utf-8'))
    filled = failed = already = 0
    for entry in corpus['entries']:
        repo, rev = entry['repo_id'], entry['revision_sha']
        api = (f'https://huggingface.co/api/models/{urllib.parse.quote(repo)}/revision/'
               f'{urllib.parse.quote(rev)}?blobs=true')
        siblings = {s['rfilename']: s for s in get_json(api).get('siblings', [])}
        for f in entry['files']:
            if f.get('sha256'):
                already += 1
                continue
            s = siblings.get(f['rfilename'])
            digest = None
            if s is None:
                print(f'MISSING {repo}@{rev[:10]} {f["rfilename"]}')
            elif s.get('lfs'):
                # SECURITY: LFS sha256 is the digest of the exact stored bytes (NIST SI-7).
                if s['lfs'].get('size') == f['size']:
                    digest = s['lfs'].get('sha256')
            else:
                d, n = sha256_small(repo, rev, f['rfilename'])
                if n == f['size']:
                    digest = d
            if digest and HEX64.match(digest):
                f['sha256'] = digest
                filled += 1
            else:
                failed += 1
                print(f'FAILED {repo} {f["rfilename"]}: size or digest mismatch')
    print(f'filled={filled} already={already} failed={failed}')
    if not args.check and filled:
        CORPUS.write_text(json.dumps(corpus, indent=2, ensure_ascii=False) + '\n', encoding='utf-8')
    return 1 if failed else 0


if __name__ == '__main__':
    sys.exit(main())
