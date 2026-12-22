#!/usr/bin/env python3
"""NBS-21: download published benchmark data for the `nexus-bench import` importers.

Purpose
    The Rust importers in crates/nexus-bench/src/importers.rs never touch the
    network. This script does the downloading, into a folder the importer then
    reads:
      epoch    -> <out>/epoch/   (Epoch AI benchmark_data.zip, unzipped; CC BY 4.0)
      lmarena  -> <out>/lmarena/ (LMArena leaderboard dataset, "latest" split,
                  category "overall" rows of the mapped configs, one JSON page per
                  100 rows named <config>__latest__<offset>.json; CC BY 4.0)
      huggingface -> <out>/huggingface/ (eval results and card metadata of the
                  most-downloaded models tagged eval-results and of those tagged
                  model-index, one <owner>__<name>.json per repo from
                  api/models/<repo>?expand[]=evalResults&expand[]=cardData; numbers
                  are the repo owners' claims, quoted with citation)
    Artificial Analysis is not fetched: its terms have not been checked
    (owner/coordinator rule, 2026-12-21).

Inputs / outputs / trust boundary
    Input: fixed public URLs (no user-given URL, so no SSRF surface, CWE-918).
    The downloaded bytes are untrusted data: the zip is unpacked with a strict
    member check (no absolute paths, no "..", no links, size caps: CWE-22,
    CWE-409 zip bombs) and nothing is executed. Output: plain files.

Security
    - SECURITY: NIST SI-10 / CWE-20: every response is size-capped (CWE-400).
    - SECURITY: TLS verification stays on (default urllib context; the cloud
      proxy CA comes from the environment); no token is sent (CWE-532).
    - SECURITY: zip members are written only as plain names inside the target
      folder; total unpacked size and member count are capped (CWE-22, CWE-409).

Dependencies
    Python standard library only.

Usage
    python3 -I scripts/research/nbs_fetch_sources.py --out DIR [--source epoch|lmarena|huggingface|all] [--hf-limit N]
"""
import argparse
import io
import json
import os
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import zipfile

EPOCH_ZIP = "https://epoch.ai/data/benchmark_data.zip"
ROWS_API = "https://datasets-server.huggingface.co/filter"
ARENA_DATASET = "lmarena-ai/leaderboard-dataset"
HF_MODELS = "https://huggingface.co/api/models"
# Must match the "lmarena" names in crates/nexus-bench/data/source-map-v1.json.
ARENA_CONFIGS = ["text", "vision", "text_to_image", "image_edit", "text_to_video"]
UA = {"User-Agent": "nexus-bench-importer/1 (+https://github.com)"}

MAX_ZIP = 64 * 1024 * 1024
MAX_UNPACKED = 256 * 1024 * 1024
MAX_MEMBERS = 2_000
MAX_PAGE = 4 * 1024 * 1024
MAX_PAGES = 200


def fetch(url, max_bytes, tries=5):
    """GET with back-off on 429/5xx; returns bytes or raises."""
    delay = 2.0
    for attempt in range(tries):
        try:
            req = urllib.request.Request(url, headers=UA)
            with urllib.request.urlopen(req, timeout=60) as r:
                data = r.read(max_bytes + 1)
                if len(data) > max_bytes:  # SECURITY: size cap (CWE-400)
                    raise ValueError("response too big")
                return data
        except urllib.error.HTTPError as e:
            if e.code == 429 or e.code >= 500:
                time.sleep(delay)
                delay = min(delay * 2, 60)
                continue
            raise
        except (urllib.error.URLError, TimeoutError):
            if attempt == tries - 1:
                raise
            time.sleep(delay)
            delay = min(delay * 2, 60)
    raise RuntimeError("gave up after retries: " + url)


def safe_unzip(data, dest):
    """Unpacks a zip with member-name and size checks (CWE-22, CWE-409)."""
    os.makedirs(dest, exist_ok=True)
    total = 0
    with zipfile.ZipFile(io.BytesIO(data)) as z:
        infos = z.infolist()
        if len(infos) > MAX_MEMBERS:
            raise ValueError("too many zip members")
        for info in infos:
            name = info.filename
            if info.is_dir():
                continue
            parts = name.split("/")
            # SECURITY: plain relative names only; one optional sub-folder level (CWE-22).
            if (name.startswith("/") or "\\" in name or any(p in ("", ".", "..") for p in parts)
                    or len(parts) > 2 or (info.external_attr >> 16) & 0o170000 == 0o120000):
                raise ValueError("unsafe zip member: " + repr(name))
            total += info.file_size
            if total > MAX_UNPACKED:  # SECURITY: zip-bomb guard (CWE-409)
                raise ValueError("zip unpacks too big")
            target = os.path.join(dest, *parts)
            os.makedirs(os.path.dirname(target), exist_ok=True)
            with z.open(info) as src, open(target, "wb") as out:
                out.write(src.read(info.file_size + 1)[: info.file_size])
    return total


def get_epoch(out):
    data = fetch(EPOCH_ZIP, MAX_ZIP)
    n = safe_unzip(data, os.path.join(out, "epoch"))
    print(f"epoch: {len(data)} bytes zip, {n} bytes unpacked")


def get_lmarena(out):
    dest = os.path.join(out, "lmarena")
    os.makedirs(dest, exist_ok=True)
    pages = 0
    for config in ARENA_CONFIGS:
        offset = 0
        while True:
            q = urllib.parse.urlencode({
                "dataset": ARENA_DATASET, "config": config, "split": "latest",
                "where": "\"category\"='overall'", "offset": str(offset), "length": "100",
            })
            data = fetch(ROWS_API + "?" + q, MAX_PAGE)
            page = json.loads(data)
            with open(os.path.join(dest, f"{config}__latest__{offset}.json"), "wb") as f:
                f.write(data)
            pages += 1
            rows = page.get("rows") or []
            offset += len(rows)
            if not rows or offset >= int(page.get("num_rows_total") or 0) or pages >= MAX_PAGES:
                break
            time.sleep(0.5)  # polite rate
    print(f"lmarena: {pages} pages")


def get_huggingface(out, limit):
    dest = os.path.join(out, "huggingface")
    os.makedirs(dest, exist_ok=True)
    # Two lists, most-downloaded first: repos with eval results and (NBS-21) repos whose card has a model-index.
    repos = []
    for tag in ("eval-results", "model-index"):
        q = urllib.parse.urlencode({"filter": tag, "sort": "downloads", "limit": str(limit)})
        for m in json.loads(fetch(HF_MODELS + "?" + q, MAX_PAGE)):
            if m.get("id", "") not in repos:
                repos.append(m.get("id", ""))
    n = 0
    for repo in repos:
        parts = repo.split("/")
        # SECURITY: repo ids become file names; strict pattern only (CWE-22).
        if len(parts) != 2 or not all(p and not p.startswith(".") and all(c.isalnum() or c in "._-" for c in p) for p in parts):
            continue
        data = fetch(HF_MODELS + "/" + repo + "?expand[]=evalResults&expand[]=cardData", MAX_PAGE)
        with open(os.path.join(dest, parts[0] + "__" + parts[1] + ".json"), "wb") as f:
            f.write(data)
        n += 1
        time.sleep(0.7)  # polite rate; the Hub answers 429 when pushed
    print(f"huggingface: {n} repos")


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--out", required=True)
    ap.add_argument("--source", choices=["epoch", "lmarena", "huggingface", "all"], default="all")
    ap.add_argument("--hf-limit", type=int, default=150, help="repos to fetch (1..1000)")
    a = ap.parse_args()
    if a.source in ("epoch", "all"):
        get_epoch(a.out)
    if a.source in ("lmarena", "all"):
        get_lmarena(a.out)
    if a.source in ("huggingface", "all"):
        get_huggingface(a.out, max(1, min(a.hf_limit, 1000)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
