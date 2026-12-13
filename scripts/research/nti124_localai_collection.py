#!/usr/bin/env python3
"""Build the LocalAI gallery collection shipped with NEXUS Discover (plan NTI-124).

Purpose:
    LocalAI (MIT) keeps a reviewed gallery of local models (`gallery/index.yaml`). NEXUS ships a pinned, checked
    subset as a curated collection that Discover searches offline. This script reads the gallery at one pinned
    commit, keeps the entries NEXUS can load and verify, cross-checks every file against Hugging Face, and writes
    `claude-rust/core/model-shelf/localai-collection.json` plus its SHA-256 (pinned in
    `claude-rust/core/src/collections.rs`; change both together, after review).

Rules for an entry (all must hold; anything else is left out and counted):
    - Every file is a GGUF on huggingface.co (`https://huggingface.co/o/r/resolve/<rev>/<path>` or
      `huggingface://o/r/<path>`), all from one repository; one model file plus at most one vision projector.
    - Every file has a 64-hex SHA-256 in the gallery AND Hugging Face lists the same SHA-256 (LFS oid) for that path
      at the pinned commit (two independent sources agree, CWE-494). Unpinned (`main`) entries are pinned to the
      commit Hugging Face reports, only when the digests agree there.
    - The repository is not gated or private, and the licence (gallery id, lower case) is in NEXUS's licence
      registry (registry/unx-license-flags.json), so the licence filters in Discover can judge it.
    - Paths pass the same shape the shell checks (no `..`, no backslash, no leading slash; CWE-22).

Inputs: the gallery at `--commit` (raw.githubusercontent.com, https only), the Hugging Face model API (public).
Outputs: the collection JSON (sorted, stable), a cache of Hugging Face answers (`--cache`), a summary on stdout.
Security: YAML is read with yaml.safe_load (no object construction, CWE-502); only two fixed https hosts are asked;
          descriptions are kept as plain text, capped and stripped of control characters; nothing downloaded is
          executed. The shell re-checks every entry when it loads the file.
Dependencies: Python 3 standard library + PyYAML 6 (safe_load only). Run: see `--help`.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

GALLERY_REPO = "mudler/LocalAI"
GALLERY_PATH = "gallery/index.yaml"
# Gallery commit reviewed on 2026-12-13 (master head then).
DEFAULT_COMMIT = "35147a67ea05977223ff045626550c1cf8d4b78d"
HF_RESOLVE = re.compile(r"^https://huggingface\.co/([A-Za-z0-9][\w.-]*)/([A-Za-z0-9][\w.-]*)/resolve/([\w.-]+)/(.+)$")
HF_SCHEME = re.compile(r"^huggingface://([A-Za-z0-9][\w.-]*)/([A-Za-z0-9][\w.-]*)/(.+)$")
SHA = re.compile(r"^[0-9a-f]{64}$")
COMMIT = re.compile(r"^[0-9a-f]{40}$")
REPO_ROOT = Path(__file__).resolve().parents[2]
OUT = REPO_ROOT / "claude-rust/core/model-shelf/localai-collection.json"
MAX_DESC = 300
MAX_TAGS = 12
# Biggest single entry kept (bytes): larger models are left to the normal Hugging Face search.
MAX_SIZE = 64 * 1024**3


def fetch(url: str, timeout: int = 60) -> bytes:
    """GET an https URL on the two allowed hosts; returns the body. Raises on any other host or status."""
    host = urllib.parse.urlsplit(url).hostname
    # SECURITY: fixed hosts only (CWE-918).
    if not url.startswith("https://") or host not in ("raw.githubusercontent.com", "huggingface.co"):
        raise ValueError(f"host not allowed: {host}")
    req = urllib.request.Request(url, headers={"User-Agent": "NEXUS-collection-build"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return r.read(64 << 20)


def licence_ids() -> set[str]:
    """Licence ids NEXUS's registry knows (the shell's discover_filters reads the same file)."""
    reg = json.loads((REPO_ROOT / "registry/unx-license-flags.json").read_text())
    rows = reg.get("licenses") or reg.get("licences") or reg
    ids = set()
    if isinstance(rows, dict):
        ids.update(k.lower() for k in rows)
    for r in rows if isinstance(rows, list) else []:
        if isinstance(r, dict) and isinstance(r.get("id"), str):
            ids.add(r["id"].lower())
    return ids


def good_path(p: str) -> bool:
    """Same shape the shell accepts for repository paths (CWE-22)."""
    return (
        0 < len(p) <= 400
        and not p.startswith("/")
        and "\\" not in p
        and ".." not in p.split("/")
        and all(seg for seg in p.split("/"))
        and not any(ord(c) < 32 for c in p)
    )


def parse_uri(uri: str):
    """(owner, repo, revision or None, path) for a Hugging Face file address, else None."""
    m = HF_RESOLVE.match(uri)
    if m:
        o, r, rev, p = m.groups()
        return o, r, (rev if COMMIT.match(rev) else None), urllib.parse.unquote(p)
    m = HF_SCHEME.match(uri)
    if m:
        o, r, p = m.groups()
        return o, r, None, urllib.parse.unquote(p)
    return None


def plain(text: str, cap: int) -> str:
    """One line of plain text: control characters dropped, spaces collapsed, capped."""
    t = re.sub(r"\s+", " ", "".join(c for c in str(text) if c >= " " or c in "\n\t")).strip()
    return t[:cap]


def hf_info(owner: str, repo: str, rev: str | None, cache: dict, pause: float) -> dict | None:
    """Hugging Face model info with per-file LFS sha256 and sizes (cached). None when the repo cannot be read."""
    key = f"{owner}/{repo}@{rev or 'main'}"
    if key in cache:
        return cache[key]
    path = f"/api/models/{owner}/{repo}" + (f"/revision/{rev}" if rev else "")
    url = "https://huggingface.co" + path + "?blobs=true"
    for attempt in range(5):
        try:
            data = json.loads(fetch(url))
            break
        except urllib.error.HTTPError as e:
            if e.code == 429:
                time.sleep(30 * (attempt + 1))
                continue
            data = None
            break
        except Exception:  # network hiccup: retry with backoff
            time.sleep(3 * (attempt + 1))
            data = None
    else:
        data = None
    info = None
    if isinstance(data, dict) and COMMIT.match(str(data.get("sha", ""))):
        files = {}
        for s in data.get("siblings") or []:
            lfs = s.get("lfs") or {}
            if isinstance(s.get("rfilename"), str) and SHA.match(str(lfs.get("sha256", ""))):
                files[s["rfilename"]] = {"sha256": lfs["sha256"], "size": int(lfs.get("size") or s.get("size") or 0)}
        info = {
            "sha": data["sha"],
            "gated": bool(data.get("gated")) or bool(data.get("private")),
            "license": str((data.get("cardData") or {}).get("license") or "").lower(),
            "files": files,
        }
    cache[key] = info
    time.sleep(pause)
    return info


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--commit", default=DEFAULT_COMMIT, help="LocalAI commit to read (40 hex)")
    ap.add_argument("--cache", default="/tmp/nti124-hf-cache.json", help="cache of Hugging Face answers")
    ap.add_argument("--pause", type=float, default=0.35, help="seconds between Hugging Face requests")
    ap.add_argument("--out", default=str(OUT), help="collection file to write")
    ap.add_argument("--limit", type=int, default=0, help="read only the first N gallery entries (testing)")
    a = ap.parse_args()
    if not COMMIT.match(a.commit):
        print("--commit must be 40 hex", file=sys.stderr)
        return 2
    raw = fetch(f"https://raw.githubusercontent.com/{GALLERY_REPO}/{a.commit}/{GALLERY_PATH}")
    gallery_sha = hashlib.sha256(raw).hexdigest()
    # SECURITY: safe_load builds plain lists/dicts only (CWE-502).
    entries = yaml_load(raw)
    if a.limit:
        entries = entries[: a.limit]
    ids = licence_ids()
    cache_path = Path(a.cache)
    cache = json.loads(cache_path.read_text()) if cache_path.exists() else {}
    skipped: dict[str, int] = {}
    out = []
    seen = set()

    def skip(why: str):
        skipped[why] = skipped.get(why, 0) + 1

    for n, e in enumerate(entries):
        if not isinstance(e, dict):
            skip("not an entry")
            continue
        name = str(e.get("name") or "")
        files = e.get("files") or []
        if not re.fullmatch(r"[A-Za-z0-9][\w.+-]{0,119}", name) or name in seen:
            skip("bad or repeated name")
            continue
        if not files or not isinstance(files, list):
            skip("no files")
            continue
        parsed = [parse_uri(str(f.get("uri", ""))) if isinstance(f, dict) else None for f in files]
        if not all(parsed):
            skip("file not on Hugging Face")
            continue
        repos = {(p[0], p[1]) for p in parsed}
        revs = {p[2] for p in parsed}
        if len(repos) != 1 or len(revs) != 1:
            skip("files from several repositories or revisions")
            continue
        if not all(p[3].lower().endswith(".gguf") and good_path(p[3]) for p in parsed):
            skip("not GGUF only")
            continue
        shas = [str(f.get("sha256", "")).lower() for f in files]
        if not all(SHA.match(s) for s in shas):
            skip("no SHA-256 in the gallery")
            continue
        main_files = [i for i, p in enumerate(parsed) if "mmproj" not in p[3].lower()]
        if len(main_files) != 1 or len(parsed) - 1 > 1:
            skip("not one model file (+ one projector)")
            continue
        lic = str(e.get("license") or "").lower()
        # "unknown" is in the registry as a marker, not a licence: fail closed on it.
        if lic not in ids or lic == "unknown":
            skip("licence not in the NEXUS registry")
            continue
        owner, repo = next(iter(repos))
        info = hf_info(owner, repo, next(iter(revs)), cache, a.pause)
        if n % 50 == 0:
            cache_path.write_text(json.dumps(cache))
            print(f"... {n}/{len(entries)} read, {len(out)} kept", flush=True)
        if info is None:
            skip("Hugging Face did not answer for the repository")
            continue
        if info["gated"]:
            skip("gated or private on Hugging Face")
            continue
        jf = []
        ok = True
        for p, s in zip(parsed, shas):
            hf = info["files"].get(p[3])
            # SECURITY: the gallery digest must equal Hugging Face's own at the pinned commit (CWE-494).
            if not hf or hf["sha256"] != s or hf["size"] <= 0:
                ok = False
                break
            jf.append({"path": p[3], "size": hf["size"], "sha256": s})
        if not ok:
            skip("digest differs from Hugging Face (file changed since the gallery was written)")
            continue
        size = sum(f["size"] for f in jf)
        if size > MAX_SIZE:
            skip("larger than 64 GiB")
            continue
        model = jf[main_files[0]]
        tags = [plain(t, 30).lower() for t in (e.get("tags") or []) if isinstance(t, str)][:MAX_TAGS]
        seen.add(name)
        out.append(
            {
                "id": name,
                "repo": f"{owner}/{repo}",
                "revision": info["sha"],
                "file": model["path"],
                "license": lic,
                "description": plain(e.get("description") or "", MAX_DESC),
                "tags": tags,
                "sizeBytes": size,
                "files": jf,
            }
        )
    cache_path.write_text(json.dumps(cache))
    out.sort(key=lambda x: x["id"])
    doc = {
        "about": "Curated collection from the LocalAI model gallery (MIT, github.com/mudler/LocalAI); entries "
        "checked against Hugging Face by scripts/research/nti124_localai_collection.py.",
        "version": 1,
        "gallery": {"repo": GALLERY_REPO, "commit": a.commit, "path": GALLERY_PATH, "sha256": gallery_sha},
        "entries": out,
    }
    text = json.dumps(doc, indent=1, ensure_ascii=True) + "\n"
    Path(a.out).write_text(text)
    print(json.dumps({"gallery_entries": len(entries), "kept": len(out), "skipped": skipped}, indent=1))
    print("LOCALAI_COLLECTION_SHA256", hashlib.sha256(text.encode()).hexdigest())
    return 0


def yaml_load(raw: bytes):
    import yaml  # PyYAML 6; imported here so --help works without it

    data = yaml.safe_load(raw)
    if not isinstance(data, list):
        raise SystemExit("gallery is not a list")
    return data


if __name__ == "__main__":
    sys.exit(main())
