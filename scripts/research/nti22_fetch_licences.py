#!/usr/bin/env python3
"""NTI-22 licence-text fetcher for the tool/MCP catalog import (research helper, not product code).

Purpose: for every GitHub repository named in a curated Markdown list (for example punkpeye/awesome-mcp-servers),
download its licence file once into a local cache folder, so the native importer (`nexus-catalog import`) can detect
the licence offline. Nothing is installed or executed; only licence text is fetched.

Inputs: a Markdown list file (untrusted), a cache directory. Output: <cache>/<owner>__<repo>.txt (licence text,
capped) or <owner>__<repo>.none (no licence file found), plus a summary line.

Security:
  - SSRF (CWE-918): only the fixed host raw.githubusercontent.com is contacted; owner/repo names are validated
    with an allow-list pattern (CWE-20) before they are put in a URL; no redirects to other hosts are followed
    (urllib follows redirects, so the final URL host is re-checked).
  - Resource limits (CWE-400): each body is capped at 64 KiB, each request times out after 15 s, a bounded thread pool.
  - Path traversal (CWE-22): cache file names are built only from the validated owner/repo.
  - TLS verification stays on (default context, proxy CA bundle from the environment).
Dependencies: Python standard library only.
"""
import argparse
import concurrent.futures as cf
import os
import re
import sys
import urllib.error
import urllib.request

NAME = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9._-]{0,99})$")  # SECURITY: allow-list for owner and repo (CWE-20)
LINK = re.compile(r"\]\(https://github\.com/([^/\s)#?]+)/([^/\s)#?]+)")
CANDIDATES = ["LICENSE", "LICENSE.md", "LICENSE.txt", "LICENCE", "COPYING", "license", "LICENSE-MIT", "license.md"]
CAP = 64 * 1024


def repos_in(path):
    """Returns sorted unique (owner, repo) pairs from list-entry lines of a Markdown file."""
    seen = set()
    with open(path, encoding="utf-8", errors="replace") as f:
        for line in f:
            if not line.lstrip().startswith("- ["):
                continue
            m = LINK.search(line)
            if not m:
                continue
            o, r = m.group(1), m.group(2).removesuffix(".git")
            if NAME.match(o) and NAME.match(r) and ".." not in o + r:
                seen.add((o, r))
    return sorted(seen)


def fetch(o, r, cache):
    """Tries the candidate licence names on the repository's default branch; writes the first hit."""
    base = os.path.join(cache, f"{o}__{r}")
    if os.path.exists(base + ".txt") or os.path.exists(base + ".none"):
        return "cached"
    for name in CANDIDATES:
        url = f"https://raw.githubusercontent.com/{o}/{r}/HEAD/{name}"
        try:
            with urllib.request.urlopen(urllib.request.Request(url, headers={"User-Agent": "nexus-catalog-research"}), timeout=15) as resp:
                # SECURITY: the final host must still be the fixed one (CWE-918).
                if not resp.geturl().startswith("https://raw.githubusercontent.com/"):
                    continue
                body = resp.read(CAP + 1)[:CAP]
            with open(base + ".txt", "wb") as out:
                out.write(body)
            return "found"
        except urllib.error.HTTPError as e:
            if e.code == 404:
                continue
            if e.code == 429:
                return "ratelimited"
            continue
        except Exception:
            return "error"
    open(base + ".none", "w").close()
    return "none"


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--list", required=True, help="Markdown list file")
    ap.add_argument("--cache", required=True, help="cache directory for licence texts")
    ap.add_argument("--workers", type=int, default=16, choices=range(1, 33), metavar="1..32")
    a = ap.parse_args()
    os.makedirs(a.cache, exist_ok=True)
    repos = repos_in(a.list)
    counts = {}
    with cf.ThreadPoolExecutor(a.workers) as ex:
        for res in ex.map(lambda p: fetch(p[0], p[1], a.cache), repos):
            counts[res] = counts.get(res, 0) + 1
    print(f"repos={len(repos)} " + " ".join(f"{k}={v}" for k, v in sorted(counts.items())))
    return 0


if __name__ == "__main__":
    sys.exit(main())
