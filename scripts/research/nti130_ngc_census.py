#!/usr/bin/env python3
"""NTI-130 study: counts the models in the public NVIDIA NGC catalog by framework label and how many carry a GGUF
label, to decide whether NEXUS should list NGC models in Discover or only link out.

Inputs / trust boundaries
    Anonymous GET requests to the fixed host api.ngc.nvidia.com (the search the public catalog web page uses; NGC
    documents no public search REST API, so this is used for a one-off count only, never by product code). The answer
    is untrusted JSON: only label keys/values are counted; nothing is executed or stored except the counts.

Security
    Fixed https host (no SSRF), TLS verified by the standard library, 1 s pause between pages, no credentials,
    no personal data sent. Output = counts only.

Dependencies: Python 3 standard library only.
"""
from __future__ import annotations

import collections
import json
import sys
import time
import urllib.parse
import urllib.request

BASE = "https://api.ngc.nvidia.com/v2/search/catalog/resources/MODEL?q="
PAGES = 12  # 100 per page; the catalog held 906 models on 2026-12-14
UA = {"User-Agent": "nexus-research/1.0"}


def main() -> int:
    """Walks the pages and prints one JSON line of counts."""
    frameworks: collections.Counter[str] = collections.Counter()
    total = gguf = 0
    for page in range(PAGES):
        q = urllib.parse.quote(json.dumps({"query": "", "page": page, "pageSize": 100}))
        req = urllib.request.Request(BASE + q, headers=UA)
        with urllib.request.urlopen(req, timeout=30) as r:  # SECURITY: fixed https host, verified TLS
            data = json.load(r)
        seen = 0
        for group in data.get("results", []):
            for entry in group.get("resources", []):
                seen += 1
                labels = {str(l.get("key")): [str(v) for v in l.get("values", [])] for l in entry.get("labels", [])}
                for fw in labels.get("framework", ["(none)"]):
                    frameworks[fw] += 1
                if any("gguf" in v.lower() for vs in labels.values() for v in vs):
                    gguf += 1
        total += seen
        if seen == 0:
            break
        time.sleep(1)
    print(json.dumps({"models": total, "gguf_labelled": gguf, "frameworks": frameworks.most_common()}))
    return 0


if __name__ == "__main__":
    sys.exit(main())
