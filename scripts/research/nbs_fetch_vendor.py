#!/usr/bin/env python3
"""Download the vendor page a reviewed mapping names, for `nexus-bench import vendor`.

Purpose (plan row NBS-22)
    `nexus-bench import vendor PAGE --map FILE` never touches the network. This
    script reads one reviewed mapping (crates/nexus-bench/data/vendor-maps/*.json),
    downloads the page its "url" names into <out>/<id>.page, and says whether the
    page still matches the "page_sha256" the mapping was reviewed against. A page
    that changed must be re-reviewed (run `nexus-bench vendor tables` on it, update
    the mapping and its page_sha256 in a reviewed change).

Inputs / outputs / trust boundary
    Input: the mapping file (reviewed data in the repository). The URL comes only
    from it, never from a command-line argument, and must be https with a host
    name (no IP literal, no localhost, no user info, no port): CWE-918 SSRF.
    Redirects are followed only to https URLs on the same host.
    The downloaded bytes are untrusted data; they are only hashed and written.
    Output: <out>/<id>.page and a JSON line on stdout.

Security
    - SECURITY: CWE-918: URL from reviewed mapping only; host-name rules above;
      cross-host and non-https redirects refused.
    - SECURITY: CWE-400: response size capped at 8 MiB (the importer's cap),
      60 s timeout.
    - SECURITY: TLS verification stays on (default context); no token is sent
      (CWE-532). Output file name is the mapping id, checked as a slug (CWE-22).

Dependencies
    Python standard library only.

Usage
    python3 -I scripts/research/nbs_fetch_vendor.py --map FILE --out DIR
    Exit codes: 0 page matches the pin, 3 page changed (re-review), 1 error.
"""
import argparse
import hashlib
import ipaddress
import json
import os
import re
import sys
import urllib.error
import urllib.parse
import urllib.request

MAX_PAGE = 8 * 1024 * 1024
UA = {"User-Agent": "nexus-bench-importer/1"}
SLUG = re.compile(r"^[a-z0-9-]{1,64}$")


def url_ok(url):
    """True for https URLs with a plain public-looking host name (CWE-918)."""
    try:
        u = urllib.parse.urlsplit(url)
    except ValueError:
        return False
    if u.scheme != "https" or not u.hostname or u.username or u.password or u.port:
        return False
    host = u.hostname.lower()
    if host == "localhost" or host.endswith((".localhost", ".local", ".internal")) or "." not in host:
        return False
    try:
        ipaddress.ip_address(host.strip("[]"))
        return False  # SECURITY: IP literals refused; names only
    except ValueError:
        return True


class SameHostRedirect(urllib.request.HTTPRedirectHandler):
    """Follows a redirect only to https on the same host."""

    def __init__(self, host):
        super().__init__()
        self.host = host

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        newurl = urllib.parse.urljoin(req.full_url, newurl)
        u = urllib.parse.urlsplit(newurl)
        # SECURITY: no hop to another host or to plain http (CWE-918, CWE-319).
        if u.scheme != "https" or (u.hostname or "").lower() != self.host:
            raise urllib.error.HTTPError(newurl, code, "redirect refused", headers, fp)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--map", required=True)
    ap.add_argument("--out", required=True)
    a = ap.parse_args()
    with open(a.map, "rb") as f:
        m = json.loads(f.read(1024 * 1024))
    mid, url = m.get("id", ""), m.get("url", "")
    if not isinstance(mid, str) or not SLUG.match(mid):
        print(json.dumps({"error": "bad_map_id"}))
        return 1
    if not isinstance(url, str) or not url_ok(url):
        print(json.dumps({"error": "bad_map_url"}))
        return 1
    host = urllib.parse.urlsplit(url).hostname.lower()
    opener = urllib.request.build_opener(SameHostRedirect(host))
    with opener.open(urllib.request.Request(url, headers=UA), timeout=60) as r:
        data = r.read(MAX_PAGE + 1)
    if len(data) > MAX_PAGE:  # SECURITY: size cap (CWE-400)
        print(json.dumps({"error": "page_too_big"}))
        return 1
    os.makedirs(a.out, exist_ok=True)
    path = os.path.join(a.out, mid + ".page")
    with open(path, "wb") as f:
        f.write(data)
    digest = hashlib.sha256(data).hexdigest()
    same = digest == m.get("page_sha256")
    print(json.dumps({"page": path, "sha256": digest, "matches_review": same}))
    return 0 if same else 3


if __name__ == "__main__":
    sys.exit(main())
