"""File: scripts/research/osv_cargo_lock.py

Purpose: check every registry package pinned in one Cargo.lock against OSV.dev (CLAUDE.md section 2, NIST SP 800-161,
SSDF RV.1) when the GitHub Advisory endpoint is not reachable from the session. Used for the vendored fast-anything
fork (NTI-39, docs/features/fast-anything.md).

Inputs: argv CARGO_LOCK. Only crate names and versions from crates.io are sent (public data; no paths, no user data).
Outputs: one line per package with advisories, then a summary; exit 0 when none, 1 when any, 2 on error.
Security: TLS verification stays on (urllib default context, honours the session's CA bundle via SSL_CERT_FILE);
responses are size-capped (CWE-400) and parsed as JSON only.
Dependencies: Python 3.11+ standard library (tomllib, urllib). Run with `python3 -I`.
"""
import json
import sys
import tomllib
import urllib.request

API = "https://api.osv.dev/v1/querybatch"
MAX_RESP = 8 << 20


def main() -> int:
    if len(sys.argv) != 2:
        print("usage: osv_cargo_lock.py CARGO_LOCK", file=sys.stderr)
        return 2
    with open(sys.argv[1], "rb") as f:
        lock = tomllib.load(f)
    # Only packages that come from crates.io; path and git packages have no OSV record.
    pkgs = [(p["name"], p["version"]) for p in lock.get("package", [])
            if str(p.get("source", "")).startswith("registry+")]
    queries = [{"package": {"name": n, "ecosystem": "crates.io"}, "version": v} for n, v in pkgs]
    req = urllib.request.Request(API, data=json.dumps({"queries": queries}).encode(),
                                 headers={"content-type": "application/json"}, method="POST")
    with urllib.request.urlopen(req, timeout=60) as r:
        body = r.read(MAX_RESP + 1)
    if len(body) > MAX_RESP:
        print("OSV answer too large", file=sys.stderr)
        return 2
    results = json.loads(body).get("results", [])
    if len(results) != len(pkgs):
        print("OSV answer does not match the query", file=sys.stderr)
        return 2
    hits = 0
    for (n, v), res in zip(pkgs, results):
        ids = [x.get("id") for x in res.get("vulns", [])]
        if ids:
            hits += 1
            print(f"{n} {v}: {', '.join(ids)}")
    print(f"osv.dev querybatch: {len(pkgs)} crates.io packages checked, {hits} with advisories")
    return 1 if hits else 0


if __name__ == "__main__":
    sys.exit(main())
