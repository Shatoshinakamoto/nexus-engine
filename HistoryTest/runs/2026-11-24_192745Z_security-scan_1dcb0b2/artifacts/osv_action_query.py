"""Scratch check: asks OSV.dev (which includes GitHub Advisory Database entries for the GitHub Actions ecosystem)
for advisories on the SignPath GitHub action, under both spellings of its name. Exit 0 when none, 1 when any or on
an error. Standard library only; the request body is fixed text (no user data)."""
import json, sys, urllib.request
found = 0
for name in ("signpath/github-action-submit-signing-request", "SignPath/github-action-submit-signing-request"):
    body = json.dumps({"package": {"name": name, "ecosystem": "GitHub Actions"}}).encode()
    req = urllib.request.Request("https://api.osv.dev/v1/query", data=body, headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=30) as r:
        vulns = json.load(r).get("vulns", [])
    print(f"{name}: {len(vulns)} advisories {[v.get('id') for v in vulns]}")
    found += len(vulns)
sys.exit(1 if found else 0)
