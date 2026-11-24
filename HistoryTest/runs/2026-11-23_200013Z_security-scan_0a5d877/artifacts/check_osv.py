"""Scratch check (not committed): only the accepted advisories in the desktop apps' lockfiles?

Runs osv-scanner (live OSV.dev lookup) over the three lockfiles of the redesigned desktop apps, prints every
advisory with its package and version, and compares the ids with the advisories accepted in docs/SECURITY-LOG.md.
Exit 0 when every advisory found is an accepted one, 1 when any other advisory appears (or the scan fails).
Usage, from the repository root: python3 -I check_osv.py <osv-scanner binary> <report.json>
Security: fixed argument list, no shell (CWE-78); the report holds package names, versions and advisory ids only.
"""
import json
import subprocess
import sys

ACCEPTED = {
    "RUSTSEC-2024-0429", "GHSA-wrw7-89jp-8q8g",  # glib 0.18.5, VariantStrIter unsoundness (not reached)
    "RUSTSEC-2026-0543",  # chrono, unmaintained (in Cargo.lock, not built)
    "RUSTSEC-2024-0370",  # proc-macro-error, unmaintained (build time, glib-macros)
    "RUSTSEC-2026-0370", "RUSTSEC-2026-0371", "RUSTSEC-2026-0372",  # zvariant, zbus_names, zvariant_derive
}
LOCKFILES = ["claude-rust/Cargo.lock", "claude-ui/package-lock.json", "claude-electron/package-lock.json"]

osv, report = sys.argv[1], sys.argv[2]
cmd = [osv, "scan", "source", "--format", "json", "--output-file", report]
for lock in LOCKFILES:
    cmd += ["--lockfile", lock]
p = subprocess.run(cmd, capture_output=True, text=True, timeout=600)
sys.stdout.write(p.stdout[-4000:] + p.stderr[-4000:])
print("osv-scanner exit code: %d" % p.returncode)
if p.returncode not in (0, 1):
    sys.exit(1)
with open(report, encoding="utf-8") as f:
    doc = json.load(f)
found = set()
for result in doc.get("results") or []:
    source = result.get("source", {}).get("path", "?")
    for pkg in result.get("packages") or []:
        info = pkg.get("package", {})
        for vuln in pkg.get("vulnerabilities") or []:
            ids = [vuln.get("id")] + list(vuln.get("aliases") or [])
            found.update(i for i in ids if i)
            print("%-36s %-18s %-10s %s" % (source.rsplit("/", 2)[-2] + "/" + source.rsplit("/", 1)[-1],
                                             info.get("name"), info.get("version"), " ".join(ids)))
new = sorted(found - ACCEPTED)
gone = sorted(ACCEPTED - found)
print("advisories found: %d; not accepted: %s; accepted but no longer reported: %s" % (
    len(found), ", ".join(new) or "none", ", ".join(gone) or "none"))
sys.exit(1 if new else 0)
