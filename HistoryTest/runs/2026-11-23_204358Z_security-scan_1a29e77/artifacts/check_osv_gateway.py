"""Scratch check (not committed): are the desktop apps' dependencies, and the packages bundled into the MCP gateway,
free of advisories other than the accepted ones?

Runs osv-scanner (live OSV.dev lookup) over the repository root's package-lock.json (where the gateway bundle's
packages come from) and the three desktop lockfiles, then:
  - every advisory on a package listed in <bundle>/gateway-packages.json (the packages inside gateway.js) fails;
  - every advisory in the desktop lockfiles must be one of the accepted ones in docs/SECURITY-LOG.md;
  - advisories on root-lockfile packages that are not bundled are listed for information (they are not shipped).
Exit 0 when nothing fails, 1 otherwise (or when the scan itself fails).
Usage, from the repository root: python3 -I check_osv_gateway.py <osv-scanner> <bundle folder> <report.json>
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
DESKTOP = ["claude-rust/Cargo.lock", "claude-ui/package-lock.json", "claude-electron/package-lock.json"]
ROOT = "package-lock.json"

if len(sys.argv) != 4:
    print("usage: check_osv_gateway.py <osv-scanner> <bundle folder> <report.json>")
    sys.exit(2)
osv, bundle, report = sys.argv[1:4]
with open(bundle + "/gateway-packages.json", encoding="utf-8") as f:
    bundled = {(p["name"], p["version"]) for p in json.load(f)["packages"]}
print("bundled packages: %d" % len(bundled))

cmd = [osv, "scan", "source", "--format", "json", "--output-file", report, "--lockfile", ROOT]
for lock in DESKTOP:
    cmd += ["--lockfile", lock]
p = subprocess.run(cmd, capture_output=True, text=True, timeout=600)
sys.stdout.write(p.stdout[-4000:] + p.stderr[-4000:])
print("osv-scanner exit code: %d" % p.returncode)
if p.returncode not in (0, 1):
    sys.exit(1)
with open(report, encoding="utf-8") as f:
    doc = json.load(f)

failures = []
scanned = {}
for result in doc.get("results") or []:
    source = result.get("source", {}).get("path", "?").replace("\\", "/")
    rel = next((s for s in [ROOT] + DESKTOP if source.endswith("/" + s) or source == s), source)
    pkgs = result.get("packages") or []
    scanned[rel] = len(pkgs)
    for pkg in pkgs:
        info = pkg.get("package", {})
        name, version = info.get("name", "?"), info.get("version", "?")
        for vuln in pkg.get("vulnerabilities") or []:
            ids = [i for i in [vuln.get("id")] + list(vuln.get("aliases") or []) if i]
            if rel == ROOT:
                kind = "BUNDLED, FAILS" if (name, version) in bundled else "not bundled (info)"
                if (name, version) in bundled:
                    failures.append((rel, name, version, ids))
            else:
                ok = any(i in ACCEPTED for i in ids)
                kind = "accepted" if ok else "NOT ACCEPTED, FAILS"
                if not ok:
                    failures.append((rel, name, version, ids))
            print("%-34s %-28s %-12s %-22s %s" % (rel, name, version, kind, ", ".join(ids)))
for rel in [ROOT] + DESKTOP:
    print("lockfile %-34s packages with findings or scanned: %s" % (rel, scanned.get(rel, "none reported")))
if failures:
    print("FAIL: %d advisory finding(s) need action" % len(failures))
    sys.exit(1)
print("PASS: no advisory on a bundled package; desktop lockfiles hold only the accepted advisories")
