"""Scratch check (archived with the run): known advisories for what the NEXUS Desktop installers ship.

Usage: python3 -I check_osv_sbom.py <osv-scanner> <report.json> <sbom.cdx.json>... [--lock <package-lock.json>]...
Runs osv-scanner 2.7.1 (live OSV.dev lookup) over each CycloneDX SBOM (-L) and each extra lock file, writes the JSON
report, and sorts every finding into: ACCEPTED (an accepted risk of docs/SECURITY-LOG.md), OPEN (recorded in the
security log on 2026-11-24 and left for the owner) or NEW. Exit 0 when nothing is NEW, 1 otherwise.
Security: argument lists only, no shell (CWE-78); the report holds package names and advisory ids only.
"""
import json
import subprocess
import sys

# Accepted in docs/SECURITY-LOG.md for the Tauri shell's GTK/WebKit stack (claude-rust/Cargo.lock), and chrono.
ACCEPTED = {"RUSTSEC-2024-0429", "GHSA-wrw7-89jp-8q8g", "RUSTSEC-2024-0370", "RUSTSEC-2026-0543",
            "RUSTSEC-2026-0370", "RUSTSEC-2026-0371", "RUSTSEC-2026-0372"}
# Recorded 2026-11-24 (SQLite in crates/nexus-store, bundled services only); waits for the owner.
OPEN = set()  # RUSTSEC-2026-0459 was fixed on 2026-11-24 (rusqlite 0.43.0); a hit now counts as NEW

osv, report, rest = sys.argv[1], sys.argv[2], sys.argv[3:]
cmd = [osv, "scan", "--format", "json"]
i = 0
while i < len(rest):
    if rest[i] == "--lock":
        cmd += ["-L", rest[i + 1]]
        i += 2
    else:
        cmd += ["-L", rest[i]]
        i += 1
p = subprocess.run(cmd, capture_output=True, text=True)
if p.returncode not in (0, 1):
    sys.stderr.write(p.stderr[-2000:])
    raise SystemExit("osv-scanner failed with exit code %d" % p.returncode)
data = json.loads(p.stdout or "{}")
with open(report, "w", encoding="utf-8") as f:
    json.dump(data, f, indent=2)
new = 0
for res in data.get("results", []):
    src = res["source"]["path"].rsplit("/", 1)[-1]
    for pkg in res.get("packages", []):
        name = pkg["package"]["name"] + "@" + pkg["package"]["version"]
        for v in pkg.get("vulnerabilities", []):
            ids = {v["id"], *v.get("aliases", [])}
            kind = "ACCEPTED" if ids & ACCEPTED else "OPEN" if ids & OPEN else "NEW"
            new += kind == "NEW"
            print("%-8s %-22s %-40s %s" % (kind, v["id"], name, src))
print("sources: %d; new findings: %d" % (len(data.get("results", [])), new))
sys.exit(1 if new else 0)
