"""Scratch check (not committed): is each package bundled into the MCP gateway at the newest stable release, and is
any of them deprecated?

Reads <bundle>/gateway-packages.json (name and version of every package inside gateway.js), asks the npm registry
(registry.npmjs.org, through `npm view <name>@<version> --json`, the manifest of that version) for
each one, and prints a table: bundled version, newest stable version, release date of the bundled version, the
registry's deprecation message if any. Exit 0 always when the lookups worked (this is a report, not a gate: a
package held back by a parent's version range is expected), 1 when a lookup failed.
Usage, from the repository root: python3 -I check_npm_latest.py <bundle folder> <report.json>
Security: fixed argument lists, no shell (CWE-78); only public package metadata is read; nothing is installed.
"""
import json
import subprocess
import sys

if len(sys.argv) != 3:
    print("usage: check_npm_latest.py <bundle folder> <report.json>")
    sys.exit(2)
bundle, report = sys.argv[1:3]
with open(bundle + "/gateway-packages.json", encoding="utf-8") as f:
    packages = json.load(f)["packages"]

rows, failed = [], 0
for p in packages:
    name, version = p["name"], p["version"]
    # The whole manifest of that version: asking for several fields makes npm print a bare value when only one is
    # set, so the fields are picked from the full answer instead.
    cmd = ["npm", "view", "%s@%s" % (name, version), "--json"]
    r = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
    if r.returncode != 0:
        failed += 1
        rows.append({"name": name, "version": version, "error": r.stderr.strip()[-300:]})
        continue
    info = json.loads(r.stdout or "{}")
    if not isinstance(info, dict) or info.get("version") != version:
        failed += 1
        rows.append({"name": name, "version": version, "error": "unexpected answer from the registry"})
        continue
    rows.append({
        "name": name,
        "version": version,
        "latest": (info.get("dist-tags") or {}).get("latest"),
        "released": (info.get("time") or {}).get(version),
        "deprecated": info.get("deprecated"),
    })
for row in rows:
    if "error" in row:
        print("%-28s %-10s LOOKUP FAILED: %s" % (row["name"], row["version"], row["error"]))
        continue
    state = "newest" if row["latest"] == row["version"] else "newer exists: %s" % row["latest"]
    print("%-28s %-10s %-24s released %-24s %s" % (row["name"], row["version"], state, row["released"],
                                                   ("DEPRECATED: " + row["deprecated"]) if row["deprecated"] else "not deprecated"))
with open(report, "w", encoding="utf-8") as f:
    json.dump(rows, f, indent=2)
    f.write("\n")
print("%d packages looked up, %d lookups failed" % (len(rows), failed))
sys.exit(1 if failed else 0)
