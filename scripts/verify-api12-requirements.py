#!/usr/bin/env python3
"""UNX-API-12 verifier: route documentation for every new route.

Done-when: the coverage audit passes. This verifier checks that the
coverage audit (`scripts/coverage-audit.py`) inventories routes from EVERY
route-bearing server (the proxy and the runtime - not just the proxy as it
did before), that every route is documented in the feature doc that owns it
(proxy routes in `nexus-proxy.md` + the site grid; runtime routes in
`nexus-runtime.md`), and that the audit's `--check` mode exits 0.
"""
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
failures = []
passes = []


def check(name, ok, detail=""):
    mark = "PASS" if ok else "FAIL"
    line = f"[{mark}] {name}"
    if detail:
        line += f"  ({detail})"
    print(line)
    if ok:
        passes.append(name)
    else:
        failures.append((name, detail))


def read(rel):
    return (ROOT / rel).read_text()


ROUTE_RE = re.compile(r'\.route\(\s*"([^"]+)"\s*,\s*(get|post|put|delete)\(')


def inventory(rel):
    return [f"{m.group(2).upper()} {m.group(1)}" for m in ROUTE_RE.finditer(read(rel))]


def main():
    audit = read("scripts/coverage-audit.py")

    # 1. The audit inventories both servers.
    check("coverage audit has a proxy route inventory",
          "proxy_route_inventory" in audit and "crates/nexus-proxy/src/server.rs" in audit)
    check("coverage audit has a runtime route inventory",
          "runtime_route_inventory" in audit and "crates/nexus-runtime/src/server.rs" in audit)
    check("coverage audit checks runtime routes against nexus-runtime.md",
          "runtime_doc" in audit and "docs/features/nexus-runtime.md" in audit)
    check("coverage audit checks proxy routes against nexus-proxy.md + site",
          "proxy_doc" in audit and "site/index.html" in audit)

    # 2. Both servers actually have routes.
    proxy_routes = inventory("crates/nexus-proxy/src/server.rs")
    runtime_routes = inventory("crates/nexus-runtime/src/server.rs")
    check("proxy server registers routes", len(proxy_routes) > 0, f"{len(proxy_routes)} routes")
    check("runtime server registers routes", len(runtime_routes) > 0, f"{len(runtime_routes)} routes")

    # 3. Every route is documented in its owning doc.
    proxy_doc = read("docs/features/nexus-proxy.md")
    runtime_doc = read("docs/features/nexus-runtime.md")
    site = read("site/index.html")

    proxy_missing = [r for r in proxy_routes if r.split(" ", 1)[1] not in proxy_doc]
    runtime_missing = [r for r in runtime_routes if r.split(" ", 1)[1] not in runtime_doc]
    proxy_site_missing = [r for r in proxy_routes if r.split(" ", 1)[1] not in site]
    check("every proxy route documented in nexus-proxy.md", not proxy_missing,
          f"{len(proxy_routes) - len(proxy_missing)}/{len(proxy_routes)}"
          + (f" missing: {proxy_missing[:3]}" if proxy_missing else ""))
    check("every runtime route documented in nexus-runtime.md", not runtime_missing,
          f"{len(runtime_routes) - len(runtime_missing)}/{len(runtime_routes)}"
          + (f" missing: {runtime_missing[:3]}" if runtime_missing else ""))
    check("every proxy route present on the site grid", not proxy_site_missing,
          f"{len(proxy_routes) - len(proxy_site_missing)}/{len(proxy_routes)}")

    # 4. The runtime doc carries a route-surface table.
    check("nexus-runtime.md has an HTTP route surface section",
          "## HTTP route surface" in runtime_doc)
    check("runtime route table has method + path columns",
          "| Method | Path | Purpose |" in runtime_doc)

    # 5. The coverage audit itself passes (write + --check).
    res = subprocess.run([sys.executable, "scripts/coverage-audit.py", "--check"],
                         capture_output=True, text=True, cwd=ROOT)
    check("coverage-audit.py --check exits 0", res.returncode == 0,
          res.stdout.strip().splitlines()[-1] if res.stdout.strip() else "")
    check("coverage audit reports both route surfaces",
          "proxy" in res.stdout and "runtime" in res.stdout,
          res.stdout.strip().splitlines()[-1] if res.stdout.strip() else "")

    # 6. COVERAGE.md is generated with both surfaces and no NO rows.
    coverage_md = read("docs/COVERAGE.md")
    check("COVERAGE.md lists the runtime HTTP surface",
          "crates/nexus-runtime/src/server.rs" in coverage_md)
    check("COVERAGE.md reports no undocumented route (no NO rows)",
          "| NO |" not in coverage_md)

    # 7. Docs.
    page09 = read("docs/roadmap/universal-nxm/09-roadmap-goals-and-tasks.md")
    row259 = [l for l in page09.splitlines() if "UNX-API-12" in l]
    check("page-09 :259 row documents the route-coverage closure",
          bool(row259) and "coverage audit" in row259[0])

    changelog = read("docs/CHANGELOG.md")
    check("CHANGELOG mentions UNX-API-12 route documentation",
          "UNX-API-12" in changelog and "route" in changelog.lower())

    status = read("docs/ROADMAP_STATUS.md")
    check("ROADMAP_STATUS mentions UNX-API-12 route documentation",
          "UNX-API-12" in status)

    print(f"\n# {len(passes)}/{len(passes) + len(failures)} checks passed")
    if failures:
        print("Failures:")
        for n, d in failures:
            print(f"  - {n} ({d})")
    sys.exit(0 if not failures else 1)


if __name__ == "__main__":
    main()
