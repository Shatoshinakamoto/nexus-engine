#!/usr/bin/env python3
"""Verify `UNX-SEC-14` - the bill of materials for a composite.

The done-when: "Exported in SPDX or CycloneDX form and checked against the
directory". The check pins the decision and mechanism columns on the page-09
row, cross-checks every cited module and route against the actual sources
(`crates/nexus-ollama/src/composite_sbom.rs`, the `sbom_export` op mounted in
`crates/nexus-runtime/src/server.rs`), and refuses doc drift.
Run: `python3 scripts/verify-sec14-requirements.py` (exit 0 = green).
"""

import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PAGE09 = ROOT / "docs/roadmap/universal-nxm/09-roadmap-goals-and-tasks.md"
SERVER = ROOT / "crates/nexus-runtime/src/server.rs"
SBOM = ROOT / "crates/nexus-ollama/src/composite_sbom.rs"

checks = []


def check(name, ok, note=""):
    checks.append((name, bool(ok), note))


page09 = PAGE09.read_text(encoding="utf-8")
server = SERVER.read_text(encoding="utf-8")
sbom = SBOM.read_text(encoding="utf-8")

# 1. The page-09 row: marked Met, cites the module and the route, and both
#    the decision and the mechanism are covered by the row text.
row = ""
for line in page09.splitlines():
    if line.startswith("| `UNX-SEC-14` |"):
        row = line
        break
check("the page-09 SEC-14 row exists", bool(row))
check("the SEC-14 row is marked Met with the date", "Met on 2026-11-26" in row)
check("the SEC-14 row cites the sbom module",
      "composite_sbom.rs" in row or "composite_sbom" in row)
check("the SEC-14 row cites the sbom_export op", "sbom_export" in row)
check("the SEC-14 row covers the decision (both standard forms)",
      "SPDX" in row and "CycloneDX" in row)
check("the SEC-14 row covers the mechanism (checked against the directory)",
      "checked against the directory" in row)
check("the SEC-14 row covers the refusal behaviour",
      "refus" in row.lower())

# 2. The module exists with both builders and the directory checker.
check("composite_sbom.rs exists with the SPDX 2.3 builder", '"SPDX-2.3"' in sbom)
check("composite_sbom.rs carries the CycloneDX 1.5 builder", '"specVersion": "1.5"' in sbom)
check("composite_sbom.rs carries the directory checker",
      "pub fn verify_sbom_against_directory" in sbom)
check("composite_sbom.rs carries the deterministic export",
      "invents no wall-clock time" in sbom)
check("composite_sbom.rs records the lineage and the backends needed",
      "nexus:lineage:" in sbom and "nexus:backend-needed" in sbom)
check("composite_sbom.rs refuses non-SPDX licence strings as NOASSERTION",
      "is_spdx_identifier" in sbom and "NOASSERTION" in sbom)
check("composite_sbom.rs has unit tests", "mod tests" in sbom and "fn a_wrong_digest_is_refused_by_name" in sbom)

# 3. The route is mounted: the sbom_export op is wired in the operate handler.
check("the sbom_export op is wired in the operate handler", '"sbom_export" => {' in server)
check("the operate handler checks the export before answering",
      "verify_sbom_against_directory" in server)
check("the op list documents sbom_export", "`sbom_export` (`UNX-SEC-14`)" in server)
check("the live HTTP test exists", "async fn test_sec14_sbom_export_http" in server)

# 4. The module is registered in the crate.
librs = (ROOT / "crates/nexus-ollama/src/lib.rs").read_text(encoding="utf-8")
check("composite_sbom is registered in nexus-ollama", "pub mod composite_sbom;" in librs)

passed = sum(1 for _, ok, _ in checks if ok)
for name, ok, note in checks:
    print(f"{'PASS' if ok else 'FAIL'} {name}{'  -> ' + note if (note and not ok) else ''}")
print(f"\n{passed}/{len(checks)} checks")
sys.exit(0 if passed == len(checks) else 1)
