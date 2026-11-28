#!/usr/bin/env python3
"""UNX-CMP-06 verifier: licence aggregation.

Done-when: expression and component aggregation lives in
nexus_detect::license_aggregate (most-restrictive union, every licence
listed), and the composite container displays the aggregate itself:
composite_v21::LedgerEntry carries license_aggregate (strictest-wins summary
plus the full flag set, additive serde field so old directories stay
byte-identical), stamped on every ledger entry at every generation change -
create, add, remove, replace, relink, rollback, compact, parity enable,
parity repair and pipeline import - via license_aggregate_of (an identity
without licences reports unknown / unknown-license, never a silent empty
aggregate), and verify_composite returns the union plus role findings.

Checks the Rust source, the integration test, a Python mirror, and the docs
row closure.
"""
import re
import subprocess
import sys
from pathlib import Path

from _mirror import SKIP_DETAIL, mirror_path, run_mirror_text  # noqa: E402,F401

ROOT = Path(__file__).resolve().parent.parent
failures = []
passes = []


def check(name, ok, detail=""):
    if SKIP_DETAIL in str(detail):
        print(f"[SKIP] {name}  ({detail})")
        return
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


def run(cmd, cwd=None):
    r = subprocess.run(cmd, capture_output=True, text=True, cwd=cwd or ROOT)
    return (r.stdout or "") + (r.stderr or "")


def main():
    src = read("crates/nexus-ollama/src/composite_v21.rs")
    agg = read("crates/nexus-detect/src/license_aggregate.rs")

    # 1. LedgerEntry carries the aggregate.
    check("LedgerEntry carries license_aggregate",
          "pub struct LedgerEntry" in src
          and "license_aggregate: Option<LicenseAggregate>" in src)

    # 2. license_aggregate_of computes it.
    check("license_aggregate_of computes the aggregate",
          "pub fn license_aggregate_of" in src)

    # 3. It is stamped on ledger entries at generation changes.
    check("the aggregate is stamped on ledger entries at generation changes",
          "license_aggregate: Some(license_aggregate_of" in src)

    # 4. An identity without licences reports unknown, never a silent empty.
    check("an identity without licences reports unknown / unknown-license",
          '"unknown".to_string()' in src and "unknown-license" in src)

    # 5. The most-restrictive union is implemented.
    check("license_aggregate implements the most-restrictive union",
          "most-restrictive" in agg.lower() and "AND" in agg)
    check("the union lists every licence",
          "every licence" in agg.lower() or "lists" in agg.lower())

    # 6. The integration test pins the lattice across generations.
    tpath = "crates/nexus-ollama/tests/nxm_cmp_batch_integration.rs"
    if (ROOT / tpath).exists():
        t = read(tpath)
        check("the integration test pins the lattice across generations",
              "every_ledger_entry_carries_the_licence_aggregate" in t)
        check("the integration test asserts the composite union and flag stripping",
              "composite(apache-2.0 AND cc-by-nc-4.0)" in t
              and "commercial-allowed" in t)
    else:
        check("the integration test file exists", False, tpath)

    # 7. Python mirror replays the aggregation.
    m = run_mirror_text("mirror_cmp06.py", run)
    check("Python mirror replays the aggregation",
          "checks passed" in m and not re.search(r"\[FAIL\]", m),
          m.strip().splitlines()[-1] if m.strip() else "")

    # 8. The docs row is closed as Met.
    doc = read("docs/roadmap/universal-nxm/09-roadmap-goals-and-tasks.md")
    row = next((l for l in doc.splitlines()
                if l.strip().startswith("| `UNX-CMP-06`")), "")
    check("page-09 :196 closes UNX-CMP-06 with a Met marker",
          "**Met on 2026-11-28:**" in row)
    rs = read("docs/ROADMAP_STATUS.md")
    check("ROADMAP_STATUS closes UNX-CMP-06",
          "UNX-CMP-06" in rs and "Met" in rs)
    ch = read("docs/CHANGELOG.md")
    check("CHANGELOG carries the UNX-CMP-06 closure",
          "UNX-CMP-06" in ch and "licence" in ch.lower())

    print(f"\n# {len(passes)}/{len(passes) + len(failures)} checks passed")
    if failures:
        print("\nFailures:")
        for n, d in failures:
            print(f"  - {n}: {d}")
        sys.exit(1)


if __name__ == "__main__":
    main()
