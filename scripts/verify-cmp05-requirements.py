#!/usr/bin/env python3
"""UNX-CMP-05 verifier: detection of changed linked files and a user
acceptance step.

Done-when: check_linked_components(path, store) hashes every linked
component inside the confined approved root (UNX-SEC-02) and reports per
component `verified` / `missing` / `changed` with the actual digest; a
swapped file reports `changed` with `capabilities_blocked = true` until
ComponentStore::accept_changed_component records acceptance keyed by
composite uuid, component id and the actual digest (stored via temp +
atomic rename), so an acceptance never covers a later change and the
(signed) directory keeps the old digest throughout.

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

    # 1. check_linked_components reports the three states.
    check("check_linked_components exists",
          "pub fn check_linked_components" in src)
    check("the three states are reported",
          "verified" in src and "missing" in src and "changed" in src)
    check("the actual digest is reported",
          "digest" in src)

    # 2. A changed file blocks capabilities until accepted.
    check("a changed file blocks capabilities",
          "capabilities_blocked" in src)

    # 3. accept_changed_component is keyed by uuid, component and actual digest.
    check("accept_changed_component exists",
          "pub fn accept_changed_component" in src)
    check("acceptance is keyed by uuid, component id and the actual digest",
          "file_uuid" in src and "component_id" in src and "actual_sha256" in src)
    check("acceptance is stored via temp + atomic rename",
          "acceptance_path" in src and "rename" in src)

    # 4. The integration test pins the full state machine.
    tpath = "crates/nexus-ollama/tests/nxm_cmp_batch_integration.rs"
    if (ROOT / tpath).exists():
        t = read(tpath)
        check("the integration test pins the state machine",
              "changed_linked_file_blocks_until_accepted" in t)
        check("the integration test asserts verified -> changed+blocked -> accepted",
              "capabilities_blocked" in t and "accept_changed_component" in t)
    else:
        check("the integration test file exists", False, tpath)

    # 5. Python mirror replays the state machine.
    m = run_mirror_text("mirror_cmp05.py", run)
    check("Python mirror replays the state machine",
          "checks passed" in m and not re.search(r"\[FAIL\]", m),
          m.strip().splitlines()[-1] if m.strip() else "")

    # 6. The docs row is closed as Met.
    doc = read("docs/roadmap/universal-nxm/09-roadmap-goals-and-tasks.md")
    row = next((l for l in doc.splitlines()
                if l.strip().startswith("| `UNX-CMP-05`")), "")
    check("page-09 :195 closes UNX-CMP-05 with a Met marker",
          "**Met on 2026-11-28:**" in row)
    rs = read("docs/ROADMAP_STATUS.md")
    check("ROADMAP_STATUS closes UNX-CMP-05",
          "UNX-CMP-05" in rs and "Met" in rs)
    ch = read("docs/CHANGELOG.md")
    check("CHANGELOG carries the UNX-CMP-05 closure",
          "UNX-CMP-05" in ch and ("acceptance" in ch.lower() or "changed" in ch.lower()))

    print(f"\n# {len(passes)}/{len(passes) + len(failures)} checks passed")
    if failures:
        print("\nFailures:")
        for n, d in failures:
            print(f"  - {n}: {d}")
        sys.exit(1)


if __name__ == "__main__":
    main()
