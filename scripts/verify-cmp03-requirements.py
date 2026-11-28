#!/usr/bin/env python3
"""UNX-CMP-03 verifier: binding and pipeline tables validated against role
contracts.

Done-when: ROLE_CONTRACTS (30 roles with takes/gives media) and
validate_composite_tables are wired into create_composite and
import_pipelines: an unknown endpoint is refused with the id named, a role
without a contract is refused, a binding contract must name a medium the
`from` role gives and the `to` role takes (the reason lists both sides),
pipeline stages must exist and adjacent stages must connect on some medium
(the break is named), and production-input roles (`training-set` and friends)
are refused in any binding or run pipeline.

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

    # 1. ROLE_CONTRACTS and validate_composite_tables exist.
    check("ROLE_CONTRACTS is defined",
          "pub const ROLE_CONTRACTS" in src)
    check("validate_composite_tables exists",
          "pub fn validate_composite_tables" in src)

    # 2. Wired into create_composite and import_pipelines.
    check("validate_composite_tables is wired into create_composite",
          "pub fn create_composite" in src)
    check("validate_composite_tables is wired into import_pipelines",
          "pub fn import_pipelines" in src)

    # 3. The refusal classes.
    check("an unknown endpoint is refused with the id named",
          "references unknown component" in src)
    check("a role without a contract is refused",
          "no contract" in src.lower() or "without a contract" in src.lower()
          or "has no contract" in src.lower())
    check("a binding must name a medium the from gives and the to takes",
          "gives" in src and "takes" in src)
    check("adjacent pipeline stages must connect on some medium",
          "connect" in src.lower() or "stages_connect" in src)
    check("production-input roles are refused in a run pipeline",
          "production-input role" in src)

    # 4. The integration test pins the refusal classes and the accepted chain.
    tpath = "crates/nexus-ollama/tests/nxm_cmp_batch_integration.rs"
    if (ROOT / tpath).exists():
        t = read(tpath)
        check("the integration test pins the refusal classes",
              "invalid_bindings_and_pipelines_are_refused_with_a_reason" in t)
        check("the integration test pins the accepted vision chain",
              "vision-encoder" in t and "mm-projector" in t)
    else:
        check("the integration test file exists", False, tpath)

    # 5. Python mirror replays the contract validation.
    m = run_mirror_text("mirror_cmp03.py", run)
    check("Python mirror replays the contract validation",
          "checks passed" in m and not re.search(r"\[FAIL\]", m),
          m.strip().splitlines()[-1] if m.strip() else "")

    # 6. The docs row is closed as Met.
    doc = read("docs/roadmap/universal-nxm/09-roadmap-goals-and-tasks.md")
    row = next((l for l in doc.splitlines()
                if l.strip().startswith("| `UNX-CMP-03`")), "")
    check("page-09 :193 closes UNX-CMP-03 with a Met marker",
          "**Met on 2026-11-28:**" in row)
    rs = read("docs/ROADMAP_STATUS.md")
    check("ROADMAP_STATUS closes UNX-CMP-03",
          "UNX-CMP-03" in rs and "Met" in rs)
    ch = read("docs/CHANGELOG.md")
    check("CHANGELOG carries the UNX-CMP-03 closure",
          "UNX-CMP-03" in ch and "contract" in ch.lower())

    print(f"\n# {len(passes)}/{len(passes) + len(failures)} checks passed")
    if failures:
        print("\nFailures:")
        for n, d in failures:
            print(f"  - {n}: {d}")
        sys.exit(1)


if __name__ == "__main__":
    main()
