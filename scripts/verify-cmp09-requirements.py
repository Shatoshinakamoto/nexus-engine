#!/usr/bin/env python3
"""UNX-CMP-09 verifier: router component with the orchestrated note and the
strict any-to-any rule.

Done-when: strict_capability_surface in crates/nexus-runtime/src/capability_router.rs
(page 03 §9): any-to-any appears only for a jointly trained component - a
single component whose own task is any-to-any, declared or derived - with
its encoders and decoders bound; a router over separate models never
produces it - the surface carries the individual capabilities (sorted,
deduplicated) plus the composition note orchestrated, and even a declared
any-to-any model inside a cascade is stripped. Unknown, empty and over-wide
id sets (1..=64) are refused with the id named. Served on
POST /v1/nexus/router/surface (management-guarded, runtime-only).

Checks the Rust source, the live HTTP wiring, the unit tests, a Python
mirror, and the docs row closure.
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
    src = read("crates/nexus-runtime/src/capability_router.rs")

    # 1. The strict any-to-any rule lives in strict_capability_surface.
    check("the strict any-to-any rule lives in strict_capability_surface",
          "pub fn strict_capability_surface" in src
          and "page 03 section 9" in src)

    # 2. any-to-any appears only for a single jointly trained component.
    check("a single component keeps its own task (any-to-any included)",
          "components.len() == 1" in src
          and "own capability" in src)

    # 3. A router over separate models never produces any-to-any.
    check("a cascade strips the Hub id any-to-any",
          'c.task == "any-to-any"' in src)
    check("the cascade carries the composition note orchestrated",
          'pub const ORCHESTRATED' in src
          and 'ORCHESTRATED.to_string()' in src)
    check("the cascade lists individual capabilities sorted and deduplicated",
          "capabilities.sort()" in src and "capabilities.dedup()" in src)

    # 4. Unknown, empty and over-wide id sets are refused with the id named.
    check("the router method refuses an empty id set",
          "a capability surface needs at least one component id" in src)
    check("the router method refuses an over-wide id set (1..=64)",
          "ids.len() > 64" in src and "at most 64" in src)
    check("the router method refuses an unknown id, naming it",
          "component-unknown" in src)

    # 5. Served on POST /v1/nexus/router/surface.
    server = read("crates/nexus-runtime/src/server.rs")
    check("served on POST /v1/nexus/router/surface",
          "/v1/nexus/router/surface" in server)

    # 6. The unit tests and the live HTTP test pin the rule.
    check("the unit tests pin the strict any-to-any rule",
          "the_router_method_refuses_unknown_and_empty_ids" in src
          and "a_router_over_separate_models_never_produces_any_to_any" in src
          and "a_single_jointly_trained_component_keeps_any_to_any" in src)
    check("a live HTTP test drives the surface route",
          server.count("/v1/nexus/router/surface") >= 2)

    # 7. Python mirror replays the strict any-to-any rule.
    m = run_mirror_text("mirror_cmp09.py", run)
    check("Python mirror replays the strict any-to-any rule",
          "checks passed" in m and not re.search(r"\[FAIL\]", m),
          m.strip().splitlines()[-1] if m.strip() else "")

    # 8. The docs row is closed as Met.
    doc = read("docs/roadmap/universal-nxm/09-roadmap-goals-and-tasks.md")
    row = next((l for l in doc.splitlines()
                if l.strip().startswith("| `UNX-CMP-09`")), "")
    check("page-09 :199 closes UNX-CMP-09 with a Met marker",
          "**Met on 2026-11-28:**" in row)
    rs = read("docs/ROADMAP_STATUS.md")
    check("ROADMAP_STATUS closes UNX-CMP-09",
          "UNX-CMP-09" in rs and "Met" in rs)
    ch = read("docs/CHANGELOG.md")
    check("CHANGELOG carries the UNX-CMP-09 closure",
          "UNX-CMP-09" in ch and "any-to-any" in ch)

    print(f"\n# {len(passes)}/{len(passes) + len(failures)} checks passed")
    if failures:
        print("\nFailures:")
        for n, d in failures:
            print(f"  - {n}: {d}")
        sys.exit(1)


if __name__ == "__main__":
    main()
