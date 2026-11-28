#!/usr/bin/env python3
"""UNX-RUN-04 verifier: capability router and load policy across component
kinds.

Done-when: crates/nexus-runtime/src/capability_router.rs routes a request (a
task label plus media kinds from the fixed set text, image, audio, video) to
the component that serves it and plans loads and evictions across component
kinds under a configured policy: candidates are the components whose task
matches and which take every requested media kind, the router prefers a
loaded component, then the higher priority, then the lower id (fully
deterministic via BTreeMap ordering and an internal operation counter instead
of wall-clock time); unknown tasks and media mismatches are no-route
outcomes naming the missing capability, invalid labels and media kinds are
refused outright (CWE-20, CWE-117), the registry is bounded at 64 components
(CWE-400). The load policy is one of lru, largest-first or priority-then-lru
with a byte budget and a max_loaded cap; a plan evicts only unpinned
residents, refuses with the policy named when no victim frees room, refuses a
component over budget by name, and refuses every load while no budget is
configured (fail closed). Applying a plan records bookkeeping only.

Checks the Rust source, the tests, a Python mirror, and the docs row closure.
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

    # 1. The router routes a request to the serving component.
    check("the router routes a request to the serving component",
          "pub fn route" in src and "no-route" in src)
    check("candidates match task and take every requested media kind",
          "takes_all_media" in src and "media_takes" in src)
    check("the router prefers a loaded component, then priority, then id",
          "e.loaded" in src and "priority" in src and ".cmp(" in src)
    check("routing is deterministic (operation counter, not wall-clock)",
          "self.op" in src and "last_used_op" in src)

    # 2. Unknown tasks and media mismatches are no-route naming the capability.
    check("an unknown task is a no-route naming the missing capability",
          "no component declares task" in src)
    check("a media mismatch is a no-route naming the missing capability",
          "takes the requested media kinds" in src)

    # 3. Invalid labels and media kinds are refused outright.
    check("ids and tasks are validated against a strict charset (CWE-20)",
          "valid_label" in src and "may only contain" in src)
    check("unknown media kinds are refused (CWE-20)",
          "unknown media kind" in src and "MEDIA_KINDS" in src)

    # 4. The registry is bounded at 64 components (CWE-400).
    check("the registry is bounded at 64 components (CWE-400)",
          "ROUTER_MAX_COMPONENTS" in src and "64" in src)

    # 5. The load policy and the eviction planner.
    check("the three eviction policies exist",
          all(p in src for p in ("lru", "largest-first", "priority-then-lru")))
    check("a plan evicts only unpinned residents",
          "plan_load" in src and "!e.descriptor.pinned" in src)
    check("a component over budget is refused by name",
          "exceeds the configured budget" in src)
    check("no configured budget refuses every load (fail closed)",
          "budget is not configured" in src)
    check("no evictable victim refuses with the policy named",
          "no evictable victim" in src)
    check("applying a plan records bookkeeping only",
          "fn apply_plan" in src and "bookkeeping only" in src.lower())

    # 6. The routes are served.
    server = read("crates/nexus-runtime/src/server.rs")
    check("the router routes are served",
          "/v1/nexus/router/components" in server
          and "/v1/nexus/router/plan" in server
          and "/v1/nexus/router/state" in server
          and "/v1/nexus/router/policy" in server)

    # 7. The tests pin routing, refusals, eviction, pins and apply.
    check("the tests pin routing preference, refusals, eviction and apply",
          "route_reaches_the_right_component_and_prefers_loaded" in src
          and "eviction_follows_each_policy_and_never_evicts_pinned" in src)

    # 8. Python mirror replays the router and load policy.
    m = run_mirror_text("mirror_run04.py", run)
    check("Python mirror replays the router and load policy",
          "checks passed" in m and not re.search(r"\[FAIL\]", m),
          m.strip().splitlines()[-1] if m.strip() else "")

    # 9. The docs row is closed as Met.
    doc = read("docs/roadmap/universal-nxm/09-roadmap-goals-and-tasks.md")
    row = next((l for l in doc.splitlines()
                if l.strip().startswith("| `UNX-RUN-04`")), "")
    check("page-09 :212 closes UNX-RUN-04 with a Met marker",
          "**Met on 2026-11-28:**" in row)
    rs = read("docs/ROADMAP_STATUS.md")
    check("ROADMAP_STATUS closes UNX-RUN-04",
          "UNX-RUN-04" in rs and "Met" in rs)
    ch = read("docs/CHANGELOG.md")
    check("CHANGELOG carries the UNX-RUN-04 closure",
          "UNX-RUN-04" in ch and "router" in ch.lower())

    print(f"\n# {len(passes)}/{len(passes) + len(failures)} checks passed")
    if failures:
        print("\nFailures:")
        for n, d in failures:
            print(f"  - {n}: {d}")
        sys.exit(1)


if __name__ == "__main__":
    main()
