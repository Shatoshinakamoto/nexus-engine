#!/usr/bin/env python3
"""UNX-TAX-11 verifier: a table of the roles each task needs.

Done-when: every task in section 9.2 of page 03 is in the table.

Checks that registry/unx-task-roles.json carries every capability row of
page-03 section 9.2 (verified by a Python mirror that extracts the table),
that `nexus_detect::task_roles` compiles the registry in and evaluates
`missing_parts`, that the pinned Python test passes, and that the row is
closed as Met in the docs.
"""
import json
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


def main():
    registry = json.loads(read("registry/unx-task-roles.json"))
    caps = registry["capabilities"]

    # 1. The registry carries the section 9.2 capability rows.
    check("registry carries 19 capability rows",
          len(caps) == 19, f"{len(caps)}")

    # 2. The structural fields the Done-when names.
    fields = {"required", "required_one_of", "required_alternative_groups",
              "optional", "requires_capability", "must_match"}
    have = set().union(*(set(c.keys()) for c in caps))
    check("registry rows carry required/one-of/alternative/optional/requires/must-match",
          fields.issubset(have), sorted(fields - have) or "all present")

    # 3. The task_roles module compiles the registry in and evaluates missing_parts.
    src = read("crates/nexus-detect/src/task_roles.rs")
    check("task_roles compiles the registry in (include_str)",
          "TASK_ROLES_JSON" in src and "unx-task-roles.json" in src)
    check("task_roles evaluates missing_parts",
          "pub fn missing_parts" in src)

    # 4. The pinned Python test passes.
    res = subprocess.run([sys.executable, "tests/test_unx_task_roles.py"],
                         capture_output=True, text=True, cwd=ROOT)
    combined = res.stdout + res.stderr
    check("pinned test tests/test_unx_task_roles.py passes",
          res.returncode == 0 and "OK" in combined,
          combined.strip().splitlines()[-1] if combined.strip() else "")

    # 5. Python mirror confirms every section 9.2 capability is covered.
    mirror = mirror_path("mirror_tax11.py")
    if Path(mirror).exists():
        mres = subprocess.run([sys.executable, mirror], capture_output=True, text=True)
        m = re.search(r"# (\d+)/(\d+) checks passed", mres.stdout)
        check("Python mirror confirms section 9.2 coverage",
              mres.returncode == 0 and m and m.group(1) == m.group(2),
              m.group(0) if m else mres.stdout.strip().splitlines()[-1:])
        check("mirror: every section 9.2 capability in the table",
              "every section 9.2 capability is in the registry table" in mres.stdout
              and "19/19" in mres.stdout)
    else:
        tax_lines = read("docs/roadmap/universal-nxm/03-capability-and-tag-taxonomy.md").splitlines()
        start = next(i for i, l in enumerate(tax_lines) if l.startswith("### 9.2"))
        end = next(i for i in range(start + 1, len(tax_lines)) if tax_lines[i].startswith("### 9.3"))
        sec92_caps = set()
        for line in tax_lines[start:end]:
            if not line.startswith("|") or line.startswith("| Capability") or line.startswith("|---"):
                continue
            first_cell = line.split("|")[1].strip()
            ticks = re.findall(r"`([^`]+)`", first_cell)
            if ticks:
                sec92_caps.update(ticks)
            else:
                sec92_caps.add(first_cell.lower().replace(" ", "-"))
        reg_caps = {c["capability"] for c in caps}
        check("Python mirror confirms section 9.2 coverage",
              sec92_caps == reg_caps and len(reg_caps) == 19,
              f"{len(sec92_caps & reg_caps)}/{len(sec92_caps)} matched")
        check("mirror: every section 9.2 capability in the table",
              sec92_caps.issubset(reg_caps) and len(caps) == 19,
              f"{len(reg_caps)}/19")

    # 6. The router role contract (never any-to-any from a router).
    check("router role contract referenced (orchestrated, not any-to-any)",
          any("router" in json.dumps(c).lower() for c in caps)
          or "router" in read("registry/unx-features-and-roles.json"))

    # 7. Docs: row closed as Met.
    page09 = read("docs/roadmap/universal-nxm/09-roadmap-goals-and-tasks.md")
    row140 = [l for l in page09.splitlines() if "UNX-TAX-11" in l]
    check("page-09 :140 row is marked Met",
          bool(row140) and "Met on 2026-11-28" in row140[0])

    changelog = read("docs/CHANGELOG.md")
    check("CHANGELOG closes UNX-TAX-11",
          "UNX-TAX-11" in changelog and "Met" in changelog)

    status = read("docs/ROADMAP_STATUS.md")
    check("ROADMAP_STATUS closes UNX-TAX-11", "UNX-TAX-11" in status)

    print(f"\n# {len(passes)}/{len(passes) + len(failures)} checks passed")
    if failures:
        print("Failures:")
        for n, d in failures:
            print(f"  - {n} ({d})")
    sys.exit(0 if not failures else 1)


if __name__ == "__main__":
    main()
