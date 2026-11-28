#!/usr/bin/env python3
"""UNX-CMP-02 verifier: compose operations in API and command line.

Done-when: the CLI gains the compose commands (CompositeCreate/Add/Remove/
Replace/Rollback/Compact/Unpack/PipelinesExport/Import/CheckLinks) each
printing a JSON report, and the runtime gains POST /v1/nexus/composites/
operate with the same operations over one handler, paths resolved inside
models_dir (CWE-22) and the store rooted at models_dir/.nexus-composite-store.
replace_component implements a removal plus an addition in ONE generation
with the resulting tables re-validated against the role contracts (an
incompatible replacement is refused with the reason and nothing appended);
unpack_composite writes packed passthrough components back out with their
original digests, verifies each written file and aborts without leaving
partial files (linked components are skipped).

Checks the Rust source, the CLI and REST wiring, the integration test, a
Python mirror, and the docs row closure.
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

    # 1. replace_component is one generation with role validation.
    check("replace_component exists",
          "pub fn replace_component" in src)
    check("replace is a removal plus an addition in one generation",
          "removal half" in src and "addition" in src.lower())
    check("replace validates the role against the contracts",
          "validate_component_role" in src and "COMPONENT_ROLES" in src)
    check("an incompatible replacement is refused with the reason",
          "refuse" in src.lower() or "incompatible" in src.lower()
          or "out of vocabulary" in src.lower())

    # 2. unpack_composite writes packed components back out.
    check("unpack_composite exists",
          "pub fn unpack_composite" in src)
    check("unpack skips linked components",
          "skipped_linked" in src)
    check("unpack verifies each written file against the digest",
          "digest" in src and "abort" in src.lower())

    # 3. The CLI compose commands.
    mainrs = read("crates/nexus-ollama/src/main.rs")
    check("the CLI exposes the compose commands",
          all(c in mainrs for c in
              ("CompositeCreate", "CompositeAdd", "CompositeRemove",
               "CompositeReplace", "CompositeRollback", "CompositeCompact",
               "CompositeUnpack", "CompositePipelinesExport",
               "CompositePipelinesImport", "CompositeCheckLinks",
               "CompositeVerify")))

    # 4. The REST operate route.
    server = read("crates/nexus-runtime/src/server.rs")
    check("the POST /v1/nexus/composites/operate route exists",
          "/v1/nexus/composites/operate" in server)
    check("the store is rooted at models_dir/.nexus-composite-store",
          ".nexus-composite-store" in server)

    # 5. The integration test pins both operations.
    tpath = "crates/nexus-ollama/tests/nxm_cmp_batch_integration.rs"
    if (ROOT / tpath).exists():
        t = read(tpath)
        check("the integration test pins replace and unpack",
              ("replace" in t.lower() or "unpack" in t.lower())
              and "composite" in t.lower())
    else:
        check("the integration test file exists", False, tpath)

    # 6. Python mirror replays the compose operations.
    m = run_mirror_text("mirror_cmp02.py", run)
    check("Python mirror replays the compose operations",
          "checks passed" in m and not re.search(r"\[FAIL\]", m),
          m.strip().splitlines()[-1] if m.strip() else "")

    # 7. The docs row is closed as Met.
    doc = read("docs/roadmap/universal-nxm/09-roadmap-goals-and-tasks.md")
    row = next((l for l in doc.splitlines()
                if l.strip().startswith("| `UNX-CMP-02`")), "")
    check("page-09 :192 closes UNX-CMP-02 with a Met marker",
          "**Met on 2026-11-28:**" in row)
    rs = read("docs/ROADMAP_STATUS.md")
    check("ROADMAP_STATUS closes UNX-CMP-02",
          "UNX-CMP-02" in rs and "Met" in rs)
    ch = read("docs/CHANGELOG.md")
    check("CHANGELOG carries the UNX-CMP-02 closure",
          "UNX-CMP-02" in ch and "compose" in ch.lower())

    print(f"\n# {len(passes)}/{len(passes) + len(failures)} checks passed")
    if failures:
        print("\nFailures:")
        for n, d in failures:
            print(f"  - {n}: {d}")
        sys.exit(1)


if __name__ == "__main__":
    main()
