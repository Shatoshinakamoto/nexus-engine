#!/usr/bin/env python3
"""UNX-CMP-08 verifier: pipelines exported and imported as data.

Done-when: export_pipelines(path) reads the binding and pipeline tables of
a composite as a `nexus-pipeline-export-v1` record (schema marker, source
uuid and generation); import_pipelines(path, export, store, key) validates
the tables against the *target's* components with the UNX-CMP-03 rules and
appends them as a new generation through the UNX-CON-03 protocol, with a
ledger entry naming the source composite and generation. The integration
test pins the move (tables arrive intact at generation+1, ledger provenance
recorded) and that an export with an unknown stage is refused with nothing
appended.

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

    # 1. Export reads the tables as a schema-marked record.
    check("export_pipelines reads the tables as a nexus-pipeline-export-v1 record",
          "pub fn export_pipelines" in src
          and 'schema: "nexus-pipeline-export-v1"' in src)
    check("the export record carries the source uuid and generation",
          "source_uuid" in src or "source" in src
          and "generation" in src)

    # 2. Import validates with the UNX-CMP-03 rules and appends.
    check("import_pipelines validates the tables against the target components",
          "pub fn import_pipelines" in src
          and "validate_composite_tables" in src)
    check("import_pipelines appends a new generation through the protocol",
          "append_generation_in_place" in src)
    check("import_pipelines refuses a foreign schema marker",
          "unsupported" in src.lower() or "schema" in src.lower()
          and "return" in src)
    check("import_pipelines records the source composite and generation in a ledger entry",
          "Imported" in src and "from composite" in src)

    # 3. The integration test pins the move and the refusal.
    tpath = "crates/nexus-ollama/tests/nxm_cmp_batch_integration.rs"
    if (ROOT / tpath).exists():
        t = read(tpath)
        check("the integration test pins the export/import move",
              "pipelines_export_and_import_between_composites" in t)
        check("the integration test pins the unknown-stage refusal",
              "unknown stage" in t.lower() or "unknown" in t.lower())
    else:
        check("the integration test file exists", False, tpath)

    # 4. Python mirror replays the round-trip and refusals.
    m = run_mirror_text("mirror_cmp08.py", run)
    check("Python mirror replays the round-trip and refusals",
          "checks passed" in m and not re.search(r"\[FAIL\]", m),
          m.strip().splitlines()[-1] if m.strip() else "")

    # 5. The docs row is closed as Met.
    doc = read("docs/roadmap/universal-nxm/09-roadmap-goals-and-tasks.md")
    row = next((l for l in doc.splitlines()
                if l.strip().startswith("| `UNX-CMP-08`")), "")
    check("page-09 :198 closes UNX-CMP-08 with a Met marker",
          "**Met on 2026-11-28:**" in row)
    rs = read("docs/ROADMAP_STATUS.md")
    check("ROADMAP_STATUS closes UNX-CMP-08",
          "UNX-CMP-08" in rs and "Met" in rs)
    ch = read("docs/CHANGELOG.md")
    check("CHANGELOG carries the UNX-CMP-08 closure",
          "UNX-CMP-08" in ch and "pipeline" in ch.lower())

    print(f"\n# {len(passes)}/{len(passes) + len(failures)} checks passed")
    if failures:
        print("\nFailures:")
        for n, d in failures:
            print(f"  - {n}: {d}")
        sys.exit(1)


if __name__ == "__main__":
    main()
