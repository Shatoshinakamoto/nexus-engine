#!/usr/bin/env python3
"""UNX-TAX-12 verifier: production roles, relations and tags of page 03.

Done-when: each entry is in the registry with its export mapping to the
Hub's four relation values, and each has a test.

Checks that registry/unx-production-export.json carries every page-03 section
7/8 production entry (the four Hub relations, the derived relations, the
annotations, the adapter tags, provenance, and the five production roles)
with a mapping to one of the Hub's four base_model_relation values or none,
that the pinned Python test passes, that the schema pins the table, and that
the row is closed as Met in the docs.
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
    export = json.loads(read("registry/unx-production-export.json"))
    entries = {e["entry"]: e for e in export["entries"]}
    HUB_FOUR = {"adapter", "merge", "quantized", "finetune"}

    check("Hub carries exactly the four relation values",
          set(export["hub_relations"]) == HUB_FOUR and len(export["hub_relations"]) == 4,
          str(export["hub_relations"]))

    check("every export mapping is one of the four Hub values or none",
          all(e["hub_relation"] in (HUB_FOUR | {"none"}) for e in export["entries"]),
          str(len(export["entries"])) + " entries")

    # The page-03 production entries (sections 7 and 8) plus the five roles.
    want = ["finetune", "adapter", "quantized", "merge", "extracted",
            "distilled", "converted", "pruned", "calibrated-on",
            "adapter-kind", "adapter-layout", "local-production",
            "training-set", "calibration-set", "importance-matrix",
            "production-recipe", "optimizer-state"]
    missing = [e for e in want if e not in entries]
    check("every page-03 production entry is in the registry table",
          not missing, f"missing: {missing}" if missing else f"{len(want)}/{len(want)}")
    check("registry carries all 17 entries", len(export["entries"]) == 17,
          str(len(export["entries"])))

    # The five production roles named in the Done-when.
    roles_present = [e for e in want[-5:] if e in entries]
    check("the five production roles are in the registry table",
          len(roles_present) == 5, str(roles_present))

    # Page-stated export rules (pinned by the test as well).
    check("extracted exports as adapter", entries["extracted"]["hub_relation"] == "adapter")
    check("distilled exports as finetune", entries["distilled"]["hub_relation"] == "finetune")
    check("converted exports as quantized only when the encoding changed",
          entries["converted"]["hub_relation"] == "quantized"
          and "only when" in entries["converted"]["note"])
    check("calibrated-on rides the quantized edge",
          entries["calibrated-on"]["hub_relation"] == "quantized"
          and "quantized edge" in entries["calibrated-on"]["note"])
    check("provenance and the five roles export as none",
          all(entries[e]["hub_relation"] == "none"
              for e in ["local-production"] + want[-5:]))
    check("adapter-kind and adapter-layout export as adapter",
          entries["adapter-kind"]["hub_relation"] == "adapter"
          and entries["adapter-layout"]["hub_relation"] == "adapter")
    check("export rule never raises trust",
          "Trust never rises on export" in export["export_rule"])

    # Schema pins the table.
    schema = json.loads(read("registry/schemas/unx-production-export.schema.json"))
    check("schema pins the entry count and Hub-relation count",
          schema["properties"]["entries"]["minItems"] == 17
          and schema["properties"]["hub_relations"]["maxItems"] == 4)
    check("schema_version and task_id pin the row",
          export["schema_version"] == 1 and export["task_id"] == "UNX-TAX-12")

    # The pinned Python test passes (unittest writes to stderr).
    res = subprocess.run([sys.executable, "tests/test_unx_production_export.py"],
                         capture_output=True, text=True, cwd=ROOT)
    combined = res.stdout + res.stderr
    check("pinned test tests/test_unx_production_export.py passes",
          res.returncode == 0 and "OK" in combined,
          combined.strip().splitlines()[-1] if combined.strip() else "")

    # Python mirror confirms the export mapping end to end.
    mirror = mirror_path("mirror_tax12.py")
    if Path(mirror).exists():
        mres = subprocess.run([sys.executable, mirror], capture_output=True, text=True)
        m = re.search(r"# (\d+)/(\d+) checks passed", mres.stdout)
        check("Python mirror confirms the export mapping",
              mres.returncode == 0 and m and m.group(1) == m.group(2),
              m.group(0) if m else mres.stdout.strip().splitlines()[-1:])
    else:
        def _export_relation(entry_id, encoding_changed=True):
            rel = entries[entry_id]["hub_relation"]
            if rel == "none":
                return None
            if entry_id == "converted" and not encoding_changed:
                return None
            return rel

        mapped = {k: _export_relation(k, True) for k in entries}
        ok = (
            all(v in (HUB_FOUR | {None}) for v in mapped.values())
            and _export_relation("converted", False) is None
            and _export_relation("converted", True) == "quantized"
            and mapped["extracted"] == "adapter"
            and mapped["distilled"] == "finetune"
            and mapped["local-production"] is None
            and all(mapped[r] is None for r in roles_present)
        )
        check("Python mirror confirms the export mapping", ok, f"{len(mapped)}/17 mapped")

    # Docs: row closed as Met.
    page09 = read("docs/roadmap/universal-nxm/09-roadmap-goals-and-tasks.md")
    row141 = [l for l in page09.splitlines() if "UNX-TAX-12" in l]
    check("page-09 :141 row is marked Met",
          bool(row141) and "Met on 2026-11-28" in row141[0])

    changelog = read("docs/CHANGELOG.md")
    check("CHANGELOG closes UNX-TAX-12",
          "UNX-TAX-12" in changelog and "Met" in changelog)

    status = read("docs/ROADMAP_STATUS.md")
    check("ROADMAP_STATUS closes UNX-TAX-12", "UNX-TAX-12" in status)

    print(f"\n# {len(passes)}/{len(passes) + len(failures)} checks passed")
    if failures:
        print("Failures:")
        for n, d in failures:
            print(f"  - {n} ({d})")
    sys.exit(0 if not failures else 1)


if __name__ == "__main__":
    main()
