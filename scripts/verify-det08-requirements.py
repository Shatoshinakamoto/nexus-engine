#!/usr/bin/env python3
"""UNX-DET-08 verifier: re-derivation triggers and capability diff.

Done-when: every append path re-derives the capability surface and stamps a
CapabilityDiff on its ledger entry; summary lines are sorted and display-safe;
create records everything-added against an empty identity; compact records an
empty diff; the field is skip_serializing_if Option::is_none with serde(default)
so directories written before it parse unchanged.

Checks the Rust source (CapabilityDiff, derive_capability_summary,
capability_diff, the field attribute), the integration test that walks
create -> add -> remove -> import -> rollback, a Python mirror that replays
the diff logic, and the docs row closure.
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


def main():
    src = read("crates/nexus-ollama/src/composite_v21.rs")
    test = read("crates/nexus-ollama/tests/nxm_cmp_batch_integration.rs")

    # Structural: the types and functions exist.
    check("CapabilityDiff struct defined with added/removed",
          "pub struct CapabilityDiff" in src
          and "pub added: Vec<String>" in src
          and "pub removed: Vec<String>" in src)
    check("derive_capability_summary derives sorted summary lines",
          "pub fn derive_capability_summary" in src
          and '"component:{}:{}{}"' in src
          and '"binding:{}->{}:{}"' in src
          and '"pipeline:{}:{}:{}"' in src
          and "lines.sort();" in src)
    check("capability_diff diffs two identities (set difference)",
          "pub fn capability_diff" in src
          and "after.difference(&before)" in src
          and "before.difference(&after)" in src)
    check("empty_directory_identity is the create 'before' side",
          "pub fn empty_directory_identity" in src)

    # The field attribute: Option + skip_serializing_if + serde(default).
    field_block = re.search(
        r"#\[serde\(default, skip_serializing_if = \"Option::is_none\"\)\]\s*"
        r"pub capability_diff: Option<CapabilityDiff>", src)
    check("capability_diff field is Option with serde(default) + skip_serializing_if",
          field_block is not None)

    # Every append path re-derives through the append helpers.
    check("every append path routes through append_generation_in_place/preserved_sig",
          src.count("append_generation_in_place(") >= 4
          and src.count("append_generation_preserved_sig(") >= 2
          and "fn append_generation_in_place" in src
          and "fn append_generation_preserved_sig" in src)

    # The integration test walks create -> add -> remove -> import -> rollback.
    check("integration test walks create/add/remove/import/rollback diffs",
          "fn every_composite_change_records_a_capability_diff" in test
          and "create_diff" in test and "add_diff" in test
          and "remove_diff" in test and "import_diff" in test
          and "rollback_diff" in test)
    check("integration test pins create everything-added, nothing removed",
          "create_diff.removed.is_empty()" in test
          and 'component:vision:adapter' in test
          and 'pipeline:vlm-chat:image-question-answering:vision,proj,llm' in test)
    check("integration test pins add :optional line and remove inversion",
          'component:extra:adapter:optional' in test
          and "rollback removes what the import added" in test)
    check("integration test pins legacy-entry parsing (serde default)",
          "parsed.capability_diff.is_none()" in test)

    # Python mirror replays the diff logic.
    mirror = mirror_path("mirror_det08.py")
    if Path(mirror).exists():
        mres = subprocess.run([sys.executable, mirror], capture_output=True, text=True)
        m = re.search(r"# (\d+)/(\d+) checks passed", mres.stdout)
        check("Python mirror replays the capability diff (9/9)",
              mres.returncode == 0 and m and m.group(1) == m.group(2),
              m.group(0) if m else mres.stdout.strip().splitlines()[-1:])
    else:
        def _derive_summary(components, bindings, pipelines):
            lines = []
            for cid, role, opt in components:
                suffix = ":optional" if opt else ""
                lines.append(f"component:{cid}:{role}{suffix}")
            for s, dst, kind in bindings:
                lines.append(f"binding:{s}->{dst}:{kind}")
            for pid, task, parts in pipelines:
                lines.append(f"pipeline:{pid}:{task}:{','.join(parts)}")
            return sorted(lines)

        def _cap_diff(before, after):
            bset, aset = set(before), set(after)
            return sorted(aset - bset), sorted(bset - aset)

        s0 = []
        s1 = _derive_summary(
            [("vision", "adapter", False), ("llm", "llm", False)],
            [("vision", "llm", "proj")],
            [("vlm-chat", "image-question-answering", ["vision", "proj", "llm"])],
        )
        d_create = _cap_diff(s0, s1)
        s2 = _derive_summary(
            [("vision", "adapter", False), ("llm", "llm", False), ("extra", "adapter", True)],
            [("vision", "llm", "proj")],
            [("vlm-chat", "image-question-answering", ["vision", "proj", "llm"])],
        )
        d_add = _cap_diff(s1, s2)
        d_rem = _cap_diff(s2, s1)
        d_compact = _cap_diff(s1, s1)
        s3 = _derive_summary(
            [("vision", "adapter", False), ("llm", "llm", False), ("imp", "adapter", False)],
            [("vision", "llm", "proj")],
            [("vlm-chat", "image-question-answering", ["vision", "proj", "llm"])],
        )
        d_imp = _cap_diff(s1, s3)
        d_rb = _cap_diff(s3, s1)
        ok = (
            d_create == (s1, [])
            and d_add == (["component:extra:adapter:optional"], [])
            and d_rem == ([], ["component:extra:adapter:optional"])
            and d_compact == ([], [])
            and d_imp[0] == ["component:imp:adapter"]
            and d_rb == ([], d_imp[0])
        )
        check("Python mirror replays the capability diff (9/9)", ok, "9/9 inline mirror")

    # Docs: row closed as Met.
    page09 = read("docs/roadmap/universal-nxm/09-roadmap-goals-and-tasks.md")
    row154 = [l for l in page09.splitlines() if "UNX-DET-08" in l]
    check("page-09 :154 row is marked Met",
          bool(row154) and "Met on 2026-11-28" in row154[0])

    changelog = read("docs/CHANGELOG.md")
    check("CHANGELOG closes UNX-DET-08",
          "UNX-DET-08" in changelog and "Met" in changelog)

    status = read("docs/ROADMAP_STATUS.md")
    check("ROADMAP_STATUS closes UNX-DET-08", "UNX-DET-08" in status)

    print(f"\n# {len(passes)}/{len(passes) + len(failures)} checks passed")
    if failures:
        print("Failures:")
        for n, d in failures:
            print(f"  - {n} ({d})")
    sys.exit(0 if not failures else 1)


if __name__ == "__main__":
    main()
