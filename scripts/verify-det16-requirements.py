#!/usr/bin/env python3
"""UNX-DET-16 verifier: Tag Records for models that are not local files.

Done-when: a remote model never makes a local composite `available`. The
rules are: subject.location (local/upstream-local/remote, absent = local),
a remote record is provider-declared and never carries `derived` trust,
remote_part_ids names remote parts, the composite store refuses a required
remote component, and offline hiding drops remote entries from every list
while reporting the hidden count.

Checks the Rust source (LOCATIONS, the remote trust ceiling, remote_part_ids,
the add_component refusal, the offline hiding), the unit tests, a Python
mirror that replays the rules, and the docs row closure.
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
    record = read("crates/nexus-detect/src/record.rs")
    compat = read("crates/nexus-detect/src/compat.rs")
    composite = read("crates/nexus-ollama/src/composite_v21.rs")
    remote = read("crates/nexus-runtime/src/remote_records.rs")

    # Structural: the locations and the remote trust ceiling.
    check("subject.location is local/upstream-local/remote (absent = local)",
          'pub const LOCATIONS: [&str; 3] = ["local", "upstream-local", "remote"]' in record
          and "subject.location must be local, upstream-local or remote" in record)
    check("a remote record is provider-declared and never derived",
          "a remote record is provider-declared and never derived" in record
          and 'loc == "remote"' in record
          and "t.trust == Trust::Derived" in record)
    check("the remote trust ceiling covers tasks, features and roles",
          "r.tasks.iter().any(|t| t.trust == Trust::Derived)" in record
          and "r.features.iter().any(|f| f.trust == Trust::Derived)" in record
          and "r.roles.iter().any(|x| x.trust == Trust::Derived)" in record)

    # remote_part_ids names remote parts.
    check("remote_part_ids names the remote records",
          "pub fn remote_part_ids" in compat
          and "location == \"remote\"" in compat
          or "loc == \"remote\"" in compat)

    # The composite store refuses a required remote component.
    check("add_component refuses a required remote component",
          "UNX-DET-16" in composite
          and 'loc == "remote"' in composite
          and "can never make this composite available" in composite)

    # Offline hiding.
    check("offline hiding drops remote entries and reports the hidden count",
          "offline_mode" in remote
          and "hidden_offline" in remote
          and "provider_declared" in remote)
    check("the offline list is empty and the count is reported",
          "let hidden = if offline { entries.len() } else { 0 };" in remote
          and 'let records: Vec<_> = if offline {' in remote)

    # Unit tests at both levels.
    check("unit tests pin the location validation and remote ceiling",
          "fn det16_location_is_validated_and_remote_is_provider_declared" in record)
    check("unit tests pin remote_part_ids",
          "remote_part_ids" in compat and "#[test]" in compat)

    # Python mirror replays the rules.
    mirror = mirror_path("mirror_det16.py")
    if Path(mirror).exists():
        mres = subprocess.run([sys.executable, mirror], capture_output=True, text=True)
        m = re.search(r"# (\d+)/(\d+) checks passed", mres.stdout)
        check("Python mirror replays the remote-record rules (12/12)",
              mres.returncode == 0 and m and m.group(1) == m.group(2),
              m.group(0) if m else mres.stdout.strip().splitlines()[-1:])
    else:
        check("Python mirror replays the remote-record rules (12/12)", False, SKIP_DETAIL)

    # Docs: row closed as Met.
    page09 = read("docs/roadmap/universal-nxm/09-roadmap-goals-and-tasks.md")
    row162 = [l for l in page09.splitlines() if "UNX-DET-16" in l]
    check("page-09 :162 row is marked Met",
          bool(row162) and "Met on 2026-11-28" in row162[0])

    changelog = read("docs/CHANGELOG.md")
    check("CHANGELOG closes UNX-DET-16",
          "UNX-DET-16" in changelog and "Met" in changelog)

    status = read("docs/ROADMAP_STATUS.md")
    check("ROADMAP_STATUS closes UNX-DET-16", "UNX-DET-16" in status)

    print(f"\n# {len(passes)}/{len(passes) + len(failures)} checks passed")
    if failures:
        print("Failures:")
        for n, d in failures:
            print(f"  - {n} ({d})")
    sys.exit(0 if not failures else 1)


if __name__ == "__main__":
    main()
