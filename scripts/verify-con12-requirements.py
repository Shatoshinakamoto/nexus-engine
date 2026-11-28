#!/usr/bin/env python3
"""UNX-CON-12 verifier: mask byte handling.

Done-when: both sides pinned - the plain v2 reader keeps a non-zero
encrypted_segments_mask legal and reports it, while open_composite refuses
any v2.1 container with a non-zero mask byte.

Checks that `nxm_v2_mask_warnings_for_mask` (container.rs) and the v2.1
refusal in `open_composite` (composite_v21.rs) implement both sides, that
the integration test pins the refusal, that a Python mirror replays the
logic, and that the row is closed as Met in the docs.
"""
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
failures = []
passes = []


def check(name, ok, detail=""):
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
    container_rs = read("crates/nexus-ollama/src/container.rs")
    v21_rs = read("crates/nexus-ollama/src/composite_v21.rs")
    test = read("crates/nexus-ollama/tests/nxm_cmp_batch_integration.rs")

    # 1. The v2 warning function exists and reports a non-zero mask.
    check("nxm_v2_mask_warnings_for_mask defined",
          "pub fn nxm_v2_mask_warnings_for_mask(encrypted_segments_mask: u8) -> Vec<String>" in container_rs)
    check("zero mask returns no warning",
          "if encrypted_segments_mask == 0" in container_rs
          and "return Vec::new();" in container_rs)
    check("non-zero mask reports the mask hex and masked segments",
          "encrypted_segments_mask is non-zero (0x{:02x})" in container_rs
          and "legacy per-segment encryption flags set on segments" in container_rs)
    check("the warning scans all eight segment bits",
          "(0..8)" in container_rs and "1 << i" in container_rs)

    # 2. The v2.1 refusal in open_composite.
    check("open_composite refuses a non-zero mask in v2.1",
          "UNX-CON-12: encrypted_segments_mask != 0 is forbidden in .nxm v2.1" in v21_rs)
    check("the v2.1 refusal checks page0[8] (the mask byte)",
          "if page0[8] != 0" in v21_rs)

    # 3. The mask byte is a field on the container.
    check("encrypted_segments_mask is a field on LegacyDigests",
          "pub encrypted_segments_mask: u8" in v21_rs)

    # 4. The integration test pins the v2.1 refusal.
    check("integration test flips byte 8 to 0x21 and expects the refusal",
          "bytes[8] = 0x21" in test and '"UNX-CON-12"' in test)

    # 5. Python mirror replays the logic.
    mirror = "/home/user/patches/mirror_con12.py"
    if Path(mirror).exists():
        res = subprocess.run([sys.executable, mirror], capture_output=True, text=True)
        m = re.search(r"# (\d+)/(\d+) checks passed", res.stdout)
        check("Python mirror replays the mask handling",
              res.returncode == 0 and m and m.group(1) == m.group(2),
              m.group(0) if m else res.stdout.strip().splitlines()[-1:])
        check("mirror: v2 reports, v2.1 refuses, zero mask clean",
              "0x21 mask reports segments 0 and 5" in res.stdout
              and "v2.1 refuses a non-zero mask (0x21)" in res.stdout
              and "zero mask -> no warning" in res.stdout)
    else:
        check("Python mirror replays the mask handling", False, "mirror_con12.py not found")

    # 6. Docs: row closed as Met.
    page09 = read("docs/roadmap/universal-nxm/09-roadmap-goals-and-tasks.md")
    row180 = [l for l in page09.splitlines() if "UNX-CON-12" in l]
    check("page-09 :180 row is marked Met",
          bool(row180) and "Met on 2026-11-28" in row180[0])

    changelog = read("docs/CHANGELOG.md")
    check("CHANGELOG closes UNX-CON-12",
          "UNX-CON-12" in changelog and "Met" in changelog)

    status = read("docs/ROADMAP_STATUS.md")
    check("ROADMAP_STATUS closes UNX-CON-12", "UNX-CON-12" in status)

    print(f"\n# {len(passes)}/{len(passes) + len(failures)} checks passed")
    if failures:
        print("Failures:")
        for n, d in failures:
            print(f"  - {n} ({d})")
    sys.exit(0 if not failures else 1)


if __name__ == "__main__":
    main()
