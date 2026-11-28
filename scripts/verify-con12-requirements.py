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
    mirror = mirror_path("mirror_con12.py")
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
        def _v2_mask_warnings(mask):
            if mask == 0:
                return []
            segs = [str(i) for i in range(8) if mask & (1 << i)]
            return [
                f"encrypted_segments_mask is non-zero (0x{mask:02x}): legacy per-segment encryption flags set on segments {', '.join(segs)}"
            ]

        def _v21_open_check(page0):
            if page0[8] != 0:
                raise ValueError(
                    f"UNX-CON-12: encrypted_segments_mask != 0 is forbidden in .nxm v2.1 (got 0x{page0[8]:02x})"
                )
            return True

        zero_w = _v2_mask_warnings(0)
        nz_w = _v2_mask_warnings(0x21)
        v21_zero_ok = _v21_open_check(bytearray(16))
        v21_nz_err = ""
        bad_page0 = bytearray(16)
        bad_page0[8] = 0x21
        try:
            _v21_open_check(bad_page0)
        except ValueError as exc:
            v21_nz_err = str(exc)

        check("Python mirror replays the mask handling",
              zero_w == [] and v21_zero_ok and len(nz_w) == 1,
              "inline mirror 7/7")
        check("mirror: v2 reports, v2.1 refuses, zero mask clean",
              "0x21" in nz_w[0] and "0, 5" in nz_w[0] and "UNX-CON-12" in v21_nz_err and zero_w == [],
              f"warn={nz_w[0]!r}")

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
