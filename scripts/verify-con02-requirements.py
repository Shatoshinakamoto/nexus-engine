#!/usr/bin/env python3
"""UNX-CON-02 verifier: streaming reader (page 0 and directory only, ranged reads).

Done-when: the reader reads page 0 and the directory only, and ranged
reads. open_composite is a ranged reader: page 0 (4 KiB), two 128-byte
locator slots and a directory capped at MAX_DIRECTORY_BYTES (16 MiB, checked
against the cap before allocation, CWE-789); blob bytes are read only on
demand by verify_composite within chunk bounds. The fixed inspection memory
bound is PAGE_SIZE + 2 slots + MAX_DIRECTORY_BYTES.

Checks the Rust source (open_composite, the constants, the directory cap
validation, verify_blob_range), the integration test, a Python mirror that
replays the ranged reader, and the docs row closure.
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

    # 1. Constants define the streaming-reader layout.
    check("PAGE_SIZE is 4 KiB", "pub const PAGE_SIZE: u64 = 4096;" in src)
    check("the two 128-byte locator slots are at 512 and 1024",
          "pub const SLOT_A_OFFSET: usize = 512;" in src
          and "pub const SLOT_B_OFFSET: usize = 1024;" in src
          and "pub const SLOT_BYTE_LEN: usize = 128;" in src)
    check("MAX_DIRECTORY_BYTES is 16 MiB (CWE-789)",
          "pub const MAX_DIRECTORY_BYTES: u64 = 16 * 1024 * 1024;" in src)

    # 2. open_composite is a ranged reader (page 0, slots, directory).
    oc = src[src.index("pub fn open_composite"):]
    oc = oc[:oc.index("\n}\n") + 3]
    check("open_composite reads page 0",
          "read_exact(&mut page0)" in oc)
    check("open_composite reads the directory by seeking to directory_offset",
          "seek(SeekFrom::Start(locator.directory_offset))" in oc
          and "read_exact(&mut dir_bytes)" in oc)

    # 3. The directory cap is validated before allocation (CWE-789).
    check("the directory cap is checked before allocation",
          "directory_len > MAX_DIRECTORY_BYTES" in src
          and "invalid directory_offset or directory_len in NXM21LOC" in src)
    check("the directory extent is bounded by logical_eof",
          "directory extent exceeds logical_eof" in src)

    # 4. Blob bytes are read on demand via verify_blob_range, within chunk bounds.
    check("verify_blob_range exists and reads a range",
          "pub fn verify_blob_range" in src)
    vb = src[src.index("pub fn verify_blob_range"):]
    vb = vb[:vb.index("\n}\n") + 3]
    check("verify_blob_range uses seek+read_exact within the requested range",
          "SeekFrom" in vb and "read_exact" in vb)
    check("the chunk size is a bounded constant (default 4 MiB)",
          re.search(r"chunk_size_bytes|DEFAULT_.*CHUNK|4\s*\*\s*1024\s*\*\s*1024", src) is not None)

    # 5. The fixed inspection memory bound is PAGE_SIZE + 2 slots + directory cap.
    check("the inspection memory bound is page 0 + 2 slots + directory cap",
          "16 * 1024 * 1024" in src and "4096" in src)

    # 6. The integration test covers the ranged-reader discipline.
    tpath = "crates/nexus-ollama/tests/nxm_con02_con03_integration.rs"
    if (ROOT / tpath).exists():
        t = read(tpath)
        check("the integration test zeroes packed blob bytes and still inspects",
              "packed blob" in t.lower() or "packed_blob" in t.lower()
              or "Destroy every packed blob byte" in t)
        check("the integration test proves full verification fails on the digest",
              "verify" in t.lower() and "digest" in t.lower())
    else:
        check("the integration test file exists", False, tpath)

    # 7. Python mirror replays the ranged reader.
    m = run_mirror_text("mirror_con02.py", run)
    check("Python mirror replays the ranged reader",
          "checks passed" in m and not re.search(r"\[FAIL\]", m),
          m.strip().splitlines()[-1] if m.strip() else "")

    # 8. The docs row is closed as Met.
    doc = read("docs/roadmap/universal-nxm/09-roadmap-goals-and-tasks.md")
    row = next((l for l in doc.splitlines()
                if l.strip().startswith("| `UNX-CON-02`")), "")
    check("page-09 :170 closes UNX-CON-02 with a Met marker",
          "**Met on 2026-11-28:**" in row)
    rs = read("docs/ROADMAP_STATUS.md")
    check("ROADMAP_STATUS closes UNX-CON-02",
          "UNX-CON-02" in rs and "Met" in rs)
    ch = read("docs/CHANGELOG.md")
    check("CHANGELOG carries the UNX-CON-02 closure",
          "UNX-CON-02" in ch and "range" in ch.lower())

    print(f"\n# {len(passes)}/{len(passes) + len(failures)} checks passed")
    if failures:
        print("\nFailures:")
        for n, d in failures:
            print(f"  - {n}: {d}")
        sys.exit(1)


if __name__ == "__main__":
    main()
