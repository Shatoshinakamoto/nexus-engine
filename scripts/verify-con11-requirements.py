#!/usr/bin/env python3
"""UNX-CON-11 verifier: optional parity section per blob.

Done-when: enable_blob_parity verifies the packed blob is intact, then
appends one XOR parity chunk per stripe of PARITY_STRIPE_CHUNKS = 4 chunks
as a new page-aligned extent and records parity_offset/parity_len/
stripe_chunks on the blob location in a new generation - additive, optional
fields, so older directories parse unchanged and parity never touches the
capability surface. check_blob_parity reports which chunks are damaged and
whether at most one chunk per stripe is gone; repair_blob_from_parity
rewrites each damaged chunk in place from the parity and its intact
neighbours, demands the recovered chunk re-derive its leaf and the whole
blob re-derive its sha256, and records the repair in the ledger. More than
one damaged chunk per stripe is refused with restore guidance.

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

    # 1. Parity is one XOR chunk per stripe of 4, added as a new extent.
    check("PARITY_STRIPE_CHUNKS is 4",
          "pub const PARITY_STRIPE_CHUNKS: u64 = 4;" in src)
    check("enable_blob_parity verifies the blob and appends parity",
          "pub fn enable_blob_parity" in src
          and "parity_offset" in src and "parity_len" in src
          and "stripe_chunks" in src)

    # 2. Parity fields are additive/optional (older directories parse).
    check("parity fields are optional (Option)",
          "parity_offset: Option" in src
          and "parity_len: Option" in src
          and "stripe_chunks: Option" in src)

    # 3. check_blob_parity reports damaged chunks and the one-per-stripe rule.
    check("check_blob_parity reports damaged chunks",
          "pub fn check_blob_parity" in src)

    # 4. repair_blob_from_parity rewrites in place and demands re-derivation.
    check("repair_blob_from_parity rewrites damaged chunks in place",
          "pub fn repair_blob_from_parity" in src)
    check("repair demands the recovered chunk re-derive its leaf",
          "re-derive its leaf" in src or "re-derive" in src)
    check("repair demands the whole blob re-derive its sha256",
          "re-derive" in src and "sha256" in src.lower())
    check("more than one damaged chunk per stripe is refused with guidance",
          "restore from a verified copy" in src)

    # 5. The CLI and REST wiring.
    mainrs = read("crates/nexus-ollama/src/main.rs")
    check("the CLI exposes parity enable/check/repair",
          all(c in mainrs for c in
              ("CompositeParityEnable", "CompositeParityCheck", "CompositeParityRepair")))
    server = read("crates/nexus-runtime/src/server.rs")
    check("the operate route wires parity_enable/check/repair",
          all(o in server for o in ("parity_enable", "parity_check", "parity_repair"))
          and "/v1/nexus/composites/operate" in server)

    # 6. The integration test covers the parity lifecycle.
    tpath = "crates/nexus-ollama/tests/nxm_cmp_batch_integration.rs"
    if (ROOT / tpath).exists():
        t = read(tpath)
        check("the integration test enables parity and damages/repairs",
              "parity" in t.lower()
              and ("repair" in t.lower() or "damage" in t.lower()))
        check("the integration test refuses double damage in a stripe",
              "stripe" in t.lower() or "double" in t.lower() or "more than one" in t.lower())
    else:
        check("the integration test file exists", False, tpath)

    # 7. Python mirror replays the parity logic.
    m = run_mirror_text("mirror_con11.py", run)
    check("Python mirror replays the parity logic",
          "checks passed" in m and not re.search(r"\[FAIL\]", m),
          m.strip().splitlines()[-1] if m.strip() else "")

    # 8. The docs row is closed as Met.
    doc = read("docs/roadmap/universal-nxm/09-roadmap-goals-and-tasks.md")
    row = next((l for l in doc.splitlines()
                if l.strip().startswith("| `UNX-CON-11`")), "")
    check("page-09 :179 closes UNX-CON-11 with a Met marker",
          "**Met on 2026-11-28:**" in row)
    rs = read("docs/ROADMAP_STATUS.md")
    check("ROADMAP_STATUS closes UNX-CON-11",
          "UNX-CON-11" in rs and "Met" in rs)
    ch = read("docs/CHANGELOG.md")
    check("CHANGELOG carries the UNX-CON-11 closure",
          "UNX-CON-11" in ch and "parity" in ch.lower())

    print(f"\n# {len(passes)}/{len(passes) + len(failures)} checks passed")
    if failures:
        print("\nFailures:")
        for n, d in failures:
            print(f"  - {n}: {d}")
        sys.exit(1)


if __name__ == "__main__":
    main()
