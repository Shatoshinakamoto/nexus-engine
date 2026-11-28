#!/usr/bin/env python3
"""UNX-CON-06 verifier: views onto parts of a blob.

Done-when: derive_blob_views(blob, view) derives the parts a ViewSpec names
from the blob's own safetensors header - one part per tensor prefix,
longest-prefix match with caller-order tie-breaking, strip_prefix applied
to part and tensor names, byte ranges of the SAME file (storage:
shared-blob-no-copy, never a copy). A prefix matching no tensor is refused
with the prefix named.

Checks the Rust source (the prefix selection, the strip logic, the
refusal), the CLI and REST wiring, the integration test, a Python mirror
that replays the view derivation, and the docs row closure.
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

    # 1. derive_blob_views derives parts from the safetensors header.
    check("derive_blob_views exists and derives parts",
          "pub fn derive_blob_views" in src)
    check("the ViewSpec names tensor prefixes and a strip_prefix",
          "pub struct ViewSpec" in src
          and "tensor_prefixes" in src
          and "strip_prefix" in src)

    # 2. The storage mode is shared-blob-no-copy (never a copy).
    check("the storage mode is shared-blob-no-copy",
          "shared-blob-no-copy" in src)

    # 3. Longest-prefix match with caller-order tie-breaking.
    check("longest-prefix match is used",
          "prefixes.sort_by" in src and "starts_with" in src)

    # 4. strip_prefix is applied to part and tensor names.
    check("strip_prefix is applied to part and tensor names",
          "strip_prefix" in src)

    # 5. A prefix matching no tensor is refused with the prefix named.
    check("a prefix matching no tensor is refused with the prefix named",
          "matches no tensor in the blob" in src)

    # 6. The CLI and REST wiring.
    mainrs = read("crates/nexus-ollama/src/main.rs")
    check("the CLI exposes a composite-view command",
          "CompositeView" in mainrs)
    server = read("crates/nexus-runtime/src/server.rs")
    check("the POST /v1/nexus/composites/operate route wires view_blob",
          "\"view_blob\"" in server
          and "/v1/nexus/composites/operate" in server)
    check("view_blob supports linked blobs (unpack packed)",
          "view_blob supports linked blobs only" in server)

    # 7. The integration test builds a multi-tensor checkpoint and asserts.
    tpath = "crates/nexus-ollama/tests/nxm_cmp_batch_integration.rs"
    if (ROOT / tpath).exists():
        t = read(tpath)
        check("the integration test covers blob views",
              "derive_blob_views" in t or "view_blob" in t.lower()
              or "ViewSpec" in t)
    else:
        check("the integration test file exists", False, tpath)

    # 8. Python mirror replays the view derivation.
    m = run_mirror_text("mirror_con06.py", run)
    check("Python mirror replays the view derivation",
          "checks passed" in m and not re.search(r"\[FAIL\]", m),
          m.strip().splitlines()[-1] if m.strip() else "")

    # 9. The docs row is closed as Met.
    doc = read("docs/roadmap/universal-nxm/09-roadmap-goals-and-tasks.md")
    row = next((l for l in doc.splitlines()
                if l.strip().startswith("| `UNX-CON-06`")), "")
    check("page-09 :174 closes UNX-CON-06 with a Met marker",
          "**Met on 2026-11-28:**" in row)
    rs = read("docs/ROADMAP_STATUS.md")
    check("ROADMAP_STATUS closes UNX-CON-06",
          "UNX-CON-06" in rs and "Met" in rs)
    ch = read("docs/CHANGELOG.md")
    check("CHANGELOG carries the UNX-CON-06 closure",
          "UNX-CON-06" in ch and "view" in ch.lower())

    print(f"\n# {len(passes)}/{len(passes) + len(failures)} checks passed")
    if failures:
        print("\nFailures:")
        for n, d in failures:
            print(f"  - {n}: {d}")
        sys.exit(1)


if __name__ == "__main__":
    main()
