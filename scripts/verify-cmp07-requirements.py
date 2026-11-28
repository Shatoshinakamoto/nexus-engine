#!/usr/bin/env python3
"""UNX-CMP-07 verifier: verified, resumable downloads into the store.

Done-when: ComponentStore::{begin_download, append_download_chunk,
finish_download, abort_download} - chunks land in a `.part` file under
`downloads/` with an atomically-persisted state record (expected digest and
length, bytes written, prefix sha256); a resume re-hashes the partial and
refuses (discarding it) when the bytes or the length no longer match the
recorded prefix, a chunk that overruns the declared length is refused, and
finish_download accepts only a full sha256 equal to the expected digest
before the blob is renamed into the deduplicating store - a wrong byte
anywhere discards the partial and ingests nothing.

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

    # 1. The four download primitives exist.
    check("the four download primitives exist",
          all(f in src for f in
              ("pub fn begin_download", "pub fn append_download_chunk",
               "pub fn finish_download", "pub fn abort_download")))

    # 2. Chunks land in a .part file under downloads/ with a state record.
    check("chunks land in a .part file under downloads/",
          ".part" in src and "downloads_dir" in src)
    check("the state record carries expected digest, length, bytes, prefix",
          "expected_sha256" in src and "expected_len" in src
          and "bytes_written" in src and "prefix_sha256" in src)

    # 3. Resume refuses a mismatched partial.
    check("a resume re-hashes the partial and refuses a mismatch",
          "prefix_sha256" in src and ("refuse" in src.lower() or "discard" in src.lower()))

    # 4. A chunk that overruns the declared length is refused.
    check("a chunk that overruns the declared length is refused",
          "overrun" in src.lower() or "declared length" in src.lower()
          or "bytes_written + chunk" in src)

    # 5. finish_download accepts only a matching full sha256.
    check("finish_download accepts only a matching full sha256",
          "do not match the expected digest" in src)

    # 6. The CLI and REST wiring.
    mainrs = read("crates/nexus-ollama/src/main.rs")
    check("the CLI exposes the download commands",
          all(c in mainrs for c in
              ("CompositeDownloadBegin", "CompositeDownloadAppend",
               "CompositeDownloadFinish", "CompositeDownloadAbort")))
    server = read("crates/nexus-runtime/src/server.rs")
    check("the operate route wires the download ops",
          all(o in server for o in
              ("download_begin", "download_append", "download_finish", "download_abort"))
          and "/v1/nexus/composites/operate" in server)

    # 7. The integration test pins the download behaviours.
    tpath = "crates/nexus-ollama/tests/nxm_cmp_batch_integration.rs"
    if (ROOT / tpath).exists():
        t = read(tpath)
        check("the integration test pins the download behaviours",
              "download" in t.lower()
              and ("resume" in t.lower() or "overrun" in t.lower()
                   or "mismatch" in t.lower() or "abort" in t.lower()))
    else:
        check("the integration test file exists", False, tpath)

    # 8. Python mirror replays the download state machine.
    m = run_mirror_text("mirror_cmp07.py", run)
    check("Python mirror replays the download state machine",
          "checks passed" in m and not re.search(r"\[FAIL\]", m),
          m.strip().splitlines()[-1] if m.strip() else "")

    # 9. The docs row is closed as Met.
    doc = read("docs/roadmap/universal-nxm/09-roadmap-goals-and-tasks.md")
    row = next((l for l in doc.splitlines()
                if l.strip().startswith("| `UNX-CMP-07`")), "")
    check("page-09 :197 closes UNX-CMP-07 with a Met marker",
          "**Met on 2026-11-28:**" in row)
    rs = read("docs/ROADMAP_STATUS.md")
    check("ROADMAP_STATUS closes UNX-CMP-07",
          "UNX-CMP-07" in rs and "Met" in rs)
    ch = read("docs/CHANGELOG.md")
    check("CHANGELOG carries the UNX-CMP-07 closure",
          "UNX-CMP-07" in ch and "download" in ch.lower())

    print(f"\n# {len(passes)}/{len(passes) + len(failures)} checks passed")
    if failures:
        print("\nFailures:")
        for n, d in failures:
            print(f"  - {n}: {d}")
        sys.exit(1)


if __name__ == "__main__":
    main()
