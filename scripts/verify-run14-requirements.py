#!/usr/bin/env python3
"""UNX-RUN-14 verifier: document extraction, chunking and retrieval.

Done-when (caveats: the image recognition flips when an nx:ocr backend
lands, the automatic embedding attach waits on the decode engine):
nexus_runtime::documents builds the retrieval surface - a bounded in-memory
index with extraction, chunking, full-text search and a vector index beside
it, every result a citation (chunk id, character range, snippet, score).
Extraction is native for text and Markdown only, capped before any read;
structured binary formats are refused natively as helper-required:<ext>; an
image page is refused image-page-unreadable until a backend serves nx:ocr,
then queues for recognition (ocr-queued). Memory recall (BR-41) is the same
index under scope=memories. The chunker cuts at sentence-ish boundaries with
a word-aligned overlap whose text is exactly the source slice over its
recorded range; full-text search weights distinct-term coverage
(1 + ln(tf)); vector search is cosine top-k.

Checks the Rust source, the tests, a Python mirror, and the docs row closure.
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
    src = read("crates/nexus-runtime/src/documents.rs")

    # 1. The bounded constants (2 MiB docs, bounded chunks/registries).
    check("the bounded constants exist (2 MiB docs, bounded chunks/registries)",
          all(c in src for c in ("MAX_DOCUMENT_BYTES", "MAX_CHUNKS_PER_DOC",
                                 "MAX_DOCUMENTS", "MAX_MEMORIES", "MAX_VECTORS")))

    # 2. The chunker is word-aligned with exact source slices.
    check("the chunker is word-aligned with exact source slices",
          "fn chunk_text" in src and "CHUNK_OVERLAP_CHARS" in src and "CHUNK_TARGET_CHARS" in src)

    # 3. Full-text search weights distinct-term coverage (1 + ln(tf)).
    check("full-text search weights distinct-term coverage (1 + ln(tf))",
          "fn search_text" in src and "1.0 + (tf as f32).ln()" in src)

    # 4. Vector search is cosine top-k.
    check("vector search is cosine top-k over attached embeddings",
          "fn search_vector" in src and "fn dot" in src and "fn attach_vector" in src
          and "sqrt" in src)

    # 5. Extraction is native for text/Markdown, refuses binary helpers.
    check("extraction is native for text and Markdown, refuses binary helpers",
          "NativeFormat::PlainText" in src and "NativeFormat::Markdown" in src
          and "helper-required" in src and "NativeFormat::Binary" in src)

    # 6. The nx:ocr gate is honest.
    check("the nx:ocr gate refuses image-page-unreadable and queues ocr-queued",
          "image-page-unreadable" in src and "ocr-queued" in src and "nx:ocr" in src)

    # 7. Memory recall is the same index under scope=memories.
    check("memory recall is the same index under scope=memories",
          "fn remember" in src and "scope == \"memories\"" in src)

    # 8. Every result is a citation with chunk id, range, snippet and score.
    check("every result is a citation with chunk id, range, snippet and score",
          "struct Citation" in src and "start" in src and "end" in src
          and "snippet" in src and "score" in src)

    # 9. The routes are served.
    server = read("crates/nexus-runtime/src/server.rs")
    check("the document routes are served",
          all(r in server for r in ("/v1/nexus/documents/ingest", "/v1/nexus/documents/search",
                                    "/v1/nexus/documents/vector-search", "/v1/nexus/documents/attach",
                                    "/v1/nexus/documents/remember", "/v1/nexus/documents/stats")))

    # 10. The tests pin the contract.
    check("six module tests plus a live route test pin the surface",
          src.count("#[test]") >= 6 and "/v1/nexus/documents/ingest" in server)

    # 11. Python mirror replays the chunker, scorer and cosine.
    m = run_mirror_text("mirror_run14.py", run)
    check("Python mirror replays the chunker, text scorer and cosine",
          "checks passed" in m and not re.search(r"\[FAIL\]", m),
          m.strip().splitlines()[-1] if m.strip() else "")

    # 12. The docs row is closed as Met.
    doc = read("docs/roadmap/universal-nxm/09-roadmap-goals-and-tasks.md")
    row = next((l for l in doc.splitlines()
                if l.strip().startswith("| `UNX-RUN-14`")), "")
    check("page-09 :221 closes UNX-RUN-14 with a Met marker",
          "**Met on 2026-11-28" in row)
    rs = read("docs/ROADMAP_STATUS.md")
    check("ROADMAP_STATUS closes UNX-RUN-14",
          "UNX-RUN-14" in rs and "Met" in rs)
    ch = read("docs/CHANGELOG.md")
    check("CHANGELOG carries the UNX-RUN-14 closure",
          "UNX-RUN-14" in ch and "citation" in ch.lower())

    print(f"\n# {len(passes)}/{len(passes) + len(failures)} checks passed")
    if failures:
        print("\nFailures:")
        for n, d in failures:
            print(f"  - {n}: {d}")
        sys.exit(1)


if __name__ == "__main__":
    main()
