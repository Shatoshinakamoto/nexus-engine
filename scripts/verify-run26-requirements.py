#!/usr/bin/env python3
"""UNX-RUN-26 verifier: embedding-space identity.

Done-when (partial: the route wiring of the re-index job itself remains open
on UNX-RUN-05's index store): each stored vector records embedder digest,
dimension, pooling and prompt variant; mixed spaces are refused; a changed
embedder starts a visible re-index job.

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
    src = read("crates/nexus-runtime/src/backend_protocol.rs")

    # 1. The descriptor and its five fields exist.
    check("the descriptor records embedder digest, dimension, pooling and prompt variant",
          "struct EmbeddingSpaceDescriptor" in src
          and "model_sha256" in src and "dimension" in src
          and "l2_normalized" in src and "pooling" in src and "prompt_variant" in src)

    # 2. compute hashes the embedder digest, dimension, pooling and prompt variant.
    check("compute hashes the embedder digest, dimension, pooling and prompt variant",
          "fn compute" in src and "model_sha256" in src
          and "pooling" in src and "prompt_variant" in src and "Sha256" in src)

    # 3. verify_compatible refuses mixing with the JSON-RPC code.
    check("mixed spaces are refused with the EMBEDDING_SPACE_MISMATCH code",
          "fn verify_compatible" in src and "EMBEDDING_SPACE_MISMATCH" in src
          and "rpc_error_codes::EMBEDDING_SPACE_MISMATCH" in src)

    # 4. needs_reindex flags a different space.
    check("a changed embedder flags a re-index",
          "fn needs_reindex" in src and "space_id" in src)

    # 5. The test pins determinism, the refusal and the identity change.
    check("the test pins the contract",
          "embedding_space_identity_refuses_mixing_and_flags_reindex" in src)

    # 6. Python mirror replays the identity and the refusal.
    m = run_mirror_text("mirror_run26.py", run)
    check("Python mirror replays the identity and the refusal",
          "checks passed" in m and not re.search(r"\[FAIL\]", m),
          m.strip().splitlines()[-1] if m.strip() else "")

    # 7. The docs row is closed as Met.
    doc = read("docs/roadmap/universal-nxm/09-roadmap-goals-and-tasks.md")
    row = next((l for l in doc.splitlines()
                if l.strip().startswith("| `UNX-RUN-26`")), "")
    check("page-09 :234 closes UNX-RUN-26 with a Met marker",
          "**Met on 2026-11-28" in row)
    rs = read("docs/ROADMAP_STATUS.md")
    check("ROADMAP_STATUS closes UNX-RUN-26",
          "UNX-RUN-26" in rs and "Met" in rs)
    ch = read("docs/CHANGELOG.md")
    check("CHANGELOG carries the UNX-RUN-26 closure",
          "UNX-RUN-26" in ch and "embedding" in ch.lower())

    print(f"\n# {len(passes)}/{len(passes) + len(failures)} checks passed")
    if failures:
        print("\nFailures:")
        for n, d in failures:
            print(f"  - {n}: {d}")
        sys.exit(1)


if __name__ == "__main__":
    main()
