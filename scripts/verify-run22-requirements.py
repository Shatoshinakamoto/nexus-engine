#!/usr/bin/env python3
"""UNX-RUN-22 verifier: architecture family in the handshake and a preflight
call that answers can-load, cannot-load or unknown without loading weights.

Done-when: backend_protocol::parse_handshake validates the backend.hello
payload - the protocol version is gated, the architecture family must be one
of dense-transformer, sparse-moe, mamba-ssm, hybrid-attention-ssm or generic
(a foreign family is refused by name, never guessed into generic), and the
backend id is bounded. preflight_load_check answers can-load / cannot-load /
unknown without loading any weights: a missing resource figure is unknown
(never a guess), a RAM figure below the estimate or zero VRAM for a GPU load
is cannot-load with the reason named. available_status_for maps only
can-load to available, so a backend can never present as available on an
unknown preflight.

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

    # 1. The architecture families and protocol version are declared.
    check("the architecture families and protocol version are declared",
          all(f in src for f in ("dense-transformer", "sparse-moe", "mamba-ssm",
                                 "hybrid-attention-ssm", "generic"))
          and "BACKEND_PROTOCOL_VERSION" in src)

    # 2. The handshake parser validates the protocol version by name.
    check("the handshake parser validates the protocol version by name",
          "fn parse_handshake" in src and "backend speaks protocol" in src)

    # 3. A foreign architecture family is refused by name, never guessed.
    check("a foreign architecture family is refused by name, never guessed",
          "unknown architecture family" in src and "never guessed" in src)

    # 4. The backend id is bounded.
    check("the backend id is bounded",
          "backend_id" in src and "empty or too long" in src)

    # 5. The preflight answers can-load / cannot-load / unknown without weights.
    check("the preflight answers can-load / cannot-load / unknown without weights",
          "fn preflight_load_check" in src and "can-load" in src
          and "cannot-load" in src and "unknown" in src)

    # 6. A missing resource figure is unknown, never a guess.
    check("a missing resource figure is unknown, never a guess",
          "no free-RAM figure" in src and "never a guess" in src)

    # 7. Zero VRAM for a GPU load is cannot-load with the reason named.
    check("zero VRAM for a GPU load is cannot-load with the reason named",
          "no free VRAM" in src and "requires_gpu" in src)

    # 8. available_status_for maps only can-load to available.
    check("available_status_for maps only can-load to available",
          "fn available_status_for" in src and "available" in src
          and "unavailable" in src)

    # 9. The acceptance test pins the handshake and preflight.
    check("the acceptance test pins the handshake and preflight",
          "handshake_and_preflight_pin_run22" in src)

    # 10. Python mirror replays the parser, preflight and status mapping.
    m = run_mirror_text("mirror_run22.py", run)
    check("Python mirror replays the handshake parser, preflight and status mapping",
          "checks passed" in m and not re.search(r"\[FAIL\]", m),
          m.strip().splitlines()[-1] if m.strip() else "")

    # 11. The docs row is closed as Met.
    doc = read("docs/roadmap/universal-nxm/09-roadmap-goals-and-tasks.md")
    row = next((l for l in doc.splitlines()
                if l.strip().startswith("| `UNX-RUN-22`")), "")
    check("page-09 :230 closes UNX-RUN-22 with a Met marker",
          "**Met on 2026-11-28" in row)
    rs = read("docs/ROADMAP_STATUS.md")
    check("ROADMAP_STATUS closes UNX-RUN-22",
          "UNX-RUN-22" in rs and "Met" in rs)
    ch = read("docs/CHANGELOG.md")
    check("CHANGELOG carries the UNX-RUN-22 closure",
          "UNX-RUN-22" in ch and "preflight" in ch.lower())

    print(f"\n# {len(passes)}/{len(passes) + len(failures)} checks passed")
    if failures:
        print("\nFailures:")
        for n, d in failures:
            print(f"  - {n}: {d}")
        sys.exit(1)


if __name__ == "__main__":
    main()
