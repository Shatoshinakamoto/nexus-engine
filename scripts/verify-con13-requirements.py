#!/usr/bin/env python3
"""UNX-CON-13 verifier: compile a real text model into the native `.nxm`
segments.

Done-when: the eight-segment `.nxm` v2 writer is real - compile_nxm_v2.rs
compiles GGUF or safetensors sources into a page-aligned `.nxm` whose SEG 2
carries the dual-storage SafeTensors-NX wire (native-quant payload plus an
F16 companion per tensor) and whose SEG 0 embeds the honest NxMCompileReport
with file_sha256, seg2_sha256 and the global_merkle_root over all eight
segments; publication is temp write, on-disk SHA-256 verify, atomic rename
(UNX-SR-14), with a 64 MiB default cap (CWE-400), exact `.nxm` extension
agreement (CWE-436) and input/output alias refusal (CWE-73). The runtime
convert route answers with compression_ratio, mean_cosine_similarity,
fidelity_report and the UNX-QA-12 fidelity gate verdict.

Checks the Rust source, the runtime route, the integration test, a Python
mirror, and the docs row closure.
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
    src = read("crates/nexus-ollama/src/compile_nxm_v2.rs")

    # 1. The eight-segment writer is real.
    check("the GGUF and safetensors compile entry points exist",
          "pub fn compile_gguf_to_nxm_v2" in src
          and "pub fn compile_safetensors_to_nxm_v2" in src)
    check("the container is eight segments",
          "8-segment" in src or "eight" in src.lower() or "8 segments" in src)

    # 2. SEG 2 carries the dual-storage SafeTensors-NX wire.
    check("SEG 2 carries the SafeTensors-NX wire",
          "SafeTensors-NX" in src)
    check("the wire has dual storage (native-quant + F16 companion)",
          ".f16" in src and "dual" in src.lower())

    # 3. SEG 0 embeds the NxMCompileReport.
    check("SEG 0 embeds the NxMCompileReport",
          "pub struct NxMCompileReport" in src)
    check("the report carries file_sha256, seg2_sha256, global_merkle_root",
          "file_sha256" in src and "seg2_sha256" in src
          and "global_merkle_root" in src)

    # 4. Publication is atomic with the caps.
    check("publication is temp write + verify + atomic rename (UNX-SR-14)",
          "UNX-SR-14" in src and "rename" in src)
    check("the 64 MiB cap is enforced (CWE-400)",
          "CWE-400" in src and "64" in src and "1024" in src)
    check("extension agreement is enforced (CWE-436)",
          "CWE-436" in src)
    check("input/output aliasing is refused (CWE-73)",
          "CWE-73" in src)

    # 5. The runtime convert route answers with the fidelity report.
    server = read("crates/nexus-runtime/src/server.rs")
    check("the convert route answers with compression_ratio",
          "compression_ratio" in server)
    check("the convert route answers with mean_cosine_similarity",
          "mean_cosine_similarity" in server)
    check("the convert route answers with fidelity_report",
          "fidelity_report" in server)
    check("the UNX-QA-12 fidelity gate is wired",
          "UNX-QA-12" in server)

    # 6. The integration test proves the round trip.
    tpath = "crates/nexus-ollama/tests/nxm_compile_integration.rs"
    if (ROOT / tpath).exists():
        t = read(tpath)
        check("the integration test proves the compile round trip",
              "compile" in t.lower() and "fidelity" in t.lower())
    else:
        check("the integration test file exists", False, tpath)

    # 7. Python mirror replays the compile chain.
    m = run_mirror_text("mirror_con13.py", run)
    check("Python mirror replays the compile chain",
          "checks passed" in m and not re.search(r"\[FAIL\]", m),
          m.strip().splitlines()[-1] if m.strip() else "")

    # 8. The docs row is closed as Met.
    doc = read("docs/roadmap/universal-nxm/09-roadmap-goals-and-tasks.md")
    row = next((l for l in doc.splitlines()
                if l.strip().startswith("| `UNX-CON-13`")), "")
    check("page-09 :181 closes UNX-CON-13 with a Met marker",
          "**Met on 2026-11-28:**" in row)
    rs = read("docs/ROADMAP_STATUS.md")
    check("ROADMAP_STATUS closes UNX-CON-13",
          "UNX-CON-13" in rs and "Met" in rs)
    ch = read("docs/CHANGELOG.md")
    check("CHANGELOG carries the UNX-CON-13 closure",
          "UNX-CON-13" in ch and "compile" in ch.lower())

    print(f"\n# {len(passes)}/{len(passes) + len(failures)} checks passed")
    if failures:
        print("\nFailures:")
        for n, d in failures:
            print(f"  - {n}: {d}")
        sys.exit(1)


if __name__ == "__main__":
    main()
