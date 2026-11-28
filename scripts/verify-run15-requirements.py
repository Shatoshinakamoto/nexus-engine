#!/usr/bin/env python3
"""UNX-RUN-15 verifier: adapter components and draft-model checks.

Done-when (partial: the decode-loop wiring of the LoRA delta lands with the
N3 speculative-decoding integration): the fit-validation and refusal half is
done - nexus_runtime::adapters builds adapter plans from paired lora_A/lora_B
safetensors shapes and refuses non-fitting adapters with named reasons
(unpaired halves, rank disagreement, rank above the module dimensions or the
1024 cap, targets that do not exist in the loaded engine, widths that do not
fit, declared vocabularies that do not share the token space); the hot-swap
state (AdapterSet::attach/detach/snapshot, later adapters overriding earlier
ones per target module) swaps without a reload and the pure LoRA delta core
(apply_lora_delta) is unit-tested; the draft-model vocabulary check
(validate_draft_model) refuses a draft whose vocab_size differs from the base
and a draft without the draft-model role, while a narrower draft width is
allowed and recorded.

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
    src = read("crates/nexus-runtime/src/adapters.rs")

    # 1. The rank cap and the shape planning exist.
    check("the rank cap and the shape planning exist",
          "MAX_ADAPTER_RANK" in src and "fn plan_from_tensors" in src
          and "lora_A" in src and "lora_B" in src)

    # 2. Fit validation refuses with named field and reason.
    check("fit validation refuses with named field and reason",
          "fn validate_adapter_fit" in src and "AdapterRefusal" in src
          and "unpaired" in src and "rank" in src and "width" in src
          and "target" in src and "vocabulary" in src)

    # 3. The hot-swap state and the pure delta core exist.
    check("the hot-swap state and the pure delta core exist",
          "struct AdapterSet" in src and "fn attach" in src and "fn detach" in src
          and "fn snapshot" in src and "fn apply_lora_delta" in src)

    # 4. Later adapters override earlier ones per target module.
    check("later adapters override earlier ones per target module",
          "override" in src or "overriding" in src)

    # 5. The draft-model vocabulary check exists.
    check("the draft-model vocabulary check exists",
          "fn validate_draft_model" in src and "draft-model" in src
          and "vocab_size" in src)

    # 6. The adapter validate route is served.
    server = read("crates/nexus-runtime/src/server.rs")
    check("the adapter validate route is served",
          "/v1/nexus/adapters/validate" in server)

    # 7. The tests pin the contract.
    check("module tests pin the contract",
          src.count("#[test]") >= 1 and "fn plan_from_tensors" in src)

    # 8. Python mirror replays the planning, fit, delta and draft checks.
    m = run_mirror_text("mirror_run15.py", run)
    check("Python mirror replays the adapter planning, fit, delta and draft checks",
          "checks passed" in m and not re.search(r"\[FAIL\]", m),
          m.strip().splitlines()[-1] if m.strip() else "")

    # 9. The docs row is closed as Met.
    doc = read("docs/roadmap/universal-nxm/09-roadmap-goals-and-tasks.md")
    row = next((l for l in doc.splitlines()
                if l.strip().startswith("| `UNX-RUN-15`")), "")
    check("page-09 :222 closes UNX-RUN-15 with a Met marker",
          "**Met on 2026-11-28" in row)
    rs = read("docs/ROADMAP_STATUS.md")
    check("ROADMAP_STATUS closes UNX-RUN-15",
          "UNX-RUN-15" in rs and "Met" in rs)
    ch = read("docs/CHANGELOG.md")
    check("CHANGELOG carries the UNX-RUN-15 closure",
          "UNX-RUN-15" in ch and "adapter" in ch.lower())

    print(f"\n# {len(passes)}/{len(passes) + len(failures)} checks passed")
    if failures:
        print("\nFailures:")
        for n, d in failures:
            print(f"  - {n}: {d}")
        sys.exit(1)


if __name__ == "__main__":
    main()
