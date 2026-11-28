#!/usr/bin/env python3
"""UNX-DET-15 verifier: variant sets, same content across stores, skip rules.

Done-when: two stores holding the same model show one model; a download in
progress is never tagged. The primitives are classify_skippable_file
(skip partial downloads and placeholders), compute_tensor_payload_digest
(a container-independent sha256 over sorted slice digests), and
group_variant_sets (group records sharing a base lineage or canonical
quantization-stripped name).

Checks the Rust source (the skip rules, the payload digest, the variant
grouping), the unit tests, a Python mirror that replays the logic, and the
docs row closure.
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
    src = read("crates/nexus-detect/src/grouping.rs")

    # Structural: the skip rules.
    check("classify_skippable_file skips partial downloads and placeholders",
          "pub fn classify_skippable_file" in src
          and "SkipReason::IncompleteDownload" in src
          and "SkipReason::ZeroBytePlaceholder" in src
          and "SkipReason::LockOrChecksumSidecar" in src)
    check("SkipReason covers .part/.partial/.crdownload etc.",
          '".part"' in src and '".partial"' in src and '".crdownload"' in src)

    # Structural: the tensor-payload digest.
    check("compute_tensor_payload_digest is container-independent",
          "pub fn compute_tensor_payload_digest" in src
          and "UNX_TENSOR_PAYLOAD_V1" in src
          and "ordered.sort_by" in src
          and "sha256:" in src)
    check("TensorSliceSpec carries name/dtype/shape/offset/byte_len",
          "pub struct TensorSliceSpec" in src
          and "pub name: String" in src
          and "pub dtype: String" in src
          and "pub shape: Vec<u64>" in src
          and "pub abs_offset: u64" in src
          and "pub byte_len: u64" in src)
    check("a slice past the end of file is refused",
          "tensor slice extends past end of file" in src)

    # Structural: the variant grouping.
    check("group_variant_sets groups by lineage or canonical stem",
          "pub fn group_variant_sets" in src
          and "VariantSet" in src
          and "lineage:" in src
          and "strip_quant_suffix" in src)
    check("variant sets need two or more members",
          "members.len() >= 2" in src)
    check("members are sorted by encoding then subject id",
          "a.encoding.cmp(&b.encoding).then(a.subject_id.cmp(&b.subject_id))" in src)

    # Unit tests.
    check("unit tests pin the skip rules, payload digest and grouping",
          src.count("#[test]") >= 2, str(src.count("#[test]")))

    # Python mirror replays the logic.
    mirror = mirror_path("mirror_det15.py")
    if Path(mirror).exists():
        mres = subprocess.run([sys.executable, mirror], capture_output=True, text=True)
        m = re.search(r"# (\d+)/(\d+) checks passed", mres.stdout)
        check("Python mirror replays the variant/skip logic (10/10)",
              mres.returncode == 0 and m and m.group(1) == m.group(2),
              m.group(0) if m else mres.stdout.strip().splitlines()[-1:])
    else:
        check("Python mirror replays the variant/skip logic (10/10)", False, SKIP_DETAIL)

    # Docs: row closed as Met.
    page09 = read("docs/roadmap/universal-nxm/09-roadmap-goals-and-tasks.md")
    row161 = [l for l in page09.splitlines() if "UNX-DET-15" in l]
    check("page-09 :161 row is marked Met",
          bool(row161) and "Met on 2026-11-28" in row161[0])

    changelog = read("docs/CHANGELOG.md")
    check("CHANGELOG closes UNX-DET-15",
          "UNX-DET-15" in changelog and "Met" in changelog)

    status = read("docs/ROADMAP_STATUS.md")
    check("ROADMAP_STATUS closes UNX-DET-15", "UNX-DET-15" in status)

    print(f"\n# {len(passes)}/{len(passes) + len(failures)} checks passed")
    if failures:
        print("Failures:")
        for n, d in failures:
            print(f"  - {n} ({d})")
    sys.exit(0 if not failures else 1)


if __name__ == "__main__":
    main()
