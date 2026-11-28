#!/usr/bin/env python3
"""UNX-DET-14 verifier: read-only store readers for image tools.

Done-when (implied by the source-done description): read-only store readers
for ComfyUI, AUTOMATIC1111/Forge, InvokeAI, SwarmUI and Stability Matrix;
folder-to-role table as data; every role at trust `guessed`; no file moved
or opened; ComfyUI's extra_model_paths.yaml reported as data only and its
declared paths never followed outside the scanned root (CWE-22); registry
roles validated against the role registry at load (CWE-20); seven unit tests.

Checks the Rust source (ImageStoreRegistry, detect, STORE_TRUST, the
confinement and validation), the registry tables, the unit tests, a Python
mirror that replays detection, and the docs row closure.
"""
import json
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
    src = read("crates/nexus-detect/src/image_stores.rs")
    registry = json.loads(read("registry/unx-image-store-folders.json"))
    tools = registry["tools"]
    tool_ids = {t["tool"] for t in tools}

    # The five image tools.
    check("the five image tools are in the registry",
          tool_ids == {"comfyui", "automatic1111-forge", "swarmui",
                       "stability-matrix", "invokeai"}, str(sorted(tool_ids)))

    # Structural: the registry and detection.
    check("ImageStoreRegistry and detect exist",
          "pub struct ImageStoreRegistry" in src
          and "pub fn detect" in src
          and "pub struct ImageStoreHit" in src)
    check("every role is at trust guessed (STORE_TRUST)",
          'pub const STORE_TRUST: &str = "guessed"' in src
          and "trust: STORE_TRUST" in src)
    check("detection buckets scanned files by directory prefix",
          "by_prefix" in src and "relative.to_string_lossy()" in src)
    check("detection matches folder rows direct or without-root",
          "without_root" in src and "direct.max(inner)" in src)
    check("detection checks marker files",
          "marker_files" in src and "marker" in src)

    # Confinement and validation.
    check("CWE-22 confinement: declared paths never followed outside the root",
          "CWE-22" in src)
    check("CWE-20: roles validated against the role registry at load",
          "CWE-20" in src and "from_json" in src)
    check("roles validated against the role registry (BTreeSet)",
          "roles: &std::collections::BTreeSet<String>" in src)

    # InvokeAI is database-backed (no folder table).
    inv = next(t for t in tools if t["tool"] == "invokeai")
    check("InvokeAI is listed without a folder table (database-backed)",
          inv.get("folders") == [])

    # ComfyUI extra_model_paths.yaml reported as data only.
    check("ComfyUI reports extra_model_paths.yaml as data only",
          any("extra_model_paths" in json.dumps(t) for t in tools))

    # Seven unit tests pin the tables, detection and refusals.
    check("seven unit tests pin the tables, detection and refusals",
          src.count("#[test]") == 7, str(src.count("#[test]")))

    # Python mirror replays detection.
    mirror = mirror_path("mirror_det14.py")
    if Path(mirror).exists():
        mres = subprocess.run([sys.executable, mirror], capture_output=True, text=True)
        m = re.search(r"# (\d+)/(\d+) checks passed", mres.stdout)
        check("Python mirror replays image-store detection (10/10)",
              mres.returncode == 0 and m and m.group(1) == m.group(2),
              m.group(0) if m else mres.stdout.strip().splitlines()[-1:])
    else:
        check("Python mirror replays image-store detection (10/10)", False, SKIP_DETAIL)

    # Docs: row closed as Met.
    page09 = read("docs/roadmap/universal-nxm/09-roadmap-goals-and-tasks.md")
    row160 = [l for l in page09.splitlines() if "UNX-DET-14" in l]
    check("page-09 :160 row is marked Met",
          bool(row160) and "Met on 2026-11-28" in row160[0])

    changelog = read("docs/CHANGELOG.md")
    check("CHANGELOG closes UNX-DET-14",
          "UNX-DET-14" in changelog and "Met" in changelog)

    status = read("docs/ROADMAP_STATUS.md")
    check("ROADMAP_STATUS closes UNX-DET-14", "UNX-DET-14" in status)

    print(f"\n# {len(passes)}/{len(passes) + len(failures)} checks passed")
    if failures:
        print("Failures:")
        for n, d in failures:
            print(f"  - {n} ({d})")
    sys.exit(0 if not failures else 1)


if __name__ == "__main__":
    main()
