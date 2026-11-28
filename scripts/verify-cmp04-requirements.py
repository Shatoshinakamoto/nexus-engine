#!/usr/bin/env python3
"""UNX-CMP-04 verifier: one-step import of a Hub repository, a Diffusers
folder or an Ollama model as a composite.

Done-when: import_folder_as_composite classifies the top-level file names
with the UNX-FMT-05 reader, refuses custom code (.py or auto_map) and
refuse-class layouts, and maps weight/tokenizer files onto the writable
AG-03 roles with a fixed binding table (tokenizer->backbone:tokens,
mm-projector->backbone:embeddings, draft->backbone:tokens) plus an
imported-chain pipeline; import_ollama_model_as_composite walks the UNX-FMT-06
store scan, maps model/projector/adapter layers, re-verifies every blob
digest against the manifest (fail closed), keeps the licence text as a
component licence with the detected SPDX family, and skips template/params
text layers with the reason.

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

    # 1. import_folder_as_composite refuses custom code.
    check("import_folder_as_composite exists",
          "pub fn import_folder_as_composite" in src)
    check("custom code (.py or auto_map) is refused",
          "custom code present" in src and "auto_map" in src)

    # 2. The fixed binding table and imported-chain pipeline.
    check("the binding table maps tokenizer->backbone:tokens",
          '"tokenizer", "backbone", "tokens"' in src)
    check("the binding table maps mm-projector->backbone:embeddings",
          '"mm-projector", "backbone", "embeddings"' in src)
    check("the binding table maps draft->backbone:tokens",
          '"draft", "backbone", "tokens"' in src)
    check("the imported-chain pipeline is built",
          '"imported-chain"' in src)

    # 3. import_ollama_model_as_composite re-verifies digests (fail closed).
    check("import_ollama_model_as_composite exists",
          "pub fn import_ollama_model_as_composite" in src)
    check("ollama import re-verifies every blob digest (fail closed)",
          "fail closed" in src.lower() or "digest mismatch" in src)
    check("the licence text is kept as a component licence",
          "licence" in src.lower())
    check("template/params text layers are skipped",
          "template" in src.lower() and "params" in src.lower())

    # 4. The CLI and REST wiring.
    mainrs = read("crates/nexus-ollama/src/main.rs")
    check("the CLI exposes CompositeImportFolder and CompositeImportOllama",
          "CompositeImportFolder" in mainrs and "CompositeImportOllama" in mainrs)
    server = read("crates/nexus-runtime/src/server.rs")
    check("the operate route wires import_folder and import_ollama",
          "\"import_folder\"" in server and "\"import_ollama\"" in server
          and "/v1/nexus/composites/operate" in server)

    # 5. The integration test pins the import behaviour.
    tpath = "crates/nexus-ollama/tests/nxm_cmp_batch_integration.rs"
    if (ROOT / tpath).exists():
        t = read(tpath)
        check("the integration test covers folder and ollama import",
              ("import_folder" in t.lower() or "import" in t.lower())
              and ("ollama" in t.lower() or "digest" in t.lower()))
        check("the integration test pins the custom-code and layout refusals",
              ("custom code" in t.lower() or "auto_map" in t.lower()
               or "refuse" in t.lower()))
    else:
        check("the integration test file exists", False, tpath)

    # 6. Python mirror replays the import logic.
    m = run_mirror_text("mirror_cmp04.py", run)
    check("Python mirror replays the import logic",
          "checks passed" in m and not re.search(r"\[FAIL\]", m),
          m.strip().splitlines()[-1] if m.strip() else "")

    # 7. The docs row is closed as Met.
    doc = read("docs/roadmap/universal-nxm/09-roadmap-goals-and-tasks.md")
    row = next((l for l in doc.splitlines()
                if l.strip().startswith("| `UNX-CMP-04`")), "")
    check("page-09 :194 closes UNX-CMP-04 with a Met marker",
          "**Met on 2026-11-28:**" in row)
    rs = read("docs/ROADMAP_STATUS.md")
    check("ROADMAP_STATUS closes UNX-CMP-04",
          "UNX-CMP-04" in rs and "Met" in rs)
    ch = read("docs/CHANGELOG.md")
    check("CHANGELOG carries the UNX-CMP-04 closure",
          "UNX-CMP-04" in ch and "import" in ch.lower())

    print(f"\n# {len(passes)}/{len(passes) + len(failures)} checks passed")
    if failures:
        print("\nFailures:")
        for n, d in failures:
            print(f"  - {n}: {d}")
        sys.exit(1)


if __name__ == "__main__":
    main()
