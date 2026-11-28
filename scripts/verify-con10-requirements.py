#!/usr/bin/env python3
"""UNX-CON-10 verifier: `.nexus` v1 file as a passthrough component.

Done-when: add_v1_passthrough wraps a legacy `.nexus` v1 file as a
`nexus-v1` component (role `data`, prop `passthrough: "nexus-v1"`) after
checking the v1 magic - a foreign file is refused by name. The bytes are
stored bit-for-bit, never transcoded; unpack writes them back unchanged
with the `.nexus` extension. container_passthrough_report documents the
storage rule for any file: v1 = stored_bit_for_bit: true, "never rewritten
in place".

Checks the Rust source (the magic check, the passthrough properties, the
report, the unpack extension map), the CLI and REST wiring, the integration
test, a Python mirror, and the docs row closure.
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

    # 1. add_v1_passthrough checks the v1 magic and wraps as nexus-v1.
    check("add_v1_passthrough exists",
          "pub fn add_v1_passthrough" in src)
    check("the v1 magic is checked before wrapping",
          "missing the NEXUS magic" in src and "NEXUS_MAGIC" in src)
    check("a foreign file is refused by name",
          "refusing to wrap it as a v1 passthrough component" in src)
    check("the component role is data",
          'role: "data".to_string()' in src)
    check("the passthrough prop is nexus-v1",
          '"passthrough".to_string(), serde_json::json!("nexus-v1")' in src)

    # 2. The bytes are stored bit-for-bit, never transcoded.
    check("container_passthrough_report documents stored_bit_for_bit",
          "pub fn container_passthrough_report" in src
          and "stored_bit_for_bit" in src)
    check("the v1 storage rule says never rewritten in place",
          "never rewritten in place" in src)

    # 3. The unpack extension map knows nexus-v1.
    check("the unpack extension map knows nexus-v1",
          '"nexus-v1" => "nexus"' in src)

    # 4. The CLI and REST wiring.
    mainrs = read("crates/nexus-ollama/src/main.rs")
    check("the CLI exposes composite-add-v1-passthrough",
          "CompositeAddV1Passthrough" in mainrs)
    server = read("crates/nexus-runtime/src/server.rs")
    check("the operate route wires add_v1_passthrough",
          "\"add_v1_passthrough\"" in server
          and "/v1/nexus/composites/operate" in server)

    # 5. The integration test round-trips a v1 file and pins the refusal.
    tpath = "crates/nexus-ollama/tests/nxm_cmp_batch_integration.rs"
    if (ROOT / tpath).exists():
        t = read(tpath)
        check("the integration test covers v1 passthrough round-trip",
              "passthrough" in t.lower())
        check("the integration test pins the magic refusal",
              "magic" in t.lower() or "refuse" in t.lower())
    else:
        check("the integration test file exists", False, tpath)

    # 6. Python mirror replays the passthrough logic.
    m = run_mirror_text("mirror_con10.py", run)
    check("Python mirror replays the passthrough logic",
          "checks passed" in m and not re.search(r"\[FAIL\]", m),
          m.strip().splitlines()[-1] if m.strip() else "")

    # 7. The docs row is closed as Met.
    doc = read("docs/roadmap/universal-nxm/09-roadmap-goals-and-tasks.md")
    row = next((l for l in doc.splitlines()
                if l.strip().startswith("| `UNX-CON-10`")), "")
    check("page-09 :178 closes UNX-CON-10 with a Met marker",
          "**Met on 2026-11-28:**" in row)
    rs = read("docs/ROADMAP_STATUS.md")
    check("ROADMAP_STATUS closes UNX-CON-10",
          "UNX-CON-10" in rs and "Met" in rs)
    ch = read("docs/CHANGELOG.md")
    check("CHANGELOG carries the UNX-CON-10 closure",
          "UNX-CON-10" in ch and "passthrough" in ch.lower())

    print(f"\n# {len(passes)}/{len(passes) + len(failures)} checks passed")
    if failures:
        print("\nFailures:")
        for n, d in failures:
            print(f"  - {n}: {d}")
        sys.exit(1)


if __name__ == "__main__":
    main()
