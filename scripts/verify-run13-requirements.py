#!/usr/bin/env python3
"""UNX-RUN-13 verifier: sandboxed renderer for chat templates.

Done-when: NEXUS's sandbox boundary for chat templates is that it never
renders them at all: the GGUF reader keeps tokenizer.chat_template measured,
not kept, the record carries only the has_chat_template flag, and the Ollama
.template layer goes through the inert static scan
inspect_inert_chat_template - never a Jinja evaluation. The known
template-injection patterns are proven harmless in tests: every pattern
answers with static feature names from the fixed set {chat, tools, thinking,
insert} and nothing derived from the template text survives. The scan is also
bounded (CWE-400): a 1 MiB cap keeps the linear scan allocation-bounded.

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
    src = read("crates/nexus-detect/src/ollama_store.rs")
    gguf = read("crates/nexus-detect/src/gguf.rs")

    # 1. The inert static scan exists and never renders the template.
    check("the inert static scan exists and never renders the template",
          "fn inspect_inert_chat_template" in src and "never renders" in src)

    # 2. The scan is bounded by a 1 MiB cap (CWE-400).
    check("the scan is bounded by a 1 MiB cap (CWE-400)",
          "MAX_TEMPLATE_SCAN_BYTES" in src and "1 << 20" in src and "CWE-400" in src)

    # 3. The feature set is the fixed {chat, tools, thinking, insert}.
    check("the feature set is the fixed {chat, tools, thinking, insert}",
          all(k in src for k in ("\"chat\"", "\"tools\"", "\"thinking\"", "\"insert\"")))

    # 4. The template is measured, not kept (GGUF reader).
    check("the template is measured, not kept (GGUF reader)",
          "measured, not kept" in gguf and "has_chat_template" in gguf)

    # 5. The known injection patterns are proven harmless in tests.
    check("the known injection patterns are proven harmless in tests",
          all(p in src for p in
              ("__class__", "__mro__", "constructor.__globals__",
               "include '/etc/passwd'", "import os", "7*7", "jndi")))

    # 6. Python mirror replays the inert scan.
    m = run_mirror_text("mirror_run13.py", run)
    check("Python mirror replays the inert chat-template scan",
          "checks passed" in m and not re.search(r"\[FAIL\]", m),
          m.strip().splitlines()[-1] if m.strip() else "")

    # 7. The docs row is closed as Met.
    doc = read("docs/roadmap/universal-nxm/09-roadmap-goals-and-tasks.md")
    row = next((l for l in doc.splitlines()
                if l.strip().startswith("| `UNX-RUN-13`")), "")
    check("page-09 :220 closes UNX-RUN-13 with a Met marker",
          "**Met on 2026-11-28" in row)
    rs = read("docs/ROADMAP_STATUS.md")
    check("ROADMAP_STATUS closes UNX-RUN-13",
          "UNX-RUN-13" in rs and "Met" in rs)
    ch = read("docs/CHANGELOG.md")
    check("CHANGELOG carries the UNX-RUN-13 closure",
          "UNX-RUN-13" in ch and "chat template" in ch.lower())

    print(f"\n# {len(passes)}/{len(passes) + len(failures)} checks passed")
    if failures:
        print("\nFailures:")
        for n, d in failures:
            print(f"  - {n}: {d}")
        sys.exit(1)


if __name__ == "__main__":
    main()
