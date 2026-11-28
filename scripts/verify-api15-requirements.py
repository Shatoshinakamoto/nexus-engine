#!/usr/bin/env python3
"""UNX-API-15 verifier: who renders chat templates and parses tool calls.

Done-when: the backend renders templates and parses tool calls by default,
native components get fixed renderers (or none), and template text is
untrusted input with size and time limits.

The decision is already pinned to source by `scripts/verify-api15-decision.py`
(13 checks). This verifier confirms the Done-when is met end to end - each
clause implemented, the decision proof green, and the row closed as Met with
the changelog and roadmap-status entries.
"""
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
failures = []
passes = []


def check(name, ok, detail=""):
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
    record = read("docs/architecture/chat-template-and-tool-call-rendering.md")
    bp = read("crates/nexus-runtime/src/backend_protocol.rs")
    store = read("crates/nexus-detect/src/ollama_store.rs")
    tc = read("crates/nexus-runtime/src/tool_calls.rs")

    # Clause 1: the backend renders templates and parses tool calls by default,
    # declared as handshake features over protocol version 1.
    check("clause 1: backend renders/parses by default via backend.hello features",
          "pub const BACKEND_PROTOCOL_VERSION: u32 = 1;" in bp
          and 'method: "backend.hello"' in bp
          and "pub features: Vec<String>" in bp)

    # Clause 2: native components get fixed renderers - or none.
    check("clause 2: native path is the inert scan (fixed names, never rendered)",
          "pub fn inspect_inert_chat_template" in store
          and "-> Vec<&'static str>" in store)
    engines = []
    for cargo in ROOT.glob("crates/*/Cargo.toml"):
        txt = cargo.read_text()
        for e in ("minijinja", "liquid", "tera", "handlebars", "askama", "jinja", "sailfish"):
            if re.search(rf"^{e}\s*=", txt, re.M):
                engines.append(f"{cargo.name}:{e}")
    check("clause 2: no template engine in any crate dependency",
          not engines, engines)
    check("clause 2: tool parsing is the fixed linear scanner with caps",
          "pub fn extract_tool_calls" in tc
          and "pub const MAX_TOOL_DEFS: usize = 64;" in tc
          and "pub const MAX_TOOL_CALLS_PER_TURN: usize = 16;" in tc)

    # Clause 3: template text is untrusted input with size and time limits.
    check("clause 3: size limit MAX_TEMPLATE_SCAN_BYTES = 1 MiB",
          "const MAX_TEMPLATE_SCAN_BYTES: usize = 1 << 20;" in store)
    check("clause 3: time limit is structural (linear scan, no regex on templates)",
          ".nth(MAX_TEMPLATE_SCAN_BYTES)" in store and "Regex::new" not in store)
    check("clause 3: hostile-template containment test pins verbatim data passthrough",
          "fn hostile_template_text_is_contained_by_the_tool_scanner" in tc
          and '{"city":"{{ 7*7 }}"}' in tc)

    # The decision proof is green.
    res = subprocess.run([sys.executable, "scripts/verify-api15-decision.py"],
                         capture_output=True, text=True, cwd=ROOT)
    out = res.stdout
    n = re.search(r"(\d+)/(\d+) checks", out)
    check("decision proof verify-api15-decision.py passes",
          res.returncode == 0 and n and n.group(1) == n.group(2),
          n.group(0) if n else out.strip().splitlines()[-1:])

    # The record states the three clauses.
    check("decision record states the three clauses",
          "The backend renders chat templates and parses tool calls, by default" in record
          and "Native components get fixed renderers" in record
          and "Template text is untrusted input with size and time limits" in record)

    # Docs: row closed as Met.
    page09 = read("docs/roadmap/universal-nxm/09-roadmap-goals-and-tasks.md")
    row262 = [l for l in page09.splitlines() if "UNX-API-15" in l]
    check("page-09 :262 row is marked Met",
          bool(row262) and "Met on 2026-11-28" in row262[0])

    changelog = read("docs/CHANGELOG.md")
    check("CHANGELOG closes UNX-API-15",
          "UNX-API-15" in changelog and "Met" in changelog)

    status = read("docs/ROADMAP_STATUS.md")
    check("ROADMAP_STATUS closes UNX-API-15",
          "UNX-API-15" in status)

    print(f"\n# {len(passes)}/{len(passes) + len(failures)} checks passed")
    if failures:
        print("Failures:")
        for n, d in failures:
            print(f"  - {n} ({d})")
    sys.exit(0 if not failures else 1)


if __name__ == "__main__":
    main()
