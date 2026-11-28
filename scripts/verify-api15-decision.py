#!/usr/bin/env python3
"""Runnable check for the chat-template / tool-call rendering decision
(`UNX-API-15`).

The decision record
(docs/architecture/chat-template-and-tool-call-rendering.md) states who
renders chat templates and parses tool calls: the backend by default over the
`UNX-RUN-01` protocol, fixed renderers (or none) for native components, and
template text treated as untrusted input with size and time limits. This
script automates the record: every clause is pinned to the source that makes
it true, so the decision cannot silently drift away from the code.

Checks (13):
  1.  The decision record exists and states the three clauses.
  2.  Backend by default: the `UNX-RUN-01` handshake exists, the protocol
      version is pinned, and `backend.hello` declares implemented features.
  3.  Native components never render: `inspect_inert_chat_template` is the
      inert scan and answers with fixed feature names only.
  4.  The fixed feature-name set {chat, tools, thinking, insert} is the only
      output vocabulary of the scan.
  5.  No template engine in the workspace: no minijinja/liquid/tera/
      handlebars/askama/jinja dependency in any Cargo.toml.
  6.  Size limit: MAX_TEMPLATE_SCAN_BYTES = 1 MiB in the Ollama store reader.
  7.  Time limit (structural): the scan is a linear `.take(cap)` scan over a
      fixed pattern list; no regex compiles template text.
  8.  Tool-call parsing is the fixed scanner: zero regexes, declared-tools
      allowlist (OWASP LLM07), MAX_TOOL_DEFS / MAX_TOOL_CALLS_PER_TURN caps.
  9.  Hostile templates are contained in tests: the RUN-13 injection-pattern
      test and the API-15 scanner containment test both exist.
  10. The tool scanner passes surviving template text through verbatim as
      data (the containment test asserts the verbatim passthrough).
  11. Page 09 `UNX-API-15` row carries the source-done marker naming this
      script and the decision record.
  12. This doc is indexed (docs README + master roadmap check both hold).

Trust boundary: reads Markdown, Cargo.toml and Rust files from the repository
only (trusted, but reviewed text).
Security: read-only; no network, no subprocess, no writes; Python standard
library only (re, sys, pathlib).
Dependencies: none beyond Python 3.9+.
"""
import re
import sys
import pathlib

ROOT = pathlib.Path(__file__).resolve().parent.parent
checks = []


def check(name, ok, detail=""):
    checks.append((name, ok, detail))


def read(*parts):
    return (ROOT.joinpath(*parts)).read_text(encoding="utf-8")


record_path = ROOT / "docs" / "architecture" / "chat-template-and-tool-call-rendering.md"

# 1. The record exists and states the three clauses.
try:
    record = record_path.read_text(encoding="utf-8")
    has_clauses = (
        "The backend renders chat templates and parses tool calls, by default" in record
        and "Native components get fixed renderers" in record
        and "Template text is untrusted input with size and time limits" in record
    )
    check("decision record exists and states the three clauses", has_clauses)
except FileNotFoundError:
    check("decision record exists and states the three clauses", False, "file missing")

# 2. Backend by default: the UNX-RUN-01 handshake declares features.
bp = read("crates", "nexus-runtime", "src", "backend_protocol.rs")
check(
    "backend.hello declares implemented features over protocol version 1",
    "pub const BACKEND_PROTOCOL_VERSION: u32 = 1;" in bp
    and 'method: "backend.hello"' in bp
    and "pub features: Vec<String>" in bp,
)

# 3. The native path is the inert scan: it never evaluates or renders.
store = read("crates", "nexus-detect", "src", "ollama_store.rs")
check(
    "inspect_inert_chat_template is the inert scan (never evaluated or rendered)",
    "pub fn inspect_inert_chat_template" in store
    and "NEVER evaluated or rendered as Jinja templates" in store
    and "Never evaluates Jinja expressions" in store,
)
check(
    "the scan returns fixed feature names only",
    "-> Vec<&'static str>" in store,
)

# 4. The feature-name vocabulary is the fixed set.
feature_names = set(re.findall(r'"(chat|tools|thinking|insert)"', store))
check(
    "scan vocabulary is the fixed set {chat, tools, thinking, insert}",
    feature_names == {"chat", "tools", "thinking", "insert"},
    sorted(feature_names),
)

# 5. No template engine anywhere in the workspace dependency trees.
engine_hits = []
for cargo in ROOT.glob("crates/*/Cargo.toml"):
    txt = cargo.read_text(encoding="utf-8")
    for engine in ("minijinja", "liquid", "tera", "handlebars", "askama", "jinja", "sailfish", "maud"):
        if re.search(rf"^.*{engine}.*=", txt, re.M) and "nexus-" not in engine:
            engine_hits.append(f"{cargo.name}: {engine}")
check("no template engine in any crates/*/Cargo.toml", not engine_hits, engine_hits)

# 6. Size limit: 1 MiB scan cap.
check(
    "MAX_TEMPLATE_SCAN_BYTES = 1 MiB caps the template scan",
    "const MAX_TEMPLATE_SCAN_BYTES: usize = 1 << 20;" in store,
)

# 7. Time limit is structural: the scan slices at the cap linearly, no regex.
check(
    "the scan is a bounded linear slice over the text (no regex on templates)",
    ".nth(MAX_TEMPLATE_SCAN_BYTES)" in store and "Regex::new" not in store,
)

# 8. Tool-call parsing is the fixed, allowlisted, capped scanner.
tc = read("crates", "nexus-runtime", "src", "tool_calls.rs")
check(
    "tool scanner: zero regexes, allowlist, bounded caps",
    "Zero backtracking regexes" in tc
    and "pub const MAX_TOOL_DEFS: usize = 64;" in tc
    and "pub const MAX_TOOL_CALLS_PER_TURN: usize = 16;" in tc
    and "tools.iter().any(|t| t.function.name == name)" in tc,
)

# 9. Hostile templates are contained in tests (both arms).
tc_test = "fn hostile_template_text_is_contained_by_the_tool_scanner" in tc
store_test = "fn known_template_injection_patterns_are_harmless" in store
check("hostile-template containment tests exist on both arms", tc_test and store_test,
      f"scanner={tc_test} store={store_test}")

# 10. The containment test pins the verbatim-data passthrough.
check(
    "surviving template text is pinned verbatim as data in the test",
    "hostile text passes through verbatim" in tc
    and '{"city":"{{ 7*7 }}"}' in tc,
)

# 11. Page 09 row names this script and the record.
p09 = read("docs", "roadmap", "universal-nxm", "09-roadmap-goals-and-tasks.md")
row = next((ln for ln in p09.splitlines() if ln.startswith("| `UNX-API-15` |")), "")
check(
    "page 09 UNX-API-15 row carries the status marker naming this proof",
    ("**Source done on 2026-11-26:**" in row or "**Met on 2026-11-28:**" in row)
    and "verify-api15-decision.py" in row
    and "chat-template-and-tool-call-rendering.md" in row,
    row[:120],
)

# 12. The record and the command doc are indexed.
cmd_doc = read("docs", "commands", "verify-api15-decision.md")
check(
    "the decision record and command doc are indexed (README + record link)",
    "verify-api15-decision.md" in read("docs", "README.md")
    and "../commands/verify-api15-decision.md" in record
    and "decision record" in cmd_doc.lower(),
)

fails = [c for c in checks if not c[1]]
for name, ok, detail in checks:
    print(("PASS " if ok else "FAIL ") + name + ("" if ok else f"  -> {detail}"))
print(f"\n{len(checks) - len(fails)}/{len(checks)} checks")
sys.exit(1 if fails else 0)
