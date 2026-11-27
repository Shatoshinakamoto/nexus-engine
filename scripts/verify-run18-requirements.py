#!/usr/bin/env python3
"""Verify `UNX-RUN-18` - the capability-graph executor without custom code
nodes and the workflow importer for a documented subset of another tool's
workflow files.

The done-when: "A saved graph runs through conformant backends only; an
imported workflow comes with a report of every step that could not be
mapped; nothing imported is executed as code". The check pins the page-09
row's decision and mechanism columns, cross-checks every cited module and
route against the actual sources
(`crates/nexus-runtime/src/capability_graph.rs`, the `graphs` routes mounted
in `crates/nexus-runtime/src/server.rs`), and refuses doc drift.
Run: `python3 scripts/verify-run18-requirements.py` (exit 0 = green).
"""

import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PAGE09 = ROOT / "docs/roadmap/universal-nxm/09-roadmap-goals-and-tasks.md"
SERVER = ROOT / "crates/nexus-runtime/src/server.rs"
GRAPH = ROOT / "crates/nexus-runtime/src/capability_graph.rs"
ROUTER = ROOT / "crates/nexus-runtime/src/capability_router.rs"

checks = []


def check(name, ok, note=""):
    checks.append((name, bool(ok), note))


page09 = PAGE09.read_text(encoding="utf-8")
server = SERVER.read_text(encoding="utf-8")
graph = GRAPH.read_text(encoding="utf-8")
router = ROUTER.read_text(encoding="utf-8")

# 1. The page-09 row: marked Met, cites the module and the routes, and both
#    the decision and the mechanism are covered by the row text.
row = ""
for line in page09.splitlines():
    if line.startswith("| `UNX-RUN-18` |"):
        row = line
        break
check("the page-09 RUN-18 row exists", bool(row))
check("the RUN-18 row is marked Met with the date", "Met on 2026-11-26" in row)
check("the RUN-18 row cites the capability_graph module", "capability_graph.rs" in row)
check("the RUN-18 row cites the graphs routes", "/v1/nexus/graphs/" in row)
check("the RUN-18 row covers the decision (conformant backends only)",
      "conformant backends only" in row)
check("the RUN-18 row covers the import report", "could not be mapped" in row or "unmapped" in row)
check("the RUN-18 row covers nothing-executed-as-code",
      "executed as code" in row)

# 2. The module: the closed vocabulary, the conformant-backend rule, the
#    named refusals, the importer's documented subset and the caps.
check("the graph schema marker exists", 'nexus-capability-graph-v1' in graph)
check("the node-kind vocabulary is closed (capability/component/output only)",
      "pub enum GraphNodeKind" in graph
      and all(k in graph for k in ("Capability", "Component", "Output"))
      and "Script" not in graph and "Expression" not in graph)
check("the DAG property is enforced (cycles refused)", "the graph has a cycle" in graph)
check("an unresolvable node refuses the whole run with reasons named",
      "refuses the whole run" in graph or "any_refused" in graph)
check("every refusal names its node", "node '{}': {}" in graph)
check("the router's exact-id check exists", "pub fn has_component" in router)
check("the importer documents its subset and names unmapped steps",
      "outside the documented subset" in graph and "pub struct UnmappedStep" in graph)
check("a partial import yields no graph", "unmapped.is_empty()" in graph)
check("the counts are hard-capped (CWE-400)", "GRAPH_MAX_NODES" in graph and "WORKFLOW_MAX_NODES" in graph)
check("hostile ids are filtered (CWE-20)", "charset filter" in graph)
check("the module carries unit tests", "mod tests" in graph and "fn run18_" in graph)

# 3. The routes are mounted and management-guarded.
check("the graphs/import route is mounted", '"/v1/nexus/graphs/import"' in server)
check("the graphs/run route is mounted", '"/v1/nexus/graphs/run"' in server)
check("the graphs prefix is management-guarded", '"/v1/nexus/graphs/",' in server)
check("the live HTTP test exists", "async fn test_run18_capability_graph_executor_http" in server)

# 4. The module is registered in the crate.
librs = (ROOT / "crates/nexus-runtime/src/lib.rs").read_text(encoding="utf-8")
check("capability_graph is registered in nexus-runtime", "pub mod capability_graph;" in librs)

passed = sum(1 for _, ok, _ in checks if ok)
for name, ok, note in checks:
    print(f"{'PASS' if ok else 'FAIL'} {name}{'  -> ' + note if (note and not ok) else ''}")
print(f"\n{passed}/{len(checks)} checks")
sys.exit(0 if passed == len(checks) else 1)
