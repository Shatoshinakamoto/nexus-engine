#!/usr/bin/env python3
"""NTI-58 gate: the Agency `workflow-with-memory` example run against `nexus-catdb mcp`.

Purpose
    Plan row NTI-58 (docs/roadmap/NATIVE-TOOLS-INTEGRATION-PLAN.md) asks that the agency-agents example
    `examples/workflow-with-memory.md` (pinned in third_party/agency-agents) runs against NEXUS. That example
    needs "any MCP server that supports remember, recall, rollback and search". This script plays every memory
    operation the example describes, step by step (Sprint Prioritizer -> UX Researcher -> Backend Architect ->
    Frontend Developer -> Reality Checker -> Growth Hacker -> final Reality Check -> rollback after a failed
    check), through the OFFICIAL MCP Python SDK as the client (a client nobody here wrote), and checks that
    each hand-off finds exactly what the example says it should find. It also restarts the server between
    weeks (sessions time out in the example), checks a read-only server refuses writes, and plants a secret
    in one deliverable to check it is redacted before storage.

    What it does NOT do: drive the tools with a language model. The example's prompts are interpreted by a
    model in real use; that run is PC check NTI-PC-58 (a local model with tool calling). This gate proves the
    server side of the contract.

Inputs
    --catdb   path to the built nexus-catdb binary (trusted: you built it).
    --work    an empty scratch directory (the catdb file is created inside it).
    --out     JSON report path (created with mode "x", never overwrites).

Outputs
    JSON report (checks with pass/fail and small details: counts, version ids, tags; never deliverable text
    beyond fixed fixture strings). Exit 0 when every check passed, 1 otherwise, 2 on bad arguments.

Security
    - Server started with PATH only in its environment (CWE-526, NIST AC-6); argv list, no shell (CWE-78).
    - The planted "secret" is a fixture split in source so scanners do not flag this file; the report never
      prints it, only whether it was found.
    - Run with `python3 -I`.

Dependencies
    mcp (official MCP Python SDK, 2.3.0 measured) and anyio. Test-only, never shipped.
"""

from __future__ import annotations

import argparse
import importlib.metadata
import json
import os
import sys
from typing import Any

import anyio
from mcp.client.session import ClientSession
from mcp.client.stdio import StdioServerParameters, stdio_client

PROJECT = "retroboard"
# Fixture secret, split so secret scanners do not flag this file (never printed).
PLANTED = "postgres://retro:" + "S3cr3t-" + "pw-91x7Qz" + "@db.internal/retro"


def tj(result: Any) -> Any:
    """Return the JSON a tool result carries (its first text item)."""
    for item in getattr(result, "content", []) or []:
        text = getattr(item, "text", None)
        if text is not None:
            try:
                return json.loads(text)
            except ValueError:
                return text
    return None


class Gate:
    """Holds the report and the server parameters."""

    def __init__(self, catdb: str, db: str) -> None:
        self.report: list[dict[str, Any]] = []
        self.catdb = catdb
        self.db = db

    def check(self, name: str, ok: bool, **details: Any) -> None:
        self.report.append({"check": name, "pass": bool(ok), **details})

    def params(self, write: bool) -> StdioServerParameters:
        args = ["--db", self.db, "mcp"] + (["--allow-write"] if write else [])
        # SECURITY: PATH only, so nothing from our environment reaches the server.
        return StdioServerParameters(command=self.catdb, args=args, env={"PATH": os.environ.get("PATH", "/usr/bin:/bin")})

    async def session(self, write: bool, body) -> None:
        async with stdio_client(self.params(write)) as (r, w):
            async with ClientSession(r, w) as s:
                await s.initialize()
                await body(s)


async def call(s: ClientSession, name: str, args: dict[str, Any]) -> tuple[bool, Any]:
    res = await s.call_tool(name, args)
    return bool(res.is_error), tj(res)


def texts(v: Any) -> list[str]:
    return [m["text"] for m in (v or {}).get("memories", [])]


async def run(g: Gate) -> None:
    st: dict[str, Any] = {}

    async def week1(s: ClientSession) -> None:
        tools = {t.name for t in (await s.list_tools()).tools}
        g.check("contract: remember, recall, rollback, search offered", {"remember", "recall", "rollback", "search"} <= tools,
                tools=sorted(tools))
        # Step 1: Sprint Prioritizer remembers the sprint plan tagged sprint-prioritizer, retroboard, sprint-plan.
        e, v = await call(s, "remember", {"content": "RetroBoard sprint plan: W1 auth+boards, W2 cards+votes, W3 polish+landing, W4 launch.",
                                          "tags": ["sprint-prioritizer", PROJECT, "sprint-plan"], "key": f"{PROJECT}/sprint-plan",
                                          "agent": "Sprint Prioritizer"})
        g.check("step 1: sprint plan remembered", not e, version=(v or {}).get("version"))
        # Step 2: UX Researcher (in parallel) remembers the research brief.
        e, v = await call(s, "remember", {"content": "RetroBoard research brief: EasyRetro, Retrium, Parabol; gap = async retros; differentiator = async mode.",
                                          "tags": ["ux-researcher", PROJECT, "research-brief"], "key": f"{PROJECT}/research-brief",
                                          "agent": "UX Researcher"})
        g.check("step 2: research brief remembered", not e)
        # Step 3: Backend Architect recalls the sprint plan and research brief, then stores schema + API spec
        # tagged for the frontend-developer. The first spec is marked known-good (a checkpoint).
        e, v = await call(s, "recall", {"query": "sprint plan research brief", "tags": [PROJECT]})
        got = texts(v)
        g.check("step 3: architect recalls sprint plan AND research brief",
                not e and any("sprint plan" in t for t in got) and any("research brief" in t for t in got), recalled=len(got))
        e, v = await call(s, "remember", {"content": "RetroBoard schema: boards(id, name), columns(id, board_id), cards(id, column_id, text, votes). "
                                          "Config: DATABASE_URL=" + PLANTED,
                                          "tags": ["backend-architect", PROJECT, "schema", "frontend-developer"], "key": f"{PROJECT}/schema"})
        g.check("step 3: schema remembered, planted secret redacted", not e and v.get("redacted", 0) >= 1, redacted=v.get("redacted"))
        e, v = await call(s, "remember", {"content": "RetroBoard API spec v1: POST /boards, GET /boards/:id, POST /cards, POST /cards/:id/vote; WS card:added, vote:cast.",
                                          "tags": ["backend-architect", PROJECT, "api-spec", "frontend-developer", "known-good"],
                                          "key": f"{PROJECT}/api-spec"})
        st["api_v1"] = v.get("version")
        g.check("step 3: API spec v1 remembered", not e, version=st["api_v1"])

    async def week2(s: ClientSession) -> None:
        # New session (the example: sessions time out). Step 4: the Frontend Developer recalls what was tagged for it.
        e, v = await call(s, "recall", {"query": "API spec schema", "tags": [PROJECT, "frontend-developer"]})
        got = texts(v)
        g.check("step 4 (new session): frontend recalls API spec and schema tagged for it",
                not e and len(got) == 2 and any("API spec v1" in t for t in got) and any("schema" in t for t in got), recalled=len(got))
        g.check("step 4: planted secret never comes back", all(PLANTED not in t for t in got))
        await call(s, "remember", {"content": "RetroBoard frontend progress: Board view done with live card:added; Dashboard pending.",
                                   "tags": ["frontend-developer", PROJECT, "progress"], "key": f"{PROJECT}/frontend-progress"})
        # The architect revises the API (v2) during the week.
        e, v = await call(s, "remember", {"content": "RetroBoard API spec v2: cards nested under /columns/:id/cards; votes as a counter column.",
                                          "tags": ["backend-architect", PROJECT, "api-spec", "frontend-developer"], "key": f"{PROJECT}/api-spec"})
        st["api_v2"] = v.get("version")
        g.check("API spec v2 is a new version of the same key", not e and v.get("previous") == st["api_v1"])
        # Step 5: Reality Checker recalls ALL deliverables for the project.
        e, v = await call(s, "recall", {"tags": [PROJECT], "limit": 50})
        got = texts(v)
        g.check("step 5: reality checker sees all 5 deliverables (sprint, brief, schema, API, progress)", not e and len(got) == 5,
                recalled=len(got))
        g.check("step 5: only the current API version is recalled", sum("API spec" in t for t in got) == 1
                and any("API spec v2" in t for t in got))
        await call(s, "remember", {"content": "Reality Checker verdict week 2: NEEDS WORK. Flagged: nested card routes break vote totals; cut Dashboard.",
                                   "tags": ["reality-checker", PROJECT, "verdict", "backend-architect"]})

    async def week3_4(s: ClientSession) -> None:
        # Step 6: Growth Hacker recalls project context and the verdict.
        e, v = await call(s, "recall", {"query": "verdict", "tags": [PROJECT, "verdict"]})
        g.check("step 6: growth hacker recalls the reality checker verdict", not e and len(texts(v)) == 1)
        await call(s, "remember", {"content": "RetroBoard launch plan: Product Hunt Tue, HN Show Wed, r/scrum Thu; track signups and boards/day.",
                                   "tags": ["growth-hacker", PROJECT, "launch-plan"], "key": f"{PROJECT}/launch-plan"})
        # Step 7: final Reality Check recalls all context, verdicts and the launch plan.
        e, v = await call(s, "recall", {"tags": [PROJECT], "limit": 50})
        got = texts(v)
        g.check("step 7: final check sees everything (7 memories incl. verdict and launch plan)", not e and len(got) == 7,
                recalled=len(got))
        # "When QA fails: rollback". The architect recalls the feedback and its previous API spec ...
        e, v = await call(s, "search", {"query": "flagged nested card routes", "tags": [PROJECT]})
        g.check("rollback: architect finds the reality checker's feedback via search",
                not e and any("Flagged" in t for t in texts(v)))
        e, v = await call(s, "search", {"query": "API spec", "tags": ["api-spec"], "include_catdb": False})
        hist = (v or {}).get("memories", [])
        g.check("rollback: search shows both API versions with the current one marked",
                not e and len(hist) == 2 and sum(1 for m in hist if m.get("current")) == 1)
        # ... rolls back to its last known-good schema ...
        e, v = await call(s, "rollback", {"key": f"{PROJECT}/api-spec", "to_tag": "known-good", "agent": "Backend Architect"})
        g.check("rollback: to the known-good checkpoint", not e and v.get("restores") == st["api_v1"], result=v)
        e, v = await call(s, "recall", {"tags": [PROJECT, "frontend-developer", "api-spec"]})
        g.check("rollback: frontend now recalls API v1 again", not e and texts(v)[:1] and "API spec v1" in texts(v)[0])
        # ... and remembers the updated deliverable.
        e, v = await call(s, "remember", {"content": "RetroBoard API spec v3: v1 routes + GET /boards/:id/actions; votes stay per card.",
                                          "tags": ["backend-architect", PROJECT, "api-spec", "frontend-developer"], "key": f"{PROJECT}/api-spec"})
        g.check("rollback: updated deliverable stored as the next version", not e and v.get("version", 0) > st["api_v2"])
        # The rollback itself can be undone (nothing was deleted).
        e, v = await call(s, "rollback", {"key": f"{PROJECT}/api-spec", "to_version": st["api_v2"]})
        g.check("rollback is reversible (back to v2 by version id)", not e and v.get("restores") == st["api_v2"])

    async def readonly(s: ClientSession) -> None:
        tools = {t.name for t in (await s.list_tools()).tools}
        g.check("read-only server does not offer remember/rollback", not ({"remember", "rollback"} & tools))
        res = await s.call_tool("remember", {"content": "x"})
        g.check("read-only server refuses remember", bool(res.is_error))
        e, v = await call(s, "recall", {"tags": [PROJECT], "limit": 50})
        g.check("read-only server still recalls (persistence across 4 server processes)", not e and len(texts(v)) == 7)

    await g.session(True, week1)
    await g.session(True, week2)
    await g.session(True, week3_4)
    await g.session(False, readonly)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--catdb", required=True)
    ap.add_argument("--work", required=True)
    ap.add_argument("--out", required=True)
    a = ap.parse_args()
    if not os.path.isdir(a.work) or os.listdir(a.work):
        print("--work must be an existing empty directory", file=sys.stderr)
        return 2
    g = Gate(os.path.abspath(a.catdb), os.path.join(os.path.abspath(a.work), "memory.catdb"))
    anyio.run(run, g)
    passed = sum(1 for c in g.report if c["pass"])
    out = {"gate": "NTI-58 agency workflow-with-memory", "mcp_sdk": importlib.metadata.version("mcp"),
           "passed": passed, "total": len(g.report), "checks": g.report}
    with open(a.out, "x", encoding="utf-8") as f:
        json.dump(out, f, indent=2)
    for c in g.report:
        print(("PASS " if c["pass"] else "FAIL ") + c["check"])
    print(f"{passed}/{len(g.report)} checks passed")
    return 0 if passed == len(g.report) else 1


if __name__ == "__main__":
    sys.exit(main())
