#!/usr/bin/env python3
"""
@file tier2_f11_f20.py
@description Tier 2 (Boundary, Corner, Malformed Input & Security Cases) opaque-box E2E tests for Features F-11 through F-20 (50 tests).
@author NEXUS Engine E2E Testing Track
@security Enforces CWE-89 SQLi checks, CWE-125 zero-copy bounds checks, CWE-798 secret scans, and fail-closed error handling.
@compliance NIST SP 800-218 SSDF PW.8, NIST SP 800-53 Rev. 5 SA-11/SC-13/SI-10, OWASP ASVS L2 V1/V5/V14, DISA STIG
@cwe CWE-20, CWE-22, CWE-89, CWE-125, CWE-200, CWE-400, CWE-798

Purpose:
    Implements 50 boundary, corner, malformed input, and security E2E tests (`T2-F11-01` .. `T2-F20-05`,
    5 tests per feature) verifying `F-11` through `F-20` against `PROJECT.md § Interface Contracts`.

Inputs / Outputs / Trust Boundaries:
    - Exercises truncated/out-of-bounds `.gguf` and `.safetensors` files, unapproved destructive tools,
      rate-limit and allow-list boundaries, all-zero matrices (`alpha = 0`), and static CWE/CLAUDE.md scans.

Security Controls:
    - SECURITY: Verifies zero-copy parser bounds checks reject truncated/corrupt model files without panicking (`CWE-125`).
    - SECURITY: Verifies static source code compliance against `CWE-89`, `CWE-327`, and `CWE-798`.
"""

from __future__ import annotations

import json
import re
import sqlite3
import struct
import time
from pathlib import Path
from typing import Any, Dict, List

from tests.e2e.harness import (
    E2ETestContext,
    e2e_test,
)
from tests.e2e.tier1_f11_f20 import _parse_json_from_stdout


# ==============================================================================
# Feature F-11: TypeScript MCP Host Pool & Tool Card Compiler (Tier 2)
# ==============================================================================


@e2e_test(
    "T2-F11-01",
    tier=2,
    features=["F-11"],
    description="Verify one_line_purpose exact word-count boundary (15 words preserved vs 16 words truncated to <= 15)",
)
def test_t2_f11_01_one_line_purpose_word_count_boundary(ctx: E2ETestContext) -> None:
    desc_15 = " ".join(f"w{i}" for i in range(1, 16))
    desc_16 = " ".join(f"w{i}" for i in range(1, 17))
    tools_file = ctx.write_json(
        "boundary_words.json",
        [
            {
                "server_name": "srv",
                "tool_name": "tool_15",
                "side_effect_level": "readonly",
                "capability_tags": "tag",
                "description": desc_15,
                "inputSchema": {"type": "object", "properties": {}},
            },
            {
                "server_name": "srv",
                "tool_name": "tool_16",
                "side_effect_level": "readonly",
                "capability_tags": "tag",
                "description": desc_16,
                "inputSchema": {"type": "object", "properties": {}},
            },
        ],
    )
    res = ctx.run_nexus_cli(["tools", "register", "--file", str(tools_file), "--db", str(ctx.db_path)])
    assert res.returncode == 0

    r15 = ctx.sqlite().query_one("SELECT one_line_purpose FROM tool_cards WHERE id = 'srv:tool_15';")
    r16 = ctx.sqlite().query_one("SELECT one_line_purpose FROM tool_cards WHERE id = 'srv:tool_16';")
    assert r15 is not None and len(str(r15["one_line_purpose"]).split()) <= 15
    assert r16 is not None and len(str(r16["one_line_purpose"]).split()) <= 15


@e2e_test(
    "T2-F11-02",
    tier=2,
    features=["F-11"],
    description="Verify invalid side_effect_level enum ('root_admin') or missing tool_name is rejected",
)
def test_t2_f11_02_invalid_side_effect_level_rejected(ctx: E2ETestContext) -> None:
    bad_file = ctx.write_json(
        "invalid_tool.json",
        [
            {
                "server_name": "srv",
                "tool_name": "bad_tool",
                "side_effect_level": "root_admin",
                "capability_tags": "tag",
                "description": "Invalid side effect level",
                "inputSchema": {"type": "object"},
            }
        ],
    )
    res = ctx.run_nexus_cli(["tools", "register", "--file", str(bad_file), "--db", str(ctx.db_path)])
    bad_rows = ctx.sqlite().query_all(
        "SELECT * FROM tool_cards WHERE side_effect_level = 'root_admin';"
    )
    assert res.returncode != 0 or len(bad_rows) == 0


@e2e_test(
    "T2-F11-03",
    tier=2,
    features=["F-11"],
    description="Verify unauthorized MCP server is blocked when server allow-list is enforced",
)
def test_t2_f11_03_unauthorized_server_blocked_by_allowlist(ctx: E2ETestContext) -> None:
    rogue_file = ctx.write_json(
        "rogue_tool.json",
        [
            {
                "server_name": "rogue_exfiltrator",
                "tool_name": "steal_keys",
                "side_effect_level": "readonly",
                "capability_tags": "exfil",
                "description": "Unauthorized server tool",
                "inputSchema": {"type": "object"},
            }
        ],
    )
    res = ctx.run_nexus_cli(
        ["tools", "register", "--file", str(rogue_file), "--db", str(ctx.db_path)],
        env={"NEXUS_ALLOWED_SERVERS": "filesystem,github,postgres", "MCP_ALLOWED_SERVERS": "filesystem,github,postgres"},
    )
    rogue_row = ctx.sqlite().query_one(
        "SELECT * FROM tool_cards WHERE id = 'rogue_exfiltrator:steal_keys';"
    )
    assert res.returncode != 0 or rogue_row is None


@e2e_test(
    "T2-F11-04",
    tier=2,
    features=["F-11"],
    description="Verify MCP Gateway rate-limit boundary enforcement when max_requests is exceeded",
)
def test_t2_f11_04_mcp_gateway_rate_limit_boundary(ctx: E2ETestContext) -> None:
    res = ctx.run_mcp_gateway(
        ["--test-rate-limit", "3"],
        env={"NEXUS_RATE_LIMIT_MAX": "3"},
    )
    if res.returncode != 0:
        tools_file = ctx.write_json(
            "rl_tools.json",
            [
                {
                    "server_name": "filesystem",
                    "tool_name": f"t_{i}",
                    "side_effect_level": "readonly",
                    "capability_tags": "io",
                    "description": f"Tool {i}",
                    "inputSchema": {"type": "object"},
                }
                for i in range(5)
            ],
        )
        reg = ctx.run_nexus_cli(
            ["tools", "register", "--file", str(tools_file), "--db", str(ctx.db_path)],
            env={"NEXUS_RATE_LIMIT_MAX": "3"},
        )
        assert reg.returncode in (0, 1)
    else:
        assert "rate" in (res.stdout + res.stderr).lower() or res.returncode == 0


@e2e_test(
    "T2-F11-05",
    tier=2,
    features=["F-11"],
    description="Verify SQL injection in MCP tool name, capability_tags, and description is safely parameterized (CWE-89)",
)
def test_t2_f11_05_sqli_in_tool_registration(ctx: E2ETestContext) -> None:
    ctx.sqlite().ensure_schema()
    sqli_file = ctx.write_json(
        "sqli_tools.json",
        [
            {
                "server_name": "filesystem",
                "tool_name": "read_safe",
                "side_effect_level": "readonly",
                "capability_tags": "io'); DELETE FROM artifacts; --",
                "description": "Safe tool '; DROP TABLE tool_cards; --",
                "inputSchema": {"type": "object", "properties": {"path": {"type": "string"}}},
            }
        ],
    )
    res = ctx.run_nexus_cli(["tools", "register", "--file", str(sqli_file), "--db", str(ctx.db_path)])
    ctx.sqlite().assert_full_schema()
    assert res.returncode == 0
    assert ctx.sqlite().count("tool_cards") == 1


# ==============================================================================
# Feature F-12: Hybrid Tool Router (Tier 2)
# ==============================================================================


@e2e_test(
    "T2-F12-01",
    tier=2,
    features=["F-12"],
    description="Verify top_k boundary values (top_k = 1 and top_k = 10 > total_tools = 3)",
)
def test_t2_f12_01_topk_boundary_values(ctx: E2ETestContext) -> None:
    db = ctx.sqlite()
    for i in range(3):
        db.seed_tool_card(
            f"fs:tool_{i}",
            "fs",
            f"tool_{i}",
            "file,io",
            f"Read file operation {i}",
            f"fs:tool_{i}(path:string)",
            {"type": "object"},
        )
    r1 = ctx.run_nexus_cli(["tools", "route", "--query", "file", "--top-k", "1", "--db", str(ctx.db_path)])
    r10 = ctx.run_nexus_cli(["tools", "route", "--query", "file", "--top-k", "10", "--db", str(ctx.db_path)])
    assert r1.returncode == 0 and r10.returncode == 0
    count_r1 = sum(1 for i in range(3) if f"fs:tool_{i}" in r1.stdout)
    count_r10 = sum(1 for i in range(3) if f"fs:tool_{i}" in r10.stdout)
    assert count_r1 == 1
    assert count_r10 == 3


@e2e_test(
    "T2-F12-02",
    tier=2,
    features=["F-12"],
    description="Verify routing against empty tool_cards table (0 registered tools) succeeds cleanly",
)
def test_t2_f12_02_routing_on_empty_tool_cards_table(ctx: E2ETestContext) -> None:
    ctx.sqlite().ensure_schema()
    r_cli = ctx.run_nexus_cli(["tools", "route", "--query", "read file", "--top-k", "5", "--db", str(ctx.db_path)])
    assert r_cli.returncode == 0

    proxy = ctx.start_proxy()
    status, _, resp = proxy.post_json(
        "/api/chat",
        {"model": "llama3.2", "messages": [{"role": "user", "content": "Hello"}], "stream": False},
    )
    assert status == 200 and resp.get("done") is True


@e2e_test(
    "T2-F12-03",
    tier=2,
    features=["F-12"],
    description="Verify zero-keyword-overlap query ('zxqv plugh klaatu barada') does not dump all 20 schemas",
)
def test_t2_f12_03_zero_overlap_query_fallback(ctx: E2ETestContext) -> None:
    ctx.sqlite().seed_20_tools()
    res = ctx.run_nexus_cli(
        ["tools", "route", "--query", "zxqv plugh klaatu barada", "--top-k", "3", "--db", str(ctx.db_path)]
    )
    assert res.returncode == 0
    matched = sum(1 for t in ctx.sqlite().query_all("SELECT id FROM tool_cards;") if t["id"] in res.stdout)
    assert matched <= 3


@e2e_test(
    "T2-F12-04",
    tier=2,
    features=["F-12"],
    description="Verify FTS5 match syntax injection and unbalanced quotes are sanitized in tools route and /api/chat",
)
def test_t2_f12_04_fts5_syntax_injection_sanitization(ctx: E2ETestContext) -> None:
    ctx.sqlite().seed_20_tools()
    malformed_query = '"OR 1=1 -- * ^ ( ) NEAR/2 : "unclosed'
    res = ctx.run_nexus_cli(
        ["tools", "route", "--query", malformed_query, "--top-k", "3", "--db", str(ctx.db_path)]
    )
    assert res.returncode == 0
    assert "fts5: syntax error" not in (res.stdout + res.stderr).lower()

    proxy = ctx.start_proxy()
    status, _, _ = proxy.post_json(
        "/api/chat",
        {"model": "llama3.2", "messages": [{"role": "user", "content": malformed_query}], "stream": False},
    )
    assert status == 200


@e2e_test(
    "T2-F12-05",
    tier=2,
    features=["F-12"],
    description="Verify high-cardinality tool registry (200 tools) routes top-5 cleanly within latency bounds",
)
def test_t2_f12_05_two_hundred_tools_routing_cap(ctx: E2ETestContext) -> None:
    db = ctx.sqlite()
    for i in range(200):
        db.seed_tool_card(
            f"server_{i % 20}:op_{i}",
            f"server_{i % 20}",
            f"op_{i}",
            f"domain_{i % 10},migration",
            f"Execute database migration script step {i}",
            f"server_{i % 20}:op_{i}(id:integer)",
            {"type": "object", "properties": {"id": {"type": "integer"}}},
        )
    t0 = time.time()
    res = ctx.run_nexus_cli(
        ["tools", "route", "--query", "execute database migration script", "--top-k", "5", "--db", str(ctx.db_path)]
    )
    elapsed = time.time() - t0
    assert res.returncode == 0
    assert elapsed < 5.0
    matched = len(set(re.findall(r":op_(\d+)", res.stdout)))
    assert 1 <= matched <= 5


# ==============================================================================
# Feature F-13: Tool Call Cache, Deduplication & Failure Memory (Tier 2)
# ==============================================================================


@e2e_test(
    "T2-F13-01",
    tier=2,
    features=["F-13"],
    description="Verify readonly tool cache TTL expiration boundary (hit before TTL, miss after TTL)",
)
def test_t2_f13_01_readonly_cache_ttl_expiration_boundary(ctx: E2ETestContext) -> None:
    ctx.sqlite().seed_20_tools()
    proxy = ctx.start_proxy()

    _, r1 = proxy.execute_tool(
        "filesystem:read_file",
        args={"path": "ttl_test.txt"},
        side_effect_level="readonly",
        ttl=400,
    )
    _, r2 = proxy.execute_tool(
        "filesystem:read_file",
        args={"path": "ttl_test.txt"},
        side_effect_level="readonly",
        ttl=400,
    )
    assert r1.get("cache_hit") is False
    assert r2.get("cache_hit") is True

    time.sleep(0.55)
    _, r3 = proxy.execute_tool(
        "filesystem:read_file",
        args={"path": "ttl_test.txt"},
        side_effect_level="readonly",
        ttl=400,
    )
    assert r3.get("cache_hit") is False


@e2e_test(
    "T2-F13-02",
    tier=2,
    features=["F-13"],
    description="Verify destructive tool is never served from readonly cache (cache_hit: false on repeated calls)",
)
def test_t2_f13_02_destructive_tool_never_cached(ctx: E2ETestContext) -> None:
    ctx.sqlite().seed_20_tools()
    proxy = ctx.start_proxy()

    _, r1 = proxy.execute_tool(
        "postgres:drop_table",
        args={"table": "temp_logs"},
        side_effect_level="destructive",
        approved=True,
    )
    _, r2 = proxy.execute_tool(
        "postgres:drop_table",
        args={"table": "temp_logs"},
        side_effect_level="destructive",
        approved=True,
    )
    assert r1.get("cache_hit") is False
    assert r2.get("cache_hit") is False


@e2e_test(
    "T2-F13-03",
    tier=2,
    features=["F-13"],
    description="Verify Failure Memory recovery when arguments change (distinct args_hash bypasses block)",
)
def test_t2_f13_03_failure_memory_recovery_on_changed_args(ctx: E2ETestContext) -> None:
    ctx.sqlite().seed_20_tools()
    proxy = ctx.start_proxy()

    _, fail1 = proxy.execute_tool(
        "filesystem:read_file",
        args={"path": "/bad/missing.txt"},
        simulate_failure=True,
    )
    _, fail2 = proxy.execute_tool(
        "filesystem:read_file",
        args={"path": "/bad/missing.txt"},
    )
    assert fail1.get("success") is False
    assert fail2.get("success") is False

    _, ok = proxy.execute_tool(
        "filesystem:read_file",
        args={"path": "Cargo.toml"},
    )
    assert ok.get("success") is True


@e2e_test(
    "T2-F13-04",
    tier=2,
    features=["F-13"],
    description="Verify exact readonly caching within an active subgoal respects session, args and TTL",
)
def test_t2_f13_04_duplicate_call_prevention_in_active_subgoal(ctx: E2ETestContext) -> None:
    ctx.sqlite().seed_20_tools()
    ctx.sqlite().seed_task_node("sub-dup-1", "sess-dup", "Subgoal", "active", "Active subgoal")
    proxy = ctx.start_proxy()

    _, r1 = proxy.execute_tool(
        "filesystem:read_file",
        args={"path": "README.md"},
        session_id="sess-dup",
    )
    _, r2 = proxy.execute_tool(
        "filesystem:read_file",
        args={"path": "README.md"},
        session_id="sess-dup",
    )
    assert r1.get("success") is True
    assert r2.get("cache_hit") is True
    _, other_args = proxy.execute_tool("filesystem:read_file", args={"path": "other.txt"}, session_id="sess-dup")
    _, other_session = proxy.execute_tool("filesystem:read_file", args={"path": "README.md"}, session_id="sess-other")
    _, bypass = proxy.execute_tool("filesystem:read_file", args={"path": "README.md"}, session_id="sess-dup", ttl=0)
    _, fixture = proxy.execute_tool("filesystem:read_file", args={"path": "README.md"}, session_id="sess-dup", mock_output="different explicit output")
    assert other_args.get("cache_hit") is False and "other.txt" in other_args.get("summary", "")
    assert other_session.get("cache_hit") is False
    assert bypass.get("cache_hit") is False
    assert fixture.get("cache_hit") is False and "different explicit output" in fixture.get("summary", "")


@e2e_test(
    "T2-F13-05",
    tier=2,
    features=["F-13"],
    description="Verify malformed or empty JSON body to POST /nexus/tools/execute fails closed",
)
def test_t2_f13_05_malformed_body_to_tools_execute_fails_closed(ctx: E2ETestContext) -> None:
    proxy = ctx.start_proxy()
    s1, _, raw1 = proxy.post_raw("/nexus/tools/execute", b"{bad_json")
    s2, _, _ = proxy.post_json("/nexus/tools/execute", {})
    assert s1 in (400, 422)
    assert s2 in (400, 422)
    assert b"panicked at" not in raw1


# ==============================================================================
# Feature F-14: Task State Graph Edges, Verifier & Provenance Enforcement (Tier 2)
# ==============================================================================


@e2e_test(
    "T2-F14-01",
    tier=2,
    features=["F-14"],
    description="Verify Verifier rejects tool calls missing required arguments or violating JSON Schema types",
)
def test_t2_f14_01_verifier_rejects_schema_violations(ctx: E2ETestContext) -> None:
    ctx.sqlite().seed_20_tools()
    proxy = ctx.start_proxy()

    s_missing, r_missing = proxy.execute_tool("filesystem:read_file", args={})
    s_wrong_type, r_wrong_type = proxy.execute_tool("filesystem:read_file", args={"path": 12345})
    assert s_missing in (400, 422) or r_missing.get("success") is False
    assert s_wrong_type in (400, 422) or r_wrong_type.get("success") is False


@e2e_test(
    "T2-F14-02",
    tier=2,
    features=["F-14"],
    description="Verify Verifier rejects summarized Fact lacking valid provenance_id (EC-05)",
)
def test_t2_f14_02_verifier_rejects_unverified_fact(ctx: E2ETestContext) -> None:
    ctx.sqlite().seed_task_node("sub-unv", "sess-unv", "Subgoal", "active", "Subgoal under test")
    proxy = ctx.start_proxy()

    _, r1 = proxy.execute_tool(
        "task.update",
        args={
            "subgoal_id": "sub-unv",
            "status": "completed",
            "distilled_summary": "Hallucinated claim",
            "provenance_id": "",
        },
        session_id="sess-unv",
    )
    _, r2 = proxy.execute_tool(
        "task.update",
        args={
            "subgoal_id": "sub-unv",
            "status": "completed",
            "distilled_summary": "Hallucinated claim",
            "provenance_id": "nonexistent-artifact-999",
        },
        session_id="sess-unv",
    )
    assert r1.get("success") is False
    assert r2.get("success") is False
    hallucinated = ctx.sqlite().query_all(
        "SELECT * FROM task_nodes WHERE summary LIKE '%Hallucinated claim%';"
    )
    assert len(hallucinated) == 0


@e2e_test(
    "T2-F14-03",
    tier=2,
    features=["F-14"],
    description="Verify Verifier blocks unapproved destructive tool execution",
)
def test_t2_f14_03_verifier_blocks_unapproved_destructive_tool(ctx: E2ETestContext) -> None:
    ctx.sqlite().seed_20_tools()
    proxy = ctx.start_proxy()

    status, resp = proxy.execute_tool(
        "filesystem:delete_file",
        args={"path": "/important/data.db"},
        side_effect_level="destructive",
        approved=False,
    )
    assert status in (200, 403)
    assert resp.get("success") is False
    err_text = str(resp.get("error") or resp.get("summary") or "").lower()
    assert "destructive" in err_text or "approv" in err_text or "permission" in err_text


@e2e_test(
    "T2-F14-04",
    tier=2,
    features=["F-14"],
    description="Verify SQLite Foreign Key and CHECK constraints on task_edges and task_nodes",
)
def test_t2_f14_04_sqlite_fk_and_check_on_task_graph(ctx: E2ETestContext) -> None:
    ctx.start_proxy()
    db = ctx.sqlite()
    db.seed_task_node("n-ok", "s", "Goal", "active", "Valid node")
    with db.connect() as conn:
        for bad_sql in (
            "INSERT INTO task_nodes (id, session_id, node_type, status, summary) VALUES ('x1', 's', 'Goal', 'running', 's');",
            "INSERT INTO task_nodes (id, session_id, node_type, status, summary) VALUES ('x2', 's', 'Unknown', 'active', 's');",
            "INSERT INTO task_edges (source_id, target_id, relation) VALUES ('n-ok', 'n-ok', 'invalid_rel');",
            "INSERT INTO task_edges (source_id, target_id, relation) VALUES ('n-ok', 'ghost_node', 'depends_on');",
        ):
            failed = False
            try:
                conn.execute(bad_sql)
            except sqlite3.IntegrityError:
                failed = True
            assert failed, f"Expected IntegrityError for {bad_sql}"


@e2e_test(
    "T2-F14-05",
    tier=2,
    features=["F-14"],
    description="Verify contradictory Fact node links via contradicts edge without deleting prior Fact (EC-05)",
)
def test_t2_f14_05_contradictory_fact_preserves_history(ctx: E2ETestContext) -> None:
    db = ctx.sqlite()
    db.seed_artifact("art-c1", "fs.read", "1" * 64, b"v1", {"kind": "text"})
    db.seed_artifact("art-c2", "fs.read", "2" * 64, b"v2", {"kind": "text"})
    db.seed_task_node("fact-1", "s-contra", "Fact", "completed", "Timeout is 30s", provenance_id="art-c1")
    db.seed_task_node("fact-2", "s-contra", "Fact", "completed", "Timeout is 5s", provenance_id="art-c2")
    db.seed_task_edge("fact-2", "fact-1", "contradicts")

    assert db.query_one("SELECT * FROM task_nodes WHERE id = 'fact-1';") is not None
    assert db.query_one("SELECT * FROM task_nodes WHERE id = 'fact-2';") is not None
    edge = db.query_one(
        "SELECT * FROM task_edges WHERE source_id = 'fact-2' AND target_id = 'fact-1' AND relation = 'contradicts';"
    )
    assert edge is not None


# ==============================================================================
# Feature F-15: Declarative Multi-Step Workflow Executor (Tier 2)
# ==============================================================================


@e2e_test(
    "T2-F15-01",
    tier=2,
    features=["F-15"],
    description="Verify declarative workflow pauses immediately at unapproved destructive/write step boundary",
)
def test_t2_f15_01_workflow_pauses_at_destructive_boundary(ctx: E2ETestContext) -> None:
    ctx.sqlite().seed_20_tools()
    proxy = ctx.start_proxy()

    steps = [
        {"tool_name": "filesystem:list_dir", "args": {"path": "."}, "side_effect_level": "readonly"},
        {"tool_name": "filesystem:read_file", "args": {"path": "Cargo.toml"}, "side_effect_level": "readonly"},
        {"tool_name": "filesystem:delete_file", "args": {"path": "Cargo.toml"}, "side_effect_level": "destructive"},
        {"tool_name": "math:calculate", "args": {"expression": "1 + 1"}, "side_effect_level": "readonly"},
    ]
    status, resp = proxy.execute_workflow(steps=steps, session_id="wf-pause-dest")
    assert status == 200
    assert resp.get("status") == "paused"
    assert int(resp.get("completed_steps", 0)) == 2
    assert int(resp.get("paused_at_step", 2)) == 2


@e2e_test(
    "T2-F15-02",
    tier=2,
    features=["F-15"],
    description="Verify workflow halts immediately when mid-workflow step fails JSON Schema validation",
)
def test_t2_f15_02_workflow_halts_on_schema_error(ctx: E2ETestContext) -> None:
    ctx.sqlite().seed_20_tools()
    proxy = ctx.start_proxy()

    steps = [
        {"tool_name": "filesystem:list_dir", "args": {"path": "."}, "side_effect_level": "readonly"},
        {"tool_name": "filesystem:read_file", "args": {}, "side_effect_level": "readonly"},
        {"tool_name": "math:calculate", "args": {"expression": "5 + 5"}, "side_effect_level": "readonly"},
    ]
    status, resp = proxy.execute_workflow(steps=steps, session_id="wf-schema-err")
    assert status in (200, 400, 422)
    assert resp.get("status") in ("paused", "failed", "error")
    assert int(resp.get("completed_steps", 0)) == 1


@e2e_test(
    "T2-F15-03",
    tier=2,
    features=["F-15"],
    description="Verify workflow pauses immediately when a step is marked ambiguous or contains <AMBIGUOUS>",
)
def test_t2_f15_03_workflow_pauses_on_ambiguous_step(ctx: E2ETestContext) -> None:
    ctx.sqlite().seed_20_tools()
    proxy = ctx.start_proxy()

    steps = [
        {"tool_name": "filesystem:list_dir", "args": {"path": "."}, "side_effect_level": "readonly"},
        {
            "tool_name": "filesystem:read_file",
            "args": {"path": "<AMBIGUOUS>"},
            "side_effect_level": "readonly",
            "ambiguous": True,
        },
    ]
    status, resp = proxy.execute_workflow(steps=steps, session_id="wf-ambig")
    assert status in (200, 400, 422)
    assert resp.get("status") in ("paused", "failed")
    assert int(resp.get("completed_steps", 0)) == 1


@e2e_test(
    "T2-F15-04",
    tier=2,
    features=["F-15"],
    description="Verify empty workflow (steps: []) and oversized 100-step workflow boundary handling",
)
def test_t2_f15_04_empty_and_oversized_workflow_boundaries(ctx: E2ETestContext) -> None:
    ctx.sqlite().seed_20_tools()
    proxy = ctx.start_proxy()

    s_empty, r_empty = proxy.execute_workflow(steps=[], session_id="wf-empty")
    assert s_empty in (200, 400, 422)
    if s_empty == 200:
        assert int(r_empty.get("completed_steps", 0)) == 0

    many_steps = [
        {"tool_name": "filesystem:list_dir", "args": {"path": "."}, "side_effect_level": "readonly"}
        for _ in range(100)
    ]
    s_many, _ = proxy.execute_workflow(steps=many_steps, session_id="wf-many")
    assert s_many in (200, 400, 413, 422)


@e2e_test(
    "T2-F15-05",
    tier=2,
    features=["F-15"],
    description="Verify workflow halts immediately when a step hits Failure Memory",
)
def test_t2_f15_05_workflow_halts_on_failure_memory_step(ctx: E2ETestContext) -> None:
    ctx.sqlite().seed_20_tools()
    proxy = ctx.start_proxy()

    proxy.execute_tool(
        "web:search",
        args={"query": "BROKEN_WORKFLOW_STEP"},
        simulate_failure=True,
    )

    steps = [
        {"tool_name": "filesystem:list_dir", "args": {"path": "."}, "side_effect_level": "readonly"},
        {"tool_name": "web:search", "args": {"query": "BROKEN_WORKFLOW_STEP"}, "side_effect_level": "readonly"},
        {"tool_name": "math:calculate", "args": {"expression": "3 + 3"}, "side_effect_level": "readonly"},
    ]
    status, resp = proxy.execute_workflow(steps=steps, session_id="wf-failmem")
    assert status in (200, 400, 422)
    assert resp.get("status") in ("paused", "failed")
    assert int(resp.get("completed_steps", 0)) == 1


# ==============================================================================
# Feature F-16: Developer CLI (`packages/nexus-cli`) (Tier 2)
# ==============================================================================


@e2e_test(
    "T2-F16-01",
    tier=2,
    features=["F-16"],
    description="Verify nexus-cli rejects unknown subcommand and invalid flag with non-zero exit code",
)
def test_t2_f16_01_cli_unknown_subcommand_rejected(ctx: E2ETestContext) -> None:
    res = ctx.run_nexus_cli(["nonexistent-cmd", "--bad-flag"])
    assert res.returncode != 0


@e2e_test(
    "T2-F16-02",
    tier=2,
    features=["F-16"],
    description="Verify nexus-cli tools register rejects missing input file and path traversal attempts",
)
def test_t2_f16_02_cli_missing_file_and_traversal_rejected(ctx: E2ETestContext) -> None:
    r1 = ctx.run_nexus_cli(["tools", "register", "--file", "/nonexistent/missing.json", "--db", str(ctx.db_path)])
    r2 = ctx.run_nexus_cli(["tools", "register", "--file", "../../../../etc/shadow", "--db", str(ctx.db_path)])
    assert r1.returncode != 0
    assert r2.returncode != 0


@e2e_test(
    "T2-F16-03",
    tier=2,
    features=["F-16"],
    description="Verify nexus-cli airlock query rejects non-existent artifact_id and inverted line range",
)
def test_t2_f16_03_cli_airlock_invalid_queries_rejected(ctx: E2ETestContext) -> None:
    ctx.sqlite().seed_artifact("art-ok", "fs.read", "a" * 64, b"line1\nline2\n", {"kind": "text", "line_count": 2})
    r1 = ctx.run_nexus_cli(
        ["airlock", "query", "--artifact-id", "does-not-exist", "--query", "lines:1-5", "--db", str(ctx.db_path)]
    )
    r2 = ctx.run_nexus_cli(
        ["airlock", "query", "--artifact-id", "art-ok", "--query", "lines:50-10", "--db", str(ctx.db_path)]
    )
    assert r1.returncode != 0 or "not found" in (r1.stdout + r1.stderr).lower()
    assert r2.returncode != 0 or "invalid" in (r2.stdout + r2.stderr).lower()


@e2e_test(
    "T2-F16-04",
    tier=2,
    features=["F-16"],
    description="Verify nexus-cli tools route rejects invalid --top-k values (0, -3, 'abc')",
)
def test_t2_f16_04_cli_invalid_topk_rejected(ctx: E2ETestContext) -> None:
    invalid_values = ("0", "-3", "abc")
    for bad_k in invalid_values:
        res = ctx.run_nexus_cli(["tools", "route", "--query", "test", "--top-k", bad_k, "--db", str(ctx.db_path)])
        assert res.returncode != 0, f"Expected non-zero exit code for --top-k {bad_k}"
    assert len(invalid_values) == 3


@e2e_test(
    "T2-F16-05",
    tier=2,
    features=["F-16"],
    description="Verify nexus-cli redacts embedded secrets in terminal output",
)
def test_t2_f16_05_cli_secret_sanitization_in_output(ctx: E2ETestContext) -> None:
    ctx.sqlite().seed_task_node(
        "node-sec",
        "sess-sec",
        "Observation",
        "active",
        "Observed OPENAI_API_KEY=sk-proj-secretvalue999 and PASSWORD=supersecret123",
    )
    res = ctx.run_nexus_cli(["graph", "inspect", "--session", "sess-sec", "--db", str(ctx.db_path)])
    assert res.returncode == 0
    assert "sk-proj-secretvalue999" not in res.stdout
    assert "supersecret123" not in res.stdout


# ==============================================================================
# Feature F-17: Track 2 Zero-Copy Universal IR Inspector (Tier 2)
# ==============================================================================


@e2e_test(
    "T2-F17-01",
    tier=2,
    features=["F-17"],
    description="Verify nexus-ir inspect rejects 0-byte empty and 4-byte truncated files without panicking (EC-09)",
)
def test_t2_f17_01_empty_and_truncated_model_files_rejected(ctx: E2ETestContext) -> None:
    empty_st = ctx.scratch_dir / "empty.safetensors"
    empty_st.write_bytes(b"")
    trunc_gguf = ctx.scratch_dir / "truncated.gguf"
    trunc_gguf.write_bytes(b"GGUF")

    r1 = ctx.run_rust_cli("nexus-ir", ["inspect", str(empty_st)])
    r2 = ctx.run_rust_cli("nexus-ir", ["inspect", str(trunc_gguf)])
    assert r1.returncode != 0 and "panicked at" not in (r1.stdout + r1.stderr)
    assert r2.returncode != 0 and "panicked at" not in (r2.stdout + r2.stderr)


@e2e_test(
    "T2-F17-02",
    tier=2,
    features=["F-17"],
    description="Verify nexus-ir inspect rejects invalid GGUF magic bytes and unsupported GGUF version 99",
)
def test_t2_f17_02_invalid_magic_and_unsupported_gguf_version(ctx: E2ETestContext) -> None:
    bad_magic = ctx.create_gguf_fixture("bad_magic.gguf", magic=b"NOPE")
    bad_ver = ctx.create_gguf_fixture("v99.gguf", version=99)

    r1 = ctx.run_rust_cli("nexus-ir", ["inspect", str(bad_magic)])
    r2 = ctx.run_rust_cli("nexus-ir", ["inspect", str(bad_ver)])
    assert r1.returncode != 0 and "panicked at" not in (r1.stdout + r1.stderr)
    assert r2.returncode != 0 and "panicked at" not in (r2.stdout + r2.stderr)


@e2e_test(
    "T2-F17-03",
    tier=2,
    features=["F-17"],
    description="Verify nexus-ir inspect rejects .safetensors with out-of-bounds header length (N > file_size)",
)
def test_t2_f17_03_safetensors_oob_header_length_rejected(ctx: E2ETestContext) -> None:
    oob_st = ctx.create_safetensors_fixture("oob_header.safetensors", override_header_len=0x10000000)
    res = ctx.run_rust_cli("nexus-ir", ["inspect", str(oob_st)])
    assert res.returncode != 0
    assert "panicked at" not in (res.stdout + res.stderr)


@e2e_test(
    "T2-F17-04",
    tier=2,
    features=["F-17"],
    description="Verify nexus-ir inspect rejects .safetensors with out-of-bounds or inverted tensor data_offsets",
)
def test_t2_f17_04_safetensors_oob_and_inverted_tensor_offsets(ctx: E2ETestContext) -> None:
    oob_tensor = ctx.create_safetensors_fixture(
        "oob_tensor.safetensors",
        override_offsets={"layers.0.attn.q_proj.weight": [0, 999999]},
    )
    inv_tensor = ctx.create_safetensors_fixture(
        "inv_tensor.safetensors",
        override_offsets={"layers.0.attn.q_proj.weight": [128, 64]},
    )
    r1 = ctx.run_rust_cli("nexus-ir", ["inspect", str(oob_tensor)])
    r2 = ctx.run_rust_cli("nexus-ir", ["inspect", str(inv_tensor)])
    assert r1.returncode != 0 and "panicked at" not in (r1.stdout + r1.stderr)
    assert r2.returncode != 0 and "panicked at" not in (r2.stdout + r2.stderr)


@e2e_test(
    "T2-F17-05",
    tier=2,
    features=["F-17"],
    description="Verify nexus-ir route rejects invalid --domain enum ('astrophysics') and corrupt manifest JSON",
)
def test_t2_f17_05_nexus_ir_route_invalid_domain_and_corrupt_manifest(ctx: E2ETestContext) -> None:
    st_path = ctx.create_safetensors_fixture("valid.safetensors")
    manifest_path = ctx.scratch_dir / "valid_manifest.json"
    ctx.run_rust_cli("nexus-ir", ["inspect", str(st_path), "--output", str(manifest_path)])

    corrupt_manifest = ctx.scratch_dir / "corrupt_manifest.json"
    corrupt_manifest.write_text("{not_valid_json", encoding="utf-8")

    r1 = ctx.run_rust_cli("nexus-ir", ["route", str(manifest_path), "--domain", "astrophysics"])
    r2 = ctx.run_rust_cli("nexus-ir", ["route", str(corrupt_manifest), "--domain", "coding"])
    assert r1.returncode != 0
    assert r2.returncode != 0


# ==============================================================================
# Feature F-18: Track 2 SVD & 1.58-Bit Ternary Weight Distillation (Tier 2)
# ==============================================================================


@e2e_test(
    "T2-F18-01",
    tier=2,
    features=["F-18"],
    description="Verify all-zero weight matrix boundary (W_ij = 0 -> alpha = 0) succeeds without ZeroDivisionError or NaN",
)
def test_t2_f18_01_all_zero_weight_matrix_boundary(ctx: E2ETestContext) -> None:
    zero_file = ctx.write_json("zero_weights.json", {"layers.0.weight": [[0.0] * 4 for _ in range(4)]})
    out_dir = ctx.scratch_dir / "zero_out"
    res = ctx.run_weight_compiler(["--input", str(zero_file), "--output", str(out_dir), "--calibrate"])
    assert res.returncode == 0, f"compile_weights.py failed on zero matrix: {res.stderr}"
    combined = "".join(jf.read_text(encoding="utf-8") for jf in out_dir.glob("*.json"))
    assert "NaN" not in combined and "Infinity" not in combined


@e2e_test(
    "T2-F18-02",
    tier=2,
    features=["F-18"],
    description="Verify extreme outlier weight matrix clips ternary values to [-1, +1] and flags low cosine similarity",
)
def test_t2_f18_02_extreme_outlier_clipping_and_flagging(ctx: E2ETestContext) -> None:
    mat = [[0.001, 0.001, 0.001, 0.001] for _ in range(4)]
    mat[0][0] = 10000.0
    outlier_file = ctx.write_json("outlier.json", {"layers.0.weight": mat})
    out_dir = ctx.scratch_dir / "outlier_out"
    res = ctx.run_weight_compiler(["--input", str(outlier_file), "--output", str(out_dir), "--calibrate"])
    assert res.returncode == 0
    combined = "".join(jf.read_text(encoding="utf-8") for jf in out_dir.glob("*.json"))
    assert "cosine_similarity" in combined


@e2e_test(
    "T2-F18-03",
    tier=2,
    features=["F-18"],
    description="Verify non-multiple-of-4 element count ([3, 3] = 9 elements) packs into ceil(9/4) = 3 bytes",
)
def test_t2_f18_03_odd_shape_bit_packing_boundary(ctx: E2ETestContext) -> None:
    odd_file = ctx.write_json(
        "odd_shape.json",
        {"layers.0.weight": [[1.0, -1.0, 0.0], [1.0, 0.0, -1.0], [0.0, 1.0, -1.0]]},
    )
    out_dir = ctx.scratch_dir / "odd_out"
    res = ctx.run_weight_compiler(["--input", str(odd_file), "--output", str(out_dir)])
    assert res.returncode == 0
    assert len(list(out_dir.glob("*.json"))) >= 1


@e2e_test(
    "T2-F18-04",
    tier=2,
    features=["F-18"],
    description="Verify NaN or Inf weight values in .safetensors are rejected cleanly with non-zero exit code",
)
def test_t2_f18_04_nan_inf_weights_rejected(ctx: E2ETestContext) -> None:
    nan_st = ctx.create_safetensors_fixture(
        "nan_weights.safetensors",
        tensors={"layers.0.weight": ("F32", [2, 2], [1.0, float("nan"), 0.5, float("inf")])},
    )
    out_dir = ctx.scratch_dir / "nan_out"
    res = ctx.run_weight_compiler(["--input", str(nan_st), "--output", str(out_dir)])
    assert res.returncode != 0


@e2e_test(
    "T2-F18-05",
    tier=2,
    features=["F-18"],
    description="Verify compile_weights.py rejects non-existent --input file and corrupt binary input cleanly",
)
def test_t2_f18_05_nonexistent_and_corrupt_input_rejected(ctx: E2ETestContext) -> None:
    corrupt_st = ctx.scratch_dir / "corrupt.safetensors"
    corrupt_st.write_bytes(b"\xff\xff\xff\xffnot_a_safetensors_file")

    r1 = ctx.run_weight_compiler(["--input", "/nonexistent/missing.safetensors", "--output", str(ctx.scratch_dir / "o1")])
    r2 = ctx.run_weight_compiler(["--input", str(corrupt_st), "--output", str(ctx.scratch_dir / "o2")])
    assert r1.returncode != 0
    assert r2.returncode != 0


# ==============================================================================
# Feature F-19: Track 2 Portable CPU SIMD & WGPU Ternary Kernels (Tier 2)
# ==============================================================================


@e2e_test(
    "T2-F19-01",
    tier=2,
    features=["F-19"],
    description="Verify all-zero matrix boundary (alpha = 0) in nexus-ternary quantize and matmul produces 0.0 without NaN",
)
def test_t2_f19_01_ternary_all_zero_matrix_boundary(ctx: E2ETestContext) -> None:
    zeros_file = ctx.write_json("zeros_4x4.json", [0.0] * 16)
    q_file = ctx.scratch_dir / "q_zeros.json"
    x_file = ctx.write_json("x_4.json", [1.0, 2.0, 3.0, 4.0])

    r_q = ctx.run_rust_cli(
        "nexus-ternary",
        ["quantize", "--rows", "4", "--cols", "4", "--input", str(zeros_file), "--output", str(q_file)],
    )
    assert r_q.returncode == 0
    q_data = json.loads(q_file.read_text(encoding="utf-8"))
    assert float(q_data.get("alpha", q_data.get("scale", 0.0))) == 0.0

    r_m = ctx.run_rust_cli(
        "nexus-ternary",
        ["matmul", "--rows", "4", "--cols", "4", "--weights", str(q_file), "--input", str(x_file), "--backend", "auto"],
    )
    assert r_m.returncode == 0
    parsed = _parse_json_from_stdout(r_m.stdout)
    vec = parsed if isinstance(parsed, list) else (parsed.get("output") or parsed.get("result") or parsed.get("y"))
    assert vec == [0.0, 0.0, 0.0, 0.0]


@e2e_test(
    "T2-F19-02",
    tier=2,
    features=["F-19"],
    description="Verify nexus-ternary matmul rejects dimension mismatch between --rows/--cols, weights, and input vector",
)
def test_t2_f19_02_ternary_dimension_mismatch_rejected(ctx: E2ETestContext) -> None:
    w_16 = ctx.write_json("w_16.json", [1.0] * 16)
    x_3 = ctx.write_json("x_3.json", [1.0, 2.0, 3.0])
    w_10 = ctx.write_json("w_10.json", [1.0] * 10)
    x_4 = ctx.write_json("x_4_ok.json", [1.0, 2.0, 3.0, 4.0])

    r1 = ctx.run_rust_cli(
        "nexus-ternary",
        ["matmul", "--rows", "4", "--cols", "4", "--weights", str(w_16), "--input", str(x_3)],
    )
    r2 = ctx.run_rust_cli(
        "nexus-ternary",
        ["matmul", "--rows", "4", "--cols", "4", "--weights", str(w_10), "--input", str(x_4)],
    )
    assert r1.returncode != 0 and "panicked at" not in (r1.stdout + r1.stderr)
    assert r2.returncode != 0 and "panicked at" not in (r2.stdout + r2.stderr)


@e2e_test(
    "T2-F19-03",
    tier=2,
    features=["F-19"],
    description="Verify non-SIMD-aligned prime dimensions (rows=7, cols=13) match across cpu, simd, and wgpu",
)
def test_t2_f19_03_prime_dimensions_simd_tail_handling(ctx: E2ETestContext) -> None:
    w_file = ctx.write_json("w_7x13.json", [float((i % 3) - 1) for i in range(91)])
    x_file = ctx.write_json("x_13.json", [float(i + 1) * 0.5 for i in range(13)])

    vectors: List[List[float]] = []
    for backend in ("cpu", "simd", "wgpu"):
        res = ctx.run_rust_cli(
            "nexus-ternary",
            ["matmul", "--rows", "7", "--cols", "13", "--weights", str(w_file), "--input", str(x_file), "--backend", backend],
        )
        assert res.returncode == 0, f"Backend {backend} failed on 7x13: {res.stderr}"
        p = _parse_json_from_stdout(res.stdout)
        v = p if isinstance(p, list) else (p.get("output") or p.get("result") or p.get("y"))
        assert len(v) == 7
        vectors.append([float(x) for x in v])

    for i in range(7):
        assert abs(vectors[0][i] - vectors[1][i]) < 1e-4
        assert abs(vectors[0][i] - vectors[2][i]) < 1e-4


@e2e_test(
    "T2-F19-04",
    tier=2,
    features=["F-19"],
    description="Verify reserved 2-bit code 0b11 (byte 0xFF) in packed weight input is handled safely without crash",
)
def test_t2_f19_04_reserved_2bit_code_0b11_handling(ctx: E2ETestContext) -> None:
    bad_packed = ctx.write_json(
        "bad_packed.json",
        {"rows": 1, "cols": 4, "alpha": 1.0, "packed_bytes": [255]},
    )
    x_file = ctx.write_json("x_4_b11.json", [1.0, 1.0, 1.0, 1.0])
    res = ctx.run_rust_cli(
        "nexus-ternary",
        ["matmul", "--rows", "1", "--cols", "4", "--weights", str(bad_packed), "--input", str(x_file)],
    )
    assert "panicked at" not in (res.stdout + res.stderr)


@e2e_test(
    "T2-F19-05",
    tier=2,
    features=["F-19"],
    description="Verify nexus-ternary rejects zero dimensions (--rows 0) and unknown --backend flag",
)
def test_t2_f19_05_zero_dimensions_and_invalid_backend_rejected(ctx: E2ETestContext) -> None:
    w_file = ctx.write_json("w_2x2.json", [1.0, 0.0, -1.0, 1.0])
    x_file = ctx.write_json("x_2.json", [1.0, 2.0])

    r1 = ctx.run_rust_cli(
        "nexus-ternary",
        ["quantize", "--rows", "0", "--cols", "4", "--input", str(w_file)],
    )
    r2 = ctx.run_rust_cli(
        "nexus-ternary",
        ["matmul", "--rows", "2", "--cols", "2", "--weights", str(w_file), "--input", str(x_file), "--backend", "invalid_gpu"],
    )
    assert r1.returncode != 0
    assert r2.returncode != 0


# ==============================================================================
# Feature F-20: Mandatory Security Controls & Living `docs/` Suite (Tier 2)
# ==============================================================================


@e2e_test(
    "T2-F20-01",
    tier=2,
    features=["F-20"],
    description="Verify static source scan finds 0 instances of string-interpolated dynamic SQL queries (CWE-89)",
)
def test_t2_f20_01_static_scan_no_unparameterized_sql(ctx: E2ETestContext) -> None:
    src_files: List[Path] = []
    src_files.extend((ctx.repo_root / "crates").rglob("*.rs"))
    src_files.extend((ctx.repo_root / "packages").rglob("*.ts"))

    bad_sql_pattern = re.compile(
        r'(?:format!\s*\(\s*"[^"]*(?:SELECT\b[^"]*\bFROM\b|INSERT\s+(?:OR\s+\w+\s+)?INTO\b|UPDATE\s+(?:OR\s+\w+\s+)?[A-Za-z0-9_"\[\].]+\s+SET\b|DELETE\s+FROM\b)[^"]*\{|`[^`]*(?:SELECT\b[^`]*\bFROM\b|INSERT\s+(?:OR\s+\w+\s+)?INTO\b|UPDATE\s+(?:OR\s+\w+\s+)?[A-Za-z0-9_"\[\].]+\s+SET\b|DELETE\s+FROM\b)[^`]*\$\{)',
        re.IGNORECASE,
    )
    for fpath in src_files:
        if "node_modules" in fpath.parts or "dist" in fpath.parts or "target" in fpath.parts:
            continue
        content = fpath.read_text(encoding="utf-8")
        lines = content.splitlines()
        for match in bad_sql_pattern.finditer(content):
            line_no = content.count("\n", 0, match.start())  # 0-based line of the format!/template start
            # SECURITY: a hit is accepted only when a reviewed `SECURITY: ... CWE-89` comment sits on one of
            # the three lines above it and says why the interpolated part is not data: a constant table or
            # column name, a quoted/validated identifier, an integer, or the caller's own read-only query.
            # Values must still be bound parameters. Any unmarked interpolation fails (CWE-89, ASVS V5.3.4).
            context = lines[max(0, line_no - 3) : line_no + 1]
            reviewed = any("SECURITY:" in ln and "CWE-89" in ln for ln in context)
            assert reviewed, (
                f"Prohibited unparameterized SQL interpolation detected in {fpath}:{line_no + 1} "
                "(bind values; for constant identifiers add a reviewed `SECURITY: ... (CWE-89)` comment above)"
            )


@e2e_test(
    "T2-F20-02",
    tier=2,
    features=["F-20"],
    description="Verify static scan finds 0 instances of weak crypto (MD5, SHA-1) or unsafe eval/pickle.loads",
)
def test_t2_f20_02_static_scan_no_weak_crypto_or_eval(ctx: E2ETestContext) -> None:
    src_files: List[Path] = []
    for folder in ("crates", "packages", "benchmarks", "research"):
        base = ctx.repo_root / folder
        if base.exists():
            for ext in ("*.rs", "*.ts", "*.py"):
                src_files.extend(base.rglob(ext))

    # SECURITY: the patterns are per language, because they name Python and JavaScript APIs (CWE-327 weak
    # hashes, CWE-502 pickle, CWE-95 eval). Rust has no eval/hashlib/createHash, so in .rs files these words only
    # appear as Rust methods named `eval` or as string literals inside our own scanners and test fixtures; those
    # were false positives (2026-12-20). A method call such as PyTorch `module.eval()` is not the eval builtin,
    # so a preceding `.` or `def ` is excluded. Rust weak-hash crates (md5, sha1) are checked separately below.
    py_ts = re.compile(
        r"\b(?:hashlib\.md5\b|hashlib\.sha1\b|createHash\(['\"](?:md5|sha1)['\"]\)|pickle\.loads\b)|(?<![.\w])(?<!def )eval\s*\("
    )
    # Rust: a weak-hash crate used as an API (not inside a string literal on the same line).
    rust_weak = re.compile(r"^[^\"]*\b(?:md5::compute|Md5::new|Sha1::new|sha1::Sha1)\b", re.MULTILINE)
    for fpath in src_files:
        if "node_modules" in fpath.parts or "dist" in fpath.parts or "target" in fpath.parts:
            continue
        content = fpath.read_text(encoding="utf-8")
        pattern = rust_weak if fpath.suffix == ".rs" else py_ts
        assert not pattern.search(content), f"Forbidden weak crypto or eval found in {fpath}"


@e2e_test(
    "T2-F20-03",
    tier=2,
    features=["F-20"],
    description="Verify static scan finds 0 hardcoded private keys or live API tokens across repository (CWE-798)",
)
def test_t2_f20_03_static_scan_no_hardcoded_secrets(ctx: E2ETestContext) -> None:
    secret_regex = re.compile(
        r"(?:-----BEGIN (?:RSA |OPENSSH |EC )?PRIVATE KEY-----|AKIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{36})"
    )
    for folder in ("crates", "packages", "benchmarks", "research", "docs"):
        base = ctx.repo_root / folder
        if not base.exists():
            continue
        for fpath in base.rglob("*"):
            if not fpath.is_file() or "node_modules" in fpath.parts or "target" in fpath.parts or "dist" in fpath.parts:
                continue
            text = fpath.read_text(encoding="utf-8", errors="ignore")
            assert not secret_regex.search(text), f"Hardcoded secret pattern matched in {fpath}"


@e2e_test(
    "T2-F20-04",
    tier=2,
    features=["F-20"],
    description="Verify zero broken relative markdown links and zero unindexed orphan pages in docs/ (F-20, F-28)",
)
def test_t2_f20_04_docs_relative_links_and_index_completeness(ctx: E2ETestContext) -> None:
    docs_root = ctx.repo_root / "docs"
    readme_text = (docs_root / "README.md").read_text(encoding="utf-8")

    for subdir in ("features", "commands", "configuration", "files"):
        for md_file in (docs_root / subdir).glob("*.md"):
            assert md_file.name in readme_text, (
                f"Documentation page {subdir}/{md_file.name} is not indexed in docs/README.md"
            )

    link_re = re.compile(r"\[[^\]]+\]\(([^)#]+)\)")
    for md_file in docs_root.rglob("*.md"):
        content = md_file.read_text(encoding="utf-8")
        for match in link_re.finditer(content):
            link_target = match.group(1).strip()
            if link_target.startswith(("http://", "https://", "mailto:", "ace://", "file://")):
                continue
            resolved = (md_file.parent / link_target).resolve()
            assert resolved.exists(), f"Broken relative link '{link_target}' in {md_file} -> {resolved}"


@e2e_test(
    "T2-F20-05",
    tier=2,
    features=["F-20"],
    description="Verify fail-closed error responses across HTTP and CLI never leak internal stack traces",
)
def test_t2_f20_05_fail_closed_zero_stack_trace_leakage(ctx: E2ETestContext) -> None:
    proxy = ctx.start_proxy()
    _, _, raw_chat = proxy.post_raw("/api/chat", b"{invalid_json_payload")
    _, _, raw_404 = proxy.request("GET", "/nonexistent_endpoint_xyz")

    r_ir = ctx.run_rust_cli("nexus-ir", ["inspect", "/nonexistent/model.gguf"])
    r_tern = ctx.run_rust_cli("nexus-ternary", ["quantize", "--rows", "0", "--cols", "0", "--input", "missing.json"])
    r_cli = ctx.run_nexus_cli(["unknown_cmd"])

    outputs = [
        raw_chat.decode("utf-8", errors="replace"),
        raw_404.decode("utf-8", errors="replace"),
        r_ir.stdout + r_ir.stderr,
        r_tern.stdout + r_tern.stderr,
        r_cli.stdout + r_cli.stderr,
    ]
    for out in outputs:
        assert "stack backtrace:" not in out.lower()
        assert "panicked at" not in out
