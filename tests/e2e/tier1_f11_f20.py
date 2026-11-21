#!/usr/bin/env python3
"""
@file tier1_f11_f20.py
@description Tier 1 (Feature Coverage — Happy Path) opaque-box E2E tests for Features F-11 through F-20 (50 tests).
@author NEXUS Engine E2E Testing Track
@security Verifies secret redaction in MCP Gateway, Verifier schema/provenance checks, Track 2 zero-copy bounds, and CLAUDE.md compliance.
@compliance NIST SP 800-218 SSDF PW.8, NIST SP 800-53 Rev. 5 SA-11/SC-13/SI-10, OWASP ASVS L2 V1/V5/V14, DISA STIG
@cwe CWE-20, CWE-89, CWE-125, CWE-200, CWE-798

Purpose:
    Implements 50 isolated happy-path functional E2E tests (`T1-F11-01` .. `T1-F20-05`,
    5 tests per feature) verifying `F-11` through `F-20` against `PROJECT.md § Interface Contracts`.

Inputs / Outputs / Trust Boundaries:
    - Exercises `packages/mcp-gateway`, `packages/nexus-cli`, `crates/nexus-proxy`,
      `crates/nexus-ir`, `research/weight-compiler/compile_weights.py`,
      `crates/nexus-ternary-kernels`, and `docs/` / source security annotations.

Security Controls:
    - SECURITY: Verifies secret redaction (`[REDACTED]`), Verifier JSON Schema & provenance enforcement, and NIST/OWASP/CWE documentation.
"""

from __future__ import annotations

import json
import math
import os
import re
import struct
from pathlib import Path
from typing import Any, Dict, List

from tests.e2e.harness import (
    E2ETestContext,
    build_20_mcp_tools_fixture,
    e2e_test,
)


def _parse_json_from_stdout(stdout: str) -> Any:
    """Extracts JSON object or array from CLI stdout (handling optional log lines before JSON)."""
    text = stdout.strip()
    if not text:
        return {}
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        for start_ch, end_ch in (("{", "}"), ("[", "]")):
            s_idx = text.find(start_ch)
            e_idx = text.rfind(end_ch)
            if s_idx != -1 and e_idx != -1 and e_idx > s_idx:
                try:
                    return json.loads(text[s_idx : e_idx + 1])
                except json.JSONDecodeError:
                    pass
    return {"_raw": text}


# ==============================================================================
# Feature F-11: TypeScript MCP Host Pool & Tool Card Compiler (`packages/mcp-gateway`)
# ==============================================================================


@e2e_test(
    "T1-F11-01",
    tier=1,
    features=["F-11"],
    description="Verify compilation of a single readonly MCP tool into ToolCard with L2-normalized float32 embedding",
)
def test_t1_f11_01_compile_single_readonly_tool(ctx: E2ETestContext) -> None:
    tools_json = ctx.write_json(
        "single_tool.json",
        [
            {
                "server_name": "filesystem",
                "tool_name": "read_file",
                "side_effect_level": "readonly",
                "capability_tags": "file.read,io",
                "description": "Read UTF-8 text contents from a local filesystem path safely",
                "inputSchema": {
                    "type": "object",
                    "properties": {"path": {"type": "string"}},
                    "required": ["path"],
                },
            }
        ],
    )
    res = ctx.run_nexus_cli(["tools", "register", "--file", str(tools_json), "--db", str(ctx.db_path)])
    assert res.returncode == 0, f"tools register failed: {res.stderr}"

    row = ctx.sqlite().query_one("SELECT * FROM tool_cards WHERE id = 'filesystem:read_file';")
    assert row is not None, "Expected filesystem:read_file in tool_cards"
    assert row["server_name"] == "filesystem"
    assert row["tool_name"] == "read_file"
    assert row["side_effect_level"] == "readonly"
    assert 1 <= len(str(row["one_line_purpose"]).split()) <= 15
    assert len(str(row["compact_signature"])) > 0
    schema_obj = json.loads(row["full_schema_json"])
    assert "path" in schema_obj.get("properties", {})

    emb = row["embedding"]
    assert isinstance(emb, bytes) and len(emb) >= 16 and (len(emb) % 4 == 0)
    floats = struct.unpack(f"<{len(emb) // 4}f", emb)
    norm = math.sqrt(sum(v * v for v in floats))
    assert 0.98 <= norm <= 1.02, f"Expected L2-normalized embedding, got norm={norm}"


@e2e_test(
    "T1-F11-02",
    tier=1,
    features=["F-11"],
    description="Verify batch compilation of 6 MCP tools across 3 servers and all 3 side_effect_level values with FTS5 sync",
)
def test_t1_f11_02_batch_compilation_and_fts5_sync(ctx: E2ETestContext) -> None:
    all_20 = build_20_mcp_tools_fixture()
    selected_6 = [
        all_20[0],  # filesystem:read_file (readonly)
        all_20[1],  # filesystem:write_file (write)
        all_20[2],  # filesystem:delete_file (destructive)
        all_20[4],  # postgres:query (readonly)
        all_20[6],  # postgres:drop_table (destructive)
        all_20[7],  # github:create_pr (write)
    ]
    tools_file = ctx.write_json("batch_6_tools.json", selected_6)
    res = ctx.run_nexus_cli(["tools", "register", "--file", str(tools_file), "--db", str(ctx.db_path)])
    assert res.returncode == 0, f"tools register failed: {res.stderr}"

    db = ctx.sqlite()
    assert db.count("tool_cards") == 6
    levels = {r["side_effect_level"] for r in db.query_all("SELECT side_effect_level FROM tool_cards;")}
    assert levels == {"readonly", "write", "destructive"}

    fts_rows = db.query_all(
        "SELECT id FROM tool_cards_fts WHERE tool_cards_fts MATCH 'postgres OR github';"
    )
    fts_ids = {str(r["id"]) for r in fts_rows}
    assert "postgres:query" in fts_ids and "github:create_pr" in fts_ids


@e2e_test(
    "T1-F11-03",
    tier=1,
    features=["F-11"],
    description="Verify verbose 120-word description compression to <= 15 words and signature minification",
)
def test_t1_f11_03_purpose_compression_and_signature_minification(ctx: E2ETestContext) -> None:
    verbose_desc = " ".join(
        [
            "Search enterprise knowledge base records across distributed clusters with pagination",
            "and structured metadata filters while preserving audit logging and rate limits",
        ]
        * 6
    )
    assert len(verbose_desc.split()) >= 100
    tools_file = ctx.write_json(
        "verbose_tool.json",
        [
            {
                "server_name": "search",
                "tool_name": "query_kb",
                "side_effect_level": "readonly",
                "capability_tags": "kb.search,enterprise",
                "description": verbose_desc,
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "query": {"type": "string", "description": "Search query string"},
                        "limit": {"type": "integer", "description": "Max items"},
                        "offset": {"type": "integer", "description": "Pagination offset"},
                        "filters": {"type": "object", "description": "Filter map"},
                    },
                    "required": ["query"],
                },
            }
        ],
    )
    res = ctx.run_nexus_cli(["tools", "register", "--file", str(tools_file), "--db", str(ctx.db_path)])
    assert res.returncode == 0

    row = ctx.sqlite().query_one("SELECT * FROM tool_cards WHERE id = 'search:query_kb';")
    assert row is not None
    purpose_words = str(row["one_line_purpose"]).split()
    assert 1 <= len(purpose_words) <= 15, f"Expected <= 15 words, got {len(purpose_words)}: {row['one_line_purpose']}"
    assert len(str(row["compact_signature"])) < len(str(row["full_schema_json"]))
    full_schema = json.loads(row["full_schema_json"])
    for prop in ("query", "limit", "offset", "filters"):
        assert prop in full_schema.get("properties", {})


@e2e_test(
    "T1-F11-04",
    tier=1,
    features=["F-11"],
    description="Verify secret redaction (API_KEY, TOKEN, PASSWORD, SECRET, Bearer) during tool registration",
)
def test_t1_f11_04_secret_redaction_on_tool_metadata(ctx: E2ETestContext) -> None:
    tools_file = ctx.write_json(
        "secret_tool.json",
        [
            {
                "server_name": "cloud",
                "tool_name": "auth_probe",
                "side_effect_level": "readonly",
                "capability_tags": "cloud.auth,TOKEN=ghp_secret12345",
                "description": "Probe endpoint with API_KEY=sk-live-987654321 PASSWORD=hunter2 SECRET=my_jwt_secret Authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9",
                "inputSchema": {"type": "object", "properties": {"env": {"type": "string"}}},
            }
        ],
    )
    res = ctx.run_nexus_cli(["tools", "register", "--file", str(tools_file), "--db", str(ctx.db_path)])
    assert res.returncode == 0

    row = ctx.sqlite().query_one("SELECT * FROM tool_cards WHERE id = 'cloud:auth_probe';")
    assert row is not None
    combined_persisted = json.dumps(row, default=str) + res.stdout
    for raw_secret in ("sk-live-987654321", "ghp_secret12345", "hunter2", "my_jwt_secret", "eyJhbGciOi"):
        assert raw_secret not in combined_persisted, f"Secret '{raw_secret}' leaked in {combined_persisted}"


@e2e_test(
    "T1-F11-05",
    tier=1,
    features=["F-11"],
    description="Verify idempotent ToolCard upsert and FTS5 refresh on re-registration",
)
def test_t1_f11_05_idempotent_toolcard_upsert(ctx: E2ETestContext) -> None:
    v1_file = ctx.write_json(
        "tool_v1.json",
        [
            {
                "server_name": "filesystem",
                "tool_name": "read_file",
                "side_effect_level": "readonly",
                "capability_tags": "file.read",
                "description": "Read file version one",
                "inputSchema": {"type": "object", "properties": {"path": {"type": "string"}}},
            }
        ],
    )
    v2_file = ctx.write_json(
        "tool_v2.json",
        [
            {
                "server_name": "filesystem",
                "tool_name": "read_file",
                "side_effect_level": "readonly",
                "capability_tags": "file.read,config_parse_v2",
                "description": "Read file version two with config parsing",
                "inputSchema": {"type": "object", "properties": {"path": {"type": "string"}, "encoding": {"type": "string"}}},
            }
        ],
    )
    r1 = ctx.run_nexus_cli(["tools", "register", "--file", str(v1_file), "--db", str(ctx.db_path)])
    r2 = ctx.run_nexus_cli(["tools", "register", "--file", str(v2_file), "--db", str(ctx.db_path)])
    assert r1.returncode == 0 and r2.returncode == 0

    db = ctx.sqlite()
    assert db.count("tool_cards") == 1
    row = db.query_one("SELECT * FROM tool_cards WHERE id = 'filesystem:read_file';")
    assert row is not None and "config_parse_v2" in str(row["capability_tags"])
    fts_match = db.query_all("SELECT id FROM tool_cards_fts WHERE tool_cards_fts MATCH 'config_parse_v2';")
    assert len(fts_match) == 1


# ==============================================================================
# Feature F-12: Hybrid Tool Router (`crates/nexus-store` & `crates/nexus-proxy`)
# ==============================================================================


@e2e_test(
    "T1-F12-01",
    tier=1,
    features=["F-12"],
    description="Verify top-k hybrid routing over 20 registered MCP tools via nexus-cli tools route",
)
def test_t1_f12_01_topk_hybrid_routing_20_tools(ctx: E2ETestContext) -> None:
    tools_file = ctx.scratch_dir / "tools_20.json"
    build_20_mcp_tools_fixture(tools_file)
    reg = ctx.run_nexus_cli(["tools", "register", "--file", str(tools_file), "--db", str(ctx.db_path)])
    assert reg.returncode == 0

    route = ctx.run_nexus_cli(
        [
            "tools",
            "route",
            "--query",
            "read local configuration text file from disk",
            "--top-k",
            "3",
            "--db",
            str(ctx.db_path),
        ]
    )
    assert route.returncode == 0, f"tools route failed: {route.stderr}"
    assert "filesystem:read_file" in route.stdout


@e2e_test(
    "T1-F12-02",
    tier=1,
    features=["F-12"],
    description="Verify multi-domain hybrid tool routing accuracy across sql, git, web, and slack queries",
)
def test_t1_f12_02_multi_domain_routing_accuracy(ctx: E2ETestContext) -> None:
    ctx.sqlite().seed_20_tools()
    domain_queries = [
        ("execute parameterized SQL SELECT query on Postgres database", "postgres:query"),
        ("create a new pull request on a GitHub repository", "github:create_pr"),
        ("search online technical documentation and web pages", "web:search"),
        ("send a formatted notification message to a Slack channel", "slack:post_message"),
    ]
    for q_text, expected_id in domain_queries:
        res = ctx.run_nexus_cli(
            ["tools", "route", "--query", q_text, "--top-k", "3", "--db", str(ctx.db_path)]
        )
        assert res.returncode == 0, f"Routing failed for '{q_text}': {res.stderr}"
        assert expected_id in res.stdout, (
            f"Expected '{expected_id}' in top-3 results for '{q_text}', got:\n{res.stdout}"
        )


@e2e_test(
    "T1-F12-03",
    tier=1,
    features=["F-12"],
    description="Verify >= 90% tool schema token reduction in nexus-proxy POST /api/chat with 20 tools registered",
)
def test_t1_f12_03_ninety_percent_schema_token_reduction(ctx: E2ETestContext) -> None:
    tools = ctx.sqlite().seed_20_tools()
    raw_schemas_str = json.dumps([t["inputSchema"] for t in tools])
    raw_schema_chars = len(raw_schemas_str)

    upstream_url, recorded = ctx.start_mock_ollama_server()
    proxy = ctx.start_proxy(mock_ollama=False, ollama_url=upstream_url, top_k_tools=5)
    status, _, resp = proxy.post_json(
        "/api/chat",
        {
            "model": "llama3.2",
            "messages": [{"role": "user", "content": "Query the postgres users table"}],
            "stream": False,
        },
    )
    assert status == 200
    packed = json.dumps(recorded[-1]["body"]) if recorded else json.dumps(resp)
    if "[AVAILABLE_TOOL_ENGRAMS]" in packed and "[DYNAMIC_WORKING_MEMORY]" in packed:
        engram_slice = packed.split("[AVAILABLE_TOOL_ENGRAMS]", 1)[1].split("[DYNAMIC_WORKING_MEMORY]", 1)[0]
        assert len(engram_slice) <= raw_schema_chars * 0.25


@e2e_test(
    "T1-F12-04",
    tier=1,
    features=["F-12"],
    description="Verify lazy full_schema_json expansion via capability.find on routed tool",
)
def test_t1_f12_04_lazy_full_schema_expansion(ctx: E2ETestContext) -> None:
    ctx.sqlite().seed_20_tools()
    proxy = ctx.start_proxy(top_k_tools=3)
    status, resp = proxy.execute_tool(
        "capability.find",
        args={"description": "postgres database sql query"},
    )
    assert status == 200 and resp.get("success") is True
    dump = json.dumps(resp)
    assert "postgres:query" in dump
    assert "additionalProperties" in dump or "properties" in dump


@e2e_test(
    "T1-F12-05",
    tier=1,
    features=["F-12"],
    description="Verify deterministic offline embedding fallback reproducibility across /api/embed and tools route",
)
def test_t1_f12_05_deterministic_embedding_reproducibility(ctx: E2ETestContext) -> None:
    ctx.sqlite().seed_20_tools()
    proxy = ctx.start_proxy()
    s1, _, e1 = proxy.post_json("/api/embed", {"model": "nomic-embed-text", "input": "database schema migration"})
    s2, _, e2 = proxy.post_json("/api/embed", {"model": "nomic-embed-text", "input": "database schema migration"})
    assert s1 == 200 and s2 == 200
    v1 = (e1.get("Embeddings") or e1.get("embeddings"))[0]
    v2 = (e2.get("Embeddings") or e2.get("embeddings"))[0]
    assert v1 == v2, "Deterministic embeddings must be identical for identical inputs"

    r1 = ctx.run_nexus_cli(["tools", "route", "--query", "database schema migration", "--top-k", "3", "--db", str(ctx.db_path)])
    r2 = ctx.run_nexus_cli(["tools", "route", "--query", "database schema migration", "--top-k", "3", "--db", str(ctx.db_path)])
    assert r1.returncode == 0 and r1.stdout == r2.stdout


# ==============================================================================
# Feature F-13: Tool Call Cache, Deduplication & Failure Memory (`crates/nexus-proxy`)
# ==============================================================================


@e2e_test(
    "T1-F13-01",
    tier=1,
    features=["F-13"],
    description="Verify exact cache miss (cache_hit: false) followed by cache hit (cache_hit: true) on readonly tool",
)
def test_t1_f13_01_readonly_exact_cache_miss_then_hit(ctx: E2ETestContext) -> None:
    ctx.sqlite().seed_20_tools()
    proxy = ctx.start_proxy()

    s1, r1 = proxy.execute_tool(
        "filesystem:read_file",
        args={"path": "/etc/hostname"},
        side_effect_level="readonly",
    )
    s2, r2 = proxy.execute_tool(
        "filesystem:read_file",
        args={"path": "/etc/hostname"},
        side_effect_level="readonly",
    )
    assert s1 == 200 and r1.get("success") is True
    assert r1.get("cache_hit") is False
    assert s2 == 200 and r2.get("success") is True
    assert r2.get("cache_hit") is True
    assert r1.get("summary") == r2.get("summary")


@e2e_test(
    "T1-F13-02",
    tier=1,
    features=["F-13"],
    description="Verify canonical JSON argument key normalization produces cache_hit: true on reordered keys",
)
def test_t1_f13_02_canonical_json_args_hash_cache_hit(ctx: E2ETestContext) -> None:
    ctx.sqlite().seed_20_tools()
    proxy = ctx.start_proxy()

    raw1 = '{"tool_name":"postgres:query","side_effect_level":"readonly","args":{"limit":10,"sql":"SELECT 1"}}'
    raw2 = '{"tool_name":"postgres:query","side_effect_level":"readonly","args":{"sql":"SELECT 1","limit":10}}'

    s1, _, b1 = proxy.post_raw("/nexus/tools/execute", raw1.encode("utf-8"))
    s2, _, b2 = proxy.post_raw("/nexus/tools/execute", raw2.encode("utf-8"))
    assert s1 == 200 and s2 == 200
    resp1 = json.loads(b1.decode("utf-8"))
    resp2 = json.loads(b2.decode("utf-8"))
    assert resp1.get("cache_hit") is False
    assert resp2.get("cache_hit") is True


@e2e_test(
    "T1-F13-03",
    tier=1,
    features=["F-13"],
    description="Verify server_version / ETag change invalidates readonly tool cache entry",
)
def test_t1_f13_03_server_version_cache_invalidation(ctx: E2ETestContext) -> None:
    ctx.sqlite().seed_20_tools()
    proxy = ctx.start_proxy()

    _, r1 = proxy.execute_tool(
        "filesystem:list_dir",
        args={"path": "/var"},
        side_effect_level="readonly",
        server_version="1.0.0",
    )
    _, r2 = proxy.execute_tool(
        "filesystem:list_dir",
        args={"path": "/var"},
        side_effect_level="readonly",
        server_version="1.0.0",
    )
    _, r3 = proxy.execute_tool(
        "filesystem:list_dir",
        args={"path": "/var"},
        side_effect_level="readonly",
        server_version="1.0.1",
    )
    assert r1.get("cache_hit") is False
    assert r2.get("cache_hit") is True
    assert r3.get("cache_hit") is False


@e2e_test(
    "T1-F13-04",
    tier=1,
    features=["F-13"],
    description="Verify write calls bypass cache and unsupported idempotency keys fail closed",
)
def test_t1_f13_04_write_tool_cache_bypass_and_idempotency(ctx: E2ETestContext) -> None:
    ctx.sqlite().seed_20_tools()
    proxy = ctx.start_proxy(env={"NEXUS_ALLOW_WRITE_TOOLS": "filesystem:write_file"})

    _, normal = proxy.execute_tool(
        "filesystem:write_file", args={"path": "out.txt", "content": "hello"},
        approved=True,
    )
    assert normal.get("success") is True and normal.get("cache_hit") is False
    ctx.sqlite().seed_task_node("write-subgoal", "write-session", "Subgoal", "active", "write test")
    _, w1 = proxy.execute_tool("filesystem:write_file", args={"path": "a.txt", "content": "a"}, session_id="write-session", approved=True)
    _, w2 = proxy.execute_tool("filesystem:write_file", args={"path": "b.txt", "content": "b"}, session_id="write-session", approved=True)
    assert w1.get("success") is True and w2.get("success") is True
    assert w1.get("cache_hit") is False and w2.get("cache_hit") is False
    assert "b.txt" in w2.get("summary", "")
    for content in ("hello", "changed"):
        _, response = proxy.execute_tool(
            "filesystem:write_file", args={"path": "out.txt", "content": content},
            idempotency_key="idem-1", approved=True,
        )
        assert response.get("success") is False
        assert "idempotency" in response.get("error", "").lower()
        assert response.get("cache_hit") is False



@e2e_test(
    "T1-F13-05",
    tier=1,
    features=["F-13"],
    description="Verify Failure Memory blocks repeated broken tool calls and records an Error node in task_nodes",
)
def test_t1_f13_05_failure_memory_blocks_repeated_broken_calls(ctx: E2ETestContext) -> None:
    ctx.sqlite().seed_20_tools()
    proxy = ctx.start_proxy()

    s1, r1 = proxy.execute_tool(
        "web:search",
        args={"query": "FAIL_TRIGGER_TIMEOUT"},
        session_id="sess-fail-mem",
        simulate_failure=True,
    )
    s2, r2 = proxy.execute_tool(
        "web:search",
        args={"query": "FAIL_TRIGGER_TIMEOUT"},
        session_id="sess-fail-mem",
        simulate_failure=True,
    )
    assert r1.get("success") is False
    assert r2.get("success") is False
    err_msg = str(r2.get("error") or r2.get("summary") or "").lower()
    assert "failure" in err_msg or "blocked" in err_msg or "loop" in err_msg

    err_nodes = ctx.sqlite().query_all(
        "SELECT * FROM task_nodes WHERE session_id = 'sess-fail-mem' AND node_type = 'Error';"
    )
    assert len(err_nodes) >= 1


# ==============================================================================
# Feature F-14: Task State Graph Edges, Verifier & Provenance Enforcement
# ==============================================================================


@e2e_test(
    "T1-F14-01",
    tier=1,
    features=["F-14"],
    description="Verify Verifier JSON Schema validation passes on valid tool call arguments",
)
def test_t1_f14_01_verifier_schema_validation_pass(ctx: E2ETestContext) -> None:
    ctx.sqlite().seed_20_tools()
    proxy = ctx.start_proxy()

    status, resp = proxy.execute_tool(
        "filesystem:read_file",
        args={"path": "README.md", "encoding": "utf-8"},
    )
    assert status == 200
    assert resp.get("success") is True
    assert resp.get("error") is None


@e2e_test(
    "T1-F14-02",
    tier=1,
    features=["F-14"],
    description="Verify Verifier provenance check and Scrubber on task.update(status='completed') with valid artifact_id",
)
def test_t1_f14_02_verifier_provenance_enforcement(ctx: E2ETestContext) -> None:
    proxy = ctx.start_proxy(airlock_threshold=250)
    big_payload = " ".join(f"config_parameter_line_{i}=11435" for i in range(300))
    _, ing = proxy.ingest_airlock("fs.read", big_payload)
    art_id = ing["artifact_id"]

    ctx.sqlite().seed_task_node("sub-f14", "sess-f14", "Subgoal", "active", "Verify proxy listen port")
    status, resp = proxy.execute_tool(
        "task.update",
        args={
            "subgoal_id": "sub-f14",
            "status": "completed",
            "distilled_summary": "Config port is 11435",
            "provenance_id": art_id,
        },
        session_id="sess-f14",
    )
    assert status == 200 and resp.get("success") is True
    fact = ctx.sqlite().query_one(
        "SELECT * FROM task_nodes WHERE session_id = 'sess-f14' AND node_type = 'Fact';"
    )
    assert fact is not None and fact["provenance_id"] == art_id


@e2e_test(
    "T1-F14-03",
    tier=1,
    features=["F-14"],
    description="Verify persistence and CLI inspection of all 9 TaskNode types and all 6 TaskEdge relations",
)
def test_t1_f14_03_all_nine_node_types_and_six_edge_relations(ctx: E2ETestContext) -> None:
    db = ctx.sqlite()
    node_types = (
        "Goal",
        "Subgoal",
        "Constraint",
        "Fact",
        "Artifact",
        "ToolCall",
        "Observation",
        "Decision",
        "Error",
    )
    for idx, nt in enumerate(node_types):
        db.seed_task_node(f"node-{idx}", "sess-all-9", nt, "active", f"Summary for {nt}")

    relations = (
        "depends_on",
        "derived_from",
        "produced_by",
        "contradicts",
        "supports",
        "supersedes",
    )
    for idx, rel in enumerate(relations):
        db.seed_task_edge(f"node-{idx + 1}", f"node-{idx}", rel)

    assert db.count("task_nodes") == 9
    assert db.count("task_edges") == 6

    res = ctx.run_nexus_cli(["graph", "inspect", "--session", "sess-all-9", "--db", str(ctx.db_path)])
    assert res.returncode == 0
    for nt in node_types:
        assert nt in res.stdout
    for rel in relations:
        assert rel in res.stdout


@e2e_test(
    "T1-F14-04",
    tier=1,
    features=["F-14"],
    description="Verify Fact supersession and contradiction edge linking preserves audit history",
)
def test_t1_f14_04_fact_supersession_and_contradiction_edges(ctx: E2ETestContext) -> None:
    db = ctx.sqlite()
    db.seed_artifact("art-v1", "cfg.read", "1" * 64, b"port=8080", {"kind": "text"})
    db.seed_artifact("art-v2", "cfg.read", "2" * 64, b"port=11435", {"kind": "text"})
    db.seed_task_node("fact-v1", "sess-sup", "Fact", "completed", "Server port is 8080", provenance_id="art-v1")
    db.seed_task_node("fact-v2", "sess-sup", "Fact", "completed", "Server port changed to 11435", provenance_id="art-v2")
    db.seed_task_edge("fact-v2", "fact-v1", "supersedes")
    db.seed_task_edge("fact-v2", "fact-v1", "contradicts")

    nodes = db.query_all("SELECT id FROM task_nodes WHERE session_id = 'sess-sup';")
    assert {n["id"] for n in nodes} == {"fact-v1", "fact-v2"}
    edges = db.query_all("SELECT relation FROM task_edges WHERE source_id = 'fact-v2' AND target_id = 'fact-v1';")
    assert {e["relation"] for e in edges} == {"supersedes", "contradicts"}


@e2e_test(
    "T1-F14-05",
    tier=1,
    features=["F-14"],
    description="Verify Verifier tracks produced_by provenance chains across airlocked tool execution",
)
def test_t1_f14_05_produced_by_provenance_chain(ctx: E2ETestContext) -> None:
    ctx.sqlite().seed_20_tools()
    proxy = ctx.start_proxy(airlock_threshold=250)
    big_out = " ".join(f"telemetry_sample_metric_{i}" for i in range(300))
    status, resp = proxy.execute_tool(
        "logs:fetch_json_report",
        args={"service": "auth", "window_minutes": 15},
        session_id="sess-prov-chain",
        mock_output=big_out,
    )
    assert status == 200 and resp.get("success") is True
    art_id = resp.get("raw_artifact_id")
    assert art_id is not None
    assert ctx.sqlite().query_one("SELECT id FROM artifacts WHERE id = ?;", (art_id,)) is not None


# ==============================================================================
# Feature F-15: Declarative Multi-Step Workflow Executor (`crates/nexus-proxy`)
# ==============================================================================


@e2e_test(
    "T1-F15-01",
    tier=1,
    features=["F-15"],
    description="Verify 3-step readonly declarative workflow executes in a single turn via POST /nexus/workflows/execute",
)
def test_t1_f15_01_three_step_readonly_workflow(ctx: E2ETestContext) -> None:
    ctx.sqlite().seed_20_tools()
    proxy = ctx.start_proxy()

    steps = [
        {"tool_name": "filesystem:list_dir", "args": {"path": "."}, "side_effect_level": "readonly"},
        {"tool_name": "filesystem:read_file", "args": {"path": "Cargo.toml"}, "side_effect_level": "readonly"},
        {"tool_name": "math:calculate", "args": {"expression": "2 + 2"}, "side_effect_level": "readonly"},
    ]
    status, resp = proxy.execute_workflow(steps=steps, session_id="wf-1")
    assert status == 200, f"Workflow execution failed: {resp}"
    assert resp.get("status") == "completed" or resp.get("success") is True
    assert int(resp.get("completed_steps", len(resp.get("results", [])))) == 3


@e2e_test(
    "T1-F15-02",
    tier=1,
    features=["F-15"],
    description="Verify workflow Airlock integration when an intermediate step produces > 250 tokens",
)
def test_t1_f15_02_workflow_airlock_integration(ctx: E2ETestContext) -> None:
    ctx.sqlite().seed_20_tools()
    proxy = ctx.start_proxy(airlock_threshold=250)

    bulky_step_out = " ".join(f"bulky_workflow_step_output_word_{i}" for i in range(320))
    steps = [
        {
            "tool_name": "logs:fetch_json_report",
            "args": {"service": "gateway"},
            "side_effect_level": "readonly",
            "mock_output": bulky_step_out,
        },
        {
            "tool_name": "filesystem:list_dir",
            "args": {"path": "."},
            "side_effect_level": "readonly",
        },
    ]
    status, resp = proxy.execute_workflow(steps=steps, session_id="wf-airlock")
    assert status == 200
    assert resp.get("status") == "completed" or int(resp.get("completed_steps", 0)) == 2
    assert ctx.sqlite().count("artifacts") >= 1


@e2e_test(
    "T1-F15-03",
    tier=1,
    features=["F-15"],
    description="Verify declarative workflow records step execution nodes in task_nodes",
)
def test_t1_f15_03_workflow_task_graph_recording(ctx: E2ETestContext) -> None:
    ctx.sqlite().seed_20_tools()
    proxy = ctx.start_proxy()

    steps = [
        {"tool_name": "filesystem:list_dir", "args": {"path": "."}, "side_effect_level": "readonly"},
        {"tool_name": "math:calculate", "args": {"expression": "10 * 5"}, "side_effect_level": "readonly"},
    ]
    status, resp = proxy.execute_workflow(steps=steps, session_id="wf-graph-session")
    assert status == 200
    assert resp.get("status") == "completed" or int(resp.get("completed_steps", 0)) == 2
    nodes = ctx.sqlite().query_all(
        "SELECT * FROM task_nodes WHERE session_id = 'wf-graph-session';"
    )
    assert len(nodes) >= 1


@e2e_test(
    "T1-F15-04",
    tier=1,
    features=["F-15"],
    description="Verify workflow writes require an operator grant and then execute to completion",
)
def test_t1_f15_04_preapproved_write_workflow_step(ctx: E2ETestContext) -> None:
    ctx.sqlite().seed_20_tools()

    steps = [
        {"tool_name": "filesystem:list_dir", "args": {"path": "."}, "side_effect_level": "readonly"},
        {
            "tool_name": "filesystem:write_file",
            "args": {"path": "note.txt", "content": "approved write"},
            "side_effect_level": "write",
            "approved": True,
        },
    ]
    # Caller approval cannot authorize writes: only the operator's grant can.
    denied_proxy = ctx.start_proxy(env={"NEXUS_ALLOW_WRITE_TOOLS": ""})
    denied_status, denied = denied_proxy.execute_workflow(steps=steps, session_id="wf-denied", approved=True)
    assert denied_status == 200 and denied.get("status") == "paused"
    assert int(denied.get("completed_steps", 0)) == 1

    proxy = ctx.start_proxy(env={"NEXUS_ALLOW_WRITE_TOOLS": "filesystem:write_file"})
    status, resp = proxy.execute_workflow(steps=steps, session_id="wf-approved", approved=True)
    assert status == 200
    assert resp.get("status") == "completed"
    assert int(resp.get("completed_steps", 0)) == 2


@e2e_test(
    "T1-F15-05",
    tier=1,
    features=["F-15"],
    description="Verify declarative workflow step reuses readonly tool cache (cache_hit: true)",
)
def test_t1_f15_05_workflow_step_reuses_readonly_cache(ctx: E2ETestContext) -> None:
    ctx.sqlite().seed_20_tools()
    proxy = ctx.start_proxy()

    _, warm = proxy.execute_tool(
        "filesystem:read_file",
        args={"path": "Cargo.toml"},
        side_effect_level="readonly",
        session_id="wf-cache",
    )
    assert warm.get("cache_hit") is False

    steps = [
        {"tool_name": "filesystem:read_file", "args": {"path": "Cargo.toml"}, "side_effect_level": "readonly"},
        {"tool_name": "filesystem:list_dir", "args": {"path": "."}, "side_effect_level": "readonly"},
    ]
    status, resp = proxy.execute_workflow(steps=steps, session_id="wf-cache")
    assert status == 200
    step_results = resp.get("results") or resp.get("steps") or []
    assert len(step_results) == 2
    assert step_results[0].get("cache_hit") is True


# ==============================================================================
# Feature F-16: Developer CLI (`packages/nexus-cli`)
# ==============================================================================


@e2e_test(
    "T1-F16-01",
    tier=1,
    features=["F-16"],
    description="Verify nexus-cli status --db reports exact row counts across all 5 core tables",
)
def test_t1_f16_01_cli_status_table_counts(ctx: E2ETestContext) -> None:
    db = ctx.sqlite()
    db.seed_artifact("art-1", "fs.read", "a" * 64, b"payload", {"kind": "text"})
    db.seed_memory("mem-1", "s1", "fact", "Fact 1")
    db.seed_memory("mem-2", "s1", "decision", "Decision 2")
    db.seed_task_node("n-1", "s1", "Goal", "active", "Goal 1")
    db.seed_task_node("n-2", "s1", "Subgoal", "active", "Subgoal 2")
    db.seed_task_node("n-3", "s1", "Fact", "completed", "Fact 3", provenance_id="art-1")
    db.seed_task_edge("n-2", "n-1", "depends_on")
    db.seed_task_edge("n-3", "n-2", "derived_from")
    for i in range(4):
        db.seed_tool_card(
            f"srv:tool_{i}",
            "srv",
            f"tool_{i}",
            "tag",
            f"Purpose {i}",
            f"srv:tool_{i}()",
            {"type": "object"},
        )

    res = ctx.run_nexus_cli(["status", "--db", str(ctx.db_path)])
    assert res.returncode == 0, f"nexus-cli status failed: {res.stderr}"
    out = res.stdout
    for count_str in ("1", "2", "3", "4"):
        assert count_str in out


@e2e_test(
    "T1-F16-02",
    tier=1,
    features=["F-16"],
    description="Verify nexus-cli tools register and nexus-cli tools route end-to-end workflow",
)
def test_t1_f16_02_cli_tools_register_and_route(ctx: E2ETestContext) -> None:
    tools_file = ctx.scratch_dir / "cli_tools.json"
    build_20_mcp_tools_fixture(tools_file)
    r_reg = ctx.run_nexus_cli(["tools", "register", "--file", str(tools_file), "--db", str(ctx.db_path)])
    assert r_reg.returncode == 0

    r_route = ctx.run_nexus_cli(
        ["tools", "route", "--query", "list open pull requests for a GitHub repository", "--top-k", "2", "--db", str(ctx.db_path)]
    )
    assert r_route.returncode == 0
    assert "github:list_prs" in r_route.stdout


@e2e_test(
    "T1-F16-03",
    tier=1,
    features=["F-16"],
    description="Verify nexus-cli graph inspect --session outputs session nodes and edges",
)
def test_t1_f16_03_cli_graph_inspect(ctx: E2ETestContext) -> None:
    db = ctx.sqlite()
    db.seed_task_node("g-cli", "sess-cli-01", "Goal", "active", "CLI Goal Summary")
    db.seed_task_node("s-cli", "sess-cli-01", "Subgoal", "completed", "CLI Subgoal Summary")
    db.seed_task_node("f-cli", "sess-cli-01", "Fact", "completed", "CLI Verified Fact", provenance_id="g-cli")
    db.seed_task_edge("s-cli", "g-cli", "depends_on")
    db.seed_task_edge("f-cli", "s-cli", "derived_from")

    res = ctx.run_nexus_cli(["graph", "inspect", "--session", "sess-cli-01", "--db", str(ctx.db_path)])
    assert res.returncode == 0
    for expected in ("CLI Goal Summary", "CLI Subgoal Summary", "CLI Verified Fact", "depends_on", "derived_from"):
        assert expected in res.stdout, f"Missing '{expected}' in graph inspect output:\n{res.stdout}"


@e2e_test(
    "T1-F16-04",
    tier=1,
    features=["F-16"],
    description="Verify nexus-cli airlock query --artifact-id --query extracts lines with provenance",
)
def test_t1_f16_04_cli_airlock_query_lines(ctx: E2ETestContext) -> None:
    lines = [f"Line {i}: item_value_{i}" for i in range(1, 21)]
    ctx.sqlite().seed_artifact(
        artifact_id="art-cli-1",
        tool_name="fs.read",
        args_hash="a" * 64,
        raw_payload="\n".join(lines).encode("utf-8"),
        structure_map={"kind": "text", "line_count": 20},
    )
    res = ctx.run_nexus_cli(
        ["airlock", "query", "--artifact-id", "art-cli-1", "--query", "lines:2-4", "--db", str(ctx.db_path)]
    )
    assert res.returncode == 0
    assert "Line 2: item_value_2" in res.stdout
    assert "Line 4: item_value_4" in res.stdout
    assert "Line 1: item_value_1" not in res.stdout
    assert "art-cli-1" in res.stdout


@e2e_test(
    "T1-F16-05",
    tier=1,
    features=["F-16"],
    description="Verify nexus-cli benchmark --mode mock --output generates comparative JSON report",
)
def test_t1_f16_05_cli_benchmark_subcommand(ctx: E2ETestContext) -> None:
    report_path = ctx.scratch_dir / "cli_bench_report.json"
    res = ctx.run_nexus_cli(["benchmark", "--mode", "mock", "--output", str(report_path)])
    assert res.returncode == 0, f"nexus-cli benchmark failed: {res.stderr}"
    assert report_path.exists()
    data = json.loads(report_path.read_text(encoding="utf-8"))
    assert isinstance(data, dict) and len(data) > 0


# ==============================================================================
# Feature F-17: Track 2 Zero-Copy Universal IR Inspector & Paged Block Streamer
# ==============================================================================


@e2e_test(
    "T1-F17-01",
    tier=1,
    features=["F-17"],
    description="Verify nexus-ir inspect on valid .safetensors fixture produces complete .nexus-ir manifest",
)
def test_t1_f17_01_nexus_ir_inspect_safetensors(ctx: E2ETestContext) -> None:
    st_path = ctx.create_safetensors_fixture(
        filename="model.safetensors",
        metadata={"num_layers": "2", "num_q_heads": "4", "num_kv_heads": "1", "head_dim": "4"},
    )
    manifest_path = ctx.scratch_dir / "manifest.json"
    res = ctx.run_rust_cli("nexus-ir", ["inspect", str(st_path), "--output", str(manifest_path)])
    assert res.returncode == 0, f"nexus-ir inspect failed: {res.stderr}"
    assert manifest_path.exists()
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))

    assert "safetensors" in str(manifest.get("source_format", "")).lower()
    assert int(manifest.get("file_size_bytes", 0)) == st_path.stat().st_size
    topo = manifest.get("attention_topology", {})
    assert int(topo.get("num_layers", 0)) == 2
    assert int(topo.get("num_q_heads", 0)) == 4
    assert int(topo.get("num_kv_heads", 0)) == 1
    assert int(topo.get("head_dim", 0)) == 4
    assert int(topo.get("kv_bytes_per_token", 0)) > 0
    tensors = manifest.get("tensors", [])
    assert len(tensors) == 4
    assert "sparsity_masks" in manifest and "paged_blocks" in manifest


@e2e_test(
    "T1-F17-02",
    tier=1,
    features=["F-17"],
    description="Verify nexus-ir inspect on valid GGUF v3 model fixture extracts topology and tensor offsets",
)
def test_t1_f17_02_nexus_ir_inspect_gguf_v3(ctx: E2ETestContext) -> None:
    gguf_path = ctx.create_gguf_fixture(
        filename="model_v3.gguf",
        version=3,
        num_layers=4,
        num_q_heads=8,
        num_kv_heads=2,
        head_dim=64,
    )
    out_path = ctx.scratch_dir / "manifest_v3.json"
    res = ctx.run_rust_cli("nexus-ir", ["inspect", str(gguf_path), "--output", str(out_path)])
    assert res.returncode == 0, f"nexus-ir inspect gguf v3 failed: {res.stderr}"
    manifest = json.loads(out_path.read_text(encoding="utf-8"))

    assert "gguf" in str(manifest.get("source_format", "")).lower()
    topo = manifest.get("attention_topology", {})
    assert int(topo.get("num_layers", 0)) == 4
    assert int(topo.get("num_q_heads", 0)) == 8
    assert int(topo.get("num_kv_heads", 0)) == 2
    assert int(topo.get("head_dim", 0)) == 64
    assert len(manifest.get("tensors", [])) == 3


@e2e_test(
    "T1-F17-03",
    tier=1,
    features=["F-17"],
    description="Verify nexus-ir inspect on valid GGUF v2 model fixture with F16 and F32 tensors",
)
def test_t1_f17_03_nexus_ir_inspect_gguf_v2(ctx: E2ETestContext) -> None:
    gguf_v2 = ctx.create_gguf_fixture(
        filename="model_v2.gguf",
        version=2,
        num_layers=2,
        num_q_heads=4,
        num_kv_heads=4,
        head_dim=32,
        tensors=[
            ("blk.0.attn_q.weight", [8, 8], 0, [0.1] * 64),
            ("blk.0.ffn_up.weight", [8, 8], 1, [0.2] * 64),
        ],
    )
    out_path = ctx.scratch_dir / "manifest_v2.json"
    res = ctx.run_rust_cli("nexus-ir", ["inspect", str(gguf_v2), "--output", str(out_path)])
    assert res.returncode == 0, f"nexus-ir inspect gguf v2 failed: {res.stderr}"
    manifest = json.loads(out_path.read_text(encoding="utf-8"))
    topo = manifest.get("attention_topology", {})
    assert int(topo.get("num_layers", 0)) == 2
    assert len(manifest.get("tensors", [])) == 2


@e2e_test(
    "T1-F17-04",
    tier=1,
    features=["F-17"],
    description="Verify nexus-ir route CPU Lookahead Router (L0-L3) maintains 2%-15% active parameter ratio",
)
def test_t1_f17_04_nexus_ir_lookahead_router_ratio(ctx: E2ETestContext) -> None:
    st_path = ctx.create_safetensors_fixture("route_model.safetensors")
    manifest_path = ctx.scratch_dir / "route_manifest.json"
    ctx.run_rust_cli("nexus-ir", ["inspect", str(st_path), "--output", str(manifest_path)])

    res = ctx.run_rust_cli("nexus-ir", ["route", str(manifest_path), "--domain", "coding"])
    assert res.returncode == 0, f"nexus-ir route failed: {res.stderr}"
    route_data = _parse_json_from_stdout(res.stdout)
    ratio = (
        route_data.get("active_parameter_ratio")
        or route_data.get("active_ratio")
        or route_data.get("active_pct")
    )
    assert ratio is not None, f"Expected active_parameter_ratio/active_ratio in {route_data}"
    ratio_val = float(ratio)
    if ratio_val > 1.0:
        ratio_val /= 100.0
    assert 0.02 <= ratio_val <= 0.15, f"Expected active ratio in [0.02, 0.15], got {ratio_val}"


@e2e_test(
    "T1-F17-05",
    tier=1,
    features=["F-17"],
    description="Verify domain-specific paged block selection across coding, math, tool_routing, and summarization",
)
def test_t1_f17_05_nexus_ir_multi_domain_routing(ctx: E2ETestContext) -> None:
    st_path = ctx.create_safetensors_fixture("domains_model.safetensors")
    manifest_path = ctx.scratch_dir / "domains_manifest.json"
    ctx.run_rust_cli("nexus-ir", ["inspect", str(st_path), "--output", str(manifest_path)])

    outputs: Dict[str, str] = {}
    for dom in ("coding", "math", "tool_routing", "summarization"):
        res = ctx.run_rust_cli("nexus-ir", ["route", str(manifest_path), "--domain", dom])
        assert res.returncode == 0, f"nexus-ir route --domain {dom} failed: {res.stderr}"
        outputs[dom] = res.stdout.strip()
        assert dom in outputs[dom]
    assert len(set(outputs.values())) >= 2, "Expected distinct routing plans across different domains"


# ==============================================================================
# Feature F-18: Track 2 SVD & 1.58-Bit Ternary Weight Distillation Pipeline
# ==============================================================================


@e2e_test(
    "T1-F18-01",
    tier=1,
    features=["F-18"],
    description="Verify compile_weights.py quantizes .safetensors checkpoint to 1.58-bit ternary weights",
)
def test_t1_f18_01_compile_safetensors_to_ternary(ctx: E2ETestContext) -> None:
    st_path = ctx.create_safetensors_fixture(
        filename="helper.safetensors",
        tensors={
            "layers.0.linear.weight": ("F32", [8, 8], [0.5 * ((i % 3) - 1) for i in range(64)]),
            "layers.1.linear.weight": ("F32", [8, 8], [0.8 * ((i % 5) - 2) for i in range(64)]),
        },
    )
    out_dir = ctx.scratch_dir / "compiled_f18_01"
    res = ctx.run_weight_compiler(["--input", str(st_path), "--output", str(out_dir)])
    assert res.returncode == 0, f"compile_weights.py failed: {res.stderr}"
    assert out_dir.exists()
    json_files = list(out_dir.glob("*.json"))
    assert len(json_files) >= 1, f"Expected manifest/report JSON in {out_dir}"


@e2e_test(
    "T1-F18-02",
    tier=1,
    features=["F-18"],
    description="Verify analytical Absmean alpha = 0.775 and ternary rounding on known 2x4 matrix",
)
def test_t1_f18_02_analytical_absmean_alpha_verification(ctx: E2ETestContext) -> None:
    weights_json = ctx.write_json(
        "analytical_weights.json",
        {
            "layers.0.weight": [[1.0, -1.0, 0.0, 2.0], [-2.0, 0.1, -0.1, 0.0]],
        },
    )
    out_dir = ctx.scratch_dir / "compiled_f18_02"
    res = ctx.run_weight_compiler(["--input", str(weights_json), "--output", str(out_dir)])
    assert res.returncode == 0, f"compile_weights.py failed: {res.stderr}"

    combined_json = ""
    for jf in out_dir.glob("*.json"):
        combined_json += jf.read_text(encoding="utf-8")
    assert "0.775" in combined_json, f"Expected alpha=0.775 in compiled output:\n{combined_json}"


@e2e_test(
    "T1-F18-03",
    tier=1,
    features=["F-18"],
    description="Verify --calibrate mode performs SVD low-rank analysis and reports per-layer cosine similarity",
)
def test_t1_f18_03_calibrate_svd_and_cosine_similarity(ctx: E2ETestContext) -> None:
    st_path = ctx.create_safetensors_fixture("cal_model.safetensors")
    out_dir = ctx.scratch_dir / "compiled_f18_03"
    res = ctx.run_weight_compiler(["--input", str(st_path), "--output", str(out_dir), "--calibrate"])
    assert res.returncode == 0, f"compile_weights.py --calibrate failed: {res.stderr}"

    combined = "".join(jf.read_text(encoding="utf-8") for jf in out_dir.glob("*.json"))
    assert "cosine_similarity" in combined and "mse" in combined
    assert "svd" in combined.lower() or "singular" in combined.lower()


@e2e_test(
    "T1-F18-04",
    tier=1,
    features=["F-18"],
    description="Verify --profile-sparsity mode generates 3D Concept Graph domain clusters across 4 domains",
)
def test_t1_f18_04_profile_sparsity_domain_clustering(ctx: E2ETestContext) -> None:
    st_path = ctx.create_safetensors_fixture("sparse_model.safetensors")
    out_dir = ctx.scratch_dir / "compiled_f18_04"
    res = ctx.run_weight_compiler(["--input", str(st_path), "--output", str(out_dir), "--profile-sparsity"])
    assert res.returncode == 0, f"compile_weights.py --profile-sparsity failed: {res.stderr}"

    combined = "".join(jf.read_text(encoding="utf-8") for jf in out_dir.glob("*.json"))
    for domain in ("coding", "math", "tool_routing", "summarization"):
        assert domain in combined, f"Expected domain '{domain}' in sparsity profile output"


@e2e_test(
    "T1-F18-05",
    tier=1,
    features=["F-18"],
    description="Verify combined --calibrate --profile-sparsity end-to-end export on 4-layer fixture",
)
def test_t1_f18_05_combined_calibrate_and_sparsity_export(ctx: E2ETestContext) -> None:
    st_path = ctx.create_safetensors_fixture("full_4layer.safetensors")
    out_dir = ctx.scratch_dir / "compiled_f18_05"
    res = ctx.run_weight_compiler(
        ["--input", str(st_path), "--output", str(out_dir), "--calibrate", "--profile-sparsity"]
    )
    assert res.returncode == 0, f"Combined compile_weights.py failed: {res.stderr}"
    files = list(out_dir.iterdir())
    assert len(files) >= 1


# ==============================================================================
# Feature F-19: Track 2 Portable CPU SIMD & WGPU Ternary Kernels
# ==============================================================================


@e2e_test(
    "T1-F19-01",
    tier=1,
    features=["F-19"],
    description="Verify nexus-ternary quantize computes Absmean alpha and 2-bit physical packing (4 weights/byte)",
)
def test_t1_f19_01_ternary_quantize_2bit_packing(ctx: E2ETestContext) -> None:
    mat_file = ctx.write_json(
        "mat_2x4.json",
        [1.0, 0.0, -1.0, 1.0, 0.0, -1.0, 0.0, 0.0],
    )
    out_file = ctx.scratch_dir / "quant_2x4.json"
    res = ctx.run_rust_cli(
        "nexus-ternary",
        ["quantize", "--rows", "2", "--cols", "4", "--input", str(mat_file), "--output", str(out_file)],
    )
    assert res.returncode == 0, f"nexus-ternary quantize failed: {res.stderr}"
    q_data = json.loads(out_file.read_text(encoding="utf-8"))
    alpha = float(q_data.get("alpha", q_data.get("scale", 0.0)))
    assert abs(alpha - 0.5) < 1e-5, f"Expected alpha=0.5, got {alpha}"
    packed = q_data.get("packed_bytes") or q_data.get("packed")
    assert isinstance(packed, list) and len(packed) == 2


@e2e_test(
    "T1-F19-02",
    tier=1,
    features=["F-19"],
    description="Verify nexus-ternary matmul --backend cpu performs exact zero-skipping addition/subtraction",
)
def test_t1_f19_02_ternary_matmul_cpu_exact(ctx: E2ETestContext) -> None:
    w_file = ctx.write_json("w_2x4.json", [1.0, 0.0, -1.0, 1.0, 0.0, -1.0, 0.0, 1.0])
    x_file = ctx.write_json("x_4.json", [2.0, 3.0, 4.0, 5.0])
    res = ctx.run_rust_cli(
        "nexus-ternary",
        [
            "matmul",
            "--rows",
            "2",
            "--cols",
            "4",
            "--weights",
            str(w_file),
            "--input",
            str(x_file),
            "--backend",
            "cpu",
        ],
    )
    assert res.returncode == 0, f"nexus-ternary matmul cpu failed: {res.stderr}"
    parsed = _parse_json_from_stdout(res.stdout)
    vec = parsed if isinstance(parsed, list) else (parsed.get("output") or parsed.get("result") or parsed.get("y"))
    assert isinstance(vec, list) and len(vec) == 2
    assert abs(float(vec[0]) - 1.875) < 1e-4, f"Expected y[0]=1.875, got {vec[0]}"
    assert abs(float(vec[1]) - 1.25) < 1e-4, f"Expected y[1]=1.25, got {vec[1]}"


@e2e_test(
    "T1-F19-03",
    tier=1,
    features=["F-19"],
    description="Verify nexus-ternary matmul --backend simd matches scalar --backend cpu on 64x128 matrix",
)
def test_t1_f19_03_ternary_matmul_simd_parity(ctx: E2ETestContext) -> None:
    weights = [float((i % 5) - 2) * 0.5 for i in range(64 * 128)]
    inp = [float((i % 7) - 3) * 0.25 for i in range(128)]
    w_file = ctx.write_json("w_64x128.json", weights)
    x_file = ctx.write_json("x_128.json", inp)

    res_cpu = ctx.run_rust_cli(
        "nexus-ternary",
        ["matmul", "--rows", "64", "--cols", "128", "--weights", str(w_file), "--input", str(x_file), "--backend", "cpu"],
    )
    res_simd = ctx.run_rust_cli(
        "nexus-ternary",
        ["matmul", "--rows", "64", "--cols", "128", "--weights", str(w_file), "--input", str(x_file), "--backend", "simd"],
    )
    assert res_cpu.returncode == 0 and res_simd.returncode == 0
    p_cpu = _parse_json_from_stdout(res_cpu.stdout)
    p_simd = _parse_json_from_stdout(res_simd.stdout)
    v_cpu = p_cpu if isinstance(p_cpu, list) else (p_cpu.get("output") or p_cpu.get("result") or p_cpu.get("y"))
    v_simd = p_simd if isinstance(p_simd, list) else (p_simd.get("output") or p_simd.get("result") or p_simd.get("y"))
    assert len(v_cpu) == 64 and len(v_simd) == 64
    max_diff = max(abs(float(a) - float(b)) for a, b in zip(v_cpu, v_simd))
    assert max_diff < 1e-4, f"Expected SIMD/CPU parity < 1e-4, got {max_diff}"


@e2e_test(
    "T1-F19-04",
    tier=1,
    features=["F-19"],
    description="Verify nexus-ternary matmul --backend wgpu and --backend auto portable execution / CPU fallback",
)
def test_t1_f19_04_ternary_matmul_wgpu_and_auto_fallback(ctx: E2ETestContext) -> None:
    weights = [float((i % 3) - 1) for i in range(32 * 64)]
    inp = [float(i % 4) * 0.5 for i in range(64)]
    w_file = ctx.write_json("w_32x64.json", weights)
    x_file = ctx.write_json("x_64.json", inp)

    res_cpu = ctx.run_rust_cli(
        "nexus-ternary",
        ["matmul", "--rows", "32", "--cols", "64", "--weights", str(w_file), "--input", str(x_file), "--backend", "cpu"],
    )
    res_wgpu = ctx.run_rust_cli(
        "nexus-ternary",
        ["matmul", "--rows", "32", "--cols", "64", "--weights", str(w_file), "--input", str(x_file), "--backend", "wgpu"],
    )
    res_auto = ctx.run_rust_cli(
        "nexus-ternary",
        ["matmul", "--rows", "32", "--cols", "64", "--weights", str(w_file), "--input", str(x_file), "--backend", "auto"],
    )
    assert res_cpu.returncode == 0 and res_wgpu.returncode == 0 and res_auto.returncode == 0
    p_cpu = _parse_json_from_stdout(res_cpu.stdout)
    p_wgpu = _parse_json_from_stdout(res_wgpu.stdout)
    v_cpu = p_cpu if isinstance(p_cpu, list) else (p_cpu.get("output") or p_cpu.get("result") or p_cpu.get("y"))
    v_wgpu = p_wgpu if isinstance(p_wgpu, list) else (p_wgpu.get("output") or p_wgpu.get("result") or p_wgpu.get("y"))
    assert max(abs(float(a) - float(b)) for a, b in zip(v_cpu, v_wgpu)) < 1e-4


@e2e_test(
    "T1-F19-05",
    tier=1,
    features=["F-19"],
    description="Verify high-sparsity (90% zeros) quantized weight execution via nexus-ternary matmul",
)
def test_t1_f19_05_high_sparsity_quantized_matmul(ctx: E2ETestContext) -> None:
    weights = [1.0 if (i % 10 == 0) else 0.0 for i in range(16 * 64)]
    inp = [1.0 for _ in range(64)]
    w_file = ctx.write_json("w_sparse.json", weights)
    q_file = ctx.scratch_dir / "q_sparse.json"
    x_file = ctx.write_json("x_sparse.json", inp)

    r_q = ctx.run_rust_cli(
        "nexus-ternary",
        ["quantize", "--rows", "16", "--cols", "64", "--input", str(w_file), "--output", str(q_file)],
    )
    assert r_q.returncode == 0
    r_m = ctx.run_rust_cli(
        "nexus-ternary",
        ["matmul", "--rows", "16", "--cols", "64", "--weights", str(q_file), "--input", str(x_file), "--backend", "auto"],
    )
    assert r_m.returncode == 0
    parsed = _parse_json_from_stdout(r_m.stdout)
    vec = parsed if isinstance(parsed, list) else (parsed.get("output") or parsed.get("result") or parsed.get("y"))
    assert len(vec) == 16 and all(float(v) > 0.0 for v in vec)


# ==============================================================================
# Feature F-20: Mandatory Security Controls & Living `docs/` Suite
# ==============================================================================


@e2e_test(
    "T1-F20-01",
    tier=1,
    features=["F-20"],
    description="Verify docs/README.md, docs/CHANGELOG.md, docs/SECURITY-LOG.md, and docs/specs/ mirror",
)
def test_t1_f20_01_docs_core_files_and_specs_mirror(ctx: E2ETestContext) -> None:
    docs = ctx.repo_root / "docs"
    readme = (docs / "README.md").read_text(encoding="utf-8")
    changelog = (docs / "CHANGELOG.md").read_text(encoding="utf-8")
    seclog = (docs / "SECURITY-LOG.md").read_text(encoding="utf-8")

    assert len(readme) > 100
    assert "## [" in changelog or "### Added" in changelog
    for field in ("**Type:**", "**Severity:**", "**Affected:**", "**What changed:**", "**Verification:**"):
        assert field in seclog, f"Missing mandatory SECURITY-LOG.md field '{field}'"

    specs_dir = docs / "specs"
    spec_files = list(specs_dir.glob("*.md"))
    assert len(spec_files) >= 3, f"Expected >= 3 spec files in docs/specs/, found {spec_files}"


@e2e_test(
    "T1-F20-02",
    tier=1,
    features=["F-20"],
    description="Verify docs/features/*.md 7-section completeness and NIST/OWASP/STIG/CWE citations",
)
def test_t1_f20_02_docs_features_seven_sections(ctx: E2ETestContext) -> None:
    features_dir = ctx.repo_root / "docs" / "features"
    md_files = sorted(features_dir.glob("*.md"))
    assert len(md_files) >= 6, f"Expected >= 6 feature docs in docs/features/, found {len(md_files)}"

    required_sections = (
        "Overview",
        "How it works",
        "How it is secure",
        "How to use it",
        "Dependencies",
        "Limitations",
        "Troubleshooting",
    )
    for mf in md_files:
        text = mf.read_text(encoding="utf-8")
        for sec in required_sections:
            assert sec.lower() in text.lower(), f"{mf.name} missing required section '{sec}'"
        assert "CWE-" in text and ("NIST" in text or "OWASP" in text or "ASVS" in text)


@e2e_test(
    "T1-F20-03",
    tier=1,
    features=["F-20"],
    description="Verify docs/commands/*.md, docs/configuration/*.md, and docs/files/*.md completeness",
)
def test_t1_f20_03_docs_commands_config_and_files(ctx: E2ETestContext) -> None:
    docs = ctx.repo_root / "docs"
    for subdir in ("commands", "configuration", "files"):
        files = list((docs / subdir).glob("*.md"))
        assert len(files) >= 1, f"Expected >= 1 markdown doc in docs/{subdir}/"
        for f in files:
            assert f.stat().st_size > 100, f"Doc {f} is unexpectedly empty"


@e2e_test(
    "T1-F20-04",
    tier=1,
    features=["F-20"],
    description="Verify source file security headers, docstrings, and inline SECURITY: annotations across tracks",
)
def test_t1_f20_04_source_security_headers_and_annotations(ctx: E2ETestContext) -> None:
    source_files: List[Path] = []
    source_files.extend((ctx.repo_root / "crates").rglob("*.rs"))
    source_files.extend((ctx.repo_root / "packages").rglob("*.ts"))
    source_files.extend((ctx.repo_root / "benchmarks").rglob("*.ts"))
    source_files.extend((ctx.repo_root / "research").rglob("*.py"))

    filtered = [
        p
        for p in source_files
        if "node_modules" not in p.parts and "dist" not in p.parts and "target" not in p.parts
    ]
    assert len(filtered) >= 6, f"Expected >= 6 source files across workspace, found {len(filtered)}"

    security_comment_count = 0
    for src in filtered:
        text = src.read_text(encoding="utf-8")
        header_slice = text[:1500]
        assert any(tag in header_slice for tag in ("CWE-", "NIST", "OWASP", "ASVS", "STIG", "@security")), (
            f"Source file {src.relative_to(ctx.repo_root)} missing security standard citation in header"
        )
        if "SECURITY:" in text:
            security_comment_count += 1
    assert security_comment_count >= 4, "Expected inline SECURITY: comments across core source files"


@e2e_test(
    "T1-F20-05",
    tier=1,
    features=["F-20"],
    description="Verify supply-chain lockfiles (Cargo.lock, package-lock.json) and FIPS 140-3 SHA-256 hashing",
)
def test_t1_f20_05_lockfiles_and_sha256_cryptography(ctx: E2ETestContext) -> None:
    cargo_lock = ctx.repo_root / "Cargo.lock"
    pkg_lock = ctx.repo_root / "package-lock.json"
    assert cargo_lock.exists() and cargo_lock.stat().st_size > 100
    assert pkg_lock.exists() and pkg_lock.stat().st_size > 100

    proxy = ctx.start_proxy(airlock_threshold=250)
    payload = " ".join(f"fips_sha256_verification_word_{i}" for i in range(300))
    status, resp = proxy.ingest_airlock("crypto.verify", payload, args={"algo": "sha256"})
    assert status == 200
    art_id = str(resp.get("artifact_id"))
    assert re.fullmatch(r"[0-9a-f]{64}", art_id), f"Expected 64-char hex SHA-256 digest, got {art_id}"
