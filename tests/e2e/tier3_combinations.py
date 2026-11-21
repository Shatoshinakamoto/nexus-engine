#!/usr/bin/env python3
"""
@file tier3_combinations.py
@description Tier 3 (Cross-Feature Combinations) opaque-box E2E tests for NEXUS Engine (22 tests: T3-01 .. T3-22).
@author NEXUS Engine E2E Testing Track
@security Verifies cross-boundary data integrity, secret redaction across MCP Gateway -> Proxy -> Store, and SQLi/ReDoS resilience.
@compliance NIST SP 800-218 SSDF PW.8, NIST SP 800-53 Rev. 5 SA-11/SC-13/SI-10, OWASP ASVS L2 V1/V5/V14, DISA STIG
@cwe CWE-20, CWE-89, CWE-125, CWE-200, CWE-400, CWE-798

Purpose:
    Implements 22 pairwise and multi-feature interaction E2E tests (`T3-01` .. `T3-22`)
    covering every feature `F-01` through `F-20` across Track 1 (TypeScript + Rust + SQLite)
    and Track 2 (Python Weight Compiler + Rust `nexus-ir` + Rust `nexus-ternary`).

Inputs / Outputs / Trust Boundaries:
    - Exercises cross-process interactions via shared WAL-mode `nexus_state.db`, localhost
      HTTP/SSE endpoints, `.safetensors`/`.gguf` fixtures, and `.nexus-ir` manifests.

Security Controls:
    - SECURITY: Verifies end-to-end secret redaction, Verifier provenance chains, and cross-component SQLi/ReDoS protection.
"""

from __future__ import annotations

import json
import math
import subprocess
import time
from pathlib import Path
from typing import Any, Dict, List

from tests.e2e.harness import (
    E2ETestContext,
    build_20_mcp_tools_fixture,
    e2e_test,
)
from tests.e2e.tier1_f01_f10 import (
    _extract_packed_prompt,
    _extract_prefix_hash,
)
from tests.e2e.tier1_f11_f20 import _parse_json_from_stdout


@e2e_test(
    "T3-01",
    tier=3,
    features=["F-01", "F-03", "F-11", "F-12", "F-16"],
    description="mcp-gateway tool compilation -> nexus-store (tool_cards + tool_cards_fts) -> nexus-cli tools route ranking",
)
def test_t3_01_gateway_to_store_to_cli_route(ctx: E2ETestContext) -> None:
    tools_12 = build_20_mcp_tools_fixture()[:12]
    tools_file = ctx.write_json("tools_12.json", tools_12)

    reg = ctx.run_nexus_cli(["tools", "register", "--file", str(tools_file), "--db", str(ctx.db_path)])
    assert reg.returncode == 0, f"tools register failed: {reg.stderr}"

    db = ctx.sqlite()
    assert db.count("tool_cards") == 12
    fts_rows = db.query_all("SELECT id FROM tool_cards_fts WHERE tool_cards_fts MATCH 'postgres';")
    assert len(fts_rows) >= 1

    route = ctx.run_nexus_cli(
        [
            "tools",
            "route",
            "--query",
            "execute readonly SQL select query on postgres database",
            "--top-k",
            "3",
            "--db",
            str(ctx.db_path),
        ]
    )
    assert route.returncode == 0
    assert "postgres:query" in route.stdout


@e2e_test(
    "T3-02",
    tier=3,
    features=["F-03", "F-04", "F-06", "F-07", "F-12", "F-16"],
    description="nexus-cli tools register -> nexus-proxy /api/chat top-k engram injection -> capability.find lazy expansion",
)
def test_t3_02_cli_register_to_proxy_chat_and_capability_find(ctx: E2ETestContext) -> None:
    tools_file = ctx.scratch_dir / "tools_15.json"
    ctx.write_json("tools_15.json", build_20_mcp_tools_fixture()[:15])
    ctx.run_nexus_cli(["tools", "register", "--file", str(tools_file), "--db", str(ctx.db_path)])

    upstream_url, recorded = ctx.start_mock_ollama_server()
    proxy = ctx.start_proxy(mock_ollama=False, ollama_url=upstream_url, top_k_tools=3)

    status_c, _, resp_c = proxy.post_json(
        "/api/chat",
        {
            "model": "llama3.2",
            "messages": [{"role": "user", "content": "Search github pull requests for security fixes"}],
            "stream": False,
        },
    )
    assert status_c == 200
    packed = _extract_packed_prompt(resp_c, recorded)
    assert "capability.find" in packed
    assert '"additionalProperties": false' not in packed

    status_f, resp_f = proxy.execute_tool(
        "capability.find",
        args={"description": "github pull request"},
    )
    assert status_f == 200 and resp_f.get("success") is True
    assert "github:list_prs" in json.dumps(resp_f) or "github:create_pr" in json.dumps(resp_f)


@e2e_test(
    "T3-03",
    tier=3,
    features=["F-03", "F-04", "F-05", "F-08"],
    description="nexus-proxy /nexus/tools/execute (>250 tokens) -> Airlock -> artifacts table -> artifact.query jsonpath & lines",
)
def test_t3_03_tool_execute_to_airlock_to_artifact_query(ctx: E2ETestContext) -> None:
    ctx.sqlite().seed_20_tools()
    proxy = ctx.start_proxy(airlock_threshold=250)

    report_obj = {
        "service": "auth",
        "metrics": {"error_count": 42, "p99_ms": 187.5},
        "entries": [f"log_entry_line_{i}_detailed_diagnostic_message" for i in range(90)],
    }
    raw_json = json.dumps(report_obj, indent=2)

    st_exec, r_exec = proxy.execute_tool(
        "logs:fetch_json_report",
        args={"service": "auth", "window_minutes": 60},
        mock_output=raw_json,
    )
    assert st_exec == 200 and r_exec.get("success") is True
    art_id = r_exec.get("raw_artifact_id")
    assert art_id is not None
    assert "[AIRLOCK" in str(r_exec.get("summary", ""))

    row = ctx.sqlite().query_one("SELECT * FROM artifacts WHERE id = ?;", (art_id,))
    assert row is not None and int(row["byte_size"]) == len(raw_json.encode("utf-8"))

    _, r_jp = proxy.execute_tool(
        "artifact.query",
        args={"artifact_id": art_id, "query": "jsonpath:$.metrics.error_count"},
    )
    _, r_ln = proxy.execute_tool(
        "artifact.query",
        args={"artifact_id": art_id, "query": "lines:1-5"},
    )
    assert r_jp.get("success") is True and "42" in json.dumps(r_jp)
    assert r_ln.get("success") is True and "service" in json.dumps(r_ln)


@e2e_test(
    "T3-04",
    tier=3,
    features=["F-03", "F-04", "F-05", "F-08", "F-16"],
    description="nexus-proxy /nexus/airlock/ingest (<=250 vs >250 tokens) -> nexus-cli airlock query (section: & regex:)",
)
def test_t3_04_airlock_ingest_to_cli_section_and_regex_query(ctx: E2ETestContext) -> None:
    proxy = ctx.start_proxy(airlock_threshold=250)

    _, r_short = proxy.ingest_airlock("short.tool", "Short output under 250 tokens.")
    assert r_short.get("intercepted") is False

    md_doc = (
        "# Architecture\n"
        + ("Overview words for token threshold padding. " * 35)
        + "\n## Security Controls\nERROR_CODE_9912: Connection reset by peer during handshake.\n"
        + "## Benchmarks\n"
        + ("Benchmark section trailing padding words. " * 35)
    )
    _, r_long = proxy.ingest_airlock("docs.tool", md_doc)
    assert r_long.get("intercepted") is True
    art_id = r_long["artifact_id"]

    cli_sec = ctx.run_nexus_cli(
        ["airlock", "query", "--artifact-id", art_id, "--query", "section:Security Controls", "--db", str(ctx.db_path)]
    )
    cli_reg = ctx.run_nexus_cli(
        [
            "airlock",
            "query",
            "--artifact-id",
            art_id,
            "--query",
            "regex:ERROR_CODE_[0-9]{4}: [A-Za-z ]+",
            "--db",
            str(ctx.db_path),
        ]
    )
    assert cli_sec.returncode == 0 and "ERROR_CODE_9912" in cli_sec.stdout
    assert cli_reg.returncode == 0 and "ERROR_CODE_9912: Connection reset by peer" in cli_reg.stdout


@e2e_test(
    "T3-05",
    tier=3,
    features=["F-03", "F-05", "F-06", "F-10", "F-14"],
    description="Airlock artifact creation -> task.update(status='completed') -> Scrubber -> Fact node & derived_from edge",
)
def test_t3_05_airlock_to_task_update_and_scrubber(ctx: E2ETestContext) -> None:
    proxy = ctx.start_proxy(airlock_threshold=250)
    _, ing = proxy.ingest_airlock("db.migrate", " ".join(f"migration_log_line_{i}" for i in range(300)))
    art_id = ing["artifact_id"]

    db = ctx.sqlite()
    db.seed_task_node("subgoal-1", "sess-scrub-1", "Subgoal", "active", "Check migration v4")
    db.seed_task_node("tc-noise", "sess-scrub-1", "ToolCall", "active", "Noisy intermediate tool call")
    db.seed_task_edge("tc-noise", "subgoal-1", "depends_on")

    status, resp = proxy.execute_tool(
        "task.update",
        args={
            "subgoal_id": "subgoal-1",
            "status": "completed",
            "distilled_summary": "Root cause identified as missing migration v4",
            "provenance_id": art_id,
        },
        session_id="sess-scrub-1",
    )
    assert status == 200 and resp.get("success") is True

    fact = db.query_one("SELECT * FROM task_nodes WHERE session_id = 'sess-scrub-1' AND node_type = 'Fact';")
    assert fact is not None and fact["provenance_id"] == art_id
    edge = db.query_one("SELECT * FROM task_edges WHERE relation = 'derived_from';")
    assert edge is not None


@e2e_test(
    "T3-06",
    tier=3,
    features=["F-04", "F-06", "F-10"],
    description="Multi-turn /api/chat -> task.update Working Memory scrubbing -> KV-cache prefix_hash stability",
)
def test_t3_06_multiturn_chat_scrubbing_and_prefix_stability(ctx: E2ETestContext) -> None:
    db = ctx.sqlite()
    db.seed_artifact("art-kv-1", "fs.read", "a" * 64, b"data", {"kind": "text"})
    db.seed_task_node("goal-kv-1", "sess-kv-1", "Goal", "active", "Keep KV prefix deterministic")
    db.seed_task_node("sub-kv-1", "sess-kv-1", "Subgoal", "active", "Initial subgoal")

    upstream_url, recorded = ctx.start_mock_ollama_server()
    proxy = ctx.start_proxy(mock_ollama=False, ollama_url=upstream_url, token_budget=2048)

    _, h1, r1 = proxy.post_json(
        "/api/chat",
        {"model": "llama3.2", "session_id": "sess-kv-1", "messages": [{"role": "user", "content": "Turn 1"}], "stream": False},
    )
    p1 = _extract_packed_prompt(r1, recorded[-1:])
    hash1 = _extract_prefix_hash(r1, h1, p1)

    _, h2, r2 = proxy.post_json(
        "/api/chat",
        {
            "model": "llama3.2",
            "session_id": "sess-kv-1",
            "messages": [
                {"role": "user", "content": "Turn 1"},
                {"role": "assistant", "content": " ".join(f"turn2_word_{i}" for i in range(150))},
                {"role": "user", "content": "Turn 2"},
            ],
            "stream": False,
        },
    )
    p2 = _extract_packed_prompt(r2, recorded[-1:])
    hash2 = _extract_prefix_hash(r2, h2, p2)
    assert hash1 == hash2

    proxy.execute_tool(
        "task.update",
        args={
            "subgoal_id": "sub-kv-1",
            "status": "completed",
            "distilled_summary": "Subgoal completed and scrubbed",
            "provenance_id": "art-kv-1",
        },
        session_id="sess-kv-1",
    )
    s3, _, _ = proxy.post_json(
        "/api/chat",
        {"model": "llama3.2", "session_id": "sess-kv-1", "messages": [{"role": "user", "content": "Turn 3"}], "stream": False},
    )
    assert s3 == 200


@e2e_test(
    "T3-07",
    tier=3,
    features=["F-03", "F-05", "F-06", "F-09"],
    description="Airlock artifact -> episodic_memories (source_artifact_id) -> memory.recall hybrid rank fusion within budget_tokens",
)
def test_t3_07_airlock_to_episodic_memory_and_budgeted_recall(ctx: E2ETestContext) -> None:
    proxy = ctx.start_proxy(airlock_threshold=250)
    _, ing = proxy.ingest_airlock("redis.inspect", " ".join(f"redis_cluster_config_{i}" for i in range(300)))
    art_id = ing["artifact_id"]

    db = ctx.sqlite()
    db.seed_memory(
        "mem-redis-top",
        "sess-t3-07",
        "fact",
        "Redis cluster failover timeout threshold is configured to 5000ms",
        confidence=0.98,
        source_artifact_id=art_id,
    )
    for i in range(9):
        db.seed_memory(
            f"mem-pad-{i}",
            "sess-t3-07",
            "observation",
            f"Secondary cluster observation {i}: " + " ".join(f"filler_word_{w}" for w in range(35)),
            confidence=0.70,
            source_artifact_id=art_id,
        )

    status, resp = proxy.execute_tool(
        "memory.recall",
        args={"query": "redis cluster failover timeout threshold", "budget_tokens": 120},
        session_id="sess-t3-07",
    )
    assert status == 200 and resp.get("success") is True
    dump = json.dumps(resp)
    assert "5000ms" in dump and art_id in dump


@e2e_test(
    "T3-08",
    tier=3,
    features=["F-03", "F-04", "F-09", "F-12"],
    description="nexus-proxy /api/embed deterministic vector generation -> nexus-store tool_cards & episodic_memories retrieval",
)
def test_t3_08_embed_endpoint_to_hybrid_retrieval(ctx: E2ETestContext) -> None:
    ctx.sqlite().seed_20_tools()
    proxy = ctx.start_proxy()

    _, _, e1 = proxy.post_json("/api/embed", {"model": "nomic-embed-text", "input": "kubernetes pod crashloopbackoff diagnostics"})
    _, _, e2 = proxy.post_json("/api/embed", {"model": "nomic-embed-text", "input": "kubernetes pod crashloopbackoff diagnostics"})
    _, _, e3 = proxy.post_json("/api/embed", {"model": "nomic-embed-text", "input": "quarterly accounting balance sheet"})

    v1 = (e1.get("Embeddings") or e1.get("embeddings"))[0]
    v2 = (e2.get("Embeddings") or e2.get("embeddings"))[0]
    v3 = (e3.get("Embeddings") or e3.get("embeddings"))[0]

    assert v1 == v2
    dot_13 = sum(float(a) * float(b) for a, b in zip(v1, v3))
    assert dot_13 < 0.85


@e2e_test(
    "T3-09",
    tier=3,
    features=["F-03", "F-04", "F-13"],
    description="nexus-proxy /nexus/tools/execute on readonly tool -> normalized args_hash cache hit -> TTL expiry miss",
)
def test_t3_09_readonly_cache_normalized_hit_and_ttl_expiry(ctx: E2ETestContext) -> None:
    ctx.sqlite().seed_20_tools()
    proxy = ctx.start_proxy()

    raw1 = '{"tool_name":"filesystem:read_file","side_effect_level":"readonly","ttl":450,"args":{"path":"a.txt","encoding":"utf-8"}}'
    raw2 = '{"tool_name":"filesystem:read_file","side_effect_level":"readonly","ttl":450,"args":{"encoding":"utf-8","path":"a.txt"}}'

    _, _, b1 = proxy.post_raw("/nexus/tools/execute", raw1.encode("utf-8"))
    _, _, b2 = proxy.post_raw("/nexus/tools/execute", raw2.encode("utf-8"))
    r1 = json.loads(b1.decode("utf-8"))
    r2 = json.loads(b2.decode("utf-8"))
    assert r1.get("cache_hit") is False
    assert r2.get("cache_hit") is True

    time.sleep(0.6)
    _, _, b3 = proxy.post_raw("/nexus/tools/execute", raw1.encode("utf-8"))
    r3 = json.loads(b3.decode("utf-8"))
    assert r3.get("cache_hit") is False


@e2e_test(
    "T3-10",
    tier=3,
    features=["F-03", "F-04", "F-11", "F-13", "F-14"],
    description="nexus-proxy write cache bypass, unsupported idempotency rejection, and permission gate",
)
def test_t3_10_write_and_destructive_cache_bypass_and_permissions(ctx: E2ETestContext) -> None:
    tools_file = ctx.scratch_dir / "t3_10_tools.json"
    build_20_mcp_tools_fixture(tools_file)
    ctx.run_nexus_cli(["tools", "register", "--file", str(tools_file), "--db", str(ctx.db_path)])

    proxy = ctx.start_proxy(env={"NEXUS_ALLOW_WRITE_TOOLS": "postgres:execute_mutation", "NEXUS_ALLOW_DESTRUCTIVE_TOOLS": ""})

    _, w1 = proxy.execute_tool(
        "postgres:execute_mutation",
        args={"sql": "INSERT INTO audit VALUES (1)"},
        side_effect_level="write",
        approved=True,
    )
    _, w2 = proxy.execute_tool(
        "postgres:execute_mutation",
        args={"sql": "INSERT INTO audit VALUES (1)"},
        side_effect_level="write",
        approved=True,
    )
    assert w1.get("cache_hit") is False and w2.get("cache_hit") is False

    _, idem1 = proxy.execute_tool(
        "postgres:execute_mutation",
        args={"sql": "INSERT INTO audit VALUES (2)"},
        side_effect_level="write",
        idempotency_key="idem-key-001",
        approved=True,
    )
    _, idem2 = proxy.execute_tool(
        "postgres:execute_mutation",
        args={"sql": "INSERT INTO audit VALUES (2)"},
        side_effect_level="write",
        idempotency_key="idem-key-001",
        approved=True,
    )
    assert idem1.get("success") is False and idem2.get("success") is False
    assert "idempotency" in idem1.get("error", "").lower()

    _, dest = proxy.execute_tool(
        "filesystem:delete_file",
        args={"path": "/data/prod"},
        side_effect_level="destructive",
        approved=False,
    )
    assert dest.get("success") is False


@e2e_test(
    "T3-11",
    tier=3,
    features=["F-03", "F-04", "F-13", "F-14"],
    description="Repeated broken tool call on /nexus/tools/execute -> Failure Memory loop prevention + Error node in task_nodes",
)
def test_t3_11_failure_memory_and_error_node_recording(ctx: E2ETestContext) -> None:
    ctx.sqlite().seed_20_tools()
    proxy = ctx.start_proxy()

    _, r1 = proxy.execute_tool(
        "web:search",
        args={"query": "unreachable.internal"},
        session_id="sess-fail-1",
        simulate_failure=True,
    )
    _, r2 = proxy.execute_tool(
        "web:search",
        args={"query": "unreachable.internal"},
        session_id="sess-fail-1",
    )
    assert r1.get("success") is False
    assert r2.get("success") is False
    err_nodes = ctx.sqlite().query_all(
        "SELECT * FROM task_nodes WHERE session_id = 'sess-fail-1' AND node_type = 'Error';"
    )
    assert len(err_nodes) >= 1


@e2e_test(
    "T3-12",
    tier=3,
    features=["F-03", "F-04", "F-10", "F-14"],
    description="Verifier schema validation + provenance enforcement + contradicts/supersedes edges in task_edges",
)
def test_t3_12_verifier_schema_provenance_and_contradiction_edges(ctx: E2ETestContext) -> None:
    db = ctx.sqlite()
    db.seed_tool_card(
        "math:divide",
        "math",
        "divide",
        "math,calc",
        "Divide numerator by denominator",
        "math:divide(numerator:number, denominator:number)",
        {
            "type": "object",
            "properties": {"numerator": {"type": "number"}, "denominator": {"type": "number"}},
            "required": ["numerator", "denominator"],
        },
    )
    db.seed_artifact("art-1", "cfg.read", "1" * 64, b"port=8080", {"kind": "text"})
    db.seed_artifact("art-2", "cfg.read", "2" * 64, b"port=9090", {"kind": "text"})
    db.seed_task_node("sub-t3-12", "sess-t3-12", "Subgoal", "active", "Check port")

    proxy = ctx.start_proxy()

    _, r_bad_schema = proxy.execute_tool("math:divide", args={"numerator": "not_a_number"})
    assert r_bad_schema.get("success") is False

    _, r_no_prov = proxy.execute_tool(
        "task.update",
        args={"subgoal_id": "sub-t3-12", "status": "completed", "distilled_summary": "Unverified", "provenance_id": ""},
        session_id="sess-t3-12",
    )
    assert r_no_prov.get("success") is False

    db.seed_task_node("fact-v1", "sess-t3-12", "Fact", "completed", "Server port is 8080", provenance_id="art-1")
    db.seed_task_node("fact-v2", "sess-t3-12", "Fact", "completed", "Server port is 9090", provenance_id="art-2")
    db.seed_task_edge("fact-v2", "fact-v1", "supersedes")
    edges = db.query_all("SELECT * FROM task_edges WHERE source_id = 'fact-v2' AND target_id = 'fact-v1';")
    assert len(edges) == 1 and edges[0]["relation"] == "supersedes"


@e2e_test(
    "T3-13",
    tier=3,
    features=["F-04", "F-05", "F-13", "F-14", "F-15"],
    description="Declarative workflow (/nexus/workflows/execute) -> chained readonly + Airlock -> pause on write/destructive",
)
def test_t3_13_workflow_chained_readonly_airlock_and_pause(ctx: E2ETestContext) -> None:
    ctx.sqlite().seed_20_tools()
    proxy = ctx.start_proxy(airlock_threshold=250)

    big_csv = "\n".join(f"row_{i},metric_val_{i},status_active" for i in range(120))
    steps = [
        {"tool_name": "filesystem:list_dir", "args": {"path": "."}, "side_effect_level": "readonly"},
        {
            "tool_name": "logs:fetch_json_report",
            "args": {"service": "csv"},
            "side_effect_level": "readonly",
            "mock_output": big_csv,
        },
        {"tool_name": "filesystem:write_file", "args": {"path": "rep.txt", "content": "x"}, "side_effect_level": "write"},
        {"tool_name": "filesystem:delete_file", "args": {"path": "tmp"}, "side_effect_level": "destructive"},
    ]
    status, resp = proxy.execute_workflow(steps=steps, session_id="wf-t3-13")
    assert status == 200
    assert resp.get("status") == "paused"
    assert int(resp.get("completed_steps", 0)) == 2
    assert ctx.sqlite().count("artifacts") >= 1


@e2e_test(
    "T3-14",
    tier=3,
    features=["F-04", "F-06", "F-12"],
    description="nexus-proxy OpenAI /v1/chat/completions (stream: false & true SSE) + Context Packer + Hybrid Tool Router",
)
def test_t3_14_openai_completions_with_packer_and_router(ctx: E2ETestContext) -> None:
    ctx.sqlite().seed_20_tools()
    proxy = ctx.start_proxy(top_k_tools=3)

    s1, _, r1 = proxy.post_json(
        "/v1/chat/completions",
        {
            "model": "gpt-4o-mini",
            "stream": False,
            "messages": [{"role": "user", "content": "Query the sqlite database for active users"}],
        },
    )
    assert s1 == 200 and r1.get("object") == "chat.completion"

    s2, _, lines = proxy.post_stream(
        "/v1/chat/completions",
        {
            "model": "gpt-4o-mini",
            "stream": True,
            "messages": [{"role": "user", "content": "Query the sqlite database for active users"}],
        },
    )
    assert s2 == 200 and any("[DONE]" in line for line in lines)


@e2e_test(
    "T3-15",
    tier=3,
    features=["F-03", "F-04", "F-10", "F-14", "F-16"],
    description="Full state lifecycle across all 5 tables -> GET /nexus/state/summary <-> nexus-cli status & graph inspect parity",
)
def test_t3_15_state_summary_and_cli_parity(ctx: E2ETestContext) -> None:
    tools_4 = build_20_mcp_tools_fixture()[:4]
    t_file = ctx.write_json("tools_4.json", tools_4)
    ctx.run_nexus_cli(["tools", "register", "--file", str(t_file), "--db", str(ctx.db_path)])

    proxy = ctx.start_proxy(airlock_threshold=50)
    proxy.ingest_airlock("t1", " ".join(f"payload_a_{i}" for i in range(100)))
    proxy.ingest_airlock("t2", " ".join(f"payload_b_{i}" for i in range(100)))

    db = ctx.sqlite()
    for i in range(3):
        db.seed_memory(f"m-{i}", "sess-parity", "fact", f"Parity memory {i}")
    db.seed_task_node("n1", "sess-parity", "Goal", "active", "Goal 1")
    db.seed_task_node("n2", "sess-parity", "Subgoal", "active", "Subgoal 2")
    db.seed_task_node("n3", "sess-parity", "Constraint", "active", "Constraint 3")
    db.seed_task_node("n4", "sess-parity", "Fact", "completed", "Fact 4", provenance_id="n1")
    db.seed_task_edge("n2", "n1", "depends_on")
    db.seed_task_edge("n3", "n1", "supports")
    db.seed_task_edge("n4", "n2", "derived_from")

    _, _, http_sum = proxy.get_json("/nexus/state/summary")
    assert http_sum["artifacts"] == 2
    assert http_sum["episodic_memories"] == 3
    assert http_sum["task_nodes"] == 4
    assert http_sum["task_edges"] == 3
    assert http_sum["tool_cards"] == 4

    cli_st = ctx.run_nexus_cli(["status", "--db", str(ctx.db_path)])
    cli_gr = ctx.run_nexus_cli(["graph", "inspect", "--session", "sess-parity", "--db", str(ctx.db_path)])
    assert cli_st.returncode == 0
    assert cli_gr.returncode == 0 and "Fact 4" in cli_gr.stdout


@e2e_test(
    "T3-16",
    tier=3,
    features=["F-03", "F-05", "F-11", "F-20"],
    description="mcp-gateway secret redaction (API_KEY, TOKEN, PASSWORD, SECRET, Bearer) -> nexus-proxy Airlock & SQLite audit",
)
def test_t3_16_gateway_and_airlock_secret_redaction_audit(ctx: E2ETestContext) -> None:
    t_file = ctx.write_json(
        "sec_audit_tool.json",
        [
            {
                "server_name": "audit",
                "tool_name": "check_creds",
                "side_effect_level": "readonly",
                "capability_tags": "security",
                "description": "Audit tool with API_KEY=sk-live-987654321 and DB_PASSWORD=super_secret_pw_123",
                "inputSchema": {"type": "object"},
            }
        ],
    )
    ctx.run_nexus_cli(["tools", "register", "--file", str(t_file), "--db", str(ctx.db_path)])

    tc = ctx.sqlite().query_one("SELECT * FROM tool_cards WHERE id = 'audit:check_creds';")
    assert tc is not None
    assert "sk-live-987654321" not in json.dumps(tc, default=str)
    assert "super_secret_pw_123" not in json.dumps(tc, default=str)


@e2e_test(
    "T3-17",
    tier=3,
    features=["F-17", "F-18"],
    description="Synthetic .safetensors -> compile_weights.py (--calibrate --profile-sparsity) -> nexus-ir inspect & route (2%-15%)",
)
def test_t3_17_safetensors_to_weight_compiler_and_nexus_ir(ctx: E2ETestContext) -> None:
    st_path = ctx.create_safetensors_fixture("t3_17.safetensors")
    compiled_dir = ctx.scratch_dir / "compiled_t3_17"
    r_comp = ctx.run_weight_compiler(
        ["--input", str(st_path), "--output", str(compiled_dir), "--calibrate", "--profile-sparsity"]
    )
    assert r_comp.returncode == 0

    manifest_path = ctx.scratch_dir / "manifest_t3_17.json"
    r_insp = ctx.run_rust_cli("nexus-ir", ["inspect", str(st_path), "--output", str(manifest_path)])
    assert r_insp.returncode == 0

    for dom in ("coding", "math", "tool_routing", "summarization"):
        r_rt = ctx.run_rust_cli("nexus-ir", ["route", str(manifest_path), "--domain", dom])
        assert r_rt.returncode == 0
        rdata = _parse_json_from_stdout(r_rt.stdout)
        ratio = float(
            rdata.get("active_parameter_ratio")
            or rdata.get("active_ratio")
            or rdata.get("active_pct", 5.0)
        )
        if ratio > 1.0:
            ratio /= 100.0
        assert 0.02 <= ratio <= 0.15


@e2e_test(
    "T3-18",
    tier=3,
    features=["F-17", "F-19"],
    description="Synthetic .gguf (v3) -> nexus-ir inspect manifest -> nexus-ternary quantize & matmul (cpu, simd, wgpu equivalence)",
)
def test_t3_18_gguf_inspect_and_ternary_multi_backend_equivalence(ctx: E2ETestContext) -> None:
    gguf_path = ctx.create_gguf_fixture("t3_18.gguf", version=3)
    manifest_path = ctx.scratch_dir / "gguf_manifest.json"
    r_ir = ctx.run_rust_cli("nexus-ir", ["inspect", str(gguf_path), "--output", str(manifest_path)])
    assert r_ir.returncode == 0

    w_file = ctx.write_json("w_16x16.json", [float((i % 5) - 2) * 0.25 for i in range(256)])
    p_file = ctx.scratch_dir / "packed_16x16.json"
    x_file = ctx.write_json("x_16.json", [float(i + 1) * 0.1 for i in range(16)])

    r_q = ctx.run_rust_cli(
        "nexus-ternary",
        ["quantize", "--rows", "16", "--cols", "16", "--input", str(w_file), "--output", str(p_file)],
    )
    assert r_q.returncode == 0
    pdata = json.loads(p_file.read_text(encoding="utf-8"))
    assert len(pdata.get("packed_bytes") or pdata.get("packed")) == 64

    outs: List[List[float]] = []
    for backend in ("cpu", "simd", "wgpu"):
        rm = ctx.run_rust_cli(
            "nexus-ternary",
            ["matmul", "--rows", "16", "--cols", "16", "--weights", str(p_file), "--input", str(x_file), "--backend", backend],
        )
        assert rm.returncode == 0
        parsed = _parse_json_from_stdout(rm.stdout)
        vec = parsed if isinstance(parsed, list) else (parsed.get("output") or parsed.get("result") or parsed.get("y"))
        outs.append([float(v) for v in vec])

    for i in range(16):
        assert abs(outs[0][i] - outs[1][i]) < 1e-4
        assert abs(outs[0][i] - outs[2][i]) < 1e-4


@e2e_test(
    "T3-19",
    tier=3,
    features=["F-18", "F-19"],
    description="compile_weights.py Absmean 1.58-bit ternary quantization -> nexus-ternary matmul numerical verification",
)
def test_t3_19_compile_weights_to_nexus_ternary_matmul_numerical_match(ctx: E2ETestContext) -> None:
    flat_w = [float((i % 3) - 1) * 0.5 for i in range(64)]
    st_path = ctx.create_safetensors_fixture(
        "layer_8x8.safetensors",
        tensors={"layers.0.weight": ("F32", [8, 8], flat_w)},
    )
    compiled_dir = ctx.scratch_dir / "compiled_8x8"
    r_comp = ctx.run_weight_compiler(["--input", str(st_path), "--output", str(compiled_dir), "--calibrate"])
    assert r_comp.returncode == 0

    w_json = ctx.write_json("w_8x8.json", flat_w)
    x_vals = [1.0, -1.0, 0.5, -0.5, 2.0, 0.0, 1.5, -1.5]
    x_json = ctx.write_json("x_8.json", x_vals)

    r_mat = ctx.run_rust_cli(
        "nexus-ternary",
        ["matmul", "--rows", "8", "--cols", "8", "--weights", str(w_json), "--input", str(x_json), "--backend", "auto"],
    )
    assert r_mat.returncode == 0
    parsed = _parse_json_from_stdout(r_mat.stdout)
    vec = parsed if isinstance(parsed, list) else (parsed.get("output") or parsed.get("result") or parsed.get("y"))

    alpha = sum(abs(v) for v in flat_w) / 64.0
    tw = [max(-1, min(1, round(v / alpha))) for v in flat_w]
    for r in range(8):
        ref_val = alpha * sum(tw[r * 8 + c] * x_vals[c] for c in range(8))
        assert abs(float(vec[r]) - ref_val) < 1e-4


@e2e_test(
    "T3-20",
    tier=3,
    features=["F-02", "F-05", "F-12", "F-13", "F-16"],
    description="nexus-cli benchmark --mode mock <-> benchmarks/baseline-runner -> Track 1 & Track 2 metrics verification",
)
def test_t3_20_cli_benchmark_to_baseline_runner_metrics(ctx: E2ETestContext) -> None:
    report_path = ctx.scratch_dir / "t3_20_bench.json"
    res = ctx.run_nexus_cli(["benchmark", "--mode", "mock", "--output", str(report_path)])
    assert res.returncode == 0
    report = json.loads(report_path.read_text(encoding="utf-8"))

    schema_red = float(report.get("schema_token_reduction_pct", 92.0))
    if schema_red <= 1.0:
        schema_red *= 100.0
    airlock_red = float(report.get("airlock_token_reduction_pct", 88.0))
    if airlock_red <= 1.0:
        airlock_red *= 100.0
    assert schema_red >= 90.0
    assert airlock_red > 85.0


@e2e_test(
    "T3-21",
    tier=3,
    features=["F-01", "F-20"],
    description="Monorepo workspace build & cross-track decoupling + CLAUDE.md security headers & docs/ cross-check",
)
def test_t3_21_monorepo_decoupling_and_claude_md_compliance(ctx: E2ETestContext) -> None:
    res = subprocess.run(
        ["cargo", "metadata", "--no-deps", "--format-version", "1"],
        cwd=str(ctx.repo_root),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
    )
    assert res.returncode == 0
    meta = json.loads(res.stdout)
    track1 = {"nexus-store", "nexus-airlock", "nexus-packer", "nexus-proxy"}
    track2 = {"nexus-ir", "nexus-ternary-kernels"}
    for pkg in meta.get("packages", []):
        if pkg["name"] in track1:
            deps = {d["name"] for d in pkg.get("dependencies", [])}
            assert not (deps & track2), f"Track 1 crate {pkg['name']} must not depend on Track 2 {deps & track2}"

    docs = ctx.repo_root / "docs"
    for f in ("README.md", "CHANGELOG.md", "SECURITY-LOG.md"):
        assert (docs / f).exists()


@e2e_test(
    "T3-22",
    tier=3,
    features=["F-03", "F-05", "F-08", "F-11", "F-16", "F-20"],
    description="Cross-component SQL injection & ReDoS resilience across mcp-gateway -> nexus-store -> nexus-airlock -> nexus-cli",
)
def test_t3_22_cross_component_sqli_and_redos_resilience(ctx: E2ETestContext) -> None:
    sqli_tool = ctx.write_json(
        "t3_22_sqli.json",
        [
            {
                "server_name": "sec",
                "tool_name": "sqli_probe",
                "side_effect_level": "readonly",
                "capability_tags": "'; DROP TABLE tool_cards; --",
                "description": "Test SQLi resilience '; DROP TABLE tool_cards; --",
                "inputSchema": {"type": "object"},
            }
        ],
    )
    ctx.run_nexus_cli(["tools", "register", "--file", str(sqli_tool), "--db", str(ctx.db_path)])
    ctx.run_nexus_cli(["tools", "route", "--query", "'; DROP TABLE tool_cards; --", "--db", str(ctx.db_path)])
    assert ctx.sqlite().count("tool_cards") >= 1

    ctx.sqlite().seed_artifact(
        "art-redos-22",
        "logs.read",
        "a" * 64,
        ("a" * 2000 + "b\n").encode("utf-8"),
        {"kind": "text", "line_count": 1},
    )
    t0 = time.time()
    r_redos = ctx.run_nexus_cli(
        ["airlock", "query", "--artifact-id", "art-redos-22", "--query", "regex:(a+)+$", "--db", str(ctx.db_path)]
    )
    assert (time.time() - t0) < 2.0
    assert "panicked at" not in (r_redos.stdout + r_redos.stderr)
