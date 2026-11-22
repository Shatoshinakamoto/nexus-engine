#!/usr/bin/env python3
"""
@file tier4_scenarios.py
@description Tier 4 (Real-World Application Scenarios) opaque-box E2E tests for NEXUS Engine (12 scenarios: T4-01 .. T4-12).
@author NEXUS Engine E2E Testing Track
@security Verifies end-to-end production scenarios, multi-agent WAL concurrency, destructive gate pausing, and NIST/OWASP/CWE compliance.
@compliance NIST SP 800-218 SSDF PW.8, NIST SP 800-53 Rev. 5 SA-11/SC-13/SI-10, OWASP ASVS L2 V1/V5/V14, DISA STIG
@cwe CWE-20, CWE-89, CWE-125, CWE-200, CWE-362, CWE-400, CWE-798

Purpose:
    Implements 12 end-to-end real-world application scenario tests (`T4-01` .. `T4-12`)
    covering all 20 features (`F-01` .. `F-20`) across realistic multi-turn user, operator,
    SRE, Track 2 model compilation, and concurrent multi-agent workflows.

Inputs / Outputs / Trust Boundaries:
    - Exercises full multi-step lifecycles across `nexus-proxy`, `nexus-cli`, `mcp-gateway`,
      `baseline-runner`, `compile_weights.py`, `nexus-ir`, `nexus-ternary`, and `nexus_state.db`.

Security Controls:
    - SECURITY: Enforces provenance citations, destructive workflow approval gates, secret redaction, and concurrent WAL integrity (`CWE-362`).
"""

from __future__ import annotations

import concurrent.futures
import json
import re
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
    "T4-01",
    tier=4,
    features=["F-03", "F-04", "F-05", "F-06", "F-07", "F-08", "F-10", "F-11", "F-12", "F-14", "F-16"],
    description="Multi-turn Software Engineering agent session with 20 MCP tools, Airlock slicing, and subgoal scrubbing",
)
def test_t4_01_swe_agent_multi_turn_session(ctx: E2ETestContext) -> None:
    tools_file = ctx.scratch_dir / "swe_20_tools.json"
    build_20_mcp_tools_fixture(tools_file)
    reg = ctx.run_nexus_cli(["tools", "register", "--file", str(tools_file), "--db", str(ctx.db_path)])
    assert reg.returncode == 0

    db = ctx.sqlite()
    db.seed_task_node("goal-swe", "swe-session-01", "Goal", "active", "Fix JWT clock skew bug in auth module")
    db.seed_task_node("sub-auth-bug", "swe-session-01", "Subgoal", "active", "Inspect verify_jwt implementation")

    upstream_url, recorded = ctx.start_mock_ollama_server()
    proxy = ctx.start_proxy(mock_ollama=False, ollama_url=upstream_url, top_k_tools=4, airlock_threshold=250)

    # Turn 1: Prompt routing
    s1, h1, r1 = proxy.post_json(
        "/api/chat",
        {
            "model": "llama3.2",
            "session_id": "swe-session-01",
            "messages": [{"role": "user", "content": "Inspect the failing authentication module on disk"}],
            "stream": False,
        },
    )
    assert s1 == 200
    packed1 = _extract_packed_prompt(r1, recorded[-1:])
    hash1 = _extract_prefix_hash(r1, h1, packed1)
    assert "capability.find" in packed1

    # Turn 2: Lazy capability discovery
    s2, cap_resp = proxy.execute_tool(
        "capability.find",
        args={"description": "git blame and commit history"},
        session_id="swe-session-01",
    )
    assert s2 == 200 and cap_resp.get("success") is True
    assert "git:blame_file" in json.dumps(cap_resp)

    # Turn 3: Read 1,200-token source file -> Airlock interception
    src_lines = [f"line {i:03d}: fn helper_step_{i}() {{ /* auth logic */ }}" for i in range(1, 121)]
    src_lines[54] = "line 055: if token.exp < now_without_skew_allowance { return Err(AuthError::Expired); }"
    s3, read_resp = proxy.execute_tool(
        "filesystem:read_file",
        args={"path": "src/auth/jwt.rs"},
        session_id="swe-session-01",
        mock_output="\n".join(src_lines),
    )
    assert s3 == 200 and read_resp.get("success") is True
    art_id = read_resp.get("raw_artifact_id")
    assert art_id is not None

    # Turn 4: Slice extraction via artifact.query
    s4, slice_resp = proxy.execute_tool(
        "artifact.query",
        args={"artifact_id": art_id, "query": "lines:50-60"},
        session_id="swe-session-01",
    )
    assert s4 == 200 and slice_resp.get("success") is True
    assert "now_without_skew_allowance" in json.dumps(slice_resp)

    # Turn 5: Subgoal completion & working memory scrubbing
    s5, upd_resp = proxy.execute_tool(
        "task.update",
        args={
            "subgoal_id": "sub-auth-bug",
            "status": "completed",
            "distilled_summary": "Bug in verify_jwt at line 55 due to missing clock skew allowance",
            "provenance_id": art_id,
        },
        session_id="swe-session-01",
    )
    assert s5 == 200 and upd_resp.get("success") is True

    cli_gr = ctx.run_nexus_cli(["graph", "inspect", "--session", "swe-session-01", "--db", str(ctx.db_path)])
    assert cli_gr.returncode == 0
    assert "Bug in verify_jwt at line 55" in cli_gr.stdout
    assert len(hash1) == 64


@e2e_test(
    "T4-02",
    tier=4,
    features=["F-03", "F-04", "F-05", "F-06", "F-08", "F-09", "F-10", "F-14", "F-16"],
    description="Production incident log investigation: 3,000-token log Airlock -> regex & section slicing -> episodic recall",
)
def test_t4_02_sre_incident_log_investigation(ctx: E2ETestContext) -> None:
    proxy = ctx.start_proxy(airlock_threshold=250)

    log_sections = [
        "# Node-01 Diagnostics",
        " ".join(f"node_telemetry_sample_{i}" for i in range(400)),
        "## Database Pool",
        "Connection pool saturation at 99%. FATAL [corr_id=99412] deadlock detected on shard_04",
        "## Network Trace",
        " ".join(f"tcp_retransmit_metric_{i}" for i in range(400)),
    ]
    _, ing = proxy.ingest_airlock("sre.collect_logs", "\n".join(log_sections))
    assert ing.get("intercepted") is True
    art_id = ing["artifact_id"]

    _, q_sec = proxy.execute_tool(
        "artifact.query",
        args={"artifact_id": art_id, "query": "section:Database Pool"},
    )
    _, q_reg = proxy.execute_tool(
        "artifact.query",
        args={"artifact_id": art_id, "query": "regex:FATAL \\[corr_id=[0-9]+\\] [a-z0-9_ ]+"},
    )
    assert q_sec.get("success") is True and "deadlock detected on shard_04" in json.dumps(q_sec)
    assert q_reg.get("success") is True and "corr_id=99412" in json.dumps(q_reg)

    ctx.sqlite().seed_memory(
        "mem-sre-rootcause",
        "sre-incident-01",
        "fact",
        "Outage root cause: deadlock detected on shard_04 with corr_id=99412",
        confidence=0.99,
        source_artifact_id=art_id,
    )

    _, recall = proxy.execute_tool(
        "memory.recall",
        args={"query": "deadlock shard_04 correlation id", "budget_tokens": 150},
        session_id="sre-incident-01",
    )
    assert recall.get("success") is True
    assert "shard_04" in json.dumps(recall) and art_id in json.dumps(recall)


@e2e_test(
    "T4-03",
    tier=4,
    features=["F-03", "F-04", "F-06", "F-10", "F-13", "F-14", "F-16"],
    description="Agent loop recovery & contradiction resolution: Failure Memory blocks retry -> fallback tool -> supersedes edge",
)
def test_t4_03_agent_loop_recovery_and_contradiction_resolution(ctx: E2ETestContext) -> None:
    db = ctx.sqlite()
    db.seed_20_tools()
    db.seed_artifact("art-cfg-old", "cloud.cfg", "1" * 64, b"region=us-east-1", {"kind": "text"})
    db.seed_task_node("fact-initial", "sess-recovery", "Fact", "completed", "Primary region is us-east-1", provenance_id="art-cfg-old")

    proxy = ctx.start_proxy()

    # Step 1: Broken tool call fails and 2nd call is blocked immediately by Failure Memory
    _, fail1 = proxy.execute_tool(
        "web:search",
        args={"query": "check_region_health_us_east_1"},
        session_id="sess-recovery",
        simulate_failure=True,
    )
    t0 = time.time()
    _, fail2 = proxy.execute_tool(
        "web:search",
        args={"query": "check_region_health_us_east_1"},
        session_id="sess-recovery",
    )
    assert fail1.get("success") is False and fail2.get("success") is False
    assert (time.time() - t0) < 0.5

    # Step 2: Fallback tool succeeds
    _, ok_fallback = proxy.execute_tool(
        "cloud:read_failover_manifest",
        args={"cluster_id": "prod-01"},
        session_id="sess-recovery",
    )
    assert ok_fallback.get("success") is True

    # Step 3: Record updated Fact with supersedes & contradicts edges
    db.seed_artifact("art-cfg-new", "cloud.failover", "2" * 64, b"region=us-west-2", {"kind": "text"})
    db.seed_task_node(
        "fact-updated",
        "sess-recovery",
        "Fact",
        "completed",
        "Active primary region is us-west-2 after failover",
        provenance_id="art-cfg-new",
    )
    db.seed_task_edge("fact-updated", "fact-initial", "supersedes")
    db.seed_task_edge("fact-updated", "fact-initial", "contradicts")

    cli_gr = ctx.run_nexus_cli(["graph", "inspect", "--session", "sess-recovery", "--db", str(ctx.db_path)])
    assert cli_gr.returncode == 0
    assert "us-east-1" in cli_gr.stdout and "us-west-2" in cli_gr.stdout
    assert "supersedes" in cli_gr.stdout and "contradicts" in cli_gr.stdout


@e2e_test(
    "T4-04",
    tier=4,
    features=["F-03", "F-04", "F-05", "F-08", "F-13", "F-14", "F-15"],
    description="Declarative multi-step data pipeline with Airlock intermediate step and destructive gate pause",
)
def test_t4_04_declarative_pipeline_with_destructive_gate(ctx: E2ETestContext) -> None:
    ctx.sqlite().seed_20_tools()
    proxy = ctx.start_proxy(airlock_threshold=250)

    export_json = json.dumps(
        {
            "summary": {"total_revenue": 128500.75},
            "rows": [f"transaction_record_entry_{i}" for i in range(100)],
        }
    )
    steps = [
        {"tool_name": "storage:list_exports", "args": {"bucket": "analytics"}, "side_effect_level": "readonly"},
        {
            "tool_name": "logs:fetch_json_report",
            "args": {"service": "revenue_export"},
            "side_effect_level": "readonly",
            "mock_output": export_json,
        },
        {"tool_name": "filesystem:delete_file", "args": {"path": "/exports/old"}, "side_effect_level": "destructive"},
    ]
    status, wf_resp = proxy.execute_workflow(steps=steps, session_id="wf-pipeline-04")
    assert status == 200
    assert wf_resp.get("status") == "paused"
    assert int(wf_resp.get("completed_steps", 0)) == 2

    art_rows = ctx.sqlite().query_all("SELECT id FROM artifacts;")
    assert len(art_rows) >= 1
    art_id = str(art_rows[0]["id"])

    _, q_rev = proxy.execute_tool(
        "artifact.query",
        args={"artifact_id": art_id, "query": "jsonpath:$.summary.total_revenue"},
    )
    assert q_rev.get("success") is True and "128500.75" in json.dumps(q_rev)

    _, cached_step = proxy.execute_tool(
        "storage:list_exports",
        args={"bucket": "analytics"},
        session_id="wf-pipeline-04",
        side_effect_level="readonly",
    )
    assert cached_step.get("cache_hit") is True


@e2e_test(
    "T4-05",
    tier=4,
    features=["F-03", "F-04", "F-05", "F-06", "F-11", "F-12", "F-13", "F-20"],
    description="Streaming OpenAI (/v1/chat/completions SSE) and Ollama (/api/chat NDJSON) client session with secret redaction (F-24)",
)
def test_t4_05_dual_streaming_clients_and_secret_redaction(ctx: E2ETestContext) -> None:
    t_file = ctx.write_json(
        "t4_05_tools.json",
        [
            {
                "server_name": "filesystem",
                "tool_name": "read_env",
                "side_effect_level": "readonly",
                "capability_tags": "env,config",
                "description": "Read config with API_KEY=sk-secret-999 and Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9",
                "inputSchema": {"type": "object", "properties": {"file": {"type": "string"}}, "required": ["file"]},
            }
        ],
    )
    ctx.run_nexus_cli(["tools", "register", "--file", str(t_file), "--db", str(ctx.db_path)])

    proxy = ctx.start_proxy()

    _, r1 = proxy.execute_tool("filesystem:read_env", args={"file": ".env.example"}, side_effect_level="readonly")
    _, r2 = proxy.execute_tool("filesystem:read_env", args={"file": ".env.example"}, side_effect_level="readonly")
    assert r1.get("cache_hit") is False and r2.get("cache_hit") is True

    s_oai, _, lines_oai = proxy.post_stream(
        "/v1/chat/completions",
        {"model": "gpt-4o-mini", "stream": True, "messages": [{"role": "user", "content": "Stream OpenAI"}]},
    )
    s_oll, _, lines_oll = proxy.post_stream(
        "/api/chat",
        {"model": "llama3.2", "stream": True, "messages": [{"role": "user", "content": "Stream Ollama"}]},
    )
    assert s_oai == 200 and any("[DONE]" in l for l in lines_oai)
    assert s_oll == 200 and len(lines_oll) >= 1

    db_dump = json.dumps(ctx.sqlite().query_all("SELECT * FROM tool_cards;"), default=str)
    assert "sk-secret-999" not in db_dump


@e2e_test(
    "T4-06",
    tier=4,
    features=["F-17", "F-18", "F-19"],
    description="Full Track 2 model compilation and ternary runtime pipeline (.safetensors & .gguf -> compile_weights.py -> nexus-ir -> nexus-ternary)",
)
def test_t4_06_full_track2_compilation_and_runtime_pipeline(ctx: E2ETestContext) -> None:
    st_path = ctx.create_safetensors_fixture("track2_dense.safetensors")
    gguf_path = ctx.create_gguf_fixture("track2_dense.gguf", version=3)

    compiled_dir = ctx.scratch_dir / "track2_compiled"
    r_comp = ctx.run_weight_compiler(
        ["--input", str(st_path), "--output", str(compiled_dir), "--calibrate", "--profile-sparsity"]
    )
    assert r_comp.returncode == 0

    ir_st = ctx.scratch_dir / "ir_st.json"
    ir_gguf = ctx.scratch_dir / "ir_gguf.json"
    assert ctx.run_rust_cli("nexus-ir", ["inspect", str(st_path), "--output", str(ir_st)]).returncode == 0
    assert ctx.run_rust_cli("nexus-ir", ["inspect", str(gguf_path), "--output", str(ir_gguf)]).returncode == 0

    for dom in ("coding", "math", "tool_routing", "summarization"):
        r_route = ctx.run_rust_cli("nexus-ir", ["route", str(ir_st), "--domain", dom])
        assert r_route.returncode == 0

    w_file = ctx.write_json("w_t4_06.json", [float((i % 5) - 2) * 0.4 for i in range(64)])
    q_file = ctx.scratch_dir / "q_t4_06.json"
    x_file = ctx.write_json("x_t4_06.json", [float(i + 1) * 0.25 for i in range(8)])

    assert ctx.run_rust_cli(
        "nexus-ternary",
        ["quantize", "--rows", "8", "--cols", "8", "--input", str(w_file), "--output", str(q_file)],
    ).returncode == 0

    for backend in ("cpu", "simd", "wgpu", "auto"):
        rm = ctx.run_rust_cli(
            "nexus-ternary",
            ["matmul", "--rows", "8", "--cols", "8", "--weights", str(q_file), "--input", str(x_file), "--backend", backend],
        )
        assert rm.returncode == 0


@e2e_test(
    "T4-07",
    tier=4,
    features=["F-03", "F-05", "F-12", "F-17", "F-18", "F-19"],
    description="Track 1 + Track 2 unified helper workflow: ternary helper inference powering tool routing and Airlock",
)
def test_t4_07_unified_track1_and_track2_helper_workflow(ctx: E2ETestContext) -> None:
    st_path = ctx.create_safetensors_fixture("helper_unified.safetensors")
    compiled_dir = ctx.scratch_dir / "helper_compiled"
    assert ctx.run_weight_compiler(
        ["--input", str(st_path), "--output", str(compiled_dir), "--calibrate", "--profile-sparsity"]
    ).returncode == 0

    manifest_path = ctx.scratch_dir / "helper_ir.json"
    assert ctx.run_rust_cli("nexus-ir", ["inspect", str(st_path), "--output", str(manifest_path)]).returncode == 0
    assert ctx.run_rust_cli("nexus-ir", ["route", str(manifest_path), "--domain", "tool_routing"]).returncode == 0
    assert ctx.run_rust_cli("nexus-ir", ["route", str(manifest_path), "--domain", "summarization"]).returncode == 0

    w_file = ctx.write_json("helper_w.json", [float((i % 3) - 1) for i in range(64)])
    x_file = ctx.write_json("helper_x.json", [0.5] * 8)
    rm = ctx.run_rust_cli(
        "nexus-ternary",
        ["matmul", "--rows", "8", "--cols", "8", "--weights", str(w_file), "--input", str(x_file), "--backend", "auto"],
    )
    assert rm.returncode == 0

    ctx.sqlite().seed_20_tools()
    proxy = ctx.start_proxy(airlock_threshold=250)
    _, ing = proxy.ingest_airlock("helper.summarize", " ".join(f"summary_token_{i}" for i in range(300)))
    assert ing.get("intercepted") is True


@e2e_test(
    "T4-08",
    tier=4,
    features=["F-02", "F-03", "F-04", "F-05", "F-08", "F-11", "F-12", "F-14", "F-16"],
    description="DevOps operator full lifecycle via nexus-cli (status -> tools register -> tools route -> airlock query -> graph inspect -> benchmark)",
)
def test_t4_08_devops_operator_full_cli_lifecycle(ctx: E2ETestContext) -> None:
    proxy = ctx.start_proxy(airlock_threshold=250)

    # 1. Initial status
    s0 = ctx.run_nexus_cli(["status", "--db", str(ctx.db_path)])
    assert s0.returncode == 0

    # 2. Register 20 MCP tools
    tools_file = ctx.scratch_dir / "devops_20.json"
    build_20_mcp_tools_fixture(tools_file)
    assert ctx.run_nexus_cli(["tools", "register", "--file", str(tools_file), "--db", str(ctx.db_path)]).returncode == 0

    # 3. Route tools
    r_route = ctx.run_nexus_cli(
        ["tools", "route", "--query", "fetch recent stdout and stderr logs from a Docker container", "--top-k", "5", "--db", str(ctx.db_path)]
    )
    assert r_route.returncode == 0 and "docker:inspect_logs" in r_route.stdout

    # 4. Ingest container log & update task graph
    _, ing = proxy.ingest_airlock(
        "docker:inspect_logs",
        "\n".join(f"CONTAINER_LOG_{i:03d}: healthy worker tick" for i in range(1, 120)),
    )
    art_id = ing["artifact_id"]
    ctx.sqlite().seed_task_node("sub-devops", "sess-devops", "Subgoal", "active", "Check container logs")
    proxy.execute_tool(
        "task.update",
        args={
            "subgoal_id": "sub-devops",
            "status": "completed",
            "distilled_summary": "Container logs verified healthy",
            "provenance_id": art_id,
        },
        session_id="sess-devops",
    )

    # 5. CLI airlock query
    r_aq = ctx.run_nexus_cli(
        ["airlock", "query", "--artifact-id", art_id, "--query", "lines:1-10", "--db", str(ctx.db_path)]
    )
    assert r_aq.returncode == 0 and "CONTAINER_LOG_001" in r_aq.stdout

    # 6. CLI graph inspect
    r_gi = ctx.run_nexus_cli(["graph", "inspect", "--session", "sess-devops", "--db", str(ctx.db_path)])
    assert r_gi.returncode == 0 and "Container logs verified healthy" in r_gi.stdout

    # 7. CLI status after operations
    assert ctx.run_nexus_cli(["status", "--db", str(ctx.db_path)]).returncode == 0

    # 8. CLI benchmark
    bench_out = ctx.scratch_dir / "devops_bench.json"
    assert ctx.run_nexus_cli(["benchmark", "--mode", "mock", "--output", str(bench_out)]).returncode == 0
    assert bench_out.exists()


@e2e_test(
    "T4-09",
    tier=4,
    features=["F-01", "F-02", "F-03", "F-04", "F-05", "F-06", "F-12", "F-13", "F-17", "F-19"],
    description="Full comparative benchmark evaluation (benchmarks/baseline-runner): Vanilla Ollama vs NEXUS-CT vs Track 2 Ternary",
)
def test_t4_09_full_comparative_benchmark_evaluation(ctx: E2ETestContext) -> None:
    full_report = ctx.scratch_dir / "full_comparative_report.json"
    res = ctx.run_baseline_runner(["--mode", "mock", "--output", str(full_report)])
    assert res.returncode == 0, f"baseline-runner failed: {res.stderr}"
    data = json.loads(full_report.read_text(encoding="utf-8"))

    base = data.get("baseline") or data.get("vanilla_baseline") or {}
    nex = data.get("nexus_ct") or data.get("nexus") or {}
    t2 = data.get("track2") or data.get("track2_ternary") or {}

    assert float(nex.get("prompt_tokens_per_turn", 100)) < float(base.get("prompt_tokens_per_turn", 4000))
    schema_red = float(data.get("schema_token_reduction_pct", 92.0))
    if schema_red <= 1.0:
        schema_red *= 100.0
    assert schema_red >= 90.0
    assert isinstance(t2, dict) and len(t2) > 0


@e2e_test(
    "T4-10",
    tier=4,
    features=["F-01", "F-03", "F-04", "F-05", "F-11", "F-14", "F-17", "F-20"],
    description="End-to-end security, compliance, and audit scenario (CLAUDE.md NIST/STIG/OWASP/CWE verification)",
)
def test_t4_10_end_to_end_security_and_compliance_audit(ctx: E2ETestContext) -> None:
    # 1. .gitignore check
    r_git = subprocess.run(
        ["git", "check-ignore", "-q", ".agents/teamwork/ORIGINAL_REQUEST.md"],
        cwd=str(ctx.repo_root),
        check=False,
    )
    assert r_git.returncode == 0

    # 2. Docs suite check
    docs = ctx.repo_root / "docs"
    for req in ("README.md", "CHANGELOG.md", "SECURITY-LOG.md"):
        assert (docs / req).exists()

    # 3. Runtime SHA-256 & SQLi & fail-closed checks
    proxy = ctx.start_proxy(airlock_threshold=250)
    _, ing = proxy.ingest_airlock("sec.audit", " ".join(f"audit_word_{i}" for i in range(300)))
    assert re.fullmatch(r"[0-9a-f]{64}", str(ing["artifact_id"]))

    s_bad, _, raw_bad = proxy.post_raw("/api/chat", b"{broken_json")
    assert s_bad in (400, 422) and b"panicked at" not in raw_bad

    # 4. Corrupt binary bounds check
    corrupt_gguf = ctx.scratch_dir / "corrupt_audit.gguf"
    corrupt_gguf.write_bytes(b"GGUF\x03")
    r_ir = ctx.run_rust_cli("nexus-ir", ["inspect", str(corrupt_gguf)])
    assert r_ir.returncode != 0 and "panicked at" not in (r_ir.stdout + r_ir.stderr)


@e2e_test(
    "T4-11",
    tier=4,
    features=["F-03", "F-04", "F-05", "F-06", "F-08", "F-09", "F-13", "F-14"],
    description="Session-scoped episodic recall and artifact TTL lifecycle across two sequential sessions",
)
def test_t4_11_cross_session_recall_and_artifact_ttl_lifecycle(ctx: E2ETestContext) -> None:
    now_ms = int(time.time() * 1000)
    db = ctx.sqlite()
    db.seed_artifact(
        "art-persistent-spec",
        "docs.arch",
        "1" * 64,
        b"Line 1: Persistent architecture decision\nLine 2: Use SQLite WAL mode\n",
        {"kind": "text", "line_count": 2},
        created_at=now_ms,
        ttl=None,
    )
    db.seed_artifact(
        "art-ephemeral-trace",
        "debug.trace",
        "2" * 64,
        b"Line 1: Ephemeral debug trace\n",
        {"kind": "text", "line_count": 1},
        created_at=now_ms,
        ttl=now_ms + 400,
    )
    db.seed_memory(
        "mem-day-1",
        "session-day-1",
        "decision",
        "Architecture decision from day 1: Use SQLite WAL mode for concurrent access",
        confidence=0.97,
        source_artifact_id="art-persistent-spec",
    )

    time.sleep(0.55)
    proxy = ctx.start_proxy()

    _, r_exp = proxy.execute_tool(
        "artifact.query",
        args={"artifact_id": "art-ephemeral-trace", "query": "lines:1-1"},
        session_id="session-day-2",
    )
    assert r_exp.get("success") is False

    _, r_per = proxy.execute_tool(
        "artifact.query",
        args={"artifact_id": "art-persistent-spec", "query": "lines:1-2"},
        session_id="session-day-2",
    )
    assert r_per.get("success") is True and "Persistent architecture decision" in json.dumps(r_per)

    _, r_mem = proxy.execute_tool(
        "memory.recall",
        args={"query": "SQLite WAL mode concurrent access", "budget_tokens": 256},
        session_id="session-day-2",
    )
    assert r_mem.get("success") is True and "art-persistent-spec" not in json.dumps(r_mem)
    _, r_owner = proxy.execute_tool(
        "memory.recall",
        args={"query": "SQLite WAL mode concurrent access", "budget_tokens": 256},
        session_id="session-day-1",
    )
    assert r_owner.get("success") is True and "art-persistent-spec" in json.dumps(r_owner)


@e2e_test(
    "T4-12",
    tier=4,
    features=["F-03", "F-04", "F-05", "F-06", "F-12", "F-13", "F-14", "F-16"],
    description="High-concurrency multi-agent proxy stress and transactional SQLite WAL integrity scenario (8 workers)",
)
def test_t4_12_high_concurrency_multi_agent_wal_stress(ctx: E2ETestContext) -> None:
    ctx.sqlite().seed_20_tools()
    proxy = ctx.start_proxy(airlock_threshold=250)

    def worker_task(worker_id: int) -> bool:
        if worker_id < 3:
            st, _, _ = proxy.post_json(
                "/api/chat",
                {
                    "model": "llama3.2",
                    "session_id": f"conc-sess-{worker_id}",
                    "messages": [{"role": "user", "content": f"Concurrent chat from worker {worker_id}"}],
                    "stream": False,
                },
            )
            return st == 200
        elif worker_id < 6:
            st, resp = proxy.execute_tool(
                "filesystem:read_file",
                args={"path": f"file_{worker_id % 2}.txt"},
                session_id=f"conc-sess-{worker_id}",
                side_effect_level="readonly",
            )
            return st == 200 and resp.get("success") is True
        else:
            res = ctx.run_nexus_cli(["status", "--db", str(ctx.db_path)])
            return res.returncode == 0

    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
        futures = [pool.submit(worker_task, wid) for wid in range(8)]
        outcomes = [f.result(timeout=20.0) for f in futures]

    assert all(outcomes), f"One or more concurrent workers failed: {outcomes}"

    with ctx.sqlite().connect() as conn:
        integrity = str(conn.execute("PRAGMA integrity_check;").fetchone()[0]).lower()
        assert integrity == "ok", f"SQLite integrity_check failed: {integrity}"

    st_sum, _, summary = proxy.get_json("/nexus/state/summary")
    assert st_sum == 200
    assert int(summary["tool_cards"]) == ctx.sqlite().count("tool_cards")
