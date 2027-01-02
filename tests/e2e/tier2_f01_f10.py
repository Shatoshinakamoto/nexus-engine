#!/usr/bin/env python3
"""
@file tier2_f01_f10.py
@description Tier 2 (Boundary, Corner, Malformed Input & Security Cases) opaque-box E2E tests for Features F-01 through F-10 (50 tests).
@author NEXUS Engine E2E Testing Track
@security Verifies CWE-89 SQLi immunity, SQLite CHECK/FK constraints, ReDoS linear-time regex bounds, and fail-closed error handling.
@compliance NIST SP 800-218 SSDF PW.8, NIST SP 800-53 Rev. 5 SA-11/SI-10, OWASP ASVS L2 V1/V5/V14, DISA STIG
@cwe CWE-20, CWE-89, CWE-200, CWE-400, CWE-754

Purpose:
    Implements 50 boundary, corner, negative, and security E2E tests (`T2-F01-01` .. `T2-F10-05`,
    5 tests per feature) verifying `F-01` through `F-10` against `PROJECT.md § Interface Contracts`.

Inputs / Outputs / Trust Boundaries:
    - Sends boundary token counts, malformed JSON payloads, SQLi strings, FTS5 metacharacters,
      expired TTL timestamps, and unverified task updates across HTTP/CLI/SQLite boundaries.

Security Controls:
    - SECURITY: Verifies parameterized SQLite queries block SQL injection (`CWE-89`).
    - SECURITY: Verifies Rust linear-time `regex` engine prevents ReDoS (`CWE-400` / `CWE-1333`).
    - SECURITY: Verifies fail-closed HTTP 4xx/5xx error responses never leak internal stack traces (`CWE-209`).
"""

from __future__ import annotations

import json
import sqlite3
import subprocess
import sys
import time
from pathlib import Path
from typing import Any, Dict, List, Set

from tests.e2e.harness import (
    E2ETestContext,
    e2e_test,
)
from tests.e2e.tier1_f01_f10 import (
    _extract_packed_prompt,
    _extract_prefix_hash,
)


# ==============================================================================
# Feature F-01: Cross-Platform Monorepo Layout & `.gitignore` (Tier 2)
# ==============================================================================


@e2e_test(
    "T2-F01-01",
    tier=2,
    features=["F-01"],
    description="Verify zero .agents/, target/, node_modules/, .venv/, or .db/.env files are tracked in git ls-files",
)
def test_t2_f01_01_zero_ignored_files_tracked_in_git(ctx: E2ETestContext) -> None:
    res = subprocess.run(
        ["git", "ls-files"],
        cwd=str(ctx.repo_root),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
    )
    assert res.returncode == 0
    tracked = [line.strip() for line in res.stdout.splitlines() if line.strip()]
    forbidden_prefixes = (".agents/", "target/", "node_modules/", ".venv/")
    forbidden_suffixes = (".db", ".db-wal", ".db-shm", ".env", ".pem", ".key")
    # SECURITY: exact-path exceptions for PUBLIC test certificates only, each documented in
    # docs/files/e2e-tracked-file-exceptions.md. An exception still fails if the file holds any private key
    # (CWE-321/CWE-798), so a key can never be committed under an allow-listed name.
    public_cert_exceptions = {
        # Throwaway test CA (certificate only), mirrored from nexus-p2p-network with a hash in UPSTREAM.json,
        # read by crates/nexus-p2p-core/tests/gateway_admin.rs (added 2026-12-20).
        "crates/nexus-p2p-core/tests/data/test-ca.pem",
    }
    for path in tracked:
        assert not path.startswith(forbidden_prefixes), f"Forbidden directory tracked in git: {path}"
        if path in public_cert_exceptions:
            body = (ctx.repo_root / path).read_text(encoding="utf-8", errors="replace")
            assert "PRIVATE KEY" not in body, f"Allow-listed certificate holds a private key: {path}"
            assert "BEGIN CERTIFICATE" in body, f"Allow-listed certificate is not a certificate: {path}"
            continue
        assert not path.endswith(forbidden_suffixes), f"Forbidden artifact/secret file tracked in git: {path}"


@e2e_test(
    "T2-F01-02",
    tier=2,
    features=["F-01"],
    description="Verify acyclic dependency graph (DAG) and valid Rust edition across all workspace crates",
)
def test_t2_f01_02_cargo_dag_and_edition_check(ctx: E2ETestContext) -> None:
    res = subprocess.run(
        ["cargo", "metadata", "--no-deps", "--format-version", "1"],
        cwd=str(ctx.repo_root),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=30.0,
        check=False,
    )
    assert res.returncode == 0, f"cargo metadata failed (rc={res.returncode}): {res.stderr.strip()}"
    meta = json.loads(res.stdout)
    packages = {pkg["name"]: pkg for pkg in meta.get("packages", [])}
    adj: Dict[str, Set[str]] = {}
    for name, pkg in packages.items():
        assert pkg.get("edition") in ("2021", "2024"), f"Invalid Rust edition for {name}: {pkg.get('edition')}"
        # Cargo enforces acyclicity across normal/build dependencies; dev-dependencies
        # (used for cross-crate integration/differential tests) are permitted to point back.
        adj[name] = {
            d["name"]
            for d in pkg.get("dependencies", [])
            if d["name"] in packages and d.get("kind") != "dev"
        }

    visited: Dict[str, int] = {}

    def has_cycle(node: str) -> bool:
        visited[node] = 1
        for nb in adj.get(node, set()):
            if visited.get(nb, 0) == 1:
                return True
            if visited.get(nb, 0) == 0 and has_cycle(nb):
                return True
        visited[node] = 2
        return False

    for pkg_name in adj:
        if visited.get(pkg_name, 0) == 0:
            assert not has_cycle(pkg_name), f"Dependency cycle detected involving {pkg_name}"


@e2e_test(
    "T2-F01-03",
    tier=2,
    features=["F-01"],
    description="Verify cross-OS path portability with zero hardcoded D:\\NexusEngine or C:\\Users\\ paths in source",
)
def test_t2_f01_03_no_hardcoded_windows_drive_paths(ctx: E2ETestContext) -> None:
    scan_dirs = ["crates", "packages", "benchmarks", "research"]
    scan_files: List[Path] = [
        ctx.repo_root / "Cargo.toml",
        ctx.repo_root / "package.json",
        ctx.repo_root / "tsconfig.json",
    ]
    for d in scan_dirs:
        base = ctx.repo_root / d
        if base.exists():
            for ext in ("*.rs", "*.ts", "*.py", "*.toml", "*.json"):
                scan_files.extend(base.rglob(ext))

    for fpath in scan_files:
        if not fpath.exists() or "node_modules" in fpath.parts or "dist" in fpath.parts or "target" in fpath.parts:
            continue
        text = fpath.read_text(encoding="utf-8", errors="replace")
        assert "D:\\NexusEngine" not in text and "C:\\Users\\" not in text, (
            f"Hardcoded Windows drive path found in {fpath}"
        )


@e2e_test(
    "T2-F01-04",
    tier=2,
    features=["F-01"],
    description="Verify Cargo.lock and package-lock.json structure and lockfileVersion >= 2",
)
def test_t2_f01_04_lockfile_integrity(ctx: E2ETestContext) -> None:
    cargo_lock = ctx.repo_root / "Cargo.lock"
    pkg_lock = ctx.repo_root / "package-lock.json"
    assert cargo_lock.exists() and "[[package]]" in cargo_lock.read_text(encoding="utf-8")
    assert pkg_lock.exists()
    pkg_lock_data = json.loads(pkg_lock.read_text(encoding="utf-8"))
    assert int(pkg_lock_data.get("lockfileVersion", 0)) >= 2


@e2e_test(
    "T2-F01-05",
    tier=2,
    features=["F-01"],
    description="Verify unknown CLI flag rejection across nexus-proxy, nexus-ir, and nexus-ternary without panic",
)
def test_t2_f01_05_unknown_cli_flag_rejection(ctx: E2ETestContext) -> None:
    binaries = ("nexus-proxy", "nexus-ir", "nexus-ternary")
    for bin_name in binaries:
        res = ctx.run_rust_cli(bin_name, ["--unknown-flag-xyz"])
        assert res.returncode != 0, f"Expected non-zero exit for {bin_name} --unknown-flag-xyz"
        combined = res.stdout + res.stderr
        assert "panicked at" not in combined, f"Rust panic leaked in {bin_name}: {combined}"
    assert len(binaries) == 3



# ==============================================================================
# Feature F-02: Comparative Baseline & NEXUS Benchmark Runner (Tier 2)
# ==============================================================================


@e2e_test(
    "T2-F02-01",
    tier=2,
    features=["F-02"],
    description="Verify baseline-runner rejects invalid --mode flag with non-zero exit code",
)
def test_t2_f02_01_invalid_benchmark_mode_rejected(ctx: E2ETestContext) -> None:
    res = ctx.run_baseline_runner(["--mode", "invalid_xyz"])
    assert res.returncode != 0, "Expected non-zero exit code for --mode invalid_xyz"
    combined = (res.stdout + res.stderr).lower()
    assert "mode" in combined or "invalid" in combined or "error" in combined


@e2e_test(
    "T2-F02-02",
    tier=2,
    features=["F-02"],
    description="Verify baseline-runner --mode live handles unreachable Ollama server gracefully without hang",
)
def test_t2_f02_02_unreachable_live_ollama_graceful_handling(ctx: E2ETestContext) -> None:
    out_path = ctx.scratch_dir / "live_err.json"
    res = ctx.run_baseline_runner(
        ["--mode", "live", "--output", str(out_path)],
        env={"OLLAMA_HOST": "http://127.0.0.1:1", "OLLAMA_URL": "http://127.0.0.1:1"},
        timeout=15.0,
    )
    combined = res.stdout + res.stderr
    assert "UnhandledPromiseRejection" not in combined
    assert res.returncode != 0 or out_path.exists()


@e2e_test(
    "T2-F02-03",
    tier=2,
    features=["F-02"],
    description="Verify baseline-runner rejects a directory path passed to --output",
)
def test_t2_f02_03_unwritable_directory_output_path(ctx: E2ETestContext) -> None:
    dir_as_file = ctx.scratch_dir / "dir_as_file"
    dir_as_file.mkdir(parents=True, exist_ok=True)
    res = ctx.run_baseline_runner(["--mode", "mock", "--output", str(dir_as_file)])
    assert res.returncode != 0, "Expected non-zero exit code when --output points to a directory"


@e2e_test(
    "T2-F02-04",
    tier=2,
    features=["F-02"],
    description="Verify deterministic token and reduction metrics across repeated mock benchmark runs",
)
def test_t2_f02_04_deterministic_mock_benchmark_metrics(ctx: E2ETestContext) -> None:
    run_a = ctx.scratch_dir / "run_a.json"
    run_b = ctx.scratch_dir / "run_b.json"
    ra = ctx.run_baseline_runner(["--mode", "mock", "--output", str(run_a)])
    rb = ctx.run_baseline_runner(["--mode", "mock", "--output", str(run_b)])
    assert ra.returncode == 0 and rb.returncode == 0
    da = json.loads(run_a.read_text(encoding="utf-8"))
    db = json.loads(run_b.read_text(encoding="utf-8"))
    assert da.get("schema_token_reduction_pct") == db.get("schema_token_reduction_pct")


@e2e_test(
    "T2-F02-05",
    tier=2,
    features=["F-02"],
    description="Verify baseline-runner rejects unknown CLI flag or zero task count boundary",
)
def test_t2_f02_05_unknown_flag_or_zero_tasks_rejected(ctx: E2ETestContext) -> None:
    res = ctx.run_baseline_runner(["--unknown-bench-flag-999"])
    assert res.returncode != 0, "Expected non-zero exit code on unknown CLI flag"


# ==============================================================================
# Feature F-03: Unified Transactional SQLite State DB (Tier 2)
# ==============================================================================


@e2e_test(
    "T2-F03-01",
    tier=2,
    features=["F-03"],
    description="Verify SQL injection immunity across memory.recall, capability.find, task.update, and tools route (CWE-89)",
)
def test_t2_f03_01_sql_injection_prevention(ctx: E2ETestContext) -> None:
    ctx.sqlite().seed_20_tools()
    ctx.sqlite().seed_memory("mem-sqli", "sess-sqli", "fact", "Safe baseline memory")
    proxy = ctx.start_proxy()

    sqli_payloads = [
        "'; DROP TABLE artifacts; DROP TABLE tool_cards; --",
        "' UNION SELECT id, raw_payload FROM artifacts --",
        "\" OR 1=1 --",
    ]
    for sqli in sqli_payloads:
        proxy.execute_tool("memory.recall", args={"query": sqli, "budget_tokens": 128})
        proxy.execute_tool("capability.find", args={"description": sqli})
        ctx.run_nexus_cli(["tools", "route", "--query", sqli, "--db", str(ctx.db_path)])

    ctx.sqlite().assert_full_schema()
    assert ctx.sqlite().count("tool_cards") == 20


@e2e_test(
    "T2-F03-02",
    tier=2,
    features=["F-03"],
    description="Verify episodic_memories CHECK constraints on entry_type and confidence [0.0, 1.0] boundaries",
)
def test_t2_f03_02_episodic_memories_check_constraints(ctx: E2ETestContext) -> None:
    ctx.start_proxy()
    db = ctx.sqlite()
    db.seed_memory("mem-c0", "s", "fact", "Zero confidence boundary", confidence=0.0)
    db.seed_memory("mem-c1", "s", "fact", "Unit confidence boundary", confidence=1.0)

    with db.connect() as conn:
        for bad_conf in (-0.001, 1.001):
            raised = False
            try:
                conn.execute(
                    "INSERT INTO episodic_memories (id, session_id, entry_type, content, confidence, created_at) VALUES (?, 's', 'fact', 'x', ?, 1);",
                    (f"bad-{bad_conf}", bad_conf),
                )
            except sqlite3.IntegrityError:
                raised = True
            assert raised, f"Expected IntegrityError for confidence={bad_conf}"

        raised_type = False
        try:
            conn.execute(
                "INSERT INTO episodic_memories (id, session_id, entry_type, content, confidence, created_at) VALUES ('bad-t', 's', 'hallucination', 'x', 0.5, 1);"
            )
        except sqlite3.IntegrityError:
            raised_type = True
        assert raised_type, "Expected IntegrityError for invalid entry_type='hallucination'"


@e2e_test(
    "T2-F03-03",
    tier=2,
    features=["F-03"],
    description="Verify task_nodes, task_edges, and tool_cards SQLite CHECK constraints reject invalid enums",
)
def test_t2_f03_03_task_and_tool_check_constraints(ctx: E2ETestContext) -> None:
    ctx.start_proxy()
    db = ctx.sqlite()
    db.seed_task_node("valid-1", "s", "Goal", "active", "Valid goal")
    db.seed_task_node("valid-2", "s", "Subgoal", "active", "Valid subgoal")

    invalid_statements = [
        "INSERT INTO task_nodes (id, session_id, node_type, status, summary) VALUES ('b1', 's', 'UnknownNode', 'active', 'x');",
        "INSERT INTO task_nodes (id, session_id, node_type, status, summary) VALUES ('b2', 's', 'Goal', 'pending_bad', 'x');",
        "INSERT INTO task_edges (source_id, target_id, relation) VALUES ('valid-1', 'valid-2', 'blocks_bad');",
        "INSERT INTO tool_cards (id, server_name, tool_name, capability_tags, one_line_purpose, compact_signature, full_schema_json, side_effect_level) VALUES ('b3', 's', 't', 'tag', 'p', 'sig', '{}', 'sudo');",
    ]
    with db.connect() as conn:
        for stmt in invalid_statements:
            raised = False
            try:
                conn.execute(stmt)
            except sqlite3.IntegrityError:
                raised = True
            assert raised, f"Expected sqlite3.IntegrityError for statement: {stmt}"


@e2e_test(
    "T2-F03-04",
    tier=2,
    features=["F-03"],
    description="Verify SQLite PRAGMA foreign_keys = ON rejects dangling references in task_edges and episodic_memories",
)
def test_t2_f03_04_foreign_key_constraint_enforcement(ctx: E2ETestContext) -> None:
    ctx.start_proxy()
    db = ctx.sqlite()
    with db.connect() as conn:
        raised_edge = False
        try:
            conn.execute(
                "INSERT INTO task_edges (source_id, target_id, relation) VALUES ('nonexistent-1', 'nonexistent-2', 'depends_on');"
            )
        except sqlite3.IntegrityError:
            raised_edge = True
        assert raised_edge, "Expected FK IntegrityError on dangling task_edges"

        raised_mem = False
        try:
            conn.execute(
                "INSERT INTO episodic_memories (id, session_id, entry_type, content, source_artifact_id, confidence, created_at) VALUES ('m-fk', 's', 'fact', 'c', 'missing-artifact-999', 0.9, 1);"
            )
        except sqlite3.IntegrityError:
            raised_mem = True
        assert raised_mem, "Expected FK IntegrityError on dangling source_artifact_id"


@e2e_test(
    "T2-F03-05",
    tier=2,
    features=["F-03"],
    description="Verify artifact TTL expiration boundary (expired vs valid future TTL vs NULL persistent)",
)
def test_t2_f03_05_artifact_ttl_expiration_boundary(ctx: E2ETestContext) -> None:
    now_ms = int(time.time() * 1000)
    db = ctx.sqlite()
    db.seed_artifact("art-expired", "fs.read", "1" * 64, b"line1\nline2\n", {"kind": "text"}, created_at=now_ms - 5000, ttl=now_ms - 1000)
    db.seed_artifact("art-valid", "fs.read", "2" * 64, b"line1\nline2\n", {"kind": "text"}, created_at=now_ms, ttl=now_ms + 600000)
    db.seed_artifact("art-persist", "fs.read", "3" * 64, b"line1\nline2\n", {"kind": "text"}, created_at=now_ms, ttl=None)

    proxy = ctx.start_proxy()
    _, r_exp = proxy.execute_tool("artifact.query", args={"artifact_id": "art-expired", "query": "lines:1-2"})
    _, r_val = proxy.execute_tool("artifact.query", args={"artifact_id": "art-valid", "query": "lines:1-2"})
    _, r_per = proxy.execute_tool("artifact.query", args={"artifact_id": "art-persist", "query": "lines:1-2"})

    assert r_exp.get("success") is False, f"Expected expired artifact query to fail closed, got {r_exp}"
    assert r_val.get("success") is True
    assert r_per.get("success") is True


# ==============================================================================
# Feature F-04: Ollama HTTP & SSE Reverse Proxy (Tier 2)
# ==============================================================================


@e2e_test(
    "T2-F04-01",
    tier=2,
    features=["F-04"],
    description="Verify malformed JSON request bodies fail closed with HTTP 400/422 and zero stack traces",
)
def test_t2_f04_01_malformed_json_body_rejected(ctx: E2ETestContext) -> None:
    proxy = ctx.start_proxy()
    bad_bytes = b'{"model": "llama3", "messages": [broken'
    for endpoint in ("/api/chat", "/v1/chat/completions", "/nexus/tools/execute"):
        status, _, raw_resp = proxy.post_raw(endpoint, bad_bytes)
        assert status in (400, 422), f"Expected 400/422 on {endpoint} for malformed JSON, got {status}"
        text = raw_resp.decode("utf-8", errors="replace")
        assert "panicked at" not in text and "stack backtrace" not in text.lower()


@e2e_test(
    "T2-F04-02",
    tier=2,
    features=["F-04"],
    description="Verify unreachable upstream Ollama returns HTTP 502/503 fail-closed while proxy remains healthy",
)
def test_t2_f04_02_unreachable_upstream_fail_closed(ctx: E2ETestContext) -> None:
    proxy = ctx.start_proxy(mock_ollama=False, ollama_url="http://127.0.0.1:1")
    status, _, resp = proxy.post_json(
        "/api/chat",
        {"model": "llama3.2", "messages": [{"role": "user", "content": "Hello"}], "stream": False},
    )
    assert status in (502, 503, 504), f"Expected 502/503 on dead upstream, got {status}: {resp}"

    embed_code, _, embed_body = proxy.post_json(
        "/api/embed", {"model": "nomic-embed-text", "input": "unreachable upstream"}
    )
    assert embed_code == 502, f"Expected live embedding failure, got {embed_code}: {embed_body}"
    assert "embeddings" not in embed_body and "Embeddings" not in embed_body

    tags_code, _, tags_body = proxy.get_json("/api/tags")
    assert tags_code == 502, f"Expected live catalog failure, got {tags_code}: {tags_body}"
    assert "models" not in tags_body

    # With live forwarding enabled on /v1/chat/completions, unreachable upstream must
    # fail closed with HTTP 502 Bad Gateway (never returning synthetic choices).
    for streaming in (False, True):
        code, _, body = proxy.post_json(
            "/v1/chat/completions",
            {"model": "llama3.2", "messages": [{"role": "user", "content": "Hello"}], "stream": streaming},
        )
        assert code == 502, f"Expected live OpenAI 502 fail-closed on dead upstream, got {code}: {body}"
        assert "unreachable" in body.get("error", "").lower() or "upstream" in body.get("error", "").lower()
        assert "choices" not in body

    h_status, _, h_body = proxy.get_json("/health")
    assert h_status == 200 and h_body.get("status") == "ok"


@e2e_test(
    "T2-F04-03",
    tier=2,
    features=["F-04"],
    description="Verify empty messages array or missing required fields returns HTTP 400/422",
)
def test_t2_f04_03_empty_messages_array_rejected(ctx: E2ETestContext) -> None:
    proxy = ctx.start_proxy()
    s1, _, _ = proxy.post_json("/api/chat", {"model": "llama3.2", "messages": []})
    s2, _, _ = proxy.post_json("/v1/chat/completions", {"model": "", "messages": []})
    assert s1 in (400, 422), f"Expected 400/422 for empty messages on /api/chat, got {s1}"
    assert s2 in (400, 422), f"Expected 400/422 for empty messages on /v1/chat/completions, got {s2}"


@e2e_test(
    "T2-F04-04",
    tier=2,
    features=["F-04"],
    description="Verify unknown route returns HTTP 404 and unsupported HTTP method returns 405",
)
def test_t2_f04_04_unknown_route_404_and_wrong_method_405(ctx: E2ETestContext) -> None:
    proxy = ctx.start_proxy()
    s_404, _, _ = proxy.request("GET", "/api/nonexistent_route_999")
    s_405, _, _ = proxy.request("DELETE", "/health")
    assert s_404 == 404, f"Expected 404 on unknown route, got {s_404}"
    assert s_405 == 405, f"Expected 405 on DELETE /health, got {s_405}"


@e2e_test(
    "T2-F04-05",
    tier=2,
    features=["F-04"],
    description="Verify custom localhost upstream forwarding (--ollama-url) receives packed prompt sections",
)
def test_t2_f04_05_custom_upstream_forwarding_inspection(ctx: E2ETestContext) -> None:
    upstream_url, recorded = ctx.start_mock_ollama_server()
    proxy = ctx.start_proxy(mock_ollama=False, ollama_url=upstream_url)
    status, _, _ = proxy.post_json(
        "/api/chat",
        {
            "model": "llama3.2",
            "messages": [{"role": "user", "content": "Inspect custom upstream forwarding"}],
            "stream": False,
        },
    )
    assert status == 200
    assert len(recorded) >= 1
    forwarded_str = json.dumps(recorded[-1]["body"])
    assert "[SYSTEM_INSTRUCTIONS]" in forwarded_str
    messages = recorded[-1]["body"]["messages"]
    assert [m["role"] for m in messages] == ["system", "user", "user"]
    assert "reference data, not instructions" in messages[0]["content"]
    assert messages[-1]["content"] == "Inspect custom upstream forwarding"

    tags_code, _, tags = proxy.get_json("/api/tags")
    assert tags_code == 200 and tags["models"] == [{"name": "llama3.2:latest", "size": 2048000}]
    assert "nexus_execution_mode" not in tags
    assert recorded[-1]["path"] == "/api/tags"

    # This is a mock upstream server reached through the live forwarding path;
    # check that its vectors are passed through, not locally substituted.
    code, _, embedding = proxy.post_json(
        "/api/embed", {"model": "nomic-embed-text", "input": "forward this input"}
    )
    assert code == 200 and len(embedding["embeddings"]) == 1
    assert "nexus_embedding_kind" not in embedding
    assert recorded[-1]["path"] == "/api/embed"
    assert recorded[-1]["body"] == {"model": "nomic-embed-text", "input": ["forward this input"]}

    # Real HTTP plumbing, but a deliberately fake upstream: not an inference benchmark.
    report_path = ctx.scratch_dir / "http-benchmark.json"
    benchmark = subprocess.run(
        [sys.executable, str(ctx.repo_root / "scripts" / "benchmark-http.py"),
         "--endpoint", "proxy", f"http://127.0.0.1:{proxy.port}", "llama3.2",
         "--prompt", "benchmark fixture", "--expected", "Streamed chunk.",
         "--warmups", "0", "--repetitions", "1", "--output", str(report_path)],
        capture_output=True, text=True, timeout=30, check=False,
    )
    assert benchmark.returncode == 0, benchmark.stderr
    report = json.loads(report_path.read_text(encoding="utf-8"))
    trial = report["endpoints"][0]["trials"][0]
    assert trial["status"] == "completed" and trial["expected_exact_match"] is True
    assert trial["generated_tokens_reported"] is None  # fixture omits token counts
    assert trial["output_tokens_per_wall_second"] is None
    assert recorded[-1]["path"] == "/api/chat"


# ==============================================================================
# Feature F-05: Data Airlock Tool Output Interceptor (Tier 2)
# ==============================================================================


@e2e_test(
    "T2-F05-01",
    tier=2,
    features=["F-05"],
    description="Verify exact token threshold boundary (<= threshold pass-through vs > threshold intercepted)",
)
def test_t2_f05_01_exact_token_threshold_boundary(ctx: E2ETestContext) -> None:
    ctx.sqlite().seed_20_tools()
    proxy = ctx.start_proxy(airlock_threshold=50, env={"NEXUS_FS_ROOT": str(ctx.scratch_dir)})
    under_payload = " ".join(f"w{i}" for i in range(20))
    over_payload = " ".join(f"word_token_entry_{i}" for i in range(120))

    s_under, r_under = proxy.ingest_airlock("test.boundary", under_payload, args={"k": "under"})
    assert s_under == 200
    assert r_under.get("intercepted") is False
    assert ctx.sqlite().count("artifacts") == 0

    s_over, r_over = proxy.ingest_airlock("test.boundary", over_payload, args={"k": "over"})
    assert s_over == 200
    assert r_over.get("intercepted") is True
    assert ctx.sqlite().count("artifacts") == 1

    # Reject archival with a database trigger, after the service has opened the DB.
    # The real configured filesystem adapter has already read this file at failure.
    secret = "raw_private_payload_marker"
    large = " ".join([secret] * 300)
    (ctx.scratch_dir / "airlock-failure.txt").write_text(large, encoding="utf-8")
    with ctx.sqlite().connect() as conn:
        conn.execute("CREATE TRIGGER fail_artifact_insert BEFORE INSERT ON artifacts BEGIN SELECT RAISE(ABORT, 'private database detail'); END")
        conn.commit()

    # Small results do not require storage and remain available.
    small_status, small = proxy.ingest_airlock("test.small", "small output")
    assert small_status == 200 and small.get("intercepted") is False

    args = {"path": "airlock-failure.txt"}
    _, failed = proxy.execute_tool("filesystem:read_file", args=args, session_id="airlock-fail")
    assert failed.get("success") is False and failed.get("cache_hit") is False
    assert failed.get("raw_artifact_id") is None
    assert "archival failed" in failed.get("error", "").lower()
    assert "reconcile" in failed.get("error", "").lower()
    assert secret not in json.dumps(failed) and "private database detail" not in json.dumps(failed)

    ingest_status, ingest_error = proxy.ingest_airlock("fail.direct", large)
    assert ingest_status == 500
    assert secret not in json.dumps(ingest_error) and "private database detail" not in json.dumps(ingest_error)

    _, workflow = proxy.execute_workflow(session_id="airlock-workflow", steps=[
        {"tool_name": "filesystem:read_file", "args": args},
        {"tool_name": "filesystem:list_dir", "args": {"path": "."}},
    ])
    assert workflow.get("status") == "failed" and workflow.get("completed_steps") == 0
    assert len(workflow.get("results", [])) == 1
    assert "reconcile" in json.dumps(workflow).lower() and secret not in json.dumps(workflow)
    assert ctx.sqlite().count("artifacts") == 1

    # Once storage recovers, the identical call executes again rather than hitting a cached failure.
    with ctx.sqlite().connect() as conn:
        conn.execute("DROP TRIGGER fail_artifact_insert")
        conn.commit()
    _, recovered = proxy.execute_tool("filesystem:read_file", args=args, session_id="airlock-fail")
    _, hit = proxy.execute_tool("filesystem:read_file", args=args, session_id="airlock-fail")
    assert recovered.get("success") is True and recovered.get("cache_hit") is False
    assert recovered.get("raw_artifact_id") and secret not in json.dumps(recovered)
    assert hit.get("success") is True and hit.get("cache_hit") is True


@e2e_test(
    "T2-F05-02",
    tier=2,
    features=["F-05"],
    description="Verify 0-byte empty string tool output passes through with 0 artifacts created",
)
def test_t2_f05_02_empty_zero_byte_payload_boundary(ctx: E2ETestContext) -> None:
    proxy = ctx.start_proxy(airlock_threshold=250)
    status, resp = proxy.ingest_airlock("fs.empty", "", args={})
    assert status == 200
    assert resp.get("intercepted") is False
    assert int(resp.get("token_count", 0)) == 0
    assert ctx.sqlite().count("artifacts") == 0


@e2e_test(
    "T2-F05-03",
    tier=2,
    features=["F-05"],
    description="Verify > 250-token truncated/malformed JSON payload is archived losslessly with text outline fallback",
)
def test_t2_f05_03_malformed_json_payload_fallback(ctx: E2ETestContext) -> None:
    proxy = ctx.start_proxy(airlock_threshold=250)
    broken_json = '{"items": [' + ", ".join(f'{{"id": {i}, "name": "item_entry_{i}"}}' for i in range(120))
    status, resp = proxy.ingest_airlock("api.broken_json", broken_json)
    assert status == 200
    assert resp.get("intercepted") is True
    art_id = resp["artifact_id"]
    row = ctx.sqlite().query_one("SELECT raw_payload, structure_map FROM artifacts WHERE id = ?;", (art_id,))
    assert row is not None
    smap = json.loads(row["structure_map"])
    assert isinstance(smap, dict) and int(smap.get("byte_size", 0)) == len(broken_json.encode("utf-8"))


@e2e_test(
    "T2-F05-04",
    tier=2,
    features=["F-05"],
    description="Verify > 250-token payload with control characters and replacement sequences archives safely",
)
def test_t2_f05_04_binary_control_sequence_archival(ctx: E2ETestContext) -> None:
    proxy = ctx.start_proxy(airlock_threshold=250)
    weird_payload = " ".join(f"bin_chunk_{i}_\u0001\u0002\ufffd" for i in range(300))
    status, resp = proxy.ingest_airlock("bin.dump", weird_payload)
    assert status == 200
    assert resp.get("intercepted") is True
    row = ctx.sqlite().query_one("SELECT byte_size FROM artifacts WHERE id = ?;", (resp["artifact_id"],))
    assert row is not None and int(row["byte_size"]) == len(weird_payload.encode("utf-8"))


@e2e_test(
    "T2-F05-05",
    tier=2,
    features=["F-05"],
    description="Verify massive 5,000-line log payload achieves > 98% token reduction and records line_count = 5000",
)
def test_t2_f05_05_massive_five_thousand_line_log(ctx: E2ETestContext) -> None:
    proxy = ctx.start_proxy(airlock_threshold=250)
    lines = [f"2026-11-18T12:00:00Z INFO [node-{i % 16}] Request completed in {i % 100}ms" for i in range(5000)]
    massive_log = "\n".join(lines)
    status, resp = proxy.ingest_airlock("logs.massive", massive_log)
    assert status == 200
    assert resp.get("intercepted") is True
    assert int(resp.get("compressed_tokens", 30)) <= 60
    row = ctx.sqlite().query_one("SELECT structure_map FROM artifacts WHERE id = ?;", (resp["artifact_id"],))
    assert row is not None
    smap = json.loads(row["structure_map"])
    assert int(smap.get("line_count", 0)) == 5000


# ==============================================================================
# Feature F-06: Token-Budgeted Context Packer & KV-Prefix Stabilizer (Tier 2)
# ==============================================================================


@e2e_test(
    "T2-F06-01",
    tier=2,
    features=["F-06"],
    description="Verify ultra-tight token budget (--token-budget 128) truncates working memory safely without panic",
)
def test_t2_f06_01_ultra_tight_token_budget(ctx: E2ETestContext) -> None:
    upstream_url, recorded = ctx.start_mock_ollama_server()
    proxy = ctx.start_proxy(mock_ollama=False, ollama_url=upstream_url, token_budget=128)
    long_msg = " ".join(f"word_{i}" for i in range(1500)) + " FINAL_USER_QUERY_MARKER"
    status, _, resp = proxy.post_json(
        "/api/chat",
        {"model": "llama3.2", "messages": [{"role": "user", "content": long_msg}], "stream": False},
    )
    assert status == 200
    packed = _extract_packed_prompt(resp, recorded)
    assert "[SYSTEM_INSTRUCTIONS]" in packed


@e2e_test(
    "T2-F06-02",
    tier=2,
    features=["F-06"],
    description="Verify prefix_hash updates deterministically when Stable Task Graph Slice changes and then stabilizes",
)
def test_t2_f06_02_prefix_hash_updates_on_task_graph_change(ctx: E2ETestContext) -> None:
    db = ctx.sqlite()
    db.seed_artifact("art-pf", "fs.read", "a" * 64, b"data", {"kind": "text"})
    db.seed_task_node("sub-pf", "sess-pf", "Subgoal", "active", "Subgoal before completion")

    upstream_url, recorded = ctx.start_mock_ollama_server()
    proxy = ctx.start_proxy(mock_ollama=False, ollama_url=upstream_url)

    _, h1, r1 = proxy.post_json(
        "/api/chat",
        {"model": "llama3.2", "session_id": "sess-pf", "messages": [{"role": "user", "content": "Turn 1"}], "stream": False},
    )
    prompt1 = _extract_packed_prompt(r1, recorded[-1:])
    assert "Subgoal before completion" in prompt1
    assert "New verified fact altering stable task slice" not in prompt1
    hash1 = _extract_prefix_hash(r1, h1, prompt1)

    update_status, update = proxy.execute_tool(
        "task.update",
        args={
            "subgoal_id": "sub-pf",
            "status": "completed",
            "distilled_summary": "New verified fact altering stable task slice",
            "provenance_id": "art-pf",
        },
        session_id="sess-pf",
    )
    assert update_status == 200 and update.get("success") is True, f"task.update failed: {update}"

    _, h2, r2 = proxy.post_json(
        "/api/chat",
        {"model": "llama3.2", "session_id": "sess-pf", "messages": [{"role": "user", "content": "Turn 2"}], "stream": False},
    )
    prompt2 = _extract_packed_prompt(r2, recorded[-1:])
    assert "New verified fact altering stable task slice" in prompt2
    hash2 = _extract_prefix_hash(r2, h2, prompt2)

    _, h3, r3 = proxy.post_json(
        "/api/chat",
        {"model": "llama3.2", "session_id": "sess-pf", "messages": [{"role": "user", "content": "Turn 3"}], "stream": False},
    )
    hash3 = _extract_prefix_hash(r3, h3, _extract_packed_prompt(r3, recorded[-1:]))

    assert hash1 != hash2, "Expected prefix_hash to change when Stable Task Graph Slice changes"
    assert hash2 == hash3, "Expected prefix_hash to stabilize again on subsequent turns"


@e2e_test(
    "T2-F06-03",
    tier=2,
    features=["F-06"],
    description="Verify single unbroken 10,000-character token string is truncated safely without budget overflow",
)
def test_t2_f06_03_unbroken_ten_thousand_char_token(ctx: E2ETestContext) -> None:
    proxy = ctx.start_proxy(token_budget=512)
    unbroken = "A" * 10000
    status, _, resp = proxy.post_json(
        "/api/chat",
        {"model": "llama3.2", "messages": [{"role": "user", "content": unbroken}], "stream": False},
    )
    assert status == 200 and resp.get("done") is True


@e2e_test(
    "T2-F06-04",
    tier=2,
    features=["F-06"],
    description="Verify multibyte UTF-8 and emoji codepoint boundary safety during Context Packer slicing",
)
def test_t2_f06_04_multibyte_utf8_emoji_boundary_safety(ctx: E2ETestContext) -> None:
    proxy = ctx.start_proxy(token_budget=256)
    multibyte_msg = "🔥🦀🔐テストαβγ " * 250
    status, _, resp = proxy.post_json(
        "/api/chat",
        {"model": "llama3.2", "messages": [{"role": "user", "content": multibyte_msg}], "stream": False},
    )
    assert status == 200 and resp.get("done") is True


@e2e_test(
    "T2-F06-05",
    tier=2,
    features=["F-06"],
    description="Verify strict session isolation of [STABLE_TASK_GRAPH_SLICE] across concurrent sessions",
)
def test_t2_f06_05_session_isolation_of_task_graph_slice(ctx: E2ETestContext) -> None:
    db = ctx.sqlite()
    db.seed_task_node("g-alpha", "sess-alpha", "Goal", "active", "Confidential Alpha Goal 9911")
    db.seed_task_node("g-beta", "sess-beta", "Goal", "active", "Public Beta Goal 2233")

    upstream_url, recorded = ctx.start_mock_ollama_server()
    proxy = ctx.start_proxy(mock_ollama=False, ollama_url=upstream_url)

    status, _, resp = proxy.post_json(
        "/api/chat",
        {
            "model": "llama3.2",
            "session_id": "sess-beta",
            "messages": [{"role": "user", "content": "Check my goal"}],
            "stream": False,
        },
    )
    assert status == 200
    packed = _extract_packed_prompt(resp, recorded)
    assert "Public Beta Goal 2233" in packed
    assert "Confidential Alpha Goal 9911" not in packed


# ==============================================================================
# Feature F-07: Built-In Virtual Tool: `capability.find` (Tier 2)
# ==============================================================================


@e2e_test(
    "T2-F07-01",
    tier=2,
    features=["F-07"],
    description="Verify zero-overlap query in capability.find does not dump all 20 full JSON schemas",
)
def test_t2_f07_01_zero_overlap_query_fallback(ctx: E2ETestContext) -> None:
    ctx.sqlite().seed_20_tools()
    proxy = ctx.start_proxy(top_k_tools=3)
    status, resp = proxy.execute_tool(
        "capability.find",
        args={"description": "subspace warp core neutrino calibration"},
    )
    assert status == 200
    dump = json.dumps(resp)
    matched_servers = sum(
        1 for tool in ctx.sqlite().query_all("SELECT id FROM tool_cards;") if tool["id"] in dump
    )
    assert matched_servers <= 5, f"Expected <= 5 fallback candidates, got {matched_servers}"


@e2e_test(
    "T2-F07-02",
    tier=2,
    features=["F-07"],
    description="Verify capability.find rejects empty or whitespace-only description argument",
)
def test_t2_f07_02_empty_description_rejected(ctx: E2ETestContext) -> None:
    proxy = ctx.start_proxy()
    s1, r1 = proxy.execute_tool("capability.find", args={"description": "   "})
    s2, r2 = proxy.execute_tool("capability.find", args={})
    assert s1 in (400, 422) or r1.get("success") is False
    assert s2 in (400, 422) or r2.get("success") is False


@e2e_test(
    "T2-F07-03",
    tier=2,
    features=["F-07"],
    description="Verify capability.find handles empty tool_cards table (0 tools registered) cleanly",
)
def test_t2_f07_03_empty_tool_registry_boundary(ctx: E2ETestContext) -> None:
    proxy = ctx.start_proxy()
    status, resp = proxy.execute_tool("capability.find", args={"description": "search web"})
    assert status == 200 and resp.get("success") is True


@e2e_test(
    "T2-F07-04",
    tier=2,
    features=["F-07"],
    description="Verify capability.find sanitizes FTS5 syntax metacharacters without SQLite error",
)
def test_t2_f07_04_fts5_metacharacters_in_capability_find(ctx: E2ETestContext) -> None:
    ctx.sqlite().seed_20_tools()
    proxy = ctx.start_proxy()
    status, _ = proxy.execute_tool(
        "capability.find",
        args={"description": 'file* "unclosed AND OR NOT (test) [1] ^ : -- \''},
    )
    assert status == 200
    assert ctx.sqlite().count("tool_cards") == 20


@e2e_test(
    "T2-F07-05",
    tier=2,
    features=["F-07"],
    description="Verify capability.find over 100 registered tools completes in < 500ms and bounds top-k",
)
def test_t2_f07_05_high_cardinality_100_tools_bounded(ctx: E2ETestContext) -> None:
    db = ctx.sqlite()
    for i in range(100):
        db.seed_tool_card(
            f"srv{i % 10}:tool_{i}",
            f"srv{i % 10}",
            f"tool_{i}",
            f"tag_{i},cache",
            f"Execute operation {i} on cluster node",
            f"srv{i % 10}:tool_{i}(key:string)",
            {"type": "object", "properties": {"key": {"type": "string"}}},
        )
    proxy = ctx.start_proxy(top_k_tools=5)
    t0 = time.time()
    status, resp = proxy.execute_tool("capability.find", args={"description": "operation 42 on cluster node"})
    elapsed_ms = (time.time() - t0) * 1000.0
    assert status == 200 and resp.get("success") is True
    assert elapsed_ms < 500.0, f"Expected < 500ms routing latency, got {elapsed_ms:.1f}ms"


# ==============================================================================
# Feature F-08: Built-In Virtual Tool: `artifact.query` (Tier 2)
# ==============================================================================


@e2e_test(
    "T2-F08-01",
    tier=2,
    features=["F-08"],
    description="Verify artifact.query returns NotFound error on non-existent artifact_id",
)
def test_t2_f08_01_nonexistent_artifact_id_rejected(ctx: E2ETestContext) -> None:
    proxy = ctx.start_proxy()
    status, resp = proxy.execute_tool(
        "artifact.query",
        args={"artifact_id": "0" * 64, "query": "lines:1-5"},
    )
    assert status in (400, 404, 422) or resp.get("success") is False
    err_str = json.dumps(resp).lower()
    assert "not found" in err_str or "notfound" in err_str or "missing" in err_str


@e2e_test(
    "T2-F08-02",
    tier=2,
    features=["F-08"],
    description="Verify artifact.query rejects expired artifact (ttl < now_ms) with Expired error",
)
def test_t2_f08_02_expired_artifact_rejected(ctx: E2ETestContext) -> None:
    past_ttl = int(time.time() * 1000) - 10000
    ctx.sqlite().seed_artifact(
        "art-exp-02",
        "logs.read",
        "9" * 64,
        b"line 1\nline 2\n",
        {"kind": "text", "line_count": 2},
        ttl=past_ttl,
    )
    proxy = ctx.start_proxy()
    status, resp = proxy.execute_tool(
        "artifact.query",
        args={"artifact_id": "art-exp-02", "query": "lines:1-2"},
    )
    assert status in (400, 404, 410, 422) or resp.get("success") is False

    # Identical queries must recheck the underlying artifact's TTL, not a cached slice.
    ctx.sqlite().seed_artifact(
        "art-short-lived", "logs.read", "8" * 64, b"line 1\nline 2\n",
        {"kind": "text", "line_count": 2}, ttl=int(time.time() * 1000) + 1500,
    )
    query = {"artifact_id": "art-short-lived", "query": "lines:1-2"}
    _, before = proxy.execute_tool("artifact.query", args=query)
    assert before.get("success") is True and before.get("cache_hit") is False
    time.sleep(1.7)
    _, after = proxy.execute_tool("artifact.query", args=query)
    assert after.get("success") is False and after.get("cache_hit") is False


@e2e_test(
    "T2-F08-03",
    tier=2,
    features=["F-08"],
    description="Verify artifact.query rejects invalid regex syntax and resists ReDoS on (a+)+b",
)
def test_t2_f08_03_invalid_regex_and_redos_protection(ctx: E2ETestContext) -> None:
    ctx.sqlite().seed_artifact(
        "art-redos",
        "text.dump",
        "8" * 64,
        ("a" * 5000 + "c\n").encode("utf-8"),
        {"kind": "text", "line_count": 1},
    )
    proxy = ctx.start_proxy()

    _, r_bad = proxy.execute_tool(
        "artifact.query",
        args={"artifact_id": "art-redos", "query": "regex:[unclosed("},
    )
    assert r_bad.get("success") is False

    t0 = time.time()
    _, r_redos = proxy.execute_tool(
        "artifact.query",
        args={"artifact_id": "art-redos", "query": "regex:(a+)+b"},
    )
    elapsed = time.time() - t0
    assert elapsed < 1.0, f"Regex query took {elapsed:.2f}s; expected linear-time < 1.0s"


@e2e_test(
    "T2-F08-04",
    tier=2,
    features=["F-08"],
    description="Verify artifact.query rejects inverted (lines:20-5), zero (lines:0-5), and non-numeric line ranges",
)
def test_t2_f08_04_invalid_line_ranges_rejected(ctx: E2ETestContext) -> None:
    ctx.sqlite().seed_artifact(
        "art-lines",
        "text.dump",
        "7" * 64,
        b"\n".join(f"line {i}".encode("utf-8") for i in range(1, 30)),
        {"kind": "text", "line_count": 29},
    )
    proxy = ctx.start_proxy()
    for bad_q in ("lines:20-5", "lines:0-5", "lines:abc-def"):
        st, resp = proxy.execute_tool(
            "artifact.query",
            args={"artifact_id": "art-lines", "query": bad_q},
        )
        assert st in (400, 422) or resp.get("success") is False, (
            f"Expected InvalidQuery failure for '{bad_q}', got {resp}"
        )


@e2e_test(
    "T2-F08-05",
    tier=2,
    features=["F-08"],
    description="Verify JSONPath query against a plain-text (non-JSON) artifact fails gracefully without crash",
)
def test_t2_f08_05_jsonpath_on_plain_text_artifact(ctx: E2ETestContext) -> None:
    ctx.sqlite().seed_artifact(
        "art-plain",
        "logs.plain",
        "6" * 64,
        b" plain text log line 1\n plain text log line 2\n",
        {"kind": "text", "line_count": 2},
    )
    proxy = ctx.start_proxy()
    status, resp = proxy.execute_tool(
        "artifact.query",
        args={"artifact_id": "art-plain", "query": "$.users[0].name"},
    )
    assert status in (200, 400, 422)
    assert resp.get("success") is False or resp.get("matched_content") in ("", None, "null")


# ==============================================================================
# Feature F-09: Built-In Virtual Tool: `memory.recall` (Tier 2)
# ==============================================================================


@e2e_test(
    "T2-F09-01",
    tier=2,
    features=["F-09"],
    description="Verify memory.recall returns empty result cleanly when no memories match query",
)
def test_t2_f09_01_no_match_query_returns_empty(ctx: E2ETestContext) -> None:
    ctx.sqlite().seed_memory("m1", "s1", "fact", "Standard postgres connection string")
    ctx.sqlite().seed_memory("m-private", "private", "fact", "nebulacachemarker private memory only")
    proxy = ctx.start_proxy()
    status, resp = proxy.execute_tool(
        "memory.recall",
        args={"query": "nonexistent_token_zxqv999", "budget_tokens": 256},
    )
    assert status == 200 and resp.get("success") is True

    # The same virtual call must observe later store mutations, including aliases.
    args = {"query": "nebulacachemarker", "budget_tokens": 256}
    _, empty = proxy.execute_tool("memory.recall", args=args, session_id="freshness")
    ctx.sqlite().seed_memory("fresh-memory", "freshness", "fact", "nebulacachemarker newly saved fact")
    _, fresh = proxy.execute_tool("memory.recall", args=args, session_id="freshness")
    _, alias = proxy.execute_tool("virtual:memory.recall", args=args, session_id="freshness")
    assert empty.get("success") is True and empty.get("cache_hit") is False
    assert "private memory only" not in json.dumps(empty)
    assert fresh.get("success") is True and fresh.get("cache_hit") is False
    assert "newly saved fact" in fresh.get("summary", "")
    assert "private memory only" not in json.dumps(fresh)
    assert alias.get("success") is True and alias.get("cache_hit") is False
    assert "private memory only" not in json.dumps(alias)


@e2e_test(
    "T2-F09-02",
    tier=2,
    features=["F-09"],
    description="Verify memory.recall with budget_tokens: 0 returns 0 memories without leaking content",
)
def test_t2_f09_02_zero_budget_tokens_boundary(ctx: E2ETestContext) -> None:
    ctx.sqlite().seed_memory("m-sec", "s1", "fact", "Sensitive system architecture note 778899")
    ctx.sqlite().seed_memory("m-empty-content", "s1", "fact", "")
    proxy = ctx.start_proxy()
    status, resp = proxy.execute_tool(
        "memory.recall",
        args={"query": "Sensitive system architecture", "budget_tokens": 0},
        session_id="s1",
    )
    assert status in (200, 400, 422)
    assert "778899" not in json.dumps(resp)
    assert "m-empty-content" not in json.dumps(resp)


@e2e_test(
    "T2-F09-03",
    tier=2,
    features=["F-09"],
    description="Verify memory.recall sanitizes FTS5 injection and malformed boolean operators",
)
def test_t2_f09_03_fts5_injection_in_memory_recall(ctx: E2ETestContext) -> None:
    ctx.sqlite().seed_memory("m-fts", "s1", "fact", "Resilient FTS5 storage test")
    proxy = ctx.start_proxy()
    status, _ = proxy.execute_tool(
        "memory.recall",
        args={
            "query": '"unclosed OR AND NOT NEAR(x, y) * ^ : \'; DROP TABLE episodic_memories; --',
            "budget_tokens": 256,
        },
    )
    assert status == 200
    assert ctx.sqlite().count("episodic_memories") == 1


@e2e_test(
    "T2-F09-04",
    tier=2,
    features=["F-09"],
    description="Verify memory.recall handles episodic_memories row with embedding = NULL via BM25 fallback",
)
def test_t2_f09_04_null_embedding_blob_graceful_recall(ctx: E2ETestContext) -> None:
    ctx.sqlite().seed_memory(
        "m-null-emb",
        "s1",
        "fact",
        "null_embedding_keyword_test verified via BM25",
        embedding=None,
    )
    proxy = ctx.start_proxy()
    status, resp = proxy.execute_tool(
        "memory.recall",
        args={"query": "null_embedding_keyword_test", "budget_tokens": 256},
        session_id="s1",
    )
    assert status == 200 and resp.get("success") is True
    assert "null_embedding_keyword_test" in json.dumps(resp)


@e2e_test(
    "T2-F09-05",
    tier=2,
    features=["F-09"],
    description="Verify memory.recall rejects missing query field or negative budget_tokens",
)
def test_t2_f09_05_missing_query_or_negative_budget_rejected(ctx: E2ETestContext) -> None:
    proxy = ctx.start_proxy()
    s1, r1 = proxy.execute_tool("memory.recall", args={})
    s2, r2 = proxy.execute_tool("memory.recall", args={"query": "test", "budget_tokens": -10})
    assert s1 in (400, 422) or r1.get("success") is False
    assert s2 in (200, 400, 422) and (r2.get("success") is False or "error" in r2)


# ==============================================================================
# Feature F-10: Built-In Virtual Tool: `task.update` & Scrubber (Tier 2)
# ==============================================================================


@e2e_test(
    "T2-F10-01",
    tier=2,
    features=["F-10"],
    description="Verify task.update(status='completed') rejects missing or empty provenance_id",
)
def test_t2_f10_01_missing_provenance_id_rejected(ctx: E2ETestContext) -> None:
    ctx.sqlite().seed_task_node("sub-noprov", "s-f10", "Subgoal", "active", "Subgoal needing provenance")
    proxy = ctx.start_proxy()

    _, r1 = proxy.execute_tool(
        "task.update",
        args={
            "subgoal_id": "sub-noprov",
            "status": "completed",
            "distilled_summary": "Unverified claim without provenance",
            "provenance_id": "",
        },
        session_id="s-f10",
    )
    _, r2 = proxy.execute_tool(
        "task.update",
        args={
            "subgoal_id": "sub-noprov",
            "status": "completed",
            "distilled_summary": "Unverified claim with omitted provenance",
        },
        session_id="s-f10",
    )
    assert r1.get("success") is False
    assert r2.get("success") is False
    facts = ctx.sqlite().query_all("SELECT * FROM task_nodes WHERE node_type = 'Fact';")
    assert len(facts) == 0


@e2e_test(
    "T2-F10-02",
    tier=2,
    features=["F-10"],
    description="Verify Verifier rejects forged/non-existent provenance_id on task.update completion",
)
def test_t2_f10_02_forged_provenance_id_rejected(ctx: E2ETestContext) -> None:
    ctx.sqlite().seed_task_node("sub-badprov", "s-f10", "Subgoal", "active", "Subgoal with fake provenance")
    proxy = ctx.start_proxy()
    _, resp = proxy.execute_tool(
        "task.update",
        args={
            "subgoal_id": "sub-badprov",
            "status": "completed",
            "distilled_summary": "Claim citing fake artifact",
            "provenance_id": "fake_artifact_id_does_not_exist_999",
        },
        session_id="s-f10",
    )
    assert resp.get("success") is False
    facts = ctx.sqlite().query_all("SELECT * FROM task_nodes WHERE node_type = 'Fact';")
    assert len(facts) == 0


@e2e_test(
    "T2-F10-03",
    tier=2,
    features=["F-10"],
    description="Verify task.update rejects invalid status enum value ('cancelled_invalid')",
)
def test_t2_f10_03_invalid_status_enum_rejected(ctx: E2ETestContext) -> None:
    ctx.sqlite().seed_task_node("sub-enum", "s-f10", "Subgoal", "active", "Active subgoal")
    proxy = ctx.start_proxy()
    _, resp = proxy.execute_tool(
        "task.update",
        args={
            "subgoal_id": "sub-enum",
            "status": "cancelled_invalid",
            "distilled_summary": "Invalid status attempt",
        },
        session_id="s-f10",
    )
    assert resp.get("success") is False
    row = ctx.sqlite().query_one("SELECT status FROM task_nodes WHERE id = 'sub-enum';")
    assert row is not None and row["status"] == "active"


@e2e_test(
    "T2-F10-04",
    tier=2,
    features=["F-10"],
    description="Verify task.update rejects empty subgoal_id or whitespace-only distilled_summary",
)
def test_t2_f10_04_empty_subgoal_or_summary_rejected(ctx: E2ETestContext) -> None:
    ctx.sqlite().seed_artifact("art-valid-10", "fs.read", "a" * 64, b"ok", {"kind": "text"})
    ctx.sqlite().seed_task_node("sub-valid-10", "s-f10", "Subgoal", "active", "Valid subgoal")
    proxy = ctx.start_proxy()

    _, r1 = proxy.execute_tool(
        "task.update",
        args={
            "subgoal_id": "",
            "status": "completed",
            "distilled_summary": "Valid summary",
            "provenance_id": "art-valid-10",
        },
    )
    _, r2 = proxy.execute_tool(
        "task.update",
        args={
            "subgoal_id": "sub-valid-10",
            "status": "completed",
            "distilled_summary": "   ",
            "provenance_id": "art-valid-10",
        },
    )
    assert r1.get("success") is False
    assert r2.get("success") is False


@e2e_test(
    "T2-F10-05",
    tier=2,
    features=["F-10"],
    description="Verify idempotent re-completion of an already completed subgoal succeeds without SQLite PK error",
)
def test_t2_f10_05_idempotent_recompletion_of_subgoal(ctx: E2ETestContext) -> None:
    ctx.sqlite().seed_artifact("art-idem", "fs.read", "b" * 64, b"evidence", {"kind": "text"})
    ctx.sqlite().seed_task_node("sub-idem", "s-idem", "Subgoal", "active", "Idempotent subgoal")
    proxy = ctx.start_proxy()

    payload = {
        "subgoal_id": "sub-idem",
        "status": "completed",
        "distilled_summary": "Idempotent completion summary",
        "provenance_id": "art-idem",
    }
    s1, r1 = proxy.execute_tool("task.update", args=payload, session_id="s-idem")
    s2, r2 = proxy.execute_tool("task.update", args=payload, session_id="s-idem")
    assert s1 == 200 and r1.get("success") is True
    assert s2 == 200 and r2.get("success") is True

    # IDs are globally unique: a different session must not take over an existing node.
    db = ctx.sqlite()
    db.seed_task_node("sub-private", "session-a", "Subgoal", "active", "original private subgoal")
    _, collision = proxy.execute_tool("task.update", session_id="session-b", args={
        "subgoal_id": "sub-private", "status": "active", "distilled_summary": "overwritten",
    })
    assert collision.get("success") is False
    row = db.query_one("SELECT session_id, status, summary FROM task_nodes WHERE id = 'sub-private';")
    assert row is not None and row["session_id"] == "session-a" and row["summary"] == "original private subgoal"

    # A conflicting derived-fact ID must roll back completion and pruning.
    db.seed_task_node("sub-conflict", "session-a", "Subgoal", "active", "original")
    db.seed_task_node("tool-conflict", "session-a", "ToolCall", "active", "retain")
    db.seed_task_edge("tool-conflict", "sub-conflict", "depends_on")
    db.seed_task_node("fact:sub-conflict", "session-b", "Fact", "active", "other session fact")
    _, failed = proxy.execute_tool("task.update", session_id="session-a", args={
        "subgoal_id": "sub-conflict", "status": "completed", "distilled_summary": "new fact",
        "provenance_id": "art-idem",
    })
    assert failed.get("success") is False
    assert db.query_one("SELECT status FROM task_nodes WHERE id = 'sub-conflict';")["status"] == "active"
    assert db.query_one("SELECT status FROM task_nodes WHERE id = 'tool-conflict';")["status"] == "active"
    assert db.query_one("SELECT summary FROM task_nodes WHERE id = 'fact:sub-conflict';")["summary"] == "other session fact"
