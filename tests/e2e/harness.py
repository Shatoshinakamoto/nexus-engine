#!/usr/bin/env python3
"""
@file harness.py
@description Core test harness, registry, process manager, SQLite verifier, and binary fixture builders for NEXUS Engine E2E tests.
@author NEXUS Engine E2E Testing Track
@security Enforces strict scratch isolation under the configured SCRATCH_BASE directory, parameterized SQL verification, and process cleanup.
@compliance NIST SP 800-218 SSDF PW.8, NIST SP 800-53 Rev. 5 SA-11/SC-13, OWASP ASVS L2 V1/V5/V14, DISA STIG
@cwe CWE-20, CWE-22, CWE-89, CWE-200, CWE-400, CWE-798

Purpose:
    Provides the shared opaque-box End-to-End (E2E) testing infrastructure for NEXUS Engine:
    - `@e2e_test` decorator and `TEST_REGISTRY`
    - `E2ETestContext` managing isolated per-test scratch directories and subprocesses
    - `ProxyInstance` managing ephemeral localhost ports and HTTP/SSE/NDJSON requests to `nexus-proxy`
    - `SqliteVerifier` inspecting `nexus_state.db` tables, FTS5 indexes, WAL mode, and foreign keys
    - Synthetic `.gguf` (v2/v3) and `.safetensors` binary model fixture generators

Inputs / Outputs / Trust Boundaries:
    - Invokes compiled Rust binaries (`nexus-proxy`, `nexus-ir`, `nexus-ternary`), TypeScript CLIs
      (`nexus-cli`, `mcp-gateway`, `baseline-runner`), and Python scripts (`compile_weights.py`)
      purely as external black-box/opaque-box processes.
    - All temporary databases, fixtures, and reports are written under `SCRATCH_BASE`.

Security Controls:
    - SECURITY: Parameterized SQL queries (`?` placeholders) prevent CWE-89 SQL injection in test verification.
    - SECURITY: Subprocess timeouts and guaranteed `SIGTERM`/`SIGKILL` teardown prevent CWE-400 resource exhaustion.
    - SECURITY: Scratch directory sanitization prevents CWE-22 path traversal outside `SCRATCH_BASE`.
"""

from __future__ import annotations

import hashlib
import http.client
import inspect
import json
import math
import os
import re
import shutil
import socket
import sqlite3
import struct
import subprocess
import sys
import threading
import time
import traceback
import urllib.error
import urllib.request
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple, Union

REPO_ROOT = Path(__file__).resolve().parents[2]
SCRATCH_BASE = Path(os.environ.get("NEXUS_E2E_SCRATCH", str(REPO_ROOT / "scratch" / "e2e_runs")))
ALL_FEATURES: List[str] = [f"F-{i:02d}" for i in range(1, 21)]
CORE_TABLES: Tuple[str, ...] = (
    "artifacts",
    "episodic_memories",
    "task_nodes",
    "task_edges",
    "tool_cards",
)
FTS_TABLES: Tuple[str, ...] = (
    "episodic_memories_fts",
    "tool_cards_fts",
)

EXPECTED_TABLE_COLUMNS: Dict[str, Tuple[str, ...]] = {
    "artifacts": (
        "id",
        "tool_name",
        "args_hash",
        "raw_payload",
        "byte_size",
        "structure_map",
        "created_at",
        "ttl",
    ),
    "episodic_memories": (
        "id",
        "session_id",
        "entry_type",
        "content",
        "source_artifact_id",
        "confidence",
        "embedding",
        "created_at",
    ),
    "task_nodes": (
        "id",
        "session_id",
        "node_type",
        "status",
        "summary",
        "provenance_id",
    ),
    "task_edges": (
        "source_id",
        "target_id",
        "relation",
    ),
    "tool_cards": (
        "id",
        "server_name",
        "tool_name",
        "capability_tags",
        "one_line_purpose",
        "compact_signature",
        "full_schema_json",
        "side_effect_level",
        "embedding",
    ),
}


@dataclass(frozen=True)
class TestCaseSpec:
    """Metadata and callable reference for a single registered E2E test case."""

    test_id: str
    tier: int
    features: Tuple[str, ...]
    description: str
    func: Callable[["E2ETestContext"], None]
    module_name: str
    lineno: int


TEST_REGISTRY: List[TestCaseSpec] = []
_REGISTERED_IDS: set[str] = set()


def e2e_test(
    test_id: str,
    tier: int,
    features: Union[Sequence[str], Tuple[str, ...]],
    description: str,
) -> Callable[[Callable[["E2ETestContext"], None]], Callable[["E2ETestContext"], None]]:
    """
    Decorator registering an opaque-box E2E test function in `TEST_REGISTRY`.

    SECURITY: Validates `test_id`, `tier`, `features`, and `description` invariants at registration
    time so malformed test specifications fail closed immediately (CWE-20).
    """
    if not isinstance(test_id, str) or not test_id.strip():
        raise ValueError("test_id must be a non-empty string")
    if test_id in _REGISTERED_IDS:
        raise ValueError(f"Duplicate E2E test_id registered: {test_id}")
    if tier not in (1, 2, 3, 4):
        raise ValueError(f"Invalid tier {tier} for {test_id}; expected 1..4")
    if not test_id.startswith(f"T{tier}-"):
        raise ValueError(f"test_id '{test_id}' must start with 'T{tier}-'")
    feat_tuple = tuple(features)
    if not feat_tuple:
        raise ValueError(f"Test {test_id} must declare at least one feature")
    for f_id in feat_tuple:
        if f_id not in ALL_FEATURES:
            raise ValueError(f"Test {test_id} declares unknown feature '{f_id}'")
    if not isinstance(description, str) or len(description.strip()) < 10:
        raise ValueError(f"Test {test_id} description must be >= 10 characters")

    def decorator(func: Callable[["E2ETestContext"], None]) -> Callable[["E2ETestContext"], None]:
        _, lineno = inspect.getsourcelines(func)
        spec = TestCaseSpec(
            test_id=test_id,
            tier=tier,
            features=feat_tuple,
            description=description.strip(),
            func=func,
            module_name=func.__module__,
            lineno=lineno,
        )
        _REGISTERED_IDS.add(test_id)
        TEST_REGISTRY.append(spec)
        return func

    return decorator


def allocate_free_port() -> int:
    """
    Allocates an ephemeral free TCP port bound to 127.0.0.1.

    SECURITY: Binds strictly to loopback interface `127.0.0.1` to prevent external network exposure.
    """
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def compute_deterministic_embedding_vec(text: str, dims: int = 64) -> List[float]:
    """
    Computes a deterministic L2-normalized float32 embedding vector using SHA-256 token hashing.

    SECURITY: Uses FIPS 140-3 approved SHA-256 (`hashlib.sha256`) for deterministic hashing (NIST SC-13).
    """
    if dims <= 0:
        raise ValueError("dims must be positive")
    vec = [0.0] * dims
    tokens = re.findall(r"[a-z0-9_]+", text.lower())
    if not tokens:
        tokens = [text.lower() or "empty"]
    for tok in tokens:
        digest = hashlib.sha256(tok.encode("utf-8")).digest()
        for i in range(dims):
            byte_val = digest[i % len(digest)]
            sign = 1.0 if (byte_val & 1) == 0 else -1.0
            mag = ((byte_val >> 1) / 127.0) + 0.1
            vec[i] += sign * mag
    norm = math.sqrt(sum(v * v for v in vec))
    if norm > 1e-12:
        vec = [v / norm for v in vec]
    else:
        vec[0] = 1.0
    return vec


def compute_deterministic_embedding(text: str, dims: int = 64) -> bytes:
    """Packs `compute_deterministic_embedding_vec` into little-endian IEEE-754 float32 bytes."""
    vec = compute_deterministic_embedding_vec(text, dims=dims)
    return struct.pack(f"<{len(vec)}f", *vec)


def build_synthetic_safetensors(
    out_path: Path,
    tensors: Optional[Dict[str, Tuple[str, List[int], List[float]]]] = None,
    metadata: Optional[Dict[str, str]] = None,
    override_header_len: Optional[int] = None,
    override_offsets: Optional[Dict[str, List[int]]] = None,
    truncate_bytes: Optional[int] = None,
) -> Path:
    """
    Deterministically constructs a `.safetensors` binary file in the scratch directory.

    Supports both valid model fixtures and intentionally malformed fixtures (`override_header_len`,
    `override_offsets`, `truncate_bytes`) for Tier 2 negative bounds testing (`F-17`, `F-18`).
    """
    if tensors is None:
        tensors = {
            "layers.0.attn.q_proj.weight": (
                "F32",
                [8, 8],
                [0.25 * ((i % 5) - 2) for i in range(64)],
            ),
            "layers.0.attn.k_proj.weight": (
                "F32",
                [4, 8],
                [0.15 * ((i % 3) - 1) for i in range(32)],
            ),
            "layers.0.mlp.up_proj.weight": (
                "F32",
                [16, 8],
                [0.20 * ((i % 7) - 3) for i in range(128)],
            ),
            "layers.0.mlp.down_proj.weight": (
                "F32",
                [8, 16],
                [0.10 * ((i % 5) - 2) for i in range(128)],
            ),
        }

    header_obj: Dict[str, Any] = {}
    if metadata is not None:
        header_obj["__metadata__"] = {str(k): str(v) for k, v in metadata.items()}
    else:
        header_obj["__metadata__"] = {
            "num_layers": "2",
            "num_q_heads": "4",
            "num_kv_heads": "2",
            "head_dim": "16",
        }

    data_chunks: List[bytes] = []
    current_offset = 0

    for name, (dtype, shape, values) in tensors.items():
        if dtype == "F32":
            raw_bytes = struct.pack(f"<{len(values)}f", *values)
        elif dtype == "F16":
            raw_bytes = struct.pack(f"<{len(values)}e", *values)
        elif dtype == "I8":
            raw_bytes = struct.pack(f"<{len(values)}b", *[int(v) for v in values])
        else:
            raise ValueError(f"Unsupported synthetic safetensors dtype: {dtype}")

        start_off = current_offset
        end_off = current_offset + len(raw_bytes)
        offsets = (
            override_offsets[name]
            if (override_offsets and name in override_offsets)
            else [start_off, end_off]
        )
        header_obj[name] = {
            "dtype": dtype,
            "shape": shape,
            "data_offsets": offsets,
        }
        data_chunks.append(raw_bytes)
        current_offset = end_off

    header_json = json.dumps(header_obj, separators=(",", ":")).encode("utf-8")
    pad_len = (8 - (len(header_json) % 8)) % 8
    header_json += b" " * pad_len

    declared_len = override_header_len if override_header_len is not None else len(header_json)
    full_payload = bytearray()
    full_payload.extend(struct.pack("<Q", declared_len))
    full_payload.extend(header_json)
    for chunk in data_chunks:
        full_payload.extend(chunk)

    if truncate_bytes is not None:
        full_payload = full_payload[:truncate_bytes]

    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_bytes(bytes(full_payload))
    return out_path


def _gguf_str(text: str) -> bytes:
    encoded = text.encode("utf-8")
    return struct.pack("<Q", len(encoded)) + encoded


def build_synthetic_gguf(
    out_path: Path,
    version: int = 3,
    num_layers: int = 4,
    num_q_heads: int = 8,
    num_kv_heads: int = 2,
    head_dim: int = 64,
    tensors: Optional[List[Tuple[str, List[int], int, List[float]]]] = None,
    magic: bytes = b"GGUF",
    truncate_bytes: Optional[int] = None,
) -> Path:
    """
    Deterministically constructs a `.gguf` (v2 or v3) binary model fixture in the scratch directory.
    """
    if tensors is None:
        tensors = [
            ("blk.0.attn_q.weight", [16, 16], 0, [0.1 * ((i % 7) - 3) for i in range(256)]),
            ("blk.0.attn_k.weight", [16, 16], 0, [0.05 * ((i % 5) - 2) for i in range(256)]),
            ("blk.0.ffn_up.weight", [16, 32], 0, [0.2 * ((i % 3) - 1) for i in range(512)]),
        ]

    kv_pairs: List[bytes] = [
        _gguf_str("general.architecture") + struct.pack("<I", 8) + _gguf_str("llama"),
        _gguf_str("llama.block_count") + struct.pack("<II", 4, num_layers),
        _gguf_str("llama.attention.head_count") + struct.pack("<II", 4, num_q_heads),
        _gguf_str("llama.attention.head_count_kv") + struct.pack("<II", 4, num_kv_heads),
        _gguf_str("llama.embedding_length") + struct.pack("<II", 4, num_q_heads * head_dim),
    ]

    tensor_infos: List[bytes] = []
    tensor_blobs: List[bytes] = []
    rel_offset = 0

    for name, dims, ggml_type, values in tensors:
        if ggml_type == 0:
            blob = struct.pack(f"<{len(values)}f", *values)
        elif ggml_type == 1:
            blob = struct.pack(f"<{len(values)}e", *values)
        else:
            raise ValueError(f"Unsupported ggml_type: {ggml_type}")

        info = bytearray()
        info.extend(_gguf_str(name))
        info.extend(struct.pack("<I", len(dims)))
        for d in dims:
            info.extend(struct.pack("<Q", d))
        info.extend(struct.pack("<I", ggml_type))
        info.extend(struct.pack("<Q", rel_offset))
        tensor_infos.append(bytes(info))

        pad = (32 - (len(blob) % 32)) % 32
        padded_blob = blob + (b"\x00" * pad)
        tensor_blobs.append(padded_blob)
        rel_offset += len(padded_blob)

    header = bytearray()
    header.extend(magic)
    header.extend(struct.pack("<I", version))
    header.extend(struct.pack("<Q", len(tensors)))
    header.extend(struct.pack("<Q", len(kv_pairs)))
    for kv in kv_pairs:
        header.extend(kv)
    for ti in tensor_infos:
        header.extend(ti)

    align_pad = (32 - (len(header) % 32)) % 32
    header.extend(b"\x00" * align_pad)

    full_bytes = bytearray(header)
    for blob in tensor_blobs:
        full_bytes.extend(blob)

    if truncate_bytes is not None:
        full_bytes = full_bytes[:truncate_bytes]

    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_bytes(bytes(full_bytes))
    return out_path


def build_20_mcp_tools_fixture(out_path: Optional[Path] = None) -> List[Dict[str, Any]]:
    """
    Constructs a standard 20-tool MCP schema catalog spanning realistic domains (`filesystem`,
    `github`, `postgres`, `slack`, `web`, `docker`, `git`, `math`, `redis`, `cloud`, `storage`, `logs`).
    """
    specs = [
        ("filesystem", "read_file", "readonly", "file.read,io,disk", "Read text file contents from local filesystem path", {"path": {"type": "string", "description": "File path to read"}, "encoding": {"type": "string", "description": "Text encoding (utf-8)"}}, ["path"]),
        ("filesystem", "write_file", "write", "file.write,io,disk", "Write UTF-8 string contents to a local filesystem file", {"path": {"type": "string"}, "content": {"type": "string"}}, ["path", "content"]),
        ("filesystem", "delete_file", "destructive", "file.delete,io,cleanup", "Permanently delete a file from the local filesystem", {"path": {"type": "string"}}, ["path"]),
        ("filesystem", "list_dir", "readonly", "file.list,directory,io", "List directory entries and file metadata at path", {"path": {"type": "string"}}, ["path"]),
        ("postgres", "query", "readonly", "sql.query,postgres,database,select", "Execute a parameterized readonly SQL SELECT query against Postgres", {"sql": {"type": "string"}, "params": {"type": "array"}, "limit": {"type": "integer"}}, ["sql"]),
        ("postgres", "execute_mutation", "write", "sql.write,postgres,database,insert", "Execute a parameterized SQL INSERT or UPDATE statement", {"sql": {"type": "string"}, "params": {"type": "array"}}, ["sql"]),
        ("postgres", "drop_table", "destructive", "sql.drop,postgres,database,ddl", "Drop a database table from the schema permanently", {"table": {"type": "string"}}, ["table"]),
        ("github", "create_pr", "write", "git.pr,github.write,code.review", "Create a new pull request on a GitHub repository", {"repo": {"type": "string"}, "title": {"type": "string"}, "head": {"type": "string"}, "base": {"type": "string"}}, ["repo", "title", "head", "base"]),
        ("github", "list_prs", "readonly", "git.pr,github.read,pull_requests", "List open pull requests for a GitHub repository", {"repo": {"type": "string"}, "state": {"type": "string"}}, ["repo"]),
        ("github", "search_issues", "readonly", "github.issues,bug.search,tracker", "Search GitHub issues and security advisories by keyword", {"query": {"type": "string"}, "repo": {"type": "string"}}, ["query"]),
        ("git", "blame_file", "readonly", "git.blame,history,commits", "Inspect line-by-line git commit blame history for a file", {"path": {"type": "string"}, "rev": {"type": "string"}}, ["path"]),
        ("git", "diff_commits", "readonly", "git.diff,commits,patch", "Compute unified diff between two git commit revisions", {"base": {"type": "string"}, "head": {"type": "string"}}, ["base", "head"]),
        ("slack", "post_message", "write", "slack.send,chat,notification", "Send a formatted notification message to a Slack channel", {"channel": {"type": "string"}, "text": {"type": "string"}}, ["channel", "text"]),
        ("web", "search", "readonly", "web.search,documentation,http", "Search online technical documentation and web pages", {"query": {"type": "string"}, "max_results": {"type": "integer"}}, ["query"]),
        ("docker", "inspect_logs", "readonly", "docker.logs,container,diagnostics", "Fetch recent stdout and stderr logs from a Docker container", {"container": {"type": "string"}, "tail": {"type": "integer"}}, ["container"]),
        ("redis", "evict_keys", "destructive", "redis.cache,eviction,memory", "Evict matching cache keys from Redis cluster node", {"pattern": {"type": "string"}}, ["pattern"]),
        ("math", "calculate", "readonly", "math.calc,arithmetic,statistics", "Evaluate numerical expression and statistical metrics", {"expression": {"type": "string"}}, ["expression"]),
        ("cloud", "read_failover_manifest", "readonly", "cloud.region,failover,ha", "Read high-availability region failover status manifest", {"cluster_id": {"type": "string"}}, ["cluster_id"]),
        ("storage", "list_exports", "readonly", "storage.exports,archive,s3", "List exported data snapshots in object storage bucket", {"bucket": {"type": "string"}, "prefix": {"type": "string"}}, ["bucket"]),
        ("logs", "fetch_json_report", "readonly", "logs.report,telemetry,metrics", "Retrieve structured JSON telemetry and error report", {"service": {"type": "string"}, "window_minutes": {"type": "integer"}}, ["service"]),
    ]

    tools: List[Dict[str, Any]] = []
    for server, name, side_effect, tags, purpose, props, req in specs:
        full_schema = {
            "type": "object",
            "properties": {
                k: {
                    **v,
                    "description": v.get(
                        "description",
                        f"Parameter {k} for {server}:{name} with strict validation rules and comprehensive schema documentation.",
                    ),
                }
                for k, v in props.items()
            },
            "required": req,
            "additionalProperties": False,
        }
        sig_args = ", ".join(
            f"{k}{'' if k in req else '?'}:{v['type']}" for k, v in props.items()
        )
        tools.append(
            {
                "id": f"{server}:{name}",
                "server_name": server,
                "tool_name": name,
                "side_effect_level": side_effect,
                "capability_tags": tags,
                "description": purpose,
                "one_line_purpose": " ".join(purpose.split()[:15]),
                "compact_signature": f"{server}:{name}({sig_args})",
                "inputSchema": full_schema,
                "full_schema_json": json.dumps(full_schema),
            }
        )

    if out_path is not None:
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(tools, indent=2), encoding="utf-8")
    return tools


class SqliteVerifier:
    """
    Opaque-box SQLite state database inspector and test fixture seeder for `nexus_state.db`.

    SECURITY: All SQL statements use parameterized bindings (`?`) to comply with CWE-89.
    """

    def __init__(self, db_path: Path) -> None:
        self.db_path = db_path

    def connect(self) -> sqlite3.Connection:
        """Opens a connection to `self.db_path` with `row_factory = sqlite3.Row` and `foreign_keys = ON`."""
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(str(self.db_path), timeout=10.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON;")
        return conn

    def ensure_schema(self) -> None:
        """
        Ensures the 5 core tables and 2 FTS5 virtual tables exist in `self.db_path` per
        `PROJECT.md § Interface Contracts 1` when seeding before `nexus-proxy` starts.
        """
        with self.connect() as conn:
            conn.execute("PRAGMA journal_mode = WAL;")
            conn.execute("PRAGMA foreign_keys = ON;")
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS artifacts (
                    id TEXT PRIMARY KEY,
                    tool_name TEXT NOT NULL,
                    args_hash TEXT NOT NULL,
                    raw_payload BLOB NOT NULL,
                    byte_size INTEGER NOT NULL,
                    structure_map TEXT NOT NULL,
                    created_at INTEGER NOT NULL,
                    ttl INTEGER
                );

                CREATE TABLE IF NOT EXISTS episodic_memories (
                    id TEXT PRIMARY KEY,
                    session_id TEXT NOT NULL,
                    entry_type TEXT NOT NULL CHECK(entry_type IN ('fact','observation','summary','decision','artifact')),
                    content TEXT NOT NULL,
                    source_artifact_id TEXT REFERENCES artifacts(id),
                    confidence REAL NOT NULL CHECK(confidence >= 0.0 AND confidence <= 1.0),
                    embedding BLOB,
                    created_at INTEGER NOT NULL
                );

                CREATE VIRTUAL TABLE IF NOT EXISTS episodic_memories_fts USING fts5(
                    id UNINDEXED,
                    session_id UNINDEXED,
                    content
                );

                CREATE TABLE IF NOT EXISTS task_nodes (
                    id TEXT PRIMARY KEY,
                    session_id TEXT NOT NULL,
                    node_type TEXT NOT NULL CHECK(node_type IN ('Goal','Subgoal','Constraint','Fact','Artifact','ToolCall','Observation','Decision','Error')),
                    status TEXT NOT NULL CHECK(status IN ('active','completed','pruned','failed')),
                    summary TEXT NOT NULL,
                    provenance_id TEXT
                );

                CREATE TABLE IF NOT EXISTS task_edges (
                    source_id TEXT NOT NULL REFERENCES task_nodes(id),
                    target_id TEXT NOT NULL REFERENCES task_nodes(id),
                    relation TEXT NOT NULL CHECK(relation IN ('depends_on','derived_from','produced_by','contradicts','supports','supersedes')),
                    PRIMARY KEY (source_id, target_id, relation)
                );

                CREATE TABLE IF NOT EXISTS tool_cards (
                    id TEXT PRIMARY KEY,
                    server_name TEXT NOT NULL,
                    tool_name TEXT NOT NULL,
                    capability_tags TEXT NOT NULL,
                    one_line_purpose TEXT NOT NULL,
                    compact_signature TEXT NOT NULL,
                    full_schema_json TEXT NOT NULL,
                    side_effect_level TEXT NOT NULL CHECK(side_effect_level IN ('readonly','write','destructive')),
                    embedding BLOB
                );

                CREATE VIRTUAL TABLE IF NOT EXISTS tool_cards_fts USING fts5(
                    id UNINDEXED,
                    tool_name,
                    capability_tags,
                    one_line_purpose
                );
                """
            )

    def assert_full_schema(self) -> None:
        """
        Verifies `nexus_state.db` exists, uses WAL mode, defines all 5 core tables and 2 FTS5 tables,
        and matches the exact column names required by `PROJECT.md § Interface Contracts 1`.
        """
        assert self.db_path.exists(), f"Expected SQLite DB at {self.db_path}"
        with self.connect() as conn:
            journal_mode = str(conn.execute("PRAGMA journal_mode;").fetchone()[0]).lower()
            assert journal_mode == "wal", f"Expected journal_mode='wal', got '{journal_mode}'"

            rows = conn.execute(
                "SELECT name FROM sqlite_master WHERE type IN ('table', 'view');"
            ).fetchall()
            existing_tables = {str(r["name"]) for r in rows}

            for table in CORE_TABLES:
                assert table in existing_tables, f"Missing core table '{table}' in {existing_tables}"
                col_rows = conn.execute(f"PRAGMA table_info({table});").fetchall()
                col_names = tuple(str(r["name"]) for r in col_rows)
                expected_cols = EXPECTED_TABLE_COLUMNS[table]
                for exp_col in expected_cols:
                    assert exp_col in col_names, (
                        f"Table '{table}' missing column '{exp_col}'; found {col_names}"
                    )

            for fts_table in FTS_TABLES:
                assert fts_table in existing_tables, (
                    f"Missing FTS5 virtual table '{fts_table}' in {existing_tables}"
                )

    def query_all(self, sql: str, params: Tuple[Any, ...] = ()) -> List[Dict[str, Any]]:
        """Executes a parameterized SELECT query and returns all rows as dictionaries."""
        with self.connect() as conn:
            cur = conn.execute(sql, params)
            return [dict(row) for row in cur.fetchall()]

    def query_one(self, sql: str, params: Tuple[Any, ...] = ()) -> Optional[Dict[str, Any]]:
        """Executes a parameterized SELECT query and returns the first row or None."""
        with self.connect() as conn:
            cur = conn.execute(sql, params)
            row = cur.fetchone()
            return dict(row) if row is not None else None

    def execute(self, sql: str, params: Tuple[Any, ...] = ()) -> None:
        """Executes a parameterized write statement inside a transaction."""
        with self.connect() as conn:
            conn.execute(sql, params)
            conn.commit()

    def count(self, table: str) -> int:
        """Returns `SELECT count(*) FROM <table>` for an allow-listed table name."""
        allowed = set(CORE_TABLES) | set(FTS_TABLES)
        if table not in allowed:
            raise ValueError(f"Table '{table}' is not in allow-list {allowed}")
        if not self.db_path.exists():
            return 0
        with self.connect() as conn:
            row = conn.execute(
                "SELECT name FROM sqlite_master WHERE type='table' AND name = ?;",
                (table,),
            ).fetchone()
            if row is None:
                return 0
            cnt_row = conn.execute(f"SELECT count(*) AS c FROM {table};").fetchone()
            return int(cnt_row["c"])

    def seed_tool_card(
        self,
        card_id: str,
        server_name: str,
        tool_name: str,
        capability_tags: str,
        one_line_purpose: str,
        compact_signature: str,
        full_schema_json: Union[str, Dict[str, Any]],
        side_effect_level: str = "readonly",
        embedding: Optional[bytes] = None,
        conn: Optional[sqlite3.Connection] = None,
    ) -> None:
        """Inserts or replaces a `ToolCard` row in `tool_cards` and synchronizes `tool_cards_fts`."""
        self.ensure_schema()
        schema_str = (
            json.dumps(full_schema_json)
            if isinstance(full_schema_json, dict)
            else str(full_schema_json)
        )
        purpose_trimmed = " ".join(one_line_purpose.split()[:15])
        if embedding is None:
            embedding = compute_deterministic_embedding(
                f"{tool_name} {capability_tags} {purpose_trimmed}"
            )
        target_conn = conn if conn is not None else self.connect()
        try:
            target_conn.execute(
                """
                INSERT OR REPLACE INTO tool_cards (
                    id, server_name, tool_name, capability_tags,
                    one_line_purpose, compact_signature, full_schema_json,
                    side_effect_level, embedding
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?);
                """,
                (
                    card_id,
                    server_name,
                    tool_name,
                    capability_tags,
                    purpose_trimmed,
                    compact_signature,
                    schema_str,
                    side_effect_level,
                    embedding,
                ),
            )
            target_conn.execute("DELETE FROM tool_cards_fts WHERE id = ?;", (card_id,))
            target_conn.execute(
                """
                INSERT INTO tool_cards_fts (id, tool_name, capability_tags, one_line_purpose)
                VALUES (?, ?, ?, ?);
                """,
                (card_id, tool_name, capability_tags, purpose_trimmed),
            )
            if conn is None:
                target_conn.commit()
        finally:
            if conn is None:
                target_conn.close()

    def seed_20_tools(self) -> List[Dict[str, Any]]:
        """Seeds all 20 standard MCP tools into `tool_cards` and `tool_cards_fts`."""
        tools = build_20_mcp_tools_fixture()
        self.ensure_schema()
        with self.connect() as conn:
            for t in tools:
                self.seed_tool_card(
                    card_id=t["id"],
                    server_name=t["server_name"],
                    tool_name=t["tool_name"],
                    capability_tags=t["capability_tags"],
                    one_line_purpose=t["one_line_purpose"],
                    compact_signature=t["compact_signature"],
                    full_schema_json=t["full_schema_json"],
                    side_effect_level=t["side_effect_level"],
                    conn=conn,
                )
            conn.commit()
        return tools

    def seed_memory(
        self,
        mem_id: str,
        session_id: str,
        entry_type: str,
        content: str,
        confidence: float = 0.9,
        source_artifact_id: Optional[str] = None,
        embedding: Optional[bytes] = b"__DEFAULT__",
        created_at: Optional[int] = None,
    ) -> None:
        """Inserts an episodic memory row into `episodic_memories` and `episodic_memories_fts`."""
        self.ensure_schema()
        ts = created_at if created_at is not None else int(time.time() * 1000)
        emb_blob: Optional[bytes]
        if embedding == b"__DEFAULT__":
            emb_blob = compute_deterministic_embedding(content)
        else:
            emb_blob = embedding
        with self.connect() as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO episodic_memories (
                    id, session_id, entry_type, content,
                    source_artifact_id, confidence, embedding, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?);
                """,
                (
                    mem_id,
                    session_id,
                    entry_type,
                    content,
                    source_artifact_id,
                    confidence,
                    emb_blob,
                    ts,
                ),
            )
            conn.execute("DELETE FROM episodic_memories_fts WHERE id = ?;", (mem_id,))
            conn.execute(
                """
                INSERT INTO episodic_memories_fts (id, session_id, content)
                VALUES (?, ?, ?);
                """,
                (mem_id, session_id, content),
            )
            conn.commit()

    def seed_task_node(
        self,
        node_id: str,
        session_id: str,
        node_type: str,
        status: str,
        summary: str,
        provenance_id: Optional[str] = None,
    ) -> None:
        """Inserts or updates a `TaskNode` in `task_nodes`."""
        self.ensure_schema()
        with self.connect() as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO task_nodes (
                    id, session_id, node_type, status, summary, provenance_id
                ) VALUES (?, ?, ?, ?, ?, ?);
                """,
                (node_id, session_id, node_type, status, summary, provenance_id),
            )
            conn.commit()

    def seed_task_edge(
        self,
        source_id: str,
        target_id: str,
        relation: str,
    ) -> None:
        """Inserts a `TaskEdge` into `task_edges`."""
        self.ensure_schema()
        with self.connect() as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO task_edges (source_id, target_id, relation)
                VALUES (?, ?, ?);
                """,
                (source_id, target_id, relation),
            )
            conn.commit()

    def seed_artifact(
        self,
        artifact_id: str,
        tool_name: str,
        args_hash: str,
        raw_payload: Union[bytes, str],
        structure_map: Union[str, Dict[str, Any]],
        created_at: Optional[int] = None,
        ttl: Optional[int] = None,
    ) -> None:
        """Inserts an `Artifact` into `artifacts`."""
        self.ensure_schema()
        payload_bytes = (
            raw_payload.encode("utf-8") if isinstance(raw_payload, str) else raw_payload
        )
        smap_str = (
            json.dumps(structure_map)
            if isinstance(structure_map, dict)
            else str(structure_map)
        )
        ts = created_at if created_at is not None else int(time.time() * 1000)
        with self.connect() as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO artifacts (
                    id, tool_name, args_hash, raw_payload,
                    byte_size, structure_map, created_at, ttl
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?);
                """,
                (
                    artifact_id,
                    tool_name,
                    args_hash,
                    payload_bytes,
                    len(payload_bytes),
                    smap_str,
                    ts,
                    ttl,
                ),
            )
            conn.commit()


class ProxyInstance:
    """
    Represents a running `nexus-proxy` child process bound to `127.0.0.1:<port>`.
    Provides HTTP/SSE/NDJSON client methods for opaque-box endpoint verification.
    """

    def __init__(
        self,
        port: int,
        db_path: Path,
        proc: subprocess.Popen[str],
        log_path: Path,
    ) -> None:
        self.port = port
        self.base_url = f"http://127.0.0.1:{port}"
        self.db_path = db_path
        self.proc = proc
        self.log_path = log_path

    def request(
        self,
        method: str,
        path: str,
        body: Optional[bytes] = None,
        headers: Optional[Dict[str, str]] = None,
        timeout: float = 15.0,
    ) -> Tuple[int, Dict[str, str], bytes]:
        """Sends an HTTP request to `nexus-proxy` and returns `(status_code, headers, raw_body)`."""
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=timeout)
        try:
            req_headers = dict(headers or {})
            conn.request(method, path, body=body, headers=req_headers)
            resp = conn.getresponse()
            raw = resp.read()
            resp_headers = {k.lower(): v for k, v in resp.getheaders()}
            return resp.status, resp_headers, raw
        finally:
            conn.close()

    def get_json(
        self,
        path: str,
        headers: Optional[Dict[str, str]] = None,
        timeout: float = 10.0,
    ) -> Tuple[int, Dict[str, str], Any]:
        """Sends a GET request and parses JSON response body."""
        status, resp_headers, raw = self.request("GET", path, headers=headers, timeout=timeout)
        try:
            parsed = json.loads(raw.decode("utf-8", errors="replace")) if raw else None
        except json.JSONDecodeError:
            parsed = {"_raw_text": raw.decode("utf-8", errors="replace")}
        return status, resp_headers, parsed

    def post_json(
        self,
        path: str,
        payload: Any,
        headers: Optional[Dict[str, str]] = None,
        timeout: float = 15.0,
    ) -> Tuple[int, Dict[str, str], Any]:
        """Sends a POST request with JSON payload and parses JSON response body."""
        req_headers = {"Content-Type": "application/json"}
        if headers:
            req_headers.update(headers)
        raw_req = json.dumps(payload).encode("utf-8")
        status, resp_headers, raw = self.request(
            "POST", path, body=raw_req, headers=req_headers, timeout=timeout
        )
        try:
            parsed = json.loads(raw.decode("utf-8", errors="replace")) if raw else None
        except json.JSONDecodeError:
            parsed = {"_raw_text": raw.decode("utf-8", errors="replace")}
        return status, resp_headers, parsed

    def post_raw(
        self,
        path: str,
        raw_body: bytes,
        content_type: str = "application/json",
        timeout: float = 15.0,
    ) -> Tuple[int, Dict[str, str], bytes]:
        """Sends raw bytes (e.g. malformed JSON) in a POST request."""
        return self.request(
            "POST",
            path,
            body=raw_body,
            headers={"Content-Type": content_type},
            timeout=timeout,
        )

    def post_stream(
        self,
        path: str,
        payload: Any,
        timeout: float = 15.0,
    ) -> Tuple[int, Dict[str, str], List[str]]:
        """Sends a streaming POST request (`stream: true`) and returns non-empty lines."""
        status, resp_headers, raw = self.request(
            "POST",
            path,
            body=json.dumps(payload).encode("utf-8"),
            headers={"Content-Type": "application/json", "Accept": "text/event-stream, application/x-ndjson"},
            timeout=timeout,
        )
        text = raw.decode("utf-8", errors="replace")
        lines = [line.strip() for line in text.splitlines() if line.strip()]
        return status, resp_headers, lines

    def ingest_airlock(
        self,
        tool_name: str,
        payload: str,
        args: Optional[Dict[str, Any]] = None,
        args_json: Optional[str] = None,
        ttl: Optional[int] = None,
    ) -> Tuple[int, Dict[str, Any]]:
        """
        Calls `POST /nexus/airlock/ingest` providing both `args` (object) and `args_json` (canonical JSON string).
        """
        norm_args = args if args is not None else {}
        if args_json is None:
            args_json = json.dumps(norm_args, sort_keys=True, separators=(",", ":"))
        body: Dict[str, Any] = {
            "tool_name": tool_name,
            "args": norm_args,
            "args_json": args_json,
            "payload": payload,
        }
        if ttl is not None:
            body["ttl"] = ttl
        status, _, resp = self.post_json("/nexus/airlock/ingest", body)
        return status, resp if isinstance(resp, dict) else {"_resp": resp}

    def execute_tool(
        self,
        tool_name: str,
        args: Optional[Dict[str, Any]] = None,
        session_id: str = "default-session",
        tool_call_id: Optional[str] = None,
        side_effect_level: Optional[str] = None,
        idempotency_key: Optional[str] = None,
        server_version: Optional[str] = None,
        approved: Optional[bool] = None,
        ttl: Optional[int] = None,
        mock_output: Optional[str] = None,
        simulate_failure: Optional[bool] = None,
    ) -> Tuple[int, Dict[str, Any]]:
        """Calls `POST /nexus/tools/execute` with structured tool execution parameters."""
        body: Dict[str, Any] = {
            "tool_call_id": tool_call_id or f"call_{int(time.time() * 1000)}",
            "session_id": session_id,
            "tool_name": tool_name,
            "args": args if args is not None else {},
        }
        if side_effect_level is not None:
            body["side_effect_level"] = side_effect_level
        if idempotency_key is not None:
            body["idempotency_key"] = idempotency_key
        if server_version is not None:
            body["server_version"] = server_version
        if approved is not None:
            body["approved"] = approved
            body["allow_destructive"] = approved
            body["allow_write"] = approved
        if ttl is not None:
            body["ttl"] = ttl
        if mock_output is not None:
            body["mock_output"] = mock_output
        if simulate_failure is not None:
            body["simulate_failure"] = simulate_failure
        status, _, resp = self.post_json("/nexus/tools/execute", body)
        return status, resp if isinstance(resp, dict) else {"_resp": resp}

    def execute_workflow(
        self,
        steps: List[Dict[str, Any]],
        session_id: str = "wf-session",
        approved: Optional[bool] = None,
    ) -> Tuple[int, Dict[str, Any]]:
        """Calls `POST /nexus/workflows/execute` with a declarative multi-step workflow."""
        body: Dict[str, Any] = {
            "session_id": session_id,
            "steps": steps,
        }
        if approved is not None:
            body["approved"] = approved
            body["allow_write"] = approved
            body["allow_destructive"] = approved
        status, _, resp = self.post_json("/nexus/workflows/execute", body)
        return status, resp if isinstance(resp, dict) else {"_resp": resp}

    def stop(self) -> None:
        """Cleanly terminates the `nexus-proxy` process."""
        if self.proc.poll() is None:
            try:
                self.proc.terminate()
                self.proc.wait(timeout=3.0)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait(timeout=2.0)


def _proxy_test_env(db_path: Path, mock_ollama: bool, overrides: Optional[Dict[str, str]]) -> Dict[str, str]:
    """Keep tests independent of ambient mock and operator-grant settings."""
    env = os.environ.copy()
    env.update({
        "NEXUS_DB_PATH": str(db_path),
        "NEXUS_MOCK_TOOLS": "1",
        "NEXUS_MOCK_OLLAMA": "1" if mock_ollama else "0",
        "NEXUS_ALLOW_WRITE_TOOLS": "",
        "NEXUS_ALLOW_DESTRUCTIVE_TOOLS": "",
    })
    if overrides:
        env.update(overrides)
    return env


class E2ETestContext:
    """
    Isolated execution context for a single E2E test case.
    Manages `the configured SCRATCH_BASE directory<run_id>/<test_id>/`,
    child processes, mock HTTP servers, and SQLite state verification.
    """

    def __init__(self, run_id: str, test_id: str, keep_scratch: bool = False) -> None:
        self.repo_root: Path = REPO_ROOT
        self.run_id: str = run_id
        self.test_id: str = test_id
        self.keep_scratch: bool = keep_scratch
        safe_id = re.sub(r"[^A-Za-z0-9_.-]", "_", test_id)
        self.scratch_dir: Path = SCRATCH_BASE / run_id / safe_id
        self.scratch_dir.mkdir(parents=True, exist_ok=True)
        self.db_path: Path = self.scratch_dir / "nexus_state.db"
        self._proxies: List[ProxyInstance] = []
        self._processes: List[subprocess.Popen[Any]] = []
        self._http_servers: List[ThreadingHTTPServer] = []

    def sqlite(self, db_path: Optional[Path] = None) -> SqliteVerifier:
        """Returns a `SqliteVerifier` bound to `db_path` (defaults to `self.db_path`)."""
        return SqliteVerifier(db_path or self.db_path)

    def write_json(self, filename: str, data: Any) -> Path:
        """Writes `data` as JSON to `<scratch_dir>/<filename>` and returns its `Path`."""
        target = self.scratch_dir / filename
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(json.dumps(data, indent=2), encoding="utf-8")
        return target

    def find_rust_binary(self, name: str) -> Path:
        """
        Locates a compiled Rust binary (`nexus-proxy`, `nexus-ir`, `nexus-ternary`) in
        `target/release/<name>` or `target/debug/<name>`.
        """
        binary_names = [name]
        if os.name == "nt":
            binary_names = [f"{name}.exe"]
        candidates = [
            self.repo_root / "target" / profile / binary_name
            for profile in ("release", "debug")
            for binary_name in binary_names
        ]
        if name == "nexus-ternary":
            kernel_names = ["nexus-ternary-kernels.exe"] if os.name == "nt" else ["nexus-ternary-kernels"]
            candidates.extend(
                self.repo_root / "target" / profile / binary_name
                for profile in ("release", "debug")
                for binary_name in kernel_names
            )
        for cand in candidates:
            if cand.exists() and cand.is_file() and os.access(cand, os.X_OK):
                return cand
        raise FileNotFoundError(
            f"Compiled Rust binary '{name}' not found in {[str(c) for c in candidates]}"
        )

    def _run_captured(self, command: List[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        """Preserve complete CLI output in retained scratch without logging env vars."""
        def text(value: Any) -> str:
            if isinstance(value, bytes):
                return value.decode("utf-8", errors="replace")
            return value if isinstance(value, str) else ""

        try:
            result = subprocess.run(command, **kwargs)
        except Exception as exc:
            if getattr(self, "keep_scratch", False):
                with (self.scratch_dir / "commands.log").open("a", encoding="utf-8") as log:
                    log.write(f"\n# Command: {json.dumps(command, ensure_ascii=False)}\n")
                    log.write(f"# Partial stdout:\n{text(getattr(exc, 'stdout', None))}\n")
                    log.write(f"# Partial stderr:\n{text(getattr(exc, 'stderr', None))}\n")
                    log.write(traceback.format_exc())
            raise
        if getattr(self, "keep_scratch", False):
            with (self.scratch_dir / "commands.log").open("a", encoding="utf-8") as log:
                log.write(f"\n# Command: {json.dumps(command, ensure_ascii=False)}\n# Exit code: {result.returncode}\n")
                log.write(f"# stdout:\n{text(result.stdout)}\n# stderr:\n{text(result.stderr)}\n")
        return result

    def run_rust_cli(
        self,
        binary_name: str,
        args: List[str],
        env: Optional[Dict[str, str]] = None,
        timeout: float = 20.0,
        cwd: Optional[Path] = None,
    ) -> subprocess.CompletedProcess[str]:
        """Executes a compiled Rust CLI binary and returns `CompletedProcess`."""
        bin_path = self.find_rust_binary(binary_name)
        merged_env = os.environ.copy()
        merged_env["NEXUS_DB_PATH"] = str(self.db_path)
        if env:
            merged_env.update(env)
        return self._run_captured(
            [str(bin_path), *args],
            cwd=str(cwd or self.scratch_dir),
            env=merged_env,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            check=False,
        )

    def run_nexus_cli(
        self,
        args: List[str],
        db_path: Optional[Path] = None,
        env: Optional[Dict[str, str]] = None,
        timeout: float = 20.0,
    ) -> subprocess.CompletedProcess[str]:
        """Executes `node packages/nexus-cli/dist/index.js <args>`."""
        entry = self.repo_root / "packages" / "nexus-cli" / "dist" / "index.js"
        assert entry.exists(), f"Missing nexus-cli entrypoint at {entry}"
        target_db = db_path or self.db_path
        merged_env = os.environ.copy()
        merged_env["NEXUS_DB_PATH"] = str(target_db)
        # E2E filesystem fixtures are confined to the repository root; production defaults disable host FS access.
        merged_env["NEXUS_FS_ROOT"] = str(REPO_ROOT)
        if env:
            merged_env.update(env)
        return self._run_captured(
            ["node", str(entry), *args],
            cwd=str(self.repo_root),
            env=merged_env,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            check=False,
        )

    def run_mcp_gateway(
        self,
        args: List[str],
        db_path: Optional[Path] = None,
        env: Optional[Dict[str, str]] = None,
        timeout: float = 20.0,
    ) -> subprocess.CompletedProcess[str]:
        """Executes `node packages/mcp-gateway/dist/index.js <args>`."""
        entry = self.repo_root / "packages" / "mcp-gateway" / "dist" / "index.js"
        assert entry.exists(), f"Missing mcp-gateway entrypoint at {entry}"
        target_db = db_path or self.db_path
        merged_env = os.environ.copy()
        merged_env["NEXUS_DB_PATH"] = str(target_db)
        if env:
            merged_env.update(env)
        return self._run_captured(
            ["node", str(entry), *args],
            cwd=str(self.repo_root),
            env=merged_env,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            check=False,
        )

    def run_baseline_runner(
        self,
        args: List[str],
        env: Optional[Dict[str, str]] = None,
        timeout: float = 30.0,
    ) -> subprocess.CompletedProcess[str]:
        """Executes `node benchmarks/baseline-runner/dist/index.js <args>`."""
        entry = self.repo_root / "benchmarks" / "baseline-runner" / "dist" / "index.js"
        assert entry.exists(), f"Missing baseline-runner entrypoint at {entry}"
        merged_env = os.environ.copy()
        merged_env["NEXUS_DB_PATH"] = str(self.db_path)
        if env:
            merged_env.update(env)
        return self._run_captured(
            ["node", str(entry), *args],
            cwd=str(self.repo_root),
            env=merged_env,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            check=False,
        )

    def run_weight_compiler(
        self,
        args: List[str],
        timeout: float = 30.0,
    ) -> subprocess.CompletedProcess[str]:
        """Executes `python3 research/weight-compiler/compile_weights.py <args>`."""
        script = self.repo_root / "research" / "weight-compiler" / "compile_weights.py"
        assert script.exists(), f"Missing weight compiler script at {script}"
        venv_candidates = (
            [self.repo_root / ".venv" / "Scripts" / "python.exe"]
            if os.name == "nt"
            else [self.repo_root / ".venv" / "bin" / "python3", self.repo_root / ".venv" / "bin" / "python"]
        )
        venv_py = next((candidate for candidate in venv_candidates if candidate.exists()), None)
        python_bin = str(venv_py) if venv_py else sys.executable
        return self._run_captured(
            [python_bin, str(script), *args],
            cwd=str(self.repo_root),
            env={**os.environ, "PYTHONIOENCODING": "utf-8"},
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            check=False,
        )

    def start_proxy(
        self,
        db_path: Optional[Path] = None,
        token_budget: int = 2048,
        airlock_threshold: int = 250,
        top_k_tools: int = 5,
        mock_ollama: bool = True,
        ollama_url: Optional[str] = None,
        extra_args: Optional[List[str]] = None,
        env: Optional[Dict[str, str]] = None,
    ) -> ProxyInstance:
        """
        Spawns `nexus-proxy` on a dynamically allocated localhost port and waits for `GET /health`
        to return `200 OK` with `{"status": "ok", "service": "nexus-proxy"}`.
        """
        bin_path = self.find_rust_binary("nexus-proxy")
        port = allocate_free_port()
        target_db = db_path or self.db_path
        cmd = [
            str(bin_path),
            "--host",
            "127.0.0.1",
            "--port",
            str(port),
            "--db-path",
            str(target_db),
            "--token-budget",
            str(token_budget),
            "--airlock-threshold",
            str(airlock_threshold),
            "--top-k-tools",
            str(top_k_tools),
        ]
        if mock_ollama:
            cmd.append("--mock-ollama")
        if ollama_url is not None:
            cmd.extend(["--ollama-url", ollama_url])
        if extra_args:
            cmd.extend(extra_args)

        # Mock adapters and grants are explicit per test, never inherited from
        # the machine running the suite.
        merged_env = _proxy_test_env(target_db, mock_ollama, env)

        log_path = self.scratch_dir / f"proxy_{port}.log"
        log_file = open(log_path, "w+", encoding="utf-8")
        proc = subprocess.Popen(
            cmd,
            cwd=str(self.scratch_dir),
            env=merged_env,
            stdout=log_file,
            stderr=subprocess.STDOUT,
            text=True,
        )
        self._processes.append(proc)
        instance = ProxyInstance(port=port, db_path=target_db, proc=proc, log_path=log_path)
        self._proxies.append(instance)

        deadline = time.time() + 10.0
        last_err = ""
        while time.time() < deadline:
            if proc.poll() is not None:
                log_file.flush()
                log_output = log_path.read_text(encoding="utf-8", errors="replace")
                raise RuntimeError(
                    f"nexus-proxy exited prematurely with code {proc.returncode}:\n{log_output}"
                )
            try:
                status, _, body = instance.get_json("/health", timeout=1.0)
                if status == 200 and isinstance(body, dict) and body.get("status") == "ok":
                    return instance
            except Exception as exc:
                last_err = str(exc)
            time.sleep(0.05)

        log_file.flush()
        log_output = log_path.read_text(encoding="utf-8", errors="replace")
        raise RuntimeError(
            f"Timed out waiting for nexus-proxy on 127.0.0.1:{port}/health ({last_err}). Logs:\n{log_output}"
        )

    def start_mock_ollama_server(self) -> Tuple[str, List[Dict[str, Any]]]:
        """
        Starts an in-process ThreadingHTTPServer simulating an upstream Ollama server on
        `127.0.0.1:<ephemeral_port>` that records every incoming request for opaque-box inspection.
        """
        recorded: List[Dict[str, Any]] = []
        port = allocate_free_port()

        class MockOllamaHandler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: Any) -> None:
                pass

            def do_GET(self) -> None:
                recorded.append({"method": "GET", "path": self.path, "body": None})
                if self.path.startswith("/api/tags"):
                    payload = {"models": [{"name": "llama3.2:latest", "size": 2048000}]}
                    raw = json.dumps(payload).encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(raw)))
                    self.end_headers()
                    self.wfile.write(raw)
                else:
                    self.send_response(200)
                    self.end_headers()
                    self.wfile.write(b'{"status":"ok"}')

            def do_POST(self) -> None:
                length = int(self.headers.get("Content-Length", "0"))
                raw_body = self.rfile.read(length) if length > 0 else b"{}"
                try:
                    parsed_body = json.loads(raw_body.decode("utf-8", errors="replace"))
                except json.JSONDecodeError:
                    parsed_body = {"_raw": raw_body.decode("utf-8", errors="replace")}
                recorded.append({"method": "POST", "path": self.path, "body": parsed_body})

                if self.path.startswith("/api/embed"):
                    inp = parsed_body.get("input", "test")
                    if isinstance(inp, list):
                        inp = inp[0] if inp else "test"
                    vec = compute_deterministic_embedding_vec(str(inp), dims=64)
                    resp_obj = {"Embeddings": [vec], "embeddings": [vec], "model": parsed_body.get("model", "nomic-embed-text")}
                    raw = json.dumps(resp_obj).encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(raw)))
                    self.end_headers()
                    self.wfile.write(raw)
                    return

                model_name = parsed_body.get("model", "llama3.2")
                is_stream = bool(parsed_body.get("stream", False))
                messages = parsed_body.get("messages", [])
                packed_text = "\n".join(str(m.get("content", "")) for m in messages if isinstance(m, dict))

                if self.path.startswith("/v1/chat/completions"):
                    if is_stream:
                        self.send_response(200)
                        self.send_header("Content-Type", "text/event-stream")
                        self.end_headers()
                        chunk1 = {"id": "chatcmpl-1", "object": "chat.completion.chunk", "choices": [{"index": 0, "delta": {"role": "assistant", "content": "Mock "}}]}
                        chunk2 = {"id": "chatcmpl-1", "object": "chat.completion.chunk", "choices": [{"index": 0, "delta": {"content": "upstream response."}}]}
                        self.wfile.write(f"data: {json.dumps(chunk1)}\n\n".encode("utf-8"))
                        self.wfile.write(f"data: {json.dumps(chunk2)}\n\n".encode("utf-8"))
                        self.wfile.write(b"data: [DONE]\n\n")
                    else:
                        resp_obj = {
                            "id": "chatcmpl-mock",
                            "object": "chat.completion",
                            "model": model_name,
                            "choices": [{"index": 0, "message": {"role": "assistant", "content": f"Verified packed prompt ({len(packed_text)} chars)"}, "finish_reason": "stop"}],
                            "usage": {"prompt_tokens": 32, "completion_tokens": 8, "total_tokens": 40},
                        }
                        raw = json.dumps(resp_obj).encode("utf-8")
                        self.send_response(200)
                        self.send_header("Content-Type", "application/json")
                        self.send_header("Content-Length", str(len(raw)))
                        self.end_headers()
                        self.wfile.write(raw)
                    return

                # Default: /api/chat
                if is_stream:
                    self.send_response(200)
                    self.send_header("Content-Type", "application/x-ndjson")
                    self.end_headers()
                    c1 = {"model": model_name, "message": {"role": "assistant", "content": "Streamed "}, "done": False}
                    c2 = {"model": model_name, "message": {"role": "assistant", "content": "chunk."}, "done": True}
                    self.wfile.write((json.dumps(c1) + "\n" + json.dumps(c2) + "\n").encode("utf-8"))
                else:
                    resp_obj = {
                        "model": model_name,
                        "message": {"role": "assistant", "content": f"Mock Ollama processed prompt ({len(packed_text)} bytes)."},
                        "done": True,
                        "packed_prompt": packed_text,
                    }
                    raw = json.dumps(resp_obj).encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(raw)))
                    self.end_headers()
                    self.wfile.write(raw)

        server = ThreadingHTTPServer(("127.0.0.1", port), MockOllamaHandler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        self._http_servers.append(server)
        return f"http://127.0.0.1:{port}", recorded

    def create_safetensors_fixture(
        self,
        filename: str = "model.safetensors",
        tensors: Optional[Dict[str, Tuple[str, List[int], List[float]]]] = None,
        metadata: Optional[Dict[str, str]] = None,
        override_header_len: Optional[int] = None,
        override_offsets: Optional[Dict[str, List[int]]] = None,
        truncate_bytes: Optional[int] = None,
    ) -> Path:
        """Creates a synthetic `.safetensors` fixture in `self.scratch_dir`."""
        return build_synthetic_safetensors(
            out_path=self.scratch_dir / filename,
            tensors=tensors,
            metadata=metadata,
            override_header_len=override_header_len,
            override_offsets=override_offsets,
            truncate_bytes=truncate_bytes,
        )

    def create_gguf_fixture(
        self,
        filename: str = "model.gguf",
        version: int = 3,
        num_layers: int = 4,
        num_q_heads: int = 8,
        num_kv_heads: int = 2,
        head_dim: int = 64,
        tensors: Optional[List[Tuple[str, List[int], int, List[float]]]] = None,
        magic: bytes = b"GGUF",
        truncate_bytes: Optional[int] = None,
    ) -> Path:
        """Creates a synthetic `.gguf` fixture in `self.scratch_dir`."""
        return build_synthetic_gguf(
            out_path=self.scratch_dir / filename,
            version=version,
            num_layers=num_layers,
            num_q_heads=num_q_heads,
            num_kv_heads=num_kv_heads,
            head_dim=head_dim,
            tensors=tensors,
            magic=magic,
            truncate_bytes=truncate_bytes,
        )

    def cleanup(self) -> None:
        """Stops all child processes/servers and removes `self.scratch_dir` unless `keep_scratch` is set."""
        def record_cleanup_error() -> None:
            if self.keep_scratch:
                with (self.scratch_dir / "cleanup-errors.log").open("a", encoding="utf-8") as log:
                    log.write(traceback.format_exc() + "\n")

        for proxy in self._proxies:
            try:
                proxy.stop()
            except Exception:
                record_cleanup_error()
        for proc in self._processes:
            if proc.poll() is None:
                try:
                    proc.terminate()
                    proc.wait(timeout=2.0)
                except Exception:
                    record_cleanup_error()
                    try:
                        proc.kill()
                    except Exception:
                        record_cleanup_error()
        for srv in self._http_servers:
            try:
                srv.shutdown()
                srv.server_close()
            except Exception:
                record_cleanup_error()
        if not self.keep_scratch and self.scratch_dir.exists():
            shutil.rmtree(self.scratch_dir, ignore_errors=True)
