#!/usr/bin/env python3
"""
File: scripts/p2p-runtime-parity-gate.py
Purpose: Automated CI parity gate for `NX-P8` (`nexus-runtime` OpenAI tool-call
         parity for P2P-AI `NX-P2` flows), P2P-AI Phase A (`flow_core.rs`), and
         `UNX-INV-05` derived-capability enforcement.
Security controls:
  - Read-only static & contract invariant verifier; zero network calls, zero
    shell subprocess execution (`CWE-78`).
"""

from __future__ import annotations

import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent


def fail(msg: str) -> None:
    print(f"FAIL [p2p-runtime-parity-gate]: {msg}", file=sys.stderr)
    sys.exit(1)


def main() -> None:
    tool_calls_rs = (ROOT / "crates/nexus-runtime/src/tool_calls.rs").read_text(encoding="utf-8")
    server_rs = (ROOT / "crates/nexus-runtime/src/server.rs").read_text(encoding="utf-8")
    flow_core_rs = (ROOT / "crates/nexus-p2p-profile/src/flow_core.rs").read_text(encoding="utf-8")
    p2p_tools_rs = (ROOT / "crates/nexus-p2p-profile/src/tools.rs").read_text(encoding="utf-8")

    # 1. Verify NX-P8 OpenAI tool_calls & SSE delta.tool_calls support in nexus-runtime.
    for token in (
        "pub struct ToolDefinition",
        "pub enum NormalizedToolChoice",
        "pub struct ChatToolCall",
        "pub fn extract_tool_calls",
        "pub fn build_openai_tool_call_sse_chunks",
        '"finish_reason": "tool_calls"',
        '"tool_calls"',
    ):
        if token not in tool_calls_rs:
            fail(f"missing required NX-P8 symbol/contract in tool_calls.rs: {token}")

    for token in (
        "tools: Option<Vec<crate::tool_calls::ToolDefinition>>",
        "tool_choice: Option<serde_json::Value>",
        "crate::tool_calls::extract_tool_calls",
        "crate::tool_calls::build_openai_tool_call_sse_chunks",
    ):
        if token not in server_rs:
            fail(f"missing NX-P8 wiring in crates/nexus-runtime/src/server.rs: {token}")

    # 2. Verify P2P-AI OS-prefixed bijection (NX-P3..P6) & Phase A flow_core primitives.
    for copy_name in ("universal", "linux", "windows", "macos", "gateway"):
        if f'"{copy_name}"' not in p2p_tools_rs:
            fail(f"missing canonical P2P copy prefix '{copy_name}' in tools.rs")

    for token in (
        "pub struct CanonicalGenerationOptions",
        "pub fn toposort_flow_dag",
        "pub fn encode_p2pg_v1",
        "pub fn decode_p2pg_v1",
        "pub struct FlowExecutionTrace",
    ):
        if token not in flow_core_rs:
            fail(f"missing Phase A orchestration primitive in flow_core.rs: {token}")

    # 3. Verify UNX-GAP-01 / UNX-INV-05: hardcoded unified_capabilities arrays removed from handle_v1_nexus_format_verify.
    fn_idx = server_rs.find("async fn handle_v1_nexus_format_verify")
    if fn_idx < 0:
        fail("handle_v1_nexus_format_verify not found in server.rs")
    disk_branch = server_rs[fn_idx : fn_idx + 3600]
    if '["safetensors-nx", "1.58-bit-ternary", "mamba-ssm", "sliced-execution"]' in disk_branch:
        fail("UNX-GAP-01 regression: static unified_capabilities array still present in disk_model_verify")
    if '["native-nexus", "1.58-bit-ternary", "mmap-streaming"]' in disk_branch:
        fail("UNX-GAP-01 regression: static nexus-v1 unified_capabilities array still present in disk_model_verify")

    print("OK [p2p-runtime-parity-gate]: NX-P8 tool_calls, Phase A flow_core, and UNX-INV-05 derived capabilities verified.")


if __name__ == "__main__":
    main()
