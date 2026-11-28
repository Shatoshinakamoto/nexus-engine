# Feature Specification: P2P-AI Flow Core, Multi-Copy Trace Viewer, OpenAI Tool Calling & Speculative Decoding (`NX-P8`, `NX-P9`, Phase A, `N3`)

- **Document Path**: `docs/features/p2p-flows-and-tool-calling.md`
- **Plan Tasks**: `NX-P8` (`nexus-runtime` OpenAI tool calling), `NX-P9` (read-only multi-copy flow trace viewer), P2P-AI Phase A (`nexus-p2p-profile::flow_core`), `N3` / `EXP-N10-03` (exact speculative draft-verify rejection sampler)
- **Governing Standard**: [`CLAUDE.md`](../../CLAUDE.md) §5, [`docs/architecture/p2p-ai-universal-sandbox-and-flows.md`](../architecture/p2p-ai-universal-sandbox-and-flows.md), [`docs/architecture/p2p-ai-porting-and-orchestration-plan.md`](../architecture/p2p-ai-porting-and-orchestration-plan.md)

---

## 1. Overview

This feature completes end-to-end tool-calling parity on the native runtime, extracts deterministic P2P-AI flow orchestration into Rust, surfaces multi-copy execution traces in NEXUS Desktop, and provides exact lossless speculative draft-verify token verification:

1. **OpenAI Tool Calling on `nexus-runtime` (`NX-P8`)**: `crates/nexus-runtime/src/tool_calls.rs` and `POST /v1/chat/completions` (`crates/nexus-runtime/src/server.rs`) accept OpenAI `tools[]` and `tool_choice` (`"none"`, `"auto"`, `"required"`, or `{"type":"function","function":{"name":"..."}}`), preserve full OS-prefixed names (`universal.filesystem.read_file`, `linux.build.run`, `windows.build.run`), validate arguments as strict JSON objects, and emit `finish_reason: "tool_calls"` with `message.tool_calls[]` (and delta tool-call chunks when `stream: true`).
2. **Phase A `flow_core` (`crates/nexus-p2p-profile/src/flow_core.rs`)**: Implements Kahn topological sorting with deterministic cycle rejection, fan-in joins (`collect`, `first`, `map`), bounded non-evaluating JSONPath projection (`$.a.b[0]`), `P2PG1` binary frame encoding/decoding with SHA-256 verification, and Anthropic / Gemini / OpenAI tool-call dialect translation into canonical `CanonicalChatTurn` structures.
3. **Read-Only Multi-Copy Flow Viewer (`NX-P9`)**: `GET /v1/nexus/p2p/flows/traces` and `POST /v1/nexus/p2p/flows/validate` feed the **P2P-AI Multi-Copy Flow Traces (`NX-P9`)** card in `SwarmView` (`claude-ui/src/views/Swarm.tsx`), showing topological stage order, active OS copy badges (`universal`, `linux`, `windows`, `macos`, `gateway`), peer node IDs, token counts, latency, and OS-prefixed tool calls.
4. **Exact Speculative Draft-Verify Engine (`N3`, `EXP-N10-03`)**: `crates/nexus-runtime/src/speculative.rs` implements Leviathan et al. (2023) / Chen et al. (2023) greedy and stochastic rejection sampling (`min(1, p_target / p_draft)` plus residual `(p_target - p_draft)_+`) so draft acceptance provably preserves the exact target distribution.

---

## 2. How it works

```mermaid
flowchart LR
  D[Anthropic / Gemini / OpenAI Request] --> T[flow_core Dialect Translator]
  T --> R[POST /v1/chat/completions + tools/tool_choice]
  R --> P[extract_tool_calls: JSON-only Arguments + OS Prefix Bijection]
  P --> F[FlowGraph DAG: Kahn Toposort + Join + JSONPath]
  F --> V[SwarmView NX-P9 Read-Only Trace Viewer]
```

- When `tool_choice` is `"none"`, `nexus-runtime` suppresses tool extraction even if `tools` are supplied.
- When `tool_choice` names a pinned function or `"required"` and the model emits plain text or an undeclared tool name, `extract_tool_calls` fails closed rather than fabricating unrequested tool invocations.
- In `flow_core`, stage-scoped OS copies (`copies: ["linux"]`) prevent cross-OS tool confusion (`CWE-706`) across parallel Linux/Windows build stages before a `collect` verdict stage.

---

## 3. How it is secure

| Standard / Control | Threat Mitigated | Implementation |
|---|---|---|
| **OWASP LLM07 / ASVS L2 V5.1 / CWE-20** | Undeclared tool execution, malformed tool arguments, or `tool_choice` bypass | `validate_tool_request` caps `tools <= 256`, enforces `[A-Za-z0-9._:-]{1,128}` tool names, verifies pinned `tool_choice` names exist in `tools[]`, and requires `arguments` to parse as a JSON object (`Value::Object`). |
| **CWE-706 (Incorrectly-Resolved Name)** | Cross-OS tool misrouting (`linux.build.run` vs `windows.build.run`) | Full `<copy>.<toolkit>.<tool>` names are preserved end-to-end across `tool_calls.rs`, `flow_core.rs`, and `SwarmView` without stripping the OS copy prefix. |
| **CWE-400 / CWE-835 (Loop / Resource Exhaustion)** | Cyclic flow graphs, oversized `P2PG1` wire frames, or ReDoS JSONPath filters | `FlowGraph::topological_order` rejects cycles and caps `nodes <= 128`, `edges <= 512`; `decode_p2pg_v1` caps frames at `4 MiB` and checks SHA-256 (`CWE-345`); `project_jsonpath` accepts only bounded `$.field[idx]` segments with zero script/filter evaluation (`CWE-94`). |
| **NIST SP 800-53 SI-10 (`N3` Numerical Soundness)** | NaN/Inf logits or probability drift in speculative decoding | `softmax_checked` rejects empty or non-finite (`NaN`/`Inf`) logit slices before computing target/draft acceptance ratios. |

---

## 4. How to use it

```bash
# Run the CI parity gate verifying NX-P8, Phase A flow_core, and UNX-INV-05
python3 -I scripts/p2p-runtime-parity-gate.py

# Call nexus-runtime with OpenAI tools[] and tool_choice
curl -s -X POST http://127.0.0.1:11436/v1/chat/completions \
  -H 'Content-Type: application/json' \
  -d '{
    "model": "default",
    "messages": [{"role": "user", "content": "Run the Linux build"}],
    "tools": [{
      "type": "function",
      "function": {
        "name": "linux.build.run",
        "description": "Run cargo test inside the Linux sandbox",
        "parameters": {"type": "object", "properties": {"target": {"type": "string"}}}
      }
    }],
    "tool_choice": "auto"
  }'

# Inspect read-only P2P-AI multi-copy flow traces
curl -s http://127.0.0.1:11436/v1/nexus/p2p/flows/traces
```

In **NEXUS Desktop**, open **Swarm & Graph** to inspect **P2P-AI Multi-Copy Flow Traces (`NX-P9`)** and validate cross-platform flow DAGs.

---

## 5. Dependencies

- Workspace Rust crates: `nexus-p2p-profile` (`flow_core`, `tools`), `nexus-runtime` (`tool_calls`, `speculative`, `unx_routes`, `server`), `serde`, `serde_json`, `sha2`.
- Desktop UI: `claude-ui/src/views/Swarm.tsx` (`p2pFlowTraces`, `p2pFlowValidate` read-only runtime actions).

---

## 6. Limitations

- `NX-P9` in `SwarmView` is intentionally a **read-only** stage and copy trace inspector + DAG validator, not a remote volunteer node process launcher (`ADR-031`, `ADR-034`).
- `speculative.rs` implements the exact draft-verify token verifier (`N3`); end-to-end wall-clock speedup on multi-GB checkpoints depends on pairing a small draft `.nexus`/`.nxm` model whose empirical acceptance rate `alpha` exceeds the two-model bandwidth overhead (tracked in [`docs/research/n10-feasibility-notebook.md`](../research/n10-feasibility-notebook.md)).

---

## 7. Troubleshooting

- **`400 Bad Request` on `POST /v1/chat/completions` with `tools`**: Check that every entry has `"type": "function"`, a valid `"function.name"` (`1..=128` ASCII `[A-Za-z0-9._:-]`), and that any pinned `tool_choice` function name appears in `tools[]`.
- **`CycleDetected` in `POST /v1/nexus/p2p/flows/validate`**: `P2P-AI` flow graphs must be strict DAGs; remove back-edges so `FlowGraph::topological_order` can establish a deterministic stage schedule.

## 8. Test evidence

- The P2P flow and tool-calling work is exercised through the proxy's flow executor and the gateway's tool-calling surface: the declarative multi-step workflow executor (`crates/nexus-proxy`), the tool-call cache/deduplication/failure memory, the task-state graph edges and provenance enforcement, and the `p2p-ai-profile` join-file helper.
- Run `cargo test` inside the Linux sandbox (the documented command on this page) plus the full workspace suite; the flow executor pauses on errors, ambiguity and `write`/`destructive` side-effect boundaries, and the tool-call cache is strict for `readonly` tools with TTL/ETag and idempotency keys for `write`/`destructive` tools.
