# NEXUS Engine and the P2P-AI universal sandbox, per-OS copies and flow files

**Status:** plan (docs only), 2026-11-23. Nothing in this repository changes behaviour with this page.
**Counterpart in P2P-AI:** ADR-033 (accepted) and ADR-035 (accepted 2026-11-23) in
[`Shatoshinakamoto/nexus-p2p-network` `docs/DECISIONS.md`](https://github.com/Shatoshinakamoto/nexus-p2p-network/blob/main/docs/DECISIONS.md),
designs `docs/features/nexus-engine-integration-design.md` and `docs/features/universal-sandbox-and-flows-design.md`
(P2P-AI pull request 636).
**Related here:** [`p2p-ai-porting-and-orchestration-plan.md`](./p2p-ai-porting-and-orchestration-plan.md),
[`../features/nexus-proxy.md`](../features/nexus-proxy.md), [`../features/nexus-runtime.md`](../features/nexus-runtime.md),
[`../features/mcp-gateway.md`](../features/mcp-gateway.md), [`../features/nexus-airlock.md`](../features/nexus-airlock.md).

## 1. Overview

P2P-AI is planning three things that change how NEXUS models are used inside it:

1. A **universal sandbox** container on every volunteer setup with OS-neutral toolkits (files, git without remotes,
   language servers, format and lint, build, sync).
2. **One project copy per kind** (`universal`, `linux`, `windows`, `macos`), synced through signed draft versions on
   the P2P-AI gateway, with tools named by copy: `universal.filesystem.read_file`, `linux.build.run`,
   `windows.filesystem.write_file` (shown as `windows:filesystem`).
3. A **`P2P-AI.md` flow file** in each project (Markdown for the model, strict YAML header for the gateway) that sets
   stages such as "edit in universal, then test on Linux and Windows, then fix in the failing OS copy".

The P2P-AI gateway always runs the tool loop; a NEXUS model (through `nexus-proxy`, later `nexus-runtime`) proposes
tool calls and the gateway checks, routes and runs them. This page lists what NEXUS needs so it works well and safely
in that frame.

## 2. Goals

| ID | Goal |
|---|---|
| G1 | NEXUS models are first-class P2P-AI node backends through a token-protected, stateless **P2P-AI profile** (ADR-033). |
| G2 | NEXUS keeps P2P-AI's OS-named tools exact: it never strips, renames or merges `universal.`, `linux.`, `windows.`, `macos.` or `gateway.` prefixes. |
| G3 | NEXUS saves tokens when tool lists grow with copy kinds: ToolCards compiled per **flow stage**, Airlock for long build and test logs. |
| G4 | NEXUS evidence features (task contracts, outcome checks) can use the flow's required targets and the gateway's real test results. |
| G5 | `nexus-runtime` passes a parity gate against Ollama on the same model before it takes public P2P-AI work. |

### Non-goals

- NEXUS does not run tool loops for other people's projects (only a person's own NEXUS on their own machine may, by
  opt-in, through P2P-AI's `p2p-mcp-bridge`).
- NEXUS control and developer routes are never exposed through a P2P-AI gateway; only inference and read-only info.
- NEXUS never reads or writes P2P-AI project copies directly.

## 3. How it fits

```mermaid
sequenceDiagram
    participant G as P2P-AI gateway (flow engine, tool loop)
    participant N as P2P-AI Go node (backend nexus-proxy)
    participant X as NEXUS proxy (P2P-AI profile, token)
    participant U as universal copy
    participant W as windows copy
    G->>N: run_inference {messages, tools of stage "edit": universal.*, p2p.stage}
    N->>X: /api/chat with bearer token, stateless
    X->>X: ToolCards for this stage only
    X-->>N: tool_calls [universal.filesystem.write_file ...] (not run)
    N-->>G: tool_calls
    G->>U: signed workspace_tool (approval rules)
    Note over G: stage "test" on linux + windows, then "debug" on the failing copy
    G->>N: messages + Windows test log (untrusted), tools windows.*
    N->>X: chat
    X->>X: Airlock keeps exact error lines
    X-->>G: tool_calls [windows.filesystem.write_file ...]
```

## 4. Tasks for this repository

Each task is its own pull request with tests in this repository; P2P-AI keeps a copied conformance test.

| ID | Task | Crate / package | Depends on | Acceptance |
|---|---|---|---|---|
| NX-P1 | **P2P-AI profile** (ADR-033 C1-C8): bearer token required, stateless per request (no caller-keyed memory, cache or artifacts), request tools compiled to ToolCards, tool calls returned and never run, the Ollama routes the Go node uses, version handshake, conformance vectors | `nexus-proxy`, `nexus-runtime` | none | profile off unless a token is set; conformance vectors pass (**Done 2026-11-24**, [`p2p-ai-profile.md`](../features/p2p-ai-profile.md)) |
| NX-P2 | Move the `mcp-gateway` default port off `11436` (clashes with `nexus-runtime`) | `packages/mcp-gateway` | none | both start together with defaults (**Done 2026-11-24**, default `11437`) |
| NX-P3 | **OS-prefixed names**: accept dotted names `<copy>.<toolkit>.<tool>` with copy in `universal`, `linux`, `windows`, `macos`, `gateway`; map one to one to NEXUS `server:tool` ids (`linux.filesystem` is the server); return them unchanged | `nexus-p2p-profile`, `nexus-proxy`, `nexus-runtime` | NX-P1 | round-trip test: every name comes back byte-identical; unknown prefixes are passed through, never rewritten (**Done 2026-11-25**, `nexus_p2p_profile::tools`) |
| NX-P4 | **Stage hint**: optional request field `p2p.stage` `{id, copies}`; ToolCards and top-k selection consider only the stage's tools; without it, behaviour is unchanged | `nexus-p2p-profile`, `nexus-proxy`, `nexus-packer` | NX-P3 | token count for a four-copy tool list with a stage hint is no more than 1.2 times a one-copy list (**Done 2026-11-25**, `p2p_sandbox_stage_and_tools.rs`) |
| NX-P5 | **Airlock for build and test logs**: keep compiler and test error lines verbatim (file, line, code), summarize the rest; mark the result untrusted; the full log stays with the P2P-AI gateway | `nexus-airlock` | NX-P1 | error lines of a seeded MSVC, gcc, rustc, go test and pytest log survive unchanged |
| NX-P6 | **Copy-aware system line**: never rewrite the gateway's copy list (`linux: Debian 12, /work`, `windows: Windows 11, C:\work`) or tool descriptions that start with the OS | `nexus-proxy`, `nexus-packer` | NX-P1 | packing keeps the first 256 bytes of each tool description (**Done 2026-11-25**, `p2p_sandbox_stage_and_tools.rs`) |
| NX-P7 | **Task contract interop**: accept the flow's `targets.required` and the gateway's test results as evidence for "done" (evidence mode, intent-to-outcome); the gateway's results are the authority | `nexus-runtime` evidence | NX-P1 | a model claim without a passing result is reported as unproven |
| NX-P8 | **`nexus-runtime` tool-call templates and parity gate** against Ollama on the same source model (tokens, answers, tool calls) | `nexus-runtime` | NX-P1 | P2P-AI's parity script passes; then the experimental label can go |
| NX-P9 | **Read-only P2P-AI run viewer** in NEXUS Desktop: stages, copies, drafts, test results from P2P-AI's planned flow routes, with a viewer token | `packages/nexus-desktop` | P2P-AI phase U5 | read-only; token never stored in plain text |
| NX-P10 | **Owner-held failure memory** (anti-degradation): remember OS-specific failures per project, only on the owner's machine, deletable | `nexus-store` | NX-P7 | memory never leaves the owner's machine; delete works |
| NX-P11 | **Docs refresh**: [`p2p-ai-porting-and-orchestration-plan.md`](./p2p-ai-porting-and-orchestration-plan.md) still describes five node languages and several gateways; P2P-AI now ships the Go gateway only (ADR-031) and Go nodes only in setups (ADR-034) | `docs/` | none | plan page updated with those facts |

## 5. How it is secure

| Threat | Control | Reference |
|---|---|---|
| Anyone on the network calls the proxy or runtime | P2P-AI profile needs a bearer token; listens on loopback or the node's private network only | CWE-306, NIST IA-3, SC-7 |
| One caller reads another's memory or artifacts | stateless profile: no caller-keyed memory, cache or artifacts | CWE-639, CWE-359, NIST AC-4 |
| NEXUS acts for the caller with the caller's rights (confused deputy) | tool calls are returned, never run; the gateway runs them | CWE-441, NIST AC-6 |
| A rewritten tool name sends a call to the wrong OS | names returned byte-identical (NX-P3); the gateway routes strictly | CWE-706 |
| Prompt injection in tool output or build logs | Airlock output marked untrusted; the gateway keeps approvals | OWASP LLM01 |
| A summary hides an error the gateway needs | Airlock keeps error lines verbatim; the full log stays at the gateway | NIST AU-9, SI-11 |
| Control routes reachable through P2P-AI | never forwarded by the gateway; owner-local only | CWE-862, NIST AC-3 |

Following these controls does not by itself make anything compliant with these standards.

## 6. References

- P2P-AI ADR-033 "Nexus Engine Models Join P2P-AI as a Node Backend, Tool Loops Stay on the Gateway, OS-Named
  Toolkits" (accepted 2026-11-23).
- P2P-AI ADR-035 "A Universal Sandbox Copy by Default, Per-OS Copies Synced Through Gateway Draft Lines, and a
  `P2P-AI.md` Flow File" (accepted 2026-11-23, P2P-AI pull request 636).
- P2P-AI `docs/features/network-capabilities-brainstorm.md` section 4 (ideas C1-C10 that involve NEXUS).
- P2P-AI `docs/features/node-workspace-tools.md`, `agent-runs.md`, `remote-mcp-endpoint.md` (tool loop, approvals,
  MCP endpoint).

## 7. Dependencies

None added by this page.

## 8. Limitations and open questions

- P2P-AI's choices S1-S6 were answered 2026-11-23 (ADR-035 accepted): flow files in four forms (Markdown + YAML
  header default, Markdown + TOML header, `.p2p-ai/flow.yaml`, `.p2p-ai/flow.json`), three sync methods (`drafts`
  default, `shared-volume`, `git`), three selectable default flows. None of this changes the tasks above: NEXUS only
  sees tool names, stage hints and tool output, whatever the format or sync method.
- Token savings (NX-P4) are a target to measure, not a measured result.
- macOS copies run only on Mac volunteers; NEXUS on macOS hosts is not part of this plan.

## 9. Test evidence

Docs only; no tests run for this page.
