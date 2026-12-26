# P2P-AI profile of nexus-proxy and nexus-runtime

Desktop plan section 8, backend idea 13. Built 2026-11-24. It implements section 4 (items C1 to C8) of the P2P-AI
integration design (`P2P-AI/docs/features/nexus-engine-integration-design.md`, ADR-033 in P2P-AI). That repository
is a read-only reference here; nothing was changed there.

## 1. Overview

A P2P-AI node can use a NEXUS service as its model backend. Remote people reach that backend through the node, so
the service must keep their data apart, must not run tools by itself, and must check every call. The profile does
this behind one switch, `--profile p2p-ai` (or `NEXUS_PROFILE=p2p-ai`), on both `nexus-proxy` and `nexus-runtime`.
It is **off by default**; with it off, both services answer exactly as before (the one exception is the bind rule
under section 3, which now applies to everyone).

## 2. How it works

```mermaid
flowchart LR
    N["P2P-AI node"] -- "Bearer token" --> G["profile gate (nexus-p2p-profile)"]
    G -- "allowed route, body within limits,\nfresh session id" --> R["proxy or runtime routes"]
    G -- "anything else" --> X["401 / 404 / 413 / 503"]
```

The shared crate `crates/nexus-p2p-profile` holds the gate (an axum middleware), the token-file reader, the bind
rule and the handshake. Each service lists the routes it serves in the profile.

| Item | What the profile does | Proxy | Runtime |
|---|---|---|---|
| C1 Stateless calls | Every `/api/chat`, `/api/generate`, `/api/embed` and `/v1/chat/completions` body gets a fresh 128-bit random `session_id` made by the server; the caller's own `session_id` is replaced. Memories, artifacts, graph, state, failures, config, events and metrics routes answer 404. | yes | not needed (no per-caller chat state); its state, tuner, safeguard and conversion routes answer 404 |
| C2 Request tools as ToolCards (`NX-P3`, `NX-P4`, `NX-P6`) | Request `tools` are compiled strictly in memory into per-request ToolCards (`compile_and_select_request_tools`), mapped 1-to-1 between `<copy>.<toolkit>.<tool>` and `<copy>.<toolkit>:<tool>` (`universal`, `linux`, `windows`, `macos`, `gateway`, with unknown prefixes kept byte-identical), filtered by optional `p2p.stage` (`{id, copies}`), and injected into `[AVAILABLE_TOOL_ENGRAMS]` with the first 256 UTF-8 bytes of each description preserved verbatim while `p2p` is stripped before upstream forwarding. | yes | tool-call template helpers (`format_chat_with_tools`, `render_tool_call_json`) |
| C3 Tool calls out, not run | `/nexus/tools/execute` and `/nexus/workflows/execute` answer 404; tool calls in a model answer go back to the caller as the model wrote them. | yes | yes (it has no tool routes) |
| C4 Ollama routes | `/api/version`, `/api/tags`, `/api/show`, `/api/ps`, `/api/chat`, `/api/generate`, `/api/embed`, `/api/pull`, `/v1/models`, `/v1/chat/completions` | all; `/api/pull` passes through to Ollama (501 `pull_unavailable` in mock mode) | `/api/version`, `/api/tags`, `/api/chat`, `/api/generate`, `/v1/*`; `/api/pull` answers 501 `pull_unavailable` |
| C5 Bearer token | Required on every route except `/health`, read from a file; a non-loopback `--host` is allowed only with the profile and its token. | yes | yes |
| C6 Handshake | `GET /nexus/p2p/profile` → `{"profile":"p2p-ai","profile_version":1,"engine_version":"0.1.0","service":"nexus-proxy","features":[...]}`; 404 when the profile is off. | yes | yes |
| C7 Conformance test | `crates/nexus-proxy/tests/p2p_profile.rs`, `crates/nexus-proxy/tests/p2p_sandbox_stage_and_tools.rs`, `crates/nexus-runtime/tests/p2p_profile.rs` | yes | yes |
| C8 Limits | Body cap (413), `max_tokens` / `max_completion_tokens` / `options.num_predict` cap (400), concurrent-request cap (503). A reply limit that is not a whole number from 0 to the cap, such as `-1` (Ollama's "no limit"), is refused too. | yes | yes (the reply cap since 2026-12-22) |
| The owner's databases | Chats get nothing from this computer's category databases and NXDB stores: `nexus_catdb` and `nexus_nxdb` answer 400, and automatic use (`auto_bound`) is off. The proxy adds `"nexus_auto_context": false`, so this also holds for a runtime behind it that runs without the profile. | yes | yes (both since 2026-12-22) |

### Gateway adverts (`node_core.rs`, updated 2026-12-01)

`verify_p2p_advert` checks a P2P-AI gateway's signed discovery advert (`P2PAD-V1`) the same way the P2P-AI nodes do.
P2P-AI ADR-037 (2026-12-01) added two optional signed fields, and the verifier now accepts them in exactly their
documented shapes and refuses any other shape with `bad_shape`:

| Field | Shape | Meaning | Exposed as |
|---|---|---|---|
| `offers` | exactly `{"sandbox": <bool>}` | the operator says the gateway runs its own sandbox and toolkits (a hint, never a right) | `VerifiedP2pAdvert::offers_sandbox` |
| `tls_pin_sha256` | exactly 64 lowercase hex | SHA-256 of the gateway's DER leaf certificate | `VerifiedP2pAdvert::tls_pin_sha256` |

Before this change every advert carrying either field was refused. `tests/advert_fields_vectors.rs` replays P2P-AI's
shared vectors (`tests/vectors/p2p-ai-advert-fields.json`, copied unchanged and credited in `CREDITS.md`).

## 3. How it is secure

| Threat | Control | Reference |
|---|---|---|
| Anyone on a compose network calls the backend | Bearer token on every route but `/health`, compared in constant time over SHA-256 digests | CWE-306, CWE-208, NIST IA-2 |
| Token visible in the process list or logs | Read from a file only (a regular file, not a link, at most 4 KiB, at least 32 bytes without spaces); `Debug` output and errors leave it out | CWE-214, CWE-59, CWE-532 |
| Exposing an unauthenticated proxy beyond the machine | **Changed for everyone:** a non-loopback `--host` is refused unless the profile with its token is on | NIST SC-7, CWE-668 |
| One caller reads another's memories, artifacts, tools or graph | Deny-by-default route list; caller-chosen session ids replaced by server-made random ones; request `tools` compiled in memory only and never written to SQLite | CWE-639, CWE-330, NIST AC-3 |
| Rewritten tool name routes a call to the wrong OS copy | Bijective `<copy>.<toolkit>.<tool>` ↔ `<copy>.<toolkit>:<tool>` mapping; unknown prefixes passed through byte-identical; `p2p.stage` validated strictly | CWE-706, CWE-20 |
| A remote caller reads the owner's databases through a chat | Named databases refused, automatic ones off, whatever the caller sends | CWE-200, NIST AC-3 |
| The backend runs tools for a remote caller | Tool and workflow execution routes do not exist in the profile | NIST AC-6 |
| Resource exhaustion | Body, reply-length, request-tool (`<= 256`) and concurrency caps | CWE-400, CWE-770 |
| Pulls without TLS checks | `insecure: true` refused; only a checked model name and `stream` are forwarded | CWE-295 |

## 4. How to use it

```bash
# A token in a file readable only by the service account
umask 077; head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n' > /etc/nexus/p2p-token

nexus-proxy --profile p2p-ai --p2p-token-file /etc/nexus/p2p-token --host 0.0.0.0 \
  --p2p-max-tokens 4096 --p2p-max-concurrent 8 --p2p-max-body-bytes 4194304

nexus-runtime serve --profile p2p-ai --p2p-token-file /etc/nexus/p2p-token --host 0.0.0.0 --models-dir ./models

# The node checks the handshake
curl -s -H "Authorization: Bearer $(cat /etc/nexus/p2p-token)" http://backend:11435/nexus/p2p/profile
```

| Flag | Environment | Default | Allowed | Meaning |
|---|---|---|---|---|
| `--profile` | `NEXUS_PROFILE` | off | `p2p-ai` | turns the profile on |
| `--p2p-token-file` | `NEXUS_P2P_TOKEN_FILE` | none (required with the profile) | path to a regular file | the bearer token |
| `--p2p-max-body-bytes` | `NEXUS_P2P_MAX_BODY_BYTES` | 4194304 | 1024 to 67108864 | largest request body |
| `--p2p-max-tokens` | `NEXUS_P2P_MAX_TOKENS` | 4096 | 1 to 131072 | largest `max_tokens` / `num_predict` |
| `--p2p-max-concurrent` | `NEXUS_P2P_MAX_CONCURRENT` | 8 | 1 to 256 | requests at once |
| `--p2p-media` | `NEXUS_P2P_MEDIA` | off | runtime only; needs `--profile p2p-ai` | also serve the media routes a provider node needs (below) |

### Media jobs for a provider node (`--p2p-media`, 2026-12-26)

A P2P-AI node takes picture, speech, music and [media tool](./media-tools.md) jobs from its gateway. Without this flag
the profile answers 404 to all of them, so before 2026-12-26 such a job could not work against a runtime in this profile.

With the flag the profile also serves `/v1/nexus/production/signing-key`, `/v1/nexus/image/generate`,
`/v1/audio/speech`, `/v1/nexus/audio/generate`, `/v1/nexus/video/generate`, `/v1/nexus/media/tools` and
`/v1/nexus/media/flow/{run,cancel,jobs/{id}}`, and the largest request body is at least 23 MiB so a job's files fit.

- A media flow in the profile must carry every file inside the request and ask for results that are not kept
  (`"keep": false`). Anything else answers 403, so a caller cannot read or add files in this computer's media store
  (CWE-639).
- Picture, speech and music requests still store their results in this computer's media folder, as they do without the
  profile. Empty that folder from time to time on a provider's computer.
- These routes ask for `NEXUS_MANAGEMENT_TOKEN` when one is set, and a node does not send it. Leave it unset for a
  runtime that serves a node; the profile's own token still protects every route.

Use TLS (a reverse proxy or the node's own transport) on any network you do not control; the profile adds
authentication, not encryption.

## 5. Dependencies

No new third-party crate. `nexus-p2p-profile` uses the workspace's pinned `axum` 0.7.9, `serde`, `serde_json`, `sha2` and
`hex`; the advisory scan of the workspace lockfile is recorded with this change (see section 8).

## 6. Limitations and known risks

- **Stage filtering scope (`NX-P4`)**: when `p2p.stage` is supplied on `nexus-proxy`, request `tools` are filtered to the stage's `copies` and ranked into top-k in-memory ToolCard engrams; without `p2p.stage`, all request `tools` are forwarded unchanged so existing OpenAI/Ollama callers keep exact parity.
- **C1 storage**: anything the proxy stores for a session (for example failure records or task-graph rows) stays
  under that request's fresh session id in the state file until pruned; no route can read it in the profile, and request `tools` never touch SQLite, but
  the file holds session metadata. Use a state file per node and
  prune it, or a temporary file.
- The conformance cases are written from the design's table; the P2P-AI-Gateways conformance suite itself is not
  in this workspace and has not been run against these servers.
- A request without a reply limit gets the model server's own default, not `--p2p-max-tokens`. P2P-AI gateways always
  send one.
- No TLS in the services themselves.

## 7. Troubleshooting

| Error | Cause and fix |
|---|---|
| `--profile p2p-ai needs --p2p-token-file` | give the token file |
| `the P2P-AI token must be at least 32 bytes without spaces` | make a longer token |
| `this server binds only to loopback unless --profile p2p-ai is on with a token file` | bind 127.0.0.1, or turn the profile on |
| HTTP 401 | missing or wrong `Authorization: Bearer` |
| HTTP 404 `not available in the p2p-ai profile` | the route is not one a node uses; for media jobs add `--p2p-media` |
| HTTP 413 / 400 / 503 | body, `max_tokens` or concurrency limit; raise the flag if the node needs more |
| HTTP 400 `databases of this computer are not available in the p2p-ai profile` | leave out `nexus_catdb` and `nexus_nxdb` |

## 8. Test evidence

- 2026-12-22 reply limit in the runtime and the owner's databases, on real binaries: [`2026-12-22_184833Z_runtime_9126202`](../../HistoryTest/runs/2026-12-22_184833Z_runtime_9126202/RUN.md)
- 2026-12-01 advert fields `offers` / `tls_pin_sha256`: [`2026-12-01_053313Z_p2p-profile_e697b99`](../../HistoryTest/runs/2026-12-01_053313Z_p2p-profile_e697b99/RUN.md)

| Check | Runs |
|---|---|
| Proxy, runtime, profile and store tests (168 passed, 3 ignored), including both conformance tests | [`2026-11-24_093008Z_proxy_822a5ce`](../../HistoryTest/runs/2026-11-24_093008Z_proxy_822a5ce/RUN.md) |
| MCP gateway suite with the approval tests (106 passed) | [`2026-11-24_093027Z_mcp-gateway_822a5ce`](../../HistoryTest/runs/2026-11-24_093027Z_mcp-gateway_822a5ce/RUN.md) |
| Scans: hidden characters, OSV, gitleaks, ignore list, archive (all pass) | [`2026-11-24_093044Z_security-scan_822a5ce`](../../HistoryTest/runs/2026-11-24_093044Z_security-scan_822a5ce/RUN.md), [`2026-11-24_093046Z_security-scan_822a5ce`](../../HistoryTest/runs/2026-11-24_093046Z_security-scan_822a5ce/RUN.md), [`2026-11-24_093056Z_security-scan_822a5ce`](../../HistoryTest/runs/2026-11-24_093056Z_security-scan_822a5ce/RUN.md), [`2026-11-24_093119Z_history-test_822a5ce`](../../HistoryTest/runs/2026-11-24_093119Z_history-test_822a5ce/RUN.md) |
