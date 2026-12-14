# Agent guardrail (`mcp_nx::guardrail`) and the ARTEX adapter

## 1. Overview

Two opt-in, defensive additions for autonomous agent runs in NEXUS Engine (2026-12-08):

- **`mcp_nx::guardrail`** — a run/engagement-level **deny-by-default safety profile** that an
  agent run is bound to, so every action it proposes (tool call, command, network connection,
  file read/write) is checked against one agreed scope and set of budgets *before* it happens,
  with a tamper-evident audit trail. It composes the existing MCP-NX primitives (approval,
  governor, taint framing, audit) into one coherent run-level policy — the piece that was
  missing.
- **`mcp_nx::engagement`** — a clean-room, guardrail-bound **authorized-engagement orchestrator**:
  the gated console (plan → intent → worker → findings) that runs an authorized pentest. Human
  approval is required for **every** offensive action; NEXUS ships only a dry-run executor and no
  offensive tooling. Off by default.
- **`artex` adapter + installer** — an **arm's-length** client that lets a developer drive their
  **own, separately installed** ARTEX pentesting console over ARTEX's HTTP API, plus an opt-in
  helper to download and SHA-256-verify the developer's own pinned ARTEX release. Off by default,
  authorized-use-only, and never part of the P2P-AI network.

Both are **inspired by** the open-source ARTEX console's "autonomy with brakes" and are
independent reimplementations; no ARTEX (AGPL-3.0) code is copied into NEXUS. See
[`../roadmap/ARTEX-INTEGRATION-PLAN.md`](../roadmap/ARTEX-INTEGRATION-PLAN.md) and
[`../../CREDITS.md`](../../CREDITS.md).

## 2. How it works

```mermaid
flowchart LR
  A[Agent proposes Action] --> G{GuardedRun.check}
  G -->|turn ceiling| L[Limit]
  G -->|scope / argv / tool-id| R[Refused]
  G -->|per-target rate| L
  G -->|token / side-effect budget| L
  G -->|at/above approval level| P[NeedsApproval -> approval.rs]
  G -->|all pass| OK[Allow]
  G --> AUD[(hash-chained audit entry)]
```

`SafetyProfile` is the immutable operator-authored policy: `scope` (host suffix allow-list +
filesystem-path prefix allow-list), `argv` (allowed command prefixes), `budget`
(`max_turns` / `max_tokens` / `max_side_effects`), `noise` (per-target token bucket) and
`approval_at` (the lowest side-effect level that needs a human yes). `GuardedRun::new(profile)`
holds the live budget, per-target buckets and the audit trail; `check(action, now_ms)` returns
`Allow` / `NeedsApproval` / `Refused` / `Limit` and appends one audit entry. `verify_audit()`
recomputes the chain to detect any edit, insert or reorder.

## 3. How it is secure

| Control | Standard |
|---|---|
| Deny by default: an action is allowed only if it matches scope **and** stays in budget; empty scope allows nothing | NIST AC-3 / AC-6, OWASP ASVS V1.2 / V5 |
| Authorization checked **before** resource accounting, so an out-of-scope call is reported, not billed/masked | NIST AC-3 |
| Network targets must be allow-listed hostnames; IP literals never qualify (metadata-endpoint / rebinding defence) | CWE-918 |
| Paths lexically normalized before the prefix check (`/root/../etc` judged as `/etc`) | CWE-22 |
| Exec matched against token-exact argv-prefixes; no shell, no re-parse | CWE-78 |
| Per-run turn/token/side-effect ceilings and per-target rate buckets; refused probes still cost a turn and are recorded | CWE-400 / CWE-770, NIST SC-5, AU-2 |
| Each audit entry carries the SHA-256 of the action and chains the previous entry's hash | NIST AU-9 / AU-10 |
| Side-effect level is operator/registry-owned, never taken from the model's request | OWASP LLM08 |
| ARTEX adapter: off unless `NEXUS_ARTEX=1` + endpoint + token + authorization assertion; token sent only as a bearer header, never logged; response bodies byte-capped; TLS verification kept | NIST AC-3, CWE-522 / CWE-532 / CWE-400 / CWE-918 |

Writing code to these standards is not a compliance certification; formal compliance needs an
assessment.

## 4. How to use it

### Guardrail
```rust
use nexus_proxy::mcp_nx::guardrail::*;

let mut profile = SafetyProfile::locked_down();          // deny everything to start
profile.scope.allow_host("*.staging.example.com")?;      // in-scope hosts
profile.scope.allow_root("/data/project")?;              // in-scope files
profile.argv.allow_prefix(&["git", "status"])?;          // allowed commands
profile.budget = BudgetCfg { max_turns: 200, max_tokens: 2_000_000, max_side_effects: 30 };
profile.approval_at = Level::Destructive;                // destructive needs a human yes

let mut run = GuardedRun::new(profile);
let v = run.check(&Action::Net { host: "api.staging.example.com".into(), port: 443 }, now_ms)?;
if v.is_allow() { /* perform the action */ }
// run.audit() is the append-only, verifiable decision trail.
```

### ARTEX adapter (developer opt-in)
```bash
export NEXUS_ARTEX=1
export NEXUS_ARTEX_ENDPOINT=http://127.0.0.1:8787   # your own ARTEX server
export NEXUS_ARTEX_TOKEN=...                          # from your secrets manager
export NEXUS_ARTEX_AUTHORIZED="engagement-1234"       # the authorization you hold
```
The adapter refuses to forward anything unless all four are set. You install and run ARTEX
yourself; NEXUS only talks to it.

### Opt-in route and CLI (ARX-5)

With `NEXUS_ARTEX=1`, the proxy mounts the adapter under `/v1/nexus/artex/*` (loopback, behind the
same management gate as `/v1/nexus/db` — foreign `Origin` → 403, `NEXUS_MANAGEMENT_TOKEN` → 401 if
set); otherwise every path there returns `404 artex_off`:

| Method + path | Does |
|---|---|
| `GET /v1/nexus/artex/status` | enabled + configured (no secrets) |
| `POST /v1/nexus/artex/health` | ping the developer's ARTEX |
| `POST /v1/nexus/artex/engagements` | create an engagement (`{name, goal, scope_targets[]}`); needs `NEXUS_ARTEX_AUTHORIZED` |
| `GET /v1/nexus/artex/findings` | read findings (read-only) |

The same thing from the terminal, via the `nexus-artex` binary (see
[`docs/commands/nexus-artex.md`](../commands/nexus-artex.md)):
```bash
nexus-artex status
nexus-artex health
nexus-artex engagement --name "web assess" --goal "assess staging" --target staging.example.com
nexus-artex findings
nexus-artex install --repo baarai/artex --tag v1.2.3 \
  --asset artex-linux-amd64.tar.gz --sha256 <hex> --out ./artex.tar.gz   # needs NEXUS_ARTEX_INSTALL=1
```
Both paths only forward to your own ARTEX; ARTEX owns scope and the human-approval gate on every
active step. Neither is exposed in the P2P-AI network.

The adapter fails closed on the upstream: any non-2xx HTTP status from ARTEX is turned into an error
*before* the body is parsed, and the error carries only the numeric status (never the upstream body),
so a 4xx/5xx is never read as success and an ARTEX error page cannot leak into ours (CWE-703,
CWE-209/CWE-200). Response bodies are byte-capped at `MAX_BODY` (4 MiB, CWE-400).

### Opt-in tool-path gate (ARX-6)

With `NEXUS_GUARDRAIL=1`, every `POST /nexus/tools/execute` call is first checked by
`mcp_nx::tool_gate` against a **per-session** `GuardedRun`: it enforces per-session usage budgets
and records a hash-chained audit entry for each call, then proceeds to the normal pipeline. Off by
default; when off the tool path is byte-for-byte unchanged.

It is deliberately narrow so it does not duplicate or fight the existing controls — the MCP
registry allow-list, the trusted side-effect level, and the approval-id flow stay authoritative for
*which* tools run and for real human approval. The gate adds, on top: (a) budgets and (b) audit. A
guardrail `NeedsApproval` verdict is treated as "proceed" (approval is enforced downstream); the
gate blocks only on a malformed tool id (`403`) or an exhausted budget (`403`, reason in the body).
The side-effect level used is the **trusted** one from the registry, never the request's
self-declared field. Budgets default generous-but-bounded and can be tightened with
`NEXUS_GUARDRAIL_MAX_TURNS` / `NEXUS_GUARDRAIL_MAX_TOKENS` / `NEXUS_GUARDRAIL_MAX_SIDE_EFFECTS`.

### Desktop panel (ARX-10)

NEXUS Desktop surfaces the adapter as an **Agent security** tab (`claude-ui/src/views/Artex.tsx`, Engine group,
badge *Experimental*). It is a thin view over the existing routes — it drives four allow-listed proxy actions and
holds no policy of its own:

| UI action | Route | Sensitive |
|---|---|---|
| `artexStatus` | `GET /v1/nexus/artex/status` | no |
| `artexHealth` | `POST /v1/nexus/artex/health` | no |
| `artexCreateEngagement` | `POST /v1/nexus/artex/engagements` | **yes** |
| `artexFindings` | `GET /v1/nexus/artex/findings` | no |

The panel shows whether the adapter is enabled and configured (never the token — `/status` returns no secrets),
pings the developer's ARTEX, creates an authorized engagement, and lists findings. When the proxy answers
`404 artex_off` (or reports `enabled: false`), the panel shows how to turn it on and does nothing else.

Security: `artexCreateEngagement` is in `SENSITIVE_PROXY_ACTIONS`, so the Tauri shell shows a native approval
dialog before the outbound call (deny-by-default, NIST AC-3; CWE-862); a declined dialog is surfaced, not retried.
The view adds a defence-in-depth guard — it refuses to send an engagement until the operator ticks an explicit
authorization confirmation — on top of the proxy's `NEXUS_ARTEX_AUTHORIZED` gate and ARTEX's own scope/approval
gates. The action name maps to a fixed path in both endpoint tables (`claude-ui/src/shared/endpoints.ts` and
`claude-rust/core/src/endpoints.rs`); no window input reaches the path (CWE-22, CWE-918) and only `name`, `goal` and
`scope_targets` are forwarded (CWE-915). The renderer never holds the ARTEX token. The browser preview shows honest
"Demo data" (no real ARTEX is connected), per the project's mock-audit rule.

## 5. Dependencies

| Name | Version | Purpose | CVE check |
|---|---|---|---|
| `reqwest` | workspace pin | ARTEX adapter HTTP client | existing pin; no new dep (2026-12-08) |
| `serde_json`, `sha2`/`hex`, `thiserror`, `futures-util` | workspace pins | JSON, hashing, errors, streaming | existing pins |
| **ARTEX** | AGPL-3.0, developer-supplied | external runtime program, **not** a build dependency | the developer scans their own install |

## 6. Limitations & known risks

- `guardrail` scope is a **lexical** path check; callers that follow symlinks must also pin the
  real path.
- `NEXUS_ARTEX_AUTHORIZED` records intent; it does not verify that authorization exists. The
  developer is responsible for authorization and scope on every engagement.
- NEXUS validates only the transport and the request shape; ARTEX's own scope and human-approval
  gates remain authoritative. Live behaviour against a real developer-run ARTEX is an owner-PC
  acceptance item (ARX-PC-1), since it needs the external AGPL tool.

## 7. Troubleshooting

- `artex adapter disabled` — set `NEXUS_ARTEX=1` and the endpoint/token vars.
- `authorization not asserted` — set `NEXUS_ARTEX_AUTHORIZED`.
- Guardrail `Refused { out_of_scope }` — add the host/root to `scope`; remember IP literals are
  never in scope.

## 8. Test evidence

Unit tests ship with the modules: `mcp_nx::guardrail::tests` (13), `artex::tests` (10) and
`routes::artex::tests` (2), `mcp_nx::engagement::tests` (8) and `mcp_nx::tool_gate::tests` (5), all
passing (`cargo test -p nexus-proxy --lib`, 2026-12-08).

An end-to-end socket test, `tests/artex_adapter_e2e.rs` (5 tests), drives `ArtexClient` against a
real loopback HTTP server over a TCP socket: it confirms the bearer header is sent (CWE-522), the
forwarded task body shape including the NEXUS authorization assertion, response parsing, the
`MAX_BODY` cap (CWE-400), and the fail-closed non-2xx path (CWE-703/CWE-209). Archived as
HistoryTest run `2026-12-08_100121Z_proxy_49fe7b4` (pass, 5/5).

The repo has no CI; live acceptance against a real developer-run ARTEX is listed as ARX-PC-1 on the
single-PC pass.
