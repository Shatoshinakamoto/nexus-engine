# ARTEX integration + native agent-safety hardening (ARX)

Status: **in progress** — native guardrail module and arm's-length ARTEX adapter built opt-in on `main` 2026-12-08.
Owner: thread "Plan bringing Artex into NEXUS and P2P-AI" (2026-12-08).

## 0. What ARTEX is, and what the owner asked

The owner found **ARTEX** and asked to bundle or port it into NEXUS Engine and possibly the
P2P-AI network. Investigation (2026-12-08):

- **All four links are one project.** `https://artex.lol/` is the marketing/demo site; the three
  GitHub repos — [`RuoJi6/ARTEX`](https://github.com/RuoJi6/ARTEX),
  [`baarai/artex`](https://github.com/baarai/artex),
  [`jiwoochris/artex-global`](https://github.com/jiwoochris/artex-global) — are variants/forks of
  each other (`artex-global` is an internationalized fork; `RuoJi6/ARTEX` carries a ChainReactors
  banner). They share an identical **AGPL-3.0** `LICENSE` (md5 `eb1e6478…`).
- **ARTEX is an autonomous, LLM-driven penetration-testing console** ("Autonomous Pentesting Console
  for AI Security Agents"). A planner decomposes an attack goal into intents; worker agents run real
  offensive tools against targets; findings are tied to the captured request/response that prove
  them. It is legitimate open-source security-research software — **offensive-security tooling**, not
  malware — with its own brakes (scope rules, approval gates, token/turn budgets, a target-noise
  governor, prompt-injection framing on tool output).

**Owner decisions (2026-12-08):**
1. Make ARTEX **usable from NEXUS Engine** for regular and open-source developers.
2. **Keep ARTEX out of the P2P-AI network** — no support in nodes or gateways. (Note: the
   *defensive* guardrail patterns were separately ported to P2P-AI; the ARTEX console is not.)
3. Independently reimplement ARTEX's **defensive agent-safety patterns** natively in NEXUS, opt-in.
4. (Later, 08:22–08:27Z) **Clean-room reimplement the orchestration capability** as NEXUS's own
   original code under NEXUS's own licence — bound hard to the guardrail, with mandatory
   authorized-scope assertion and **human approval for every offensive action** (no fully
   unattended autonomous attacks). Keep the arm's-length adapter and add an opt-in installer so
   both paths exist. Owner confirmed the gated "authorized console around developer-brought
   tooling, dry-run executor only" framing.

## 1. The AGPL-3.0 boundary (why arm's-length, not a port)

ARTEX is **AGPL-3.0**, a strong network copyleft. If NEXUS *copied or linked ARTEX source*, the
AGPL's copyleft would extend to NEXUS and oblige NEXUS (and anyone offering it over a network) to
release corresponding source under the AGPL. That conflicts with NEXUS's own Apache-2.0 / MIT
licensing and with the licence-routing work. Therefore:

- **No ARTEX code is vendored or linked into NEXUS.** Not a line.
- NEXUS talks to ARTEX **as a separate program over its own HTTP API**, which the developer installs
  and runs themselves. This is *mere aggregation* / communication between independent works at
  arm's length, so **NEXUS keeps its own licence**. ARTEX is a developer-supplied, developer-run
  **dependency**, credited as such (CREDITS.md).
- The adapter talks only to an endpoint the **developer** configured (loopback/private by intent);
  it is never reachable from, or configured by, the federation/P2P code.

This is the same boundary GPL/AGPL tools are normally integrated behind: ship a client, not the tool.

## 2. Scope and safety rules for the NEXUS-side adapter

- **Off by default.** Enabled only when the developer sets `NEXUS_ARTEX=1` **and** supplies an
  endpoint (`NEXUS_ARTEX_ENDPOINT`) and API token (`NEXUS_ARTEX_TOKEN`).
- **Authorized-use-only.** The adapter refuses to forward an engagement unless the developer has set
  `NEXUS_ARTEX_AUTHORIZED` to the engagement/authorization they hold; that assertion is stamped onto
  every forwarded task (`x_nexus_authorization`). NEXUS does not weaken ARTEX's own scope/approval
  gates — ARTEX remains authoritative for what runs.
- **Not in P2P-AI.** The adapter type is constructed only by an explicit, env-gated NEXUS-side
  route/CLI. It is deliberately absent from `nexus-p2p-core`, `nexus-p2pg` and the gateway code.
- **Secrets & transport.** The token is read from env/secrets, sent only as a bearer header, never
  logged (`Debug` is redacted); response bodies are read with a hard byte cap and a timeout; TLS
  verification is never disabled (CWE-522/532, CWE-400, CWE-918).

## 3. Native defensive agent-safety hardening (independent reimplementation)

NEXUS already has most of ARTEX's safety *primitives* in `crates/nexus-proxy/src/mcp_nx/`
(`approval`, `governor`, `frame` taint/injection framing, `audit`, `receipts`, `browser` egress
allow-list). The genuinely missing piece was a **run/engagement-level policy** that binds them into
one deny-by-default profile. Built as `mcp_nx::guardrail` (no ARTEX code; the *pattern* is credited):

- **Scope** — host suffix allow-list + filesystem-path prefix allow-list, deny by default; IP
  literals never in scope (SSRF/metadata defence, CWE-918); paths lexically normalized (CWE-22).
- **ArgvRules** — allowed command argv-prefixes, token-exact, deny by default (CWE-78).
- **RunBudget** — whole-run ceilings on turns, estimated tokens and side-effecting actions; fails
  closed; refused probes still cost a turn so a probing agent is bounded and recorded.
- **NoiseGovernor** — per-target token bucket so one in-scope host cannot be hammered.
- **SafetyProfile / GuardedRun** — the immutable policy plus live state and a **hash-chained,
  tamper-evident audit trail** (`verify_audit()`), one entry per decision (NIST AU-9/AU-10).

Opt-in: constructed by callers, never on the default request path.

## 3a. Clean-room native orchestrator (`mcp_nx::engagement`)

NEXUS's own original orchestration scaffolding — the authorized, **gated** console. Written
clean-room from the observed "plan → intents → workers → evidence-bound findings, with brakes"
shape; **no ARTEX source was read, translated or copied** (stated in the file header and
CREDITS). It is the workflow + safety envelope, not an attack toolkit:

- `EngagementSpec` (name, goal, **mandatory authorization attestation**, guardrail
  `SafetyProfile`). `Engagement::start` fails closed without the authorization and clamps the
  approval threshold so destructive actions are always gated.
- `Intent` carries a guardrail `Action` and an `OffensiveClass` (`Passive` recon vs `Active`
  intrusive). `propose_passive` runs non-intrusive steps the guardrail allows; it **refuses any
  `Active` intent** (`needs_human_approval`).
- `execute_active(intent, &HumanApproval, now)` is the only way an offensive step runs, and the
  `HumanApproval` argument is mandatory in the signature — **there is no unattended path**.
  `preview_active` lets a host show the person what would happen without executing.
- `Executor` trait is injected by the developer (their own tools, or their arm's-length ARTEX).
  NEXUS ships only `DryRunExecutor` (performs nothing). **No exploits, payloads, scanners,
  detection-evasion or mass-targeting are bundled.**
- `Finding`s are anchored to the guardrail's hash-chained audit sequence numbers.

"Full ARTEX-style capability" is realised by plugging the developer's tooling (or ARTEX) into
this gated harness; the human-approval gate is the only thing standing between it and full
autonomy, by design.

## 3b. Opt-in ARTEX installer (`artex::download_pinned`)

A helper that fetches the developer's **own** pinned ARTEX release from the fixed
`github.com/<repo>/releases/download/<tag>/<asset>` URL, byte-capped and over verified TLS, and
**verifies a required SHA-256** before returning the bytes (CWE-494 / NIST SI-7). Off unless
`NEXUS_ARTEX_INSTALL=1`; it never extracts or runs anything — installing and running ARTEX is the
developer's own step and responsibility.

## 4. Task list

| id | task | status |
|----|------|--------|
| ARX-1 | Identify ARTEX, licence, nature; decide approach | done |
| ARX-2 | `mcp_nx::guardrail` native run-level safety profile + audit trail | done — built on `main` |
| ARX-3 | `artex.rs` arm's-length adapter (env-gated, authorized-use-only, no AGPL code) | done — built on `main` |
| ARX-4 | Docs: this plan, feature pages, CREDITS, CHANGELOG, SECURITY-LOG | done — built on `main` |
| ARX-5 | Opt-in `/v1/nexus/artex/*` route + `nexus-artex` CLI for the adapter (behind `NEXUS_ARTEX=1`) | done — built on `main` |
| ARX-6 | Wire the guardrail into the tool-execute path as an opt-in gate (`mcp_nx::tool_gate`, `NEXUS_GUARDRAIL=1`) | done — built on `main` |
| ARX-7 | Adapter wire-up verified end-to-end over a real socket in-cloud (loopback HTTP double): bearer header, body shape, parse, byte cap, fail-closed non-2xx — `tests/artex_adapter_e2e.rs` | done in cloud (`tests/artex_adapter_e2e.rs`; live acceptance vs a real ARTEX = ARX-PC-1) |
| ARX-8 | `mcp_nx::engagement` clean-room gated orchestrator (dry-run executor; human approval for active steps) | done — built on `main` |
| ARX-9 | `artex::download_pinned` opt-in installer (pinned + SHA-256 verified; no auto-run) | done — built on `main` |
| ARX-10 | NEXUS Desktop "Agent security" panel over the adapter routes (status/health/engagement/findings; create is sensitive) | done — built on `main` |
| ARX-11 | Isolated AGPL-3.0 dependency record: pin + licence hash + boundary (`third_party/artex.UPSTREAM.json`, `third_party/licenses/artex-AGPL-3.0.txt`), upstream checker (`scripts/upstream/artex_upstream.py`), feature page `docs/features/artex-isolated-agpl.md`. No ARTEX source vendored/linked. | done — built on `main` |

Explicitly **out of scope / not planned:** any ARTEX support in P2P-AI nodes or gateways; any
offensive capability built into NEXUS itself; any vendoring of ARTEX source.

## 5. Dependencies & CVE status

- Adapter adds **no new third-party crate**: reuses `reqwest`, `serde_json`, `futures-util`, `thiserror`
  already pinned in `nexus-proxy/Cargo.toml`.
- Guardrail uses `std` + `serde_json` + `sha2`/`hex` (via `mcp_nx::sha256_hex`) only.
- ARTEX itself is **not a build dependency** — it is a runtime program the developer installs. Its own
  AGPL-3.0 code and transitive dependencies are the developer's responsibility; NEXUS never compiles
  or ships them. A developer enabling the adapter should run ARTEX's own `SECURITY.md` guidance and a
  dependency scan on their ARTEX install.

## 6. Limitations & known risks

- ARTEX drives real offensive tooling. The NEXUS adapter is a convenience client; **the developer is
  responsible for authorization and scope** on every engagement. The `NEXUS_ARTEX_AUTHORIZED` gate is
  an attestation, not a verification — it records intent, it does not prove authorization.
- The adapter is reached by the opt-in `/v1/nexus/artex/*` route and the `nexus-artex` CLI (ARX-5);
  live acceptance against a real developer-run ARTEX is ARX-PC-1 on the single-PC pass.
- `guardrail` scope is a **lexical** path check; callers that resolve symlinks must also pin the real
  path (noted in the module).
