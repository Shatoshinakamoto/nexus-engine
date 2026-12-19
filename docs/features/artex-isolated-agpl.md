# ARTEX as an isolated AGPL-3.0 dependency

> Supporting file: [`third_party/artex.UPSTREAM.json`](../../third_party/artex.UPSTREAM.json) ·
> Licence text: [`third_party/licenses/artex-AGPL-3.0.txt`](../../third_party/licenses/artex-AGPL-3.0.txt) ·
> Checker: [`commands/artex-upstream.md`](../commands/artex-upstream.md) ·
> Plan: [`roadmap/ARTEX-INTEGRATION-PLAN.md`](../roadmap/ARTEX-INTEGRATION-PLAN.md) (`ARX-11`) ·
> Adapter/guardrail: [`agent-guardrail.md`](./agent-guardrail.md)

## 1. Overview

[ARTEX](https://github.com/jiwoochris/artex-global) is an autonomous, LLM-multi-agent **penetration-testing**
system (Go backend + Next.js UI, PostgreSQL). The owner asked whether an *"isolated AGPL-licensed component"*
would give simpler licence requirements than the clean-room path NEXUS already shipped.

This page records the answer and the artifact that implements it: ARTEX is tracked as a **pinned, licence-isolated,
arm's-length** dependency. **No ARTEX source is vendored, linked or compiled into NEXUS Engine.** NEXUS keeps its
`Apache-2.0 OR MIT` licence and reaches a *developer-run* ARTEX only over its HTTP API.

### Honest note on "simpler"

AGPL-3.0 is the **heavier** licence, not the lighter one:

- It is strong copyleft — any **derivative work stays AGPL-3.0**; only ARTEX's own authors can relicense ARTEX.
  A native translation of ARTEX's source (for example Go → Rust) is a derivative work.
- §13 adds a **network clause**: if a modified ARTEX is offered to users over a network, its operator must offer
  those users the complete corresponding source of that modified ARTEX.

What an *isolated* component simplifies is only the **engineering**: ARTEX's own code could be reused directly
inside the isolated boundary without clean-room discipline. The trade is the AGPL obligations above, and the hard
requirement that the boundary stays a **separate program** — the moment AGPL code is linked or compiled into a
NEXUS crate, the copyleft reaches that crate and the whole linked program. Keeping ARTEX a separate process is what
lets the rest of NEXUS stay `Apache-2.0 OR MIT`.

## 2. How it works

```mermaid
flowchart LR
  subgraph NEXUS["NEXUS Engine (Apache-2.0 OR MIT)"]
    A["nexus-proxy artex.rs<br/>arm's-length HTTP adapter"]
    G["mcp_nx::guardrail / engagement<br/>(clean-room gates, dry-run, approval)"]
    R["/v1/nexus/artex/* (NEXUS_ARTEX=1)"]
  end
  subgraph EXT["Developer-run ARTEX (AGPL-3.0) — separate program"]
    X["ARTEX server<br/>loopback 127.0.0.1:8787"]
  end
  A -- "HTTP, bearer, loopback" --> X
  R --> A
  A --> G
  P["third_party/artex.UPSTREAM.json<br/>pin + licence hash + boundary"] -. "tracked by" .- S["scripts/upstream/artex_upstream.py"]
```

- **Pin record** `third_party/artex.UPSTREAM.json` (schema `nexus-upstream-pin/v1`, same as `basalt.UPSTREAM.json`)
  records the upstream URL, the pinned commit, the AGPL-3.0 LICENSE SHA-256, the isolation rule, the §13 note, and
  the `reimplemented` list (what was built clean-room and under which licence).
- **Licence text** `third_party/licenses/artex-AGPL-3.0.txt` is ARTEX's `LICENSE` copied **unchanged**, under an
  `Attribution:` header, so the AGPL terms travel with every NEXUS release archive.
- **Checker** `scripts/upstream/artex_upstream.py` compares the pin with upstream main and verifies the LICENSE
  hash on every run. It never copies ARTEX code into NEXUS.
- **Runtime** is unchanged: the existing opt-in `artex.rs` adapter, `/v1/nexus/artex/*` routes, `nexus-artex` CLI
  and the Desktop "Agent security" panel talk to a developer-run ARTEX. NEXUS never starts an offensive run itself.

## 3. How it is secure

| Concern | Control | Standard |
|---|---|---|
| Licence contamination of NEXUS (AGPL copyleft) | ARTEX is a separate program; nothing vendored/linked/compiled; `isolation.vendored=false`, `linked_or_compiled=false` recorded and unit-tested | NIST SA-4, CM-3; SPDX `AGPL-3.0-only` tracked |
| Silent upstream relicensing | LICENSE SHA-256 pinned and re-checked on every `status`/`pin`; `pin` refuses to move across a licence change (exit 3) | NIST CM-3 (human review), CWE-494 (download integrity) |
| Supply-chain drift | Exact 40-hex commit pin; blob-less read-only clone of a constant URL | NIST SP 800-161, SLSA source integrity |
| SSRF / command injection in the checker | Constant upstream URL (never from input); git run as an argv vector, no shell; `--commit` allow-listed to `^[0-9a-f]{40}$` | CWE-918, CWE-78, CWE-20 |
| Terminal/log injection from untrusted commit text | Control characters stripped before printing | CWE-117 |
| Turnkey autonomous offence | ARTEX's autonomous engine is **not** reimplemented in NEXUS; NEXUS's own gates (dry-run default, human approval on every offensive action, no bundled exploits/payloads/evasion/mass-targeting) are independent and unchanged | NIST AC-6, SI-10; OWASP ASVS V1 |
| Exposure of a developer-run ARTEX | Adapter targets loopback by default; ARTEX's own `-addr` defaults to `127.0.0.1:8787`; bearer token redacted, bodies byte-capped, fail-closed on non-2xx | CWE-200, CWE-522, CWE-400 |

**Threat model (STRIDE, briefly).** The trust boundary is the HTTP hop from NEXUS to a developer-run ARTEX, and
the supply-chain boundary at the pin. *Tampering/Elevation:* a relicensed or moved upstream is caught by the hash
check; a derivative-work mistake is prevented by the "separate program" rule. *Information disclosure:* tokens and
bodies are redacted/capped; ARTEX binds loopback. *Repudiation:* engagements are audited by `mcp_nx::guardrail`.
Offensive execution authority never leaves the developer, who attests authorization per engagement.

## 4. How to use it

Check the pin against upstream (read-only, no changes):

```bash
python3 scripts/upstream/artex_upstream.py status            # text report; exit 1 if new commits, 3 if LICENSE changed
python3 scripts/upstream/artex_upstream.py --json status
```

Move the pin to a reviewed commit (only after reading any new AGPL terms):

```bash
python3 scripts/upstream/artex_upstream.py pin               # to current upstream main
python3 scripts/upstream/artex_upstream.py pin --commit <40-hex>
```

Running ARTEX itself stays the developer's responsibility (install it, run it on loopback, then enable the NEXUS
adapter with `NEXUS_ARTEX=1`); see [`commands/nexus-artex.md`](../commands/nexus-artex.md).

## 5. Dependencies

| Name | Version / pin | Purpose | CVE check |
|---|---|---|---|
| ARTEX (`jiwoochris/artex-global`; canonical `Autumn-27/ARTEX`) | commit `06b36d72…`, AGPL-3.0 | External pentest program reached arm's-length; **not** a build dependency | Developer's responsibility on their ARTEX install; NEXUS compiles none of it |
| Python 3.10+ std lib + `git` 2.20+ | — | The checker only | No third-party packages added (checked 2026-12-19) |

NEXUS adds **no new crate** for this work.

## 6. Limitations & known risks

- The pin tracks `jiwoochris/artex-global` because the canonical `Autumn-27/ARTEX` was reported inaccessible
  (2026-10). If the canonical repo returns, review and re-pin.
- The checker verifies the `LICENSE` file hash; it does not diff every source file. Porting ARTEX source into NEXUS
  is **out of scope by policy** (it would relicense NEXUS), so there is deliberately no "take"/vendor step.
- "Isolated AGPL" does not reduce legal obligations; it contains them. Any public release that *bundles* ARTEX
  (for example a combined installer) would still trigger AGPL distribution and §13 duties for that bundle — get
  legal review before shipping such a bundle.

## 7. Troubleshooting

| Symptom | Cause | Fix |
|---|---|---|
| `status` exits 3, "LICENSE CHANGED" | Upstream changed its licence file | Read the new terms before `pin`; `pin` will refuse until reviewed |
| `error: --commit must be a 40-hex commit id` | Bad `--commit` value | Pass a full 40-hex commit id |
| `git clone failed` | No network / proxy | The checker needs outbound HTTPS to GitHub; run where that is allowed |

## 8. Test evidence

`scripts/upstream/test_artex_upstream.py` (7 tests: up-to-date, new-commit exit 1, licence-change exit 3, commit
allow-list, licence-change pin refusal, control-char stripping, committed pin-record shape). Archived under
`HistoryTest/runs/` for this change.
