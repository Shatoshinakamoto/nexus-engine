# RustyFiles MCP, Loop Engineering, Crypto Network & P2P Sync Plan (`RLC-*`)

**Date:** 2026-12-18  
**Status:** Active Implementation (`RLC-01`..`RLC-06` implemented and tested in `nexus-proxy` + `claude-ui`; `RLC-07`..`RLC-10` core implemented in `nexus-p2p-network`, bundled sync/UI pending)  
**Scope:** `nexus-engine` (`claude-ui`, `claude-rust`, `crates/nexus-runtime`, `crates/nexus-proxy`, `mcp-gateway`, bundled `nexus-p2p-network`), cross-linked with `nexus-p2p-network/docs/roadmap/POLYGLOT-ZEROTRUST-CRYPTO-RUSTYFILES-LOOP-PLAN.md`.

---

## 0. Executive Summary

This document captures the `nexus-engine` side of the 2026-12-18 architectural expansion:

1. **Native RustyFiles Fork & Cross-Platform Execution MCP (`RLC-FS-*`)**: Bundle our customized fork of [`gelenmedya/rustyfiles`](https://github.com/gelenmedya/rustyfiles) (MIT) as an internal binary MCP toolkit replacing `npx @modelcontextprotocol/server-filesystem` and separate `windows-exec`/`exec` servers, with recursive folder access controls (`read-only`, `write-only`, `read-write`, `exec-allowed`, `denied`) configurable in RustyFiles Explorer **and** displayed inside `nexus-engine` (`claude-ui` MCP Studio).
2. **Loop Engineering, Ralph Loop & LoopTroop (`RLC-LOOP-*`)**: Upgrade `nexus-engine`'s Develop / Coordinator Workflows (`CWF`) and `claude-ui` with fresh-context Ralph-Loop iterations, `STATE.md` external memory, LLM-Council multi-model planning, Maker/Checker sub-agents, isolated Git worktree execution, Kanban human-gate review, and `loop-init` / `loop-audit` / `loop-cost` guardrails.
3. **ZettaBlock / Kite AI-Inspired Crypto & Dual-Ledger Integration (`RLC-PAY-*`)**: Align `nexus-engine` with [ZettaBlock / Kite AI](https://zettablock.com/) patterns (12+ chains, `<100ms` low-latency APIs, Agent Passports with spending caps, x402/MCP payment rails) so `nexus-engine` can route to/from crypto-enabled `nexus-p2p-network` peers and display dual-ledger (Internal Credits + Crypto/Blockchain Receipts) state.
4. **Bundled `nexus-p2p-network` Sync & Polyglot Zero-Trust Fallbacks (`RLC-SYNC-*`)**: Track the upcoming synchronization of `nexus-engine`'s bundled `nexus-p2p-network` copy once `nexus-p2p-network` implements the new desktop displays, RustyFiles MCP option, dual-ledger crypto payments, and polyglot zero-trust centralized/decentralized fallback ladders.

---

## 1. Native RustyFiles MCP Toolkit & `claude-ui` Display (`RLC-FS-*`)

### 1.1 Motivation
- Today's LLMs frequently fail on `@modelcontextprotocol/server-filesystem` due to rigid path sanitization/parsing edge cases and lack of native process execution, causing models to fall back to writing ad-hoc scripts to edit files.
- Bundling our own MIT-licensed Rust binary fork of `rustyfiles` gives `nexus-engine` a fast, non-freezing file explorer + headless MCP server with unified filesystem and cross-platform (`Windows`, `macOS`, `Linux`) execution.

### 1.2 Design in `nexus-engine`
- **MCP Studio (`claude-ui`) Display:** Add a **Filesystem & Exec Policy** panel in `claude-ui` (Tools / MCP Studio) that reads/writes the RustyFiles MCP policy manifest:
  - Tree view of allowed root folders and recursive subfolder overrides (`read-only`, `write-only`, `read-write`, `exec-allowed`, `denied`).
  - Toggle to launch or attach to the bundled RustyFiles Explorer UI, or configure everything directly inside `claude-ui` without opening the external explorer.
- **Native Execution & `nexus-proxy` Policy:**
  - Single binary handles both file operations (atomic write, structured patch, search, hash) and cross-platform command execution, eliminating separate `windows-exec`/`exec` MCP servers.
  - Enforces `nexus-proxy` / `mcp_nx::guardrail` deny-by-default rules, CWE-22 canonicalization, and optional `p2p-nativebox` / `seccomp` / Job Object sandboxing.

---

## 2. Loop Engineering, Ralph Loop & LoopTroop (`RLC-LOOP-*`)

Drawing from [`cursor/plugins/ralph-loop`](https://github.com/cursor/plugins/tree/main/ralph-loop), [`looptroop-ai/LoopTroop`](https://github.com/looptroop-ai/LoopTroop), and [`cobusgreyling/loop-engineering`](https://github.com/cobusgreyling/loop-engineering) ([docs](https://cobusgreyling.github.io/loop-engineering/#start)):

- **Fresh-Context Ralph-Loop Engine:** Each iteration spins up a clean context window seeded only with `STATE.md`, git status/diff, and targeted test/compiler failure logs—preventing context rot on long-horizon coding tasks.
- **LLM-Council + Maker/Checker Split:** Multi-model council drafts the plan; Maker agents implement inside isolated Git worktrees; Checker agents run `cargo check` / `tsc` / tests / `clippy` independently before promoting to the Kanban human-review column.
- **Loop CLI & Telemetry (`loop-init`, `loop-audit`, `loop-cost`):** Track token spend, iteration count, and stall detection per worktree, integrating with `claude-ui` Develop Threads & Queue.

---

## 3. Multi-Chain Crypto Ecosystem & Dual-Ledger Integration (`RLC-PAY-*`)

- **12+ Public Chains & 12 Public Exchanges (No External ZettaBlock Service):** Support 12+ public blockchains and 12 public crypto exchanges natively with `<100ms` local/edge caching for usage receipts and attribution records.
- **Free Without Wallet, Auto-Pay & Post-Session Settlement:** Users can use free services without connecting a wallet, toggle auto-payments on/off, confirm purchase agreements, and settle accumulated session usage at session end for lower total fees.
- **Automatic Payment-Type Pairing & Distribution:** Pair consumers and providers by mutually accepted payment types, chains, and exchanges, and automatically distribute session payouts across model/tool/relay contributors.
- **Dual-Ledger Support:**
  - **Internal Credit Ledger:** Preserve the existing offer/earn/redeem credit model where provider and end-user each hold their own verifiable copy.
  - **Crypto & Blockchain Receipts:** Add opt-in Agent Passport wallets (per-agent spending caps, x402/MCP payment headers) and dual receipts (co-signed P2P ledger receipt + on-chain settlement receipt) for renting/earning crypto on `nexus-p2p-network`.

---

## 4. Bundled `nexus-p2p-network` Sync & Polyglot Zero-Trust Fallbacks (`RLC-SYNC-*`)

- **Sync Plan:** `nexus-engine` currently bundles a snapshot of `nexus-p2p-network` (`docs/architecture/p2p-ai-porting-and-orchestration-plan.md`). Once `nexus-p2p-network` implements its new desktop displays, RustyFiles MCP option, crypto/dual-ledger system, and polyglot zero-trust centralized + decentralized fallback ladders, `nexus-engine` will:
  1. Re-sync the bundled `nexus-p2p-network` components (`p2p_desktop_core`, Go gateway/node, decentralized protocol).
  2. Surface the polyglot transport-ladder status (Centralized: `HTTP/3 QUIC` / `HTTPS` / `WSS` / `gRPC` / `SSE` + `Redis`/`PG`/`SQLite-WAL`/`CRDT`; Decentralized: `DHT` / `mDNS` / `Chain-registry` / `Nostr` / `PEX` + `QUIC`/`WebRTC`/`TURN`/`Gossip`/`Onion`) inside `claude-ui`.

---

## 5. Planned Milestones (`RLC-01`..`RLC-10`)

| ID | Area | Milestone | Status |
|---|---|---|---|
| `RLC-01` | RustyFiles MCP | Native RustyFiles MCP engine with recursive folder permissions (`Denied`/`ReadOnly`/`WriteOnly`/`ReadWrite`/`ExecAllowed`), CWE-22/CWE-367 guards, stdio/HTTP routes (`crates/nexus-proxy/src/mcp_nx/rustyfiles.rs`, `routes/rustyfiles.rs`) | Done |
| `RLC-02` | RustyFiles MCP | Cross-platform native `exec` tool (Windows/macOS/Linux) with timeout/output caps & policy gating replacing `windows-exec`/`exec` (`crates/nexus-proxy/src/mcp_nx/rustyfiles.rs`) | Done |
| `RLC-03` | `claude-ui` | Filesystem & Exec Policy display panel mounted in `claude-ui` Tools / MCP Studio (`claude-ui/src/components/RustyFilesPolicyPanel.tsx`, `views/Tools.tsx`) | Done |
| `RLC-04` | Loop Engineering | Ralph-Loop fresh-context runner + `STATE.md` checkpointing (`crates/nexus-proxy/src/mcp_nx/loop_engine.rs`, `routes/loop_engine.rs`) | Done |
| `RLC-05` | Loop Engineering | Isolated Git worktree tracking, LLM-Council planning, Maker/Checker split, Kanban human gate & payment/rate-filter modes (`loop_engine.rs`, `LoopEnginePanel.tsx` in `views/Workflows.tsx`) | Done |
| `RLC-06` | Loop Engineering | `loop-init`, `loop-audit`, and `loop-cost` token/budget telemetry (`loop_engine.rs`, `routes/loop_engine.rs`) | Done |
| `RLC-07` | Crypto / Ledger | Integrate Agent Passport spending caps + x402/MCP payment headers in `nexus-proxy` (2026-12-26: the proxy checks the form and the caps and forwards the headers, see [the page](../features/x402-and-agent-passport.md); it verifies no signature. Open: proof verification and replay refusal at the payee, with `RLC-08` and `RLC-09`) | Partial |
| `RLC-08` | Crypto / Ledger | Add dual-ledger (Internal Credits + 12+ chain Crypto Receipts) viewer in `claude-ui` | Planned |
| `RLC-09` | P2P Sync | Re-sync bundled `nexus-p2p-network` once desktop/crypto/RustyFiles updates land upstream | Planned |
| `RLC-10` | Polyglot Network | Surface polyglot zero-trust centralized & decentralized fallback ladder telemetry in `claude-ui` | Planned |
