# A2A client (`nexus a2a`, plan A2A-2, opt-in)

Code: `claude-rust/core/src/a2a_client.rs`; command dispatch in `claude-rust/core/src/bin/nexus.rs`. Tests: unit
tests in the module (including a card signed by the Go gateway, fixture
`claude-rust/core/tests/fixtures/a2a/go_card.json`) and `claude-rust/core/tests/a2a_client_e2e.rs`. Command
reference: [nexus-a2a.md](../commands/nexus-a2a.md). Design record and owner decisions D1-D8:
[a2a-protocol-support.md](a2a-protocol-support.md).

Desktop entries (built 2026-12-22): **Develop › Agents & swarm › Outside agents (A2A)** in NEXUS Desktop
(`claude-ui/src/components/develop/OutsideAgents.tsx`) over bridge methods `a2a.list`, `a2a.agent`,
`a2a.directory`, `a2a.task` (`claude-rust/core/src/a2a_bridge.rs`), sharing the same allow-list file as the terminal.

Security references (CWE-345, CWE-347, CWE-918, CWE-522, CWE-532, CWE-150, CWE-74, CWE-400; NIST SC-7, SC-8, SC-13,
CM-7; OWASP LLM01) are explained in section 3.

## 1. Overview

[Agent2Agent (A2A)](https://a2a-protocol.org/) 1.0 is the open protocol (Linux Foundation, Apache-2.0) that lets
agents from different vendors hand each other tasks. On 2026-12-21 the owner chose "Full core opt in": A2A support
across the core, off by default, with NEXUS's own protocols staying the default.

`nexus a2a` is the client half. It lets a person hand a task to an outside agent that speaks A2A (another vendor's
agent, or a NEXUS P2P gateway with `GATEWAY_A2A=true`), follow it, cancel it, and answer the write questions the
agent raises, from the terminal. The server half lives in nexus-p2p-network (`docs/features/a2a-server.md` there).

## 2. How it works

```mermaid
sequenceDiagram
    participant P as Person (terminal)
    participant N as nexus a2a
    participant R as Local runtime
    participant A as Allow-listed agent
    P->>N: nexus a2a send gw "TASK"
    N->>N: NEXUS_A2A_CLIENT=1? agent on the allow-list?
    N->>R: GET /v1/nexus/offline
    R-->>N: offline_mode: false (anything else = refuse)
    N->>A: GET Agent Card
    N->>N: JWS EdDSA signature over RFC 8785 card, pinned key, JSON-RPC address on the card host
    N->>A: POST JSON-RPC SendMessage (A2A-Version: 1.0, Bearer from NEXUS_A2A_TOKEN_*)
    A-->>N: Task (INPUT_REQUIRED with a write question, or COMPLETED with the answer)
    N-->>P: cleaned text, labelled untrusted, the approve command for a write question
```

- **Allow-list** `<data>/a2a/agents.json` (version 1): `{name, card_url, key, token_env}` per agent, at most 64.
  An agent joins only after its card verifies with the key the person gives.
- **Card check** on every call: the card is fetched again and must carry a JWS signature (A2A 1.0 section 8.4,
  `alg: EdDSA`) that verifies over `protected + "." + base64url(JCS(card without "signatures"))` with the pinned key.
  The RFC 8785 canonical form is computed here, so key order and whitespace in transit do not matter. Interop with
  the Go gateway's signer is tested with a real Go-signed card.
- **Calls** go to the card's A2A 1.0 JSON-RPC interface, which must be on the card's own scheme, host and port.
- **Write questions**: a NEXUS gateway pauses a run before each write and reports `TASK_STATE_INPUT_REQUIRED` with
  the tool, arguments and their SHA-256. The client shows them and the exact `nexus a2a approve|reject` command; the
  decision carries the digest, so it applies only to those arguments.

## 3. How it is secure

| Threat | Control | Standard |
|---|---|---|
| A2A traffic when the person has not chosen it | Network commands need `NEXUS_A2A_CLIENT=1` | CISA Secure by Design, NIST CM-7, CWE-1188 |
| Traffic in Offline Mode | The runtime must answer `offline_mode: false`; unreachable or unclear = refuse | NIST SC-7 |
| Spoofed, altered or redirected Agent Card | Pinned Ed25519 key per agent; EdDSA only (no `none`); card fetched and checked on every call; no redirects | CWE-345, CWE-347, CWE-601, NIST SC-8, SC-13 |
| Card sending the token elsewhere | JSON-RPC address must be on the card's host; https only (http only on this computer); certificate checks on | CWE-918, CWE-319, CWE-295 |
| Token theft from files or logs | Tokens come from `NEXUS_A2A_TOKEN_*` variables at call time; only the name is saved; never printed | CWE-522, CWE-532, CWE-798 |
| An entry pointing at another secret | Token variable names must start with `NEXUS_A2A_TOKEN_` | CWE-522 |
| Terminal tricks and hidden text from the agent | Control, zero-width and bidi characters removed; lengths capped; text labelled untrusted | CWE-150, CWE-74 |
| Prompt injection from remote output | Remote text is only printed, never run or fed to a model by this command; suggested commands use only checked ids | OWASP LLM01, CWE-78 |
| Oversized answers, hung servers | 4 MiB answer cap read chunk by chunk; 90 s request timeout | CWE-400 |
| A tampered allow-list | Owner-only folder and file, atomic writes; any bad entry refuses the whole file | CWE-732, CWE-20 |
| Version confusion | `A2A-Version: 1.0` sent; only 1.0 interfaces used | owner decision D4 |
| The desktop window adding or approving on its own (desktop entries) | The window acts as the person: every add, adopt and approve is a click; adopting sends only hub, member id and name, and the core reads the address and key from the signed list itself; approve quotes the approval id and arguments digest shown; names, ids, actions and digests allow-listed before any work; no project, model or tool hints are sent from the window; `a2a.list` and remove work with A2A off, everything else is gated like the terminal | CWE-20, CWE-345, CWE-347, NIST AC-6, CM-7 |
| Forged or stale hub directory (A2A-4a) | Directory checked with the **hub's pinned** key, refused once expired or with more than 2 h validity; every entry re-checked; `adopt` also checks the member's own card with the listed key; the hub lists only approved `trusted` members | CWE-345, CWE-347, CWE-294, CWE-613, NIST AC-3 |

Not offered on purpose: push notifications (would need an inbound listener), coordinator threads over A2A (D7),
payments (D8). Following these controls does not by itself make a deployment compliant with any standard.

## 4. How to use it

See [nexus-a2a.md](../commands/nexus-a2a.md) for every flag. In short:

```sh
export NEXUS_A2A_CLIENT=1                      # and Offline Mode off in NEXUS Desktop or the runtime
nexus a2a add gw --card https://gw.example.org/.well-known/agent-card.json --key <64 hex> --token-env NEXUS_A2A_TOKEN_GW
export NEXUS_A2A_TOKEN_GW=...                  # from your secrets manager
nexus a2a send gw "Summarize the README" --project prj-123 --tools list_files,read_file
```

In NEXUS Desktop: start it with `NEXUS_A2A_CLIENT=1` (optionally `NEXUS_A2A_RUNTIME=http://127.0.0.1:PORT` when
the runtime is not on its default port; loopback only), open **Develop › Agents & swarm**, scroll to **Outside agents
(A2A)**: add an agent (name, card address, card key, optional token variable), or pick a hub and **Show members**
to adopt one; type a task and **Send task**; **Refresh**, **Cancel task**, **Approve this write** or **Reject**.
Tasks are sent without waiting; press **Refresh** to see progress.

## 5. Dependencies

| Crate | Version | Purpose | CVE status |
|---|---|---|---|
| aws-lc-rs | =1.19.0 | Ed25519 signature check | Already in the build (rustls/reqwest provider); newly named directly. No advisory in RustSec for 1.19.0 as of 2026-12-21 (`cargo audit` recommended in CI). |
| reqwest | =0.13.5 | https client | already pinned |
| base64, serde_json, url, getrandom | pinned in the workspace | encoding, JSON, address checks, message ids | already pinned |

No A2A SDK is used (the official Rust crates were young single-author 0.x releases on 2026-12-21).

## 6. Limitations and known risks

- Desktop entries show one task at a time and do not poll; the person presses **Refresh**. The IDE/ADE dispatch (A2A-3) is
  built in nexus-p2p-ide (`docs/features/a2a-dispatch.md`).
- A hub directory (A2A-4a) vouches only that an approved, trusted member published that card and key; adopting is
  the person's choice and inherits trust in the hub's operator.
- JSON-RPC binding only; no streaming in the client (it waits, bounded by the agent).
- The person must get the agent's key from its operator out of band; a wrong key the person types is trusted.
- Only text parts are sent; files go through the agent's own upload routes.

## 7. Troubleshooting

| Message | Fix |
|---|---|
| `A2A is off; set NEXUS_A2A_CLIENT=1` | Set the variable. |
| `Offline Mode is on, or the NEXUS runtime cannot be asked` | Start the runtime and turn Offline Mode off, or pass `--runtime` with its address. |
| `the Agent Card is not signed with the pinned key` | Wrong key, or the card was replaced; check the key with the agent's operator. |
| `the card's JSON-RPC address is not on the card's own host` | The agent publishes its API elsewhere; ask its operator to serve the card from the same host. |
| `set NEXUS_A2A_TOKEN_X to the agent's token` | Export the variable named in the entry. |
| `the agent refused (-32009)` | The agent does not speak A2A 1.0. |
| `the hub's directory answered HTTP 404` | The hub does not run `GATEWAY_A2A_DIRECTORY=true`, or it is not a federation hub. |
| `the directory is expired or not yet valid` | Check this computer's clock; the hub signs directories valid for one hour. |

## 8. Test evidence
- [2026-12-22_042001Z_desktop_dcab2d3](../../HistoryTest/runs/2026-12-22_042001Z_desktop_dcab2d3/RUN.md): ci.yml desktop job replay for the desktop entries: claude-ui typecheck,
  tests 616 + 42 passed, i18n check; `cargo test --locked -p claude-rust-core` lib 645 passed, including
  `bridge::tests::a2a_desktop_entries_gate_validate_and_round_trip` against a local signed agent and the parity check
  (120 bridge methods).

- [2026-12-21_040257Z_claude-rust_50fad37](../../HistoryTest/runs/2026-12-21_040257Z_claude-rust_50fad37/RUN.md): local replay of the ci.yml desktop job; `cargo test --locked -p
  claude-rust-core` passes, including the 9 A2A unit tests (Go-signed card interop) and `a2a_client_e2e`.
- [2026-12-21_040516Z_e2e_50fad37](../../HistoryTest/runs/2026-12-21_040516Z_e2e_50fad37/RUN.md): E2E suite validation and F-20 repo-rule checks (partial: F20-05 needs
  binaries not built in the cloud clone).
