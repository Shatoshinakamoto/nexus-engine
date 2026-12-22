# Held tool calls: "Ask me first" for MCP gateway tools (NTI-86)

Added 2026-12-12 by the thread "Plan native tools and integrations for NEXUS". Plan row `NTI-86` in
[`../roadmap/NATIVE-TOOLS-INTEGRATION-PLAN.md`](../roadmap/NATIVE-TOOLS-INTEGRATION-PLAN.md); the approval-surface
audit that asked for it is [`../research/nti69-approval-surfaces.md`](../research/nti69-approval-surfaces.md)
(rows 12, 14 and 15).

## 1. Overview

The MCP gateway can hold a tool call until the owner says yes (owner approvals, since 2026-11-24, see
[`mcp-gateway.md`](mcp-gateway.md#owner-approvals-since-2026-11-24)). Until now nothing in NEXUS Desktop could switch
that on or answer a held call: the gateway had the routes, but no screen used them. A destructive tool could not be
used through the desktop at all, because the proxy never granted destructive tools.

This change adds both halves:

- **Tools › Gateway** gets an **Ask me first** switch per allowed tool. Catalog tools marked `requires_approval`
  start with it on.
- **Activity › Held tool calls** lists the calls the gateway is holding, with the server, the tool and the whole
  arguments. **Decline** drops a call. **Review and run…** opens the app's native approval dialog, which shows the
  gateway's own record of the call, paged and never cut. Only **Run once** in that dialog approves.

The terminal agent's approval questions were fixed in the first half of NTI-86 (paged, never cut): see
[`nexus-agent-cli.md`](nexus-agent-cli.md).

## 2. How it works

```mermaid
sequenceDiagram
  participant A as Agent (through the proxy)
  participant G as MCP gateway
  participant W as Desktop window (Activity)
  participant S as Desktop shell (Rust core)
  participant D as Native dialog
  A->>G: POST /v1/tools/call (gateway token)
  G-->>A: 202 held, approval id
  W->>S: gatewayApprovals.list
  S->>G: GET /v1/approvals (approver token)
  G-->>S: pending calls
  S-->>W: calls (no token)
  W->>S: gatewayApprovals.decide {id, approve}
  S->>G: GET /v1/approvals (read the call again)
  S->>D: whole arguments, "Run once"
  D-->>S: person's answer
  S->>G: POST /v1/approvals/decide {id, decision}
  A->>G: same call again with approval_id
  G-->>A: runs once, only with exactly the approved arguments
```

- **Setting.** `mcp.approvalTools` in the desktop config (see
  [`../configuration/claude-desktop-json.md`](../configuration/claude-desktop-json.md#mcp)). Only ids that are also in
  `allowedTools` are kept, in `allowedTools` order. The key is left out when empty, so older configs and the frozen
  parity inputs stay the same.
- **Launch.** When the list is not empty, the gateway is started with `NEXUS_MCP_APPROVAL_TOOLS` (the list) and
  `NEXUS_MCP_APPROVER_TOKEN`, a second random token made by the supervisor for this session (32 bytes, hex, never
  equal to the gateway token). The proxy also gets `NEXUS_ALLOW_DESTRUCTIVE_TOOLS` for the destructive tools on the
  list, because each of their calls now waits for the person. The code is `launch.rs` (`approval_names`,
  `destructive_grants`, `approval_env`) and its TypeScript twin `claude-ui/src/shared/launch.ts`.
- **Bridge.** Two new methods, `gatewayApprovals.list` and `gatewayApprovals.decide`, in
  `claude-rust/core/src/gateway_approvals_bridge.rs`. The window never sees the approver token. A list is parsed field
  by field (`parse_held`: 32-hex ids, plain names, object arguments, finite times, status `pending`, at most 16
  entries) and refused whole on any surprise.
- **Approve.** The shell reads the call again from the gateway and builds the dialog from that record, not from the
  window's copy. **Run once** sends `approve`; **Cancel** sends `decline`, so the waiting agent learns at once; no
  answer leaves the call waiting until the gateway's own five-minute expiry.
- **Window.** `HeldToolCalls` in `claude-ui/src/views/Activity.tsx` polls every 3 seconds while Activity is open and
  shows "stops waiting in N min". Audit entries `gateway.approve` and `gateway.decline` appear in the Activity log;
  the arguments are not written to the log (a digest is).

- **Risk level.** The hold is independent of the tool's policy (Read only, Write, Destructive). A held Read only call
  never touches the proxy's answer cache: the 202 answer is not stored, and a call with an approval id skips the cache,
  so each held call needs its own yes.

## 3. How it is secure

| Threat | Control | Reference |
|---|---|---|
| The window, or script in it, approves a call | No bridge method approves by itself; approval happens only in the native dialog, after the person presses **Run once** | CWE-862, NIST AC-3, ASVS V4.1 |
| The approver token leaks to the window, the proxy or the agent | The token lives in the supervisor; only the gateway gets it, in its environment; bridge answers never contain it (tested) | CWE-200, CWE-522, NIST AC-5 (separation of duties) |
| The gateway token approves its own calls | The gateway requires a different token for `/v1/approvals` (401 otherwise); the launch refuses an approver token shorter than 32 bytes or equal to the gateway token | NIST AC-5, CWE-269 |
| The dialog shows something other than what runs | The dialog is built from the gateway's own record, read again at approve time; arguments are shown whole and paged (`describe::FULL`); the gateway binds an approval to a SHA-256 digest of server, tool and arguments and uses it once | CWE-451, CWE-345, CWE-294 |
| Spoofed names (control or bidi characters) | `plain_name` refuses control and bidirectional-override characters; names are capped at 200 characters | CWE-150, CWE-451 |
| Path or URL injection through an id | Ids must be exactly 32 lowercase hex characters before they reach a request body | CWE-20 |
| A large or hostile list | At most 16 entries (the gateway's own cap), a byte cap on the answer, a 10-second timeout | CWE-400, CWE-770 |
| Destructive tools reachable without a yes | `NEXUS_ALLOW_DESTRUCTIVE_TOOLS` is set only for destructive tools on the Ask me first list; removing one from the list is a sensitive change that asks for confirmation and makes the tool refused again | CWE-862, NIST CM-5 |
| A hold that silently does not apply | The gateway refuses to start when the list names a tool that is not allowed, or names one twice, so a typing mistake cannot leave a tool without its hold | CWE-20, CWE-636, NIST CM-6 |
| Repudiation | Each decline and each dialog answer is written to the audit log (action, target, decision, digest), not the arguments themselves | NIST AU-2, AU-3, CWE-532 |

## 4. How to use it

1. Open **Tools › Gateway**. Allow a tool, then switch **Ask me first** on for it. Only the catalog tools marked
   `requires_approval` start with it on: 3 of the 13 write tools in `registry/mcp-toolkits.json` on 2026-12-22
   (`fast_scan`, `fast_cuda_trace`, `fast_enable`). Switch it on yourself for the others. It works for Read only tools
   too, for example one that reads private files: nothing is read before you say yes.
2. Restart the gateway and the proxy (the message after saving says so), so both read the new list.
3. Use the tool from an agent. The call does not run; it appears in **Activity › Held tool calls**.
4. Read the arguments. **Decline** drops the call. **Review and run…** opens the native dialog; read the whole
   arguments there (use **Next page** for long ones) and press **Run once**, or **Cancel** to decline.
5. The agent sends the same call again with the approval id; the gateway runs it once.

Config example (placeholders):

```json
"mcp": {
  "servers": [{ "name": "files", "type": "stdio", "command": "/usr/local/bin/mcp-files", "args": [] }],
  "allowedTools": ["files:read_file", "files:delete_file"],
  "toolPolicies": { "files:read_file": "readonly", "files:delete_file": "destructive" },
  "approvalTools": ["files:delete_file"]
}
```

## 5. Dependencies

No new dependency. The desktop side uses the crates and npm packages already pinned in `claude-rust/Cargo.lock` and
`claude-ui/package-lock.json`. The real-gateway check installs only the gateway's own pinned dependencies
(`npm ci --ignore-scripts --workspace packages/mcp-gateway`, from `package-lock.json`).

## 6. Limitations and known risks

- The gateway and the proxy read their lists at start: a change applies after a restart.
- A gateway started by an earlier session (adopted, not started by this app) does not know this session's approver
  token; the list answers 401 and the window says to restart the gateway.
- Approving lets the waiting agent run the call once; it does not run it for the agent. An agent that gave up waiting
  leaves an approval unused until it expires.
- MCP-NX destructive confirmation cards (CAP-289) are not covered. The proxy sends them on `/nexus/tools/execute` only
  when it runs with `NEXUS_MCP_NX_EXEC=1`, and on the opt-in grid route; the desktop does not show them yet. That
  renderer is row `NTI-103`.

## 7. Troubleshooting

| Symptom | Cause | Fix |
|---|---|---|
| The gateway stops with "NEXUS_MCP_APPROVAL_TOOLS must list allowed write or destructive tools" | A gateway from before 2026-12-22, with Ask me first on for a Read only tool | Update NEXUS; or switch it off for that tool and start the gateway again |
| The gateway stops with "NEXUS_MCP_APPROVAL_TOOLS must list allowed tools, each once" | The gateway was started by hand with a tool that is not in `NEXUS_MCP_ALLOWED_TOOLS`, or with one listed twice (the desktop filters both) | Correct the list |
| No "Held tool calls" card in Activity | No tool is set to Ask me first (`approvalTools` empty) | Switch it on in Tools › Gateway, then restart the gateway and the proxy |
| "The MCP gateway is not running. Start it on Home first." | Gateway stopped | Start it on Home |
| "The gateway holds no calls yet: restart it (Home) …" | The gateway was started before the setting was saved (404) | Restart the gateway |
| "The gateway was started by an earlier session of the app …" | Adopted gateway with another approver token (401) | Restart the gateway from Home |
| "This call is no longer waiting" | It expired (5 minutes) or was answered | Ask the agent to try again |
| "The gateway's list of held calls could not be read." | The answer did not match the expected shape (refused whole) | Check that the gateway and the app come from the same release |
| An approved call resent with changed arguments gets 403, and the exact resend after it gets 403 too | By design: an approved id is spent on its first use, matching or not, so a caller cannot try variants against one approval (CWE-294). Seen on the PC (SL-PC-9, 2026-12-20) | Send the call again without `approval_id` (it is held again) and approve the new one; resend exactly the approved arguments the first time |
| A destructive tool is still refused | Not on the Ask me first list, or the proxy was not restarted | Switch Ask me first on and restart the proxy |

## 8. Test evidence

- [`2026-12-22_154031Z_mcp-gateway_75575ae`](../../HistoryTest/runs/2026-12-22_154031Z_mcp-gateway_75575ae/RUN.md): Ask me first on a
  Read only tool, with the real gateway and the real proxy: one yes allows one read, a declined read never runs.
- [`2026-12-12_224712Z_approval-desktop_d61e82d`](../../HistoryTest/runs/2026-12-12_224712Z_approval-desktop_d61e82d/RUN.md):
  claude-rust-core full suite, 499 passed, 0 failed, 5 ignored (includes parity 13/13 and the bridge test
  `held_gateway_calls_are_approved_only_in_the_native_dialog`).
- [`2026-12-12_224834Z_approval-desktop_d61e82d`](../../HistoryTest/runs/2026-12-12_224834Z_approval-desktop_d61e82d/RUN.md):
  claude-ui suite, 510 of 511 passed; the one failure (the bridge allow-list test did not yet name the two new
  methods) was fixed in `ed2174a`.
- [`2026-12-12_224922Z_approval-desktop_ed2174a`](../../HistoryTest/runs/2026-12-12_224922Z_approval-desktop_ed2174a/RUN.md):
  that test file again, 19 of 19.
- [`2026-12-12_224930Z_approval-desktop_ed2174a`](../../HistoryTest/runs/2026-12-12_224930Z_approval-desktop_ed2174a/RUN.md):
  typecheck, i18n check and the parity fixtures check, all pass.
- [`2026-12-12_225339Z_approval-desktop_d059cf3`](../../HistoryTest/runs/2026-12-12_225339Z_approval-desktop_d059cf3/RUN.md):
  real MCP gateway, 12 of 12 checks: two held calls, the gateway token refused, the desktop parser on the gateway's
  own list (ignored Rust test `a_list_from_the_real_gateway_parses`), approve 200, run once then 403, decline 200,
  404 when no longer waiting. Script: `scripts/research/nti86_real_gateway_check.mjs`.
- After merging main (another thread's NTI-96/97 also changed the bridge method list):
  [`2026-12-12_225608Z_approval-desktop_b1281ff`](../../HistoryTest/runs/2026-12-12_225608Z_approval-desktop_b1281ff/RUN.md)
  claude-rust-core 508 passed, 0 failed, 7 ignored, and
  [`2026-12-12_225709Z_approval-desktop_b1281ff`](../../HistoryTest/runs/2026-12-12_225709Z_approval-desktop_b1281ff/RUN.md)
  claude-ui 517 tests, 514 passed, 0 failed, 3 skipped, plus typecheck and the i18n check.
