# NEXUS Desktop "P2P-AI Network" workspace (roadmap E6 and E7)

Status: **built 2026-12-12; all 15 pages built the same day** (P2P-AI roadmap rows PRC-F-16 and PRC-F-17; plan
`nexus-network-runtime-plan.md` section 5 in the P2P-AI repository). Code: `claude-ui/src/p2p/` (`model.ts`, `rows.ts`,
`P2pWorkspace.tsx`), wired in `claude-ui/src/layout/Shell.tsx`, `App.tsx`, `layout/CommandPalette.tsx` and
`lib/store.ts`. Tests: `claude-ui/tests/p2p-workspace.test.ts`.

**Decisions** (both "decided 2026-12-12 under the owner's auto-decide rule", taking the recommended option; the owner had
also answered both on 2026-12-01 and the plan records the same choice):

* **X3, how NEXUS carries the node and gateway:** share code, do not copy. The shared Rust core is
  `crates/nexus-p2p-core` (a recorded copy with SHA-256 provenance, see [nexus-p2p-core.md](./nexus-p2p-core.md)); the
  node and gateway stay P2P-AI's Go programs and run as sidecars. The pages are NEXUS-native React over the same
  routes: P2P-AI's own pages bind to Tauri IPC and Tailwind, so they cannot be dropped in unchanged. The page ids,
  order and role rule are copied from `P2P-AI-Desktop/app/src/view.ts`, and the setup choices come from the same
  `options.json`, so a new P2P-AI option appears here after `sync-p2p-core.py`. Extracting a React package from the
  P2P-AI app is left as a P2P-AI-side item (see Limitations).
* **X5, where the pages sit:** option A, a separate workspace. A switch **NEXUS / P2P-AI Network** at the top of the
  sidebar swaps the whole menu for the P2P-AI one (role switch at its top, then the role's pages). Ctrl/Cmd K lists
  both menus. The top bar shows a pill with the P2P-AI role and whether the node runs, from either workspace.

## 1. Overview

Someone who installs NEXUS Desktop can be a P2P-AI **node**, **gateway** or **both** without a second app. The role
switch (node first) decides which of the 15 pages show; the node role hides the gateway-only pages.

## 2. How it works

```mermaid
flowchart LR
  SW[Workspace switch] --> M[P2P-AI menu: role + pages]
  M --> P[Page component]
  P -- bridge.runtime.call --> B[claude-rust bridge: allow-listed keys, native confirmation]
  B --> R[nexus-runtime /v1/nexus/p2p/control/*]
  R --> C[nexus-p2p-core + supervisor: p2p-node, p2p-gateway sidecars]
```

| Page | Roles | State | Backed by |
|---|---|---|---|
| Setup | all | built | `p2pControlStatus`, `p2pControlArgs` (the command is shown, never run) |
| Models | all | built | `p2pNodeStatus` (allowed and loaded models, engine, native lane) |
| Split | gateway, both | built | `p2pSplitStatus` (read-only: model, GPU split, engine, helper log tails; Start and Stop stay in P2P-AI's own app, GPU rule) |
| Nodes | gateway, both | built | `p2pGatewayNodes`, `p2pGatewayApprove`, `p2pGatewayRevoke` |
| Keys | gateway, both | built | `p2pGatewayKeys`, `...KeyCreate`, `...KeyDelete`, `p2pGatewayJoinFile` |
| Gateway | gateway, both | built | `p2pGatewayStatus` (certificate expiry banner), nodes, keys, join file |
| Network | all | built | the Share compute card: check a join file, join, start and stop the node |
| Connectivity | all | built | `p2pNodeStatus` (gateway, public-network flag, the node's own readings) |
| Containers | all | built | `p2pNodeStatus` (the bundled node is a supervised native process; isolation line) |
| Activity | all | built | this app's audit log, P2P-AI actions only |
| Insight | gateway, both | built | `p2pGatewayKeys` (tokens and requests per key, keys at their cap) |
| Files | all | built | `p2pFilesList` (names, kinds, sizes, dates of the node folder, the handed-out files and the gateway setup folder; never contents) |
| Security | all | built | `p2pControlStatus`, `p2pGatewayStatus` (routes on, options list pin, certificates) |
| Account | all | built | `p2pAccountStatus`, `...Begin`, `...Cancel`, `...SignOut`, `...Sessions`, `...EndSession` (browser sign-in with PKCE; the runtime keeps the token in memory, never sends it) |
| Other | all | built | tool share connector (`toolShare*`) |

All 15 pages work today. (The planned-page screen and the `needs` text stay in the code for any future page.)

**Sidecars in the installers (E7).** `node claude-rust/scripts/package.mjs --out <dir> --services target/release --p2p
<folder>` packs `bin/p2p-node`, `bin/p2p-gateway` and `share/p2p/options.json` into the installer resources
(`resources["../target/package/bin/"]`), with identity checks and SHA-256 in `package-manifest.json`
([claude-rust-package.md](../commands/claude-rust-package.md), built 2026-12-07). Real signed installers need the
owner's PC and signing keys.

## 3. How it is secure

| Threat | Control | Reference |
|---|---|---|
| Remote people reach owner controls | Runtime routes off by default (`--enable-p2p-control`), loopback, management guard, never on the volunteer profile; pages show a plain "not available" message when off | NIST AC-3, CM-7, CWE-346 |
| A hostile page or role id (stored value, shell event) | Allow-listed ids; a role never shows a page it lacks (`resolveP2pPage`) | CWE-20 |
| Writes without consent | node prepare/start/stop, approve, revoke, key and join-file changes are `SENSITIVE_RUNTIME_ACTIONS`: native confirmation and an audit entry | NIST AC-3, AU-2 |
| Secrets in the webview | Keys and join files are written by the runtime to owner-only files; pages show only the path; the setup command is shown, never run | CWE-522, CWE-532, CWE-78 |
| Other people's node text | Names and models are claims: length- and count-capped, rendered as React text only | CWE-79, CWE-400 |
| Extra keys in a request | The bridge forwards only the listed keys per action (tested: a file path in a body is dropped) | CWE-915 |
| Stale or tampered shared parts | `sync-p2p-core.py --verify`, options list SHA-256 pin, sidecar SHA-256 and identity checks | NIST SI-7, SLSA |

This follows the standards named; it is not a formal compliance assessment.

## 4. How to use it

1. Turn on **Settings › Services › NEXUS Runtime › P2P-AI control routes** and restart the runtime. The gateway pages also need
   `NEXUS_P2P_GATEWAY_SETUP_DIR`, which the desktop never passes on: for them, start `nexus-runtime serve
   --enable-p2p-control` by hand with that variable.
2. In NEXUS Desktop, click **P2P-AI Network** at the top of the sidebar, choose Node, Both or Gateway.
3. Node: open **Network**, paste a `.p2pjoin` file, list models, **Join with this computer**. Gateway: **Nodes**, **Keys**.

## 5. Dependencies

No new package. React 19.3.1 is shared with the P2P-AI app (same version, checked 2026-12-12). `npm ci` in `claude-ui`
installed 31 packages from the existing lockfile; no `npm audit` was run in this change (the lockfile did not change).

## 6. Limitations and known risks

* Account keeps the sign-in in the runtime's memory only (ends at a runtime restart; an OS keychain adapter is a `TODO(security)`); change password, the gateway check ("use for my gateway") and the operator and contributor sign-ins stay in P2P-AI's own app. The sign-in address is shown to copy, not opened by the app, because the shell opens only an allow-listed host list. Files lists names only and one level deep; P2P-AI's own Files page (the node's change history from the node container) needs the container loopback and is not ported. Split is read-only: Start and Stop of the split helper fill both GPUs, which is GPU work needing the person's yes on the owner's PC (owner rule 2026-12-01), so they stay in P2P-AI's own app.
* The pages are NEXUS-native, not P2P-AI's own components; a `@p2p-ai/setup-ui` package would have to be cut in the
  P2P-AI repository first (P2P-AI-side BUILD item).
* Not run in the real desktop shell here (no display); the logic and routes are covered by tests, the screens need a PC check.
* Signed installers with the sidecars are a PC item.

## 7. Troubleshooting

"The P2P-AI control routes are not available": turn them on in Settings › Services › NEXUS Runtime and restart the runtime.
Gateway pages empty: start the runtime by hand with `NEXUS_P2P_GATEWAY_SETUP_DIR` set. A role does not show a page: it is gateway-only; switch to Both or Gateway.

## 8. Test evidence

[`HistoryTest/runs/2026-12-12_143649Z_claude-ui_231337a`](../../HistoryTest/runs/2026-12-12_143649Z_claude-ui_231337a/RUN.md): `claude-ui` suite, exit 0.

Split, Files and Account pages (2026-12-12), commit 7833d31:
[`runtime`](../../HistoryTest/runs/2026-12-12_153514Z_runtime_7833d31/RUN.md) (five p2p integration files and the p2p unit tests, pass),
[`claude-ui`](../../HistoryTest/runs/2026-12-12_153523Z_claude-ui_7833d31/RUN.md) (474 of 477 pass, 2 skipped, 1 fail in `ui-port-gaps` nav count, not from this work: partial),
[`claude-rust` parity](../../HistoryTest/runs/2026-12-12_153539Z_claude-rust_7833d31/RUN.md) (13 pass).
