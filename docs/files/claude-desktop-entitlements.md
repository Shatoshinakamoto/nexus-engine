# macOS entitlements of NEXUS Desktop: `claude-rust/src-tauri/gateway.entitlements.plist`

## What it is

An Apple property list that grants capabilities to one signed program under the hardened runtime. It is used only
when installers are signed (`node claude-rust/scripts/package.mjs --sign` on macOS, plan section 10.4 step N4):
[`signing.mjs`](../../claude-rust/scripts/signing.mjs) passes it to `codesign --entitlements` for the bundled
single-executable MCP gateway (`gateway/nexus-gateway`). The app's own program and the service programs get no
entitlements file (Tauri's defaults; nothing extra).

## Format

XML property list (`plutil -lint` checks it). Each key is an entitlement name, each value `<true/>`.

## Entries

| Entitlement | Why | Requested by | Added |
|---|---|---|---|
| `com.apple.security.cs.allow-jit` | V8, the JavaScript engine inside Node.js, compiles code at run time; under the hardened runtime that needs memory marked for JIT. Without it the gateway stops at start. | Step N4 (signing), plan section 10.4 | 2026-11-24 |

Deliberately not granted: `allow-unsigned-executable-memory`, `disable-library-validation`,
`disable-executable-page-protection`, `get-task-allow` (debugging) and any sandbox exception (least privilege, NIST
SP 800-53 CM-7).

## Changing it

Add an entitlement only when a signed build shows that the gateway cannot start without it, with the error in a
`HistoryTest` run, and with the owner's approval. Each extra entitlement weakens the hardened runtime for that
program: for example `allow-unsigned-executable-memory` would let any injected code run, and
`disable-library-validation` would let the program load libraries signed by anyone.

## Status and risk

Not yet tested on a Mac (none available, and signing needs the owner's Developer ID). If Node.js needs
`allow-unsigned-executable-memory` too, the first signed run will show it; record it and ask before adding it.
