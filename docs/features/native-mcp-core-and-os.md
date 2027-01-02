# Core Native MCP Tools & Cross-OS Control Contract (`NMCP-04`, `NMCP-05`, `U37`)

## 1. Overview

This batch implements the clean-room, executable core native Rust MCP tool handlers and the cross-OS accessibility-first desktop control contract:

- **`crates/nexus-runtime/src/native_mcp_core.rs` (`NMCP-04`):** Allow-listed workspace reads, ignore-aware bounded search (skipping `.git`, `node_modules`, `target`, `.cache`, `contextGitIgnored`), `markitdown`-style HTML-to-Markdown conversion, secret-skipping `repomix`-style repo packing, SELECT-only SQL validation, and SSRF-blocking fetch URL validation.
- **`crates/nexus-runtime/src/native_mcp_os.rs` (`NMCP-05`):** Platform-neutral `OsControlBackend` trait (clean-room inspired by Apache-2.0 `munim-computer-use`; no proprietary reverse engineering) with capability descriptors for Windows UIA, Linux AT-SPI2/Wayland, and macOS AX/TCC.

## 2. How it works

1. `resolve_allowlisted_path()` validates relative path syntax and canonicalizes both root and target before checking prefix containment.
2. `fs_search_bounded()` and `pack_repo_bounded()` skip symlinks, ignored directories, and secret filenames while enforcing hard match/byte/token caps.
3. `dispatch_consented_os_action()` checks the `AtomicBool` kill-switch, consent token/TTL, visible active indicator, `CCR-1` foreground-user yield flag, and password-field prohibition before invoking any OS backend.

## 3. How it is secure

- **Standards:** Enforces `NIST SP 800-53 AC-3, CM-7, SC-7, SI-10`, `OWASP ASVS V5.1, V12.3`, and `OWASP LLM06`.
- **Traversal & secrets (`CWE-22`, `CWE-59`, `CWE-200`):** Blocks `..`, absolute paths, escaping symlinks, `.env`, `.pem`, `.key`, `id_rsa`, and `credentials.json`.
- **Injection & SSRF (`CWE-79`, `CWE-89`, `CWE-918`):** Strips `<script>`/`<style>`/comments in HTML; restricts SQL to single comment-free `SELECT`/`WITH`/`EXPLAIN` queries; blocks loopback, RFC1918, link-local, metadata, userinfo, non-http(s), and `.local`/`.internal` URLs.
- **Bounds & foreground priority (`CWE-400`, `CCR-1`):** Caps read bytes, matches, walked files, HTML size, UI tree nodes, and typed characters; immediately yields when the foreground user is active.

## 4. How to use it

```bash
cargo test --locked -p nexus-runtime --lib native_mcp_core
cargo test --locked -p nexus-runtime --lib native_mcp_os
```

## 5. Dependencies

Zero new crates or external binaries. Reuses `serde`, `thiserror`, and Rust standard library only.

## 6. Limitations & known risks

- Real platform adapters (Windows UIA, Linux AT-SPI2/Wayland, macOS AX/TCC) and stdio wire integration into `local_mcp_bridge.rs` follow after open containment PR `#596` lands.
- `validate_fetch_url_ssrf()` validates the literal URL; any future HTTP client must also re-check resolved DNS IPs on connect and disable redirects (DNS rebinding defense).

## 7. Troubleshooting

- `PathTraversalDenied`: keep paths relative inside the configured workspace root and avoid secret filenames.
- `SsrfBlocked`: use public `http://` or `https://` URLs with no userinfo or private/local hosts.
- `YieldedToForeground` / `KillSwitchEngaged` / `PasswordFieldDenied`: expected fail-safe blocks protecting active user input and credentials.
