/**
 * File: claude-ui/src/shared/csp.ts
 * Purpose: The one Content-Security-Policy for the NEXUS Desktop window. vite.config.ts writes it into the built
 *          index.html; claude-electron sends it as a response header from its app:// protocol handler (adding
 *          `frame-ancestors 'none'`, which browsers ignore in a meta tag); claude-rust copies it into
 *          tauri.conf.json, checked by a parity test.
 * Security (OWASP ASVS V14.4.3, CWE-79, CWE-1021):
 *  - Only the app's own scripts and styles; no inline script or style, no eval, no remote origins.
 *  - React applies `style` props through the CSSOM, which CSP does not restrict, so 'unsafe-inline' is not needed.
 *  - connect-src lists only the Tauri 2 IPC origins; Electron talks to its shell over contextBridge.
 *  - No plugins, frames, workers, form posts or <base> changes.
 * Dependencies: none.
 */

export const STRICT_CSP = [
  "default-src 'self'",
  "script-src 'self'",
  "style-src 'self'",
  "img-src 'self' data:",
  "font-src 'self'",
  "connect-src 'self' ipc: http://ipc.localhost",
  "object-src 'none'",
  "base-uri 'none'",
  "form-action 'none'",
  "frame-src 'none'",
  "worker-src 'none'",
].join("; ");

/** The header form adds directives that only work when sent as an HTTP header. */
export const STRICT_CSP_HEADER = `${STRICT_CSP}; frame-ancestors 'none'`;
