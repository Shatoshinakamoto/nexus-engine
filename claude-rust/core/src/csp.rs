//! File: claude-rust/core/src/csp.rs
//!
//! Purpose: the Content-Security-Policy of the NEXUS Desktop window, the same text as claude-ui
//! `src/shared/csp.ts` STRICT_CSP. The Tauri app writes it into `tauri.conf.json` (`app.security.csp` and
//! `devCsp`); a test in this crate and `tests/parity.rs` check that file and the TypeScript constant agree.
//! Inputs/outputs: constants only.
//! Security (OWASP ASVS V14.4.3, CWE-79, CWE-1021): only the app's own scripts and styles, no inline script or
//! style, no eval, no remote origins; connect-src lists only the Tauri 2 IPC origins (`ipc:` and
//! `http://ipc.localhost`, which Windows uses); no plugins, frames, workers, form posts or <base> changes.
//! Dependencies: none.

/// The policy, directive by directive.
pub const STRICT_CSP_DIRECTIVES: [&str; 11] = [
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
];

/// The policy as one header value.
pub fn strict_csp() -> String {
    STRICT_CSP_DIRECTIVES.join("; ")
}
