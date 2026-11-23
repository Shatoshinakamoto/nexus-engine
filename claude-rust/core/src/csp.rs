//! File: claude-rust/core/src/csp.rs
//!
//! Purpose: the Content-Security-Policy of the NEXUS Desktop window, the same text as claude-ui
//! `src/shared/csp.ts` STRICT_CSP, and its header form (STRICT_CSP_HEADER). The Tauri app writes the header form
//! into `tauri.conf.json` (`app.security.csp` and `devCsp`); tests here, in `tests/parity.rs` and in the Tauri
//! crate check that file and the TypeScript constants agree.
//! Inputs/outputs: constants only.
//! Security (OWASP ASVS V14.4.3, CWE-79, CWE-1021): only the app's own scripts and styles, no inline script or
//! style, no eval, no remote origins; connect-src lists only the Tauri 2 IPC origins (`ipc:` and
//! `http://ipc.localhost`, which Windows uses); no plugins, frames, workers, form posts or <base> changes.
//! The Tauri app sends `http://ipc.localhost` only in its Windows build ([`tauri_csp_header`]; CWE-918).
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

/// The policy as the Tauri app sends it: Tauri delivers `app.security.csp` as an HTTP response header, where
/// `frame-ancestors 'none'` also works (browsers ignore it in a `<meta>` tag), so no page can frame the app
/// (CWE-1021). The same text as claude-ui `STRICT_CSP_HEADER`, which claude-electron sends.
pub fn strict_csp_header() -> String {
    format!("{}; frame-ancestors 'none'", strict_csp())
}

/// The Tauri IPC origin that only WebView2 (Windows) uses; WebKitGTK and WKWebView use the `ipc:` scheme.
pub const WINDOWS_IPC_ORIGIN: &str = "http://ipc.localhost";

/// The header form for one platform's Tauri build: `tauri.windows.conf.json` uses `tauri_csp_header(true)`,
/// `tauri.conf.json` (Linux, macOS) `tauri_csp_header(false)`.
/// Security: outside Windows the `http://ipc.localhost` source is left out. GLib resolves every `*.localhost`
/// name to the loopback address, so with that source a page could send requests to a web server on port 80 of
/// this computer (CWE-918, NIST CM-7 least functionality); the e2e test checks the request is refused.
pub fn tauri_csp_header(windows: bool) -> String {
    let header = strict_csp_header();
    if windows {
        header
    } else {
        header.replace(&format!(" {WINDOWS_IPC_ORIGIN}"), "")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_header_form_matches_the_typescript_constant() {
        // tests/parity.rs checks STRICT_CSP itself against Node.js output; this checks how the TypeScript builds
        // the header form from it, so a change on either side is noticed.
        let ts = include_str!("../../../claude-ui/src/shared/csp.ts");
        assert!(
            ts.contains(
                "export const STRICT_CSP_HEADER = `${STRICT_CSP}; frame-ancestors 'none'`;"
            ),
            "claude-ui/src/shared/csp.ts changed how it builds STRICT_CSP_HEADER"
        );
        assert!(strict_csp_header().ends_with("; frame-ancestors 'none'"));
        assert!(strict_csp_header().starts_with(&strict_csp()));
    }

    #[test]
    fn only_the_windows_build_allows_the_http_ipc_origin() {
        assert_eq!(tauri_csp_header(true), strict_csp_header());
        let other = tauri_csp_header(false);
        assert!(!other.contains("ipc.localhost"), "{other}");
        assert!(other.contains("; connect-src 'self' ipc:; "), "{other}");
        // Nothing else changes.
        assert_eq!(
            other,
            strict_csp_header().replace(
                "connect-src 'self' ipc: http://ipc.localhost",
                "connect-src 'self' ipc:"
            )
        );
    }
}
