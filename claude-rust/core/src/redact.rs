//! File: claude-rust/core/src/redact.rs
//!
//! Purpose: removes secrets and personal details from text before it is written to a service log, shown as an
//! error, or put into a diagnostics bundle. Port of claude-ui `src/shared/redact.ts` (same rules, same order).
//! Inputs: arbitrary log or error text (untrusted). Outputs: the text with sensitive spans replaced by markers.
//! Security: CWE-532 (sensitive data in logs), CWE-200 (exposure), NIST AU-9. The regex crate matches in linear
//! time, so no input can make a rule slow (CWE-1333). The JavaScript patterns' `\b`, `\s`, `\d` and `/i` are
//! written out explicitly (ASCII word boundary, JavaScript white space, `[0-9]`, `[Aa]`-style letter classes) so
//! each rule matches exactly what it matches in Node.js. Redaction is best effort; diagnostics also leave out
//! prompts and chat content entirely.
//! Since 2026-12-12 (NTI-84) the rules live in the shared crate `nexus-redact` (unchanged), so the nexus-catdb
//! transcript importer redacts exactly like this module; this file re-exports them and keeps the tests.
//! Dependencies: nexus-redact (regex).

/// Returns `text` with every rule applied, in order (see `nexus_redact::redact`).
pub use nexus_redact::redact;

#[cfg(test)]
mod tests {
    use super::redact;

    #[test]
    fn shared_crate_uses_the_same_white_space_class() {
        assert_eq!(nexus_redact::JS_WS_CLASS, crate::js::JS_WS_CLASS);
    }

    #[test]
    fn masks_known_secrets() {
        assert_eq!(
            redact("Authorization: Bearer abcdefgh1234"),
            "Authorization: [REDACTED]"
        );
        assert_eq!(
            redact("key sk-ant-0123456789abcdefXYZ end"),
            "key [REDACTED_TOKEN] end"
        );
        assert_eq!(redact("PASSWORD=hunter22"), "PASSWORD=[REDACTED]");
        assert_eq!(
            redact("mail a.b@example.org now"),
            "mail [REDACTED_EMAIL] now"
        );
        assert_eq!(
            redact("/home/alice/x and C:\\Users\\bob\\y"),
            "/home/[USER]/x and C:\\Users\\[USER]\\y"
        );
        assert_eq!(redact("at 192.168.1.20:80"), "at [PRIVATE_IP]:80");
        // JavaScript's /i does not fold the Kelvin sign onto k.
        assert_eq!(redact("api_\u{212a}ey=abcdef"), "api_\u{212a}ey=abcdef");
    }
}
