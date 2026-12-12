# Notes for 2026-12-12_215612Z_security-scan_db12455

## 2026-12-12 21:56 UTC

Exit 1 = advisories exist somewhere in the lock (7 packages). For NTI-2 the PDF path is clean: pdf-inspector 1.27.2 and lopdf 0.45.0 have no OSV advisory; ttf-parser 0.25.1 RUSTSEC-2026-0192 is 'unmaintained' (no vulnerability), already accepted in SECURITY-LOG on 2026-12-12 for NTI-45. The other six (chrono, p521, paste, proc-macro-error, rsa, rustls-pemfile) are not on the document path and not touched by this change.
