# Notes for 2026-12-13_010550Z_docconv-ocr_94726d1

## 2026-12-13 01:12 UTC

Compile error only: the doc_convert unit-test helper built HelperAnswer without the three new NTI-104 fields. Fixed (plus a new ocr_fallback validation test) and re-run as 010721Z. Both runs were recorded on a working tree with uncommitted changes on top of 94726d1; the fix is the commit that follows 94726d1.
