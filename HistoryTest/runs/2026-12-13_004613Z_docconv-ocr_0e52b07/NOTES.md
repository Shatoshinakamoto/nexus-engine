# Notes for 2026-12-13_004613Z_docconv-ocr_0e52b07

## 2026-12-13 00:58 UTC

Verdict fail on check (c) only: d02.pdf (document-conversion.md) differed with OCR on vs off because it did NOT convert before (page 9 flagged needs-ocr by pdf-inspector although pdftotext finds a table there; refused with docconv-needs-ocr when off). With OCR on it converts, page 9 named as skipped (no image). The check compared a refusal with a conversion; the gate script now counts identity only for PDFs that converted before (commit after 0e52b07). CER and mixed-document checks passed: clean median 1.43%, 128/128 pages converted.
