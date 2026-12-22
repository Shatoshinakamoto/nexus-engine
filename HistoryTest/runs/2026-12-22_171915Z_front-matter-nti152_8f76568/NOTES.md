# Notes for 2026-12-22_171915Z_front-matter-nti152_8f76568

## 2026-12-22 17:36 UTC

Result: authors 43 of 48 (89.6%), target 90%: FAIL. Organisation 91.7%, overall 90.6%, 0 ungrounded values.
How it ran: two parts. The recorder's default one-hour limit stopped the first part (2026-12-22_161835Z) after 40 of 48 documents. Their answers were on disk and were not looked at. The gate script then got --resume (commit 7ba3a3e5, test script only) and asked the last 8 with the same program and rules (8f765685). Each document was asked once. The command in this record therefore needs the script of 7ba3a3e5. A start before that (161724Z) stopped before any document.
The five author misses: g31 company beside the engineer; g32 illustrator beside the writer; g42 minutes, administrator in place of the chair; g46 customer on an invoice without a person; g28 no answer at all.
g28: after the score I repeated this document and it fails every time. The runtime's broad child-safety word screen refuses it (400), because of "menores de 18 años" and "Sexta" (sixth). It is a real miss of the product, so the verdict stays fail. With a passed request it might have counted as right; this was not tested and is not claimed.
Seconds of the first 40 documents come from file times. CPU seconds per document cover only the last 8 documents divided by 48 and are not usable. The run was slower than set 6 (93 s against 59 s per document); the organisation question explains about 20 s, the rest was not established.
