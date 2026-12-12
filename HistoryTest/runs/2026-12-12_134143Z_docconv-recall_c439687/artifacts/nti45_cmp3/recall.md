| Fixture | NEXUS recall | NEXUS table | MarkItDown recall | MarkItDown table |
|---|---|---|---|---|
| report.docx | 1.0000 (rc 0) | ok | 1.0000 (rc 0) | ok |
| report.odt | 1.0000 (rc 0) | ok | 0.0000 (rc 1) | None |
| report.epub | 1.0000 (rc 0) | ok | 1.0000 (rc 0) | ok |
| report.rtf | 1.0000 (rc 0) | ok | 1.0000 (rc 0) | None |
| report.doc | 0.9925 (rc 0) | ok | 0.0000 (rc 1) | None |
| report.pdf | 1.0000 (rc 0) | [4, 4, 4, 4] | 1.0000 (rc 0) | ok |
| slides.pptx | 1.0000 (rc 0) | - | 1.0000 (rc 0) | - |
| table.csv | 1.0000 (rc 0) | ok | 1.0000 (rc 0) | ok |
| table.xlsx | 1.0000 (rc 0) | ok | 1.0000 (rc 0) | ok |
| table.ods | 1.0000 (rc 0) | ok | 0.0000 (rc 1) | None |
| table.xls | 1.0000 (rc 0) | ok | 1.0000 (rc 0) | ok |

NEXUS: min recall 0.9925, mean 0.9993, gate (>= 0.98 and tables keep 4x3) FAIL
MarkItDown: min recall 0.0000, mean 0.7273
