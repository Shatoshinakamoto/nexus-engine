# NTI-72: PDF tables that swallow the next list

Row `NTI-72` of [the native tools plan](../roadmap/NATIVE-TOOLS-INTEGRATION-PLAN.md), measured 2026-12-12. Closes
`NTI-2` (native PDF text layer) together with the OSV check below.

## 1. The problem

`nexus-docconv` converts PDFs with pdf-inspector 1.27.2 (through anydoc 0.2.5). On the NTI-45 fixture
(`crates/nexus-runtime/tests/fixtures/docconv/report.pdf`, made by LibreOffice from `report.docx`) the budget table
came out as 4 columns instead of 3, and the numbered list from the *next section* was merged into the table's last
row:

```
|Item||Planned|Spent|
...
|Tools 1. 2. 3.|Rotate the tomato beds ... Add a second compost bay ... Run the seed swap ...|150|120|
```

## 2. Root cause (read in the pdf-inspector source)

The fixture is a tagged PDF, and pdf-inspector reads its structure tree correctly: its debug log says `struct table
4x3, 12/12 cells matched (100%)`. It then throws that table away, because `src/markdown/mod.rs` only trusts a
structure-tree table when the table's items are at least half of all text items in the page band (`coverage <
0.5` -> skip). The rule is there to protect against *partly* tagged PDFs, but here the whole page is tagged (34 of 34
items) and the table is simply small next to the prose. The layout heuristic then builds a 7 x 4 table from
x-alignment, and the list markers `1.` `2.` `3.` line up with the first column.

Untagged PDFs (LibreOffice with tagging off) only have the heuristic, and it fails the same way more often.

## 3. What was built

`crates/nexus-runtime/src/pdf_table_repair.rs`, run on every PDF's Markdown inside the imprisoned helper:

- A **ghost column** is a column whose header cell is empty and which is empty in every body row except a trailing
  run of rows. That run is text that did not belong in the table.
- Each row of the run must be one of two exact shapes, or the table is left untouched: a lone list marker plus text
  (`|1.|Rotate ...||`), or the last row ending in a run of markers (`|Tools 1. 2. 3.|text|150|120|`).
- The text moves below the table, as list items when the number of markers equals the number of sentences, else as
  one paragraph with the markers kept. Then the ghost column (now empty) and any column empty in every row are
  dropped.
- No word is added or lost (unit-tested, including a 20,000-input fuzz), no regular expressions, linear cost.
- The converter id is now `anydoc-0.2.5-nexus-1`, so documents converted before the repair are detectable.

A patch to pdf-inspector itself was also tried (trust a structure-tree table when at least 90 % of the band is
tagged; `docs/research/data/nti72-pdf-inspector-tagged-table-gate.patch`). It passed pdf-inspector's own 1,620 unit
tests (the 17 that fail need fixture files not shipped in the crate, and fail without the patch too).

## 4. Measurement

`scripts/research/nti72_pdf_table_gate.py`: 24 self-written documents (2-8 data rows, 2-5 columns, followed by a
numbered list, bullets, a paragraph, or a heading and a list), each rendered to a tagged and an untagged PDF by
LibreOffice (48 PDFs).

| Converter | Tagged: shape kept | Tagged: after-text outside | Tagged: heading order | Untagged: shape kept | Untagged: after-text outside | Untagged: heading order | Word recall |
|---|---|---|---|---|---|---|---|
| stock (pdf-inspector 1.27.2) | 21/24 | 21/24 | 23/24 | 6/24 | 6/24 | 18/24 | 100 % |
| **NEXUS repair** (shipped) | **24/24** | **24/24** | 23/24 | **24/24** | **24/24** | 18/24 | 100 % |
| repair + pdf-inspector patch | 24/24 | 24/24 | 24/24 | 24/24 | 24/24 | 18/24 | 100 % |

The fixture's budget table now converts as 4 x 3 and the NTI-45 recall gate passes for every fixture (minimum 99.25
%, PDF 100 %, tables 4 x 3).

**Decision.** Ship the repair. The crate patch adds one heading-order fix (1 of 48 PDFs) but would mean vendoring
6.9 MB of pdf-inspector source; it is kept as a file for an upstream report instead. The remaining heading-order
cases (a heading after the table printed after the list) are in untagged PDFs and come from pdf-inspector's reading
order, not from tables.

## 5. NTI-2 close-out: dependency check

OSV.dev batch query over all 923 crates.io packages in `Cargo.lock` (2026-12-12): pdf-inspector 1.27.2 and lopdf
0.45.0 have no advisory; ttf-parser 0.25.1 has RUSTSEC-2026-0192 (unmaintained, no vulnerability), already
accepted for NTI-45 in `docs/SECURITY-LOG.md`. pdf-inspector 1.27.2 is still the newest release on crates.io.

## 6. Upstream report (draft, not filed)

Filing an issue on github.com/firecrawl/pdf-inspector is an outside action; this draft is ready for the owner:

> **Tagged table dropped when it is less than half of the page band.** In `src/markdown/mod.rs` a structure-tree
> table is skipped when `table.item_indices.len() / band_items.len() < 0.5`. On a fully tagged LibreOffice PDF with a
> 4 x 3 table between paragraphs (log: `struct table 4x3, 12/12 cells matched (100%)`, `structure tree coverage:
> 34/34 items`), the table is skipped and the heuristic detector merges the following numbered list into the last
> row with an extra column. Suggest skipping the share-of-band test when the band is (almost) fully tagged; a
> 15-line patch and a self-made reproducer are available.

## 7. Evidence

- `HistoryTest/runs/2026-12-12_215530Z_docconv_db12455` (48-PDF gate, pass)
- `HistoryTest/runs/2026-12-12_215552Z_docconv_db12455` (unit + docconv/catdb integration tests, 16 pass)
- `HistoryTest/runs/2026-12-12_215601Z_docconv-recall_db12455` (NTI-45 recall gate, now pass incl. PDF table)
- `HistoryTest/runs/2026-12-12_215612Z_security-scan_db12455` (OSV, see note)
