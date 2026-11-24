# Raw research records for the unified `.nxm` plan

These are the structured outputs of two research runs from the plan's review thread on 2026-11-24. They are kept so that a later reader, a person or an agent, can see the evidence behind the plan pages without that conversation. They are a development record. No product code reads them.

| File | What it holds | Where it was used |
|---|---|---|
| `2026-11-24-model-production-research.json` | The model-production pass. `research` holds five research lanes (`repo`: what the code does today; `llm`: text fine-tuning tools; `media`: image, video and speech tools; `merge`: merging, quantising and conversion; `security`: production risks), each with facts, their sources and the implications for the plan. `design` holds the edits proposed for every page, the new ids, the changed counts and the questions for the owner. `verdicts` holds three skeptic reviews (facts, consistency, security) with the problems they found. | Goal `UNX-G11`, phase `UNX-P9`, parity section L, `BR-45`–`BR-54`, `DR-41`–`DR-47`, `UNX-SR-20`–`UNX-SR-25`, page 06 section 6.4 and page 02 section 3.9 |
| `2026-11-24-doc08-software-research.json` | The second software pass (task `UNX-DOC-08`): 12 clusters, each with one row per tool (status, what it is, models and interfaces, licence and version, notes, evidence level, sources) and a second reader's checks (`ok`, field, problem, corrected text, source). | Page 06 sections 2.9, 3.4, 4.8, 5.2 and 6.5, and the coverage table in section 9 |

**How to read them.** The pages are the source of truth. Where a page and a record differ, the page holds the corrected text. In the software record, each check with `ok: false` was applied to the page. For each item in the production record's `verdicts`, the fix was applied as the review page describes. Facts in the records are dated 2026-11-24. Re-check versions, licences and advisories live before code depends on them (page 06 section 9; page 08 section 9).

**What was changed before committing.** Local machine paths were replaced: repository paths became repository-relative, and session file paths became `<session scratch file>`. Nothing else was edited.
