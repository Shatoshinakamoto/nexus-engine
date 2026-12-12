# NTI-60 study: structured front matter for converted documents (local model only)

Plan row: `NTI-60` in [NATIVE-TOOLS-INTEGRATION-PLAN.md](../roadmap/NATIVE-TOOLS-INTEGRATION-PLAN.md).
Date: 2026-12-12. Evidence: HistoryTest run `2026-12-12_232258Z_front-matter-study_a54c17c`.

## Question

After `nexus-docconv` turns a file into Markdown, should NEXUS add YAML front matter with structured fields
(title, authors, date, document type, organisation, language)? MarkItDown takes this idea from Azure Content
Understanding, a cloud service. NEXUS may only use a **local** model. The gate is field accuracy on a fixture set.

## Method

Script: `scripts/research/nti60_front_matter_study.py` (standard library only; `all` is the recorded entry point).

- **Fixtures**
  - *Synthetic* (48 docs, seed 60): Markdown in the shapes our converters emit (headings, labelled lines, tables,
    signatures) for ten document types in English, German, French and Spanish. Bodies carry distractor dates,
    people and organisations; some fields are deliberately missing (truth null).
  - *Held-out* (12 docs, `tests/fixtures/nti60/heldout/`): hand-written after the rules were frozen, in layouts the
    rules never saw (email header table, preprint with affiliations, Spanish acta, German Rundschreiben and
    Rechnung, French communiqué, contract, manual, newsletter, policy header table, council letter). This is the set
    that decides.
- **Extractors**
  - `rules`: first heading, labelled lines, a date grammar for the four languages, a keyword type table.
  - `model`: Qwen2.5-1.5B-Instruct Q4_K_M (Apache-2.0) on the native NEXUS runtime (`nexus-runtime serve`, loopback
    only), one JSON answer at temperature 0, first 3,000 characters of the document. Every answer is parsed with
    `json.loads` and each field is checked against an allow-list shape.
  - `hybrid`: the model's answer, but each value must be **grounded**: names, titles and organisations must appear
    in the text, and a date must parse from a span of the text. An ungrounded value falls back to the rules value.
- **Scoring**: exact match per field after normalising case and spaces; authors compared as a set; a missing field
  is right only if the extractor also says null. "Ungrounded values" counts filled-in values that the text does not
  support (made-up content).

## Results

| Set | Extractor | Field accuracy | Docs with all 6 right | Ungrounded values | s/doc (CPU) |
|---|---|---:|---:|---:|---:|
| Synthetic (in-sample for rules) | rules | 94.4% | 34/48 | 0 | 0 |
| Synthetic | model | 84.7% | 15/48 | 1 | 7.1 |
| Synthetic | hybrid | 84.7% | 15/48 | 0 | 7.1 |
| **Held-out** | rules | **51.4%** | 0/12 | 0 | 0 |
| **Held-out** | model | **83.3%** | 5/12 | 1 | 7.4 |
| **Held-out** | hybrid | **83.3%** | 5/12 | **0** | 7.4 |

Held-out per field (hybrid / rules): title 92 / 33, authors 67 / 50, date 92 / 83, type 75 / 42,
organisation 75 / 17, language 100 / 83 (%).

What it means:

- Rules only work on layouts someone wrote them for. On new layouts they get half the fields right and no document
  fully right. A rules-only feature would look good in our own tests and fail on real files.
- The local 1.5B model generalises: 83% of fields on unseen layouts, about 7 s per document on the cloud CPU.
- Grounding removed the only made-up value (a paraphrased title) and cost nothing in accuracy. Front matter that
  only ever quotes the document is safe to show and to index.
- Remaining model misses are mostly authors in sign-offs ("Firmado: ...", "Mit freundlichen Grüßen" + name,
  "Contact presse"), and the organisation from an affiliation line.

## Decision

Build it, opt-in, as the hybrid: new plan row **`NTI-105`**. Front matter is added only when the person turns it
on for a conversion (or for catdb teach), every value is grounded, the block is marked
`generated: local-model <model id>`, and documents never leave the machine. Its gate is stricter than this study:
at least 90% field accuracy on a larger held-out set (at least 40 documents, real converter output from the NTI-45
fixture pipeline) with zero ungrounded values, trying a sign-off prompt hint and a 3B model if the 1.5B stays below.

Not built: rules-only front matter (fails out of sample), and any cloud extractor (plan rule: local model only).

## Limitations

- 12 held-out documents is a small set; the decision is "worth building behind a gate", not "ready".
- All fixtures are self-written English/German/French/Spanish text; no scanned or right-to-left documents.
- One model and one prompt were measured; the timing is the cloud CPU with the release build, not the owner's PC.

## Reproduce

```sh
cargo build --release -p nexus-runtime --bin nexus-runtime
mkdir -p /tmp/nti60/models   # put qwen2.5-1.5b-instruct-q4_k_m.gguf here (sha256 in the run's artifacts)
./target/release/nexus-runtime serve --models-dir /tmp/nti60/models --port 11560 &
python3 -I scripts/research/nti60_front_matter_study.py all --work /tmp/nti60/hw \
  --heldout tests/fixtures/nti60/heldout --model qwen2.5-1.5b-instruct-q4_k_m --out /tmp/nti60/report.json
```
