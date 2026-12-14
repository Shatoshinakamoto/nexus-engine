# NTI-47 study: OCR for scanned PDFs (CPU first)

Plan row `NTI-47` in [NATIVE-TOOLS-INTEGRATION-PLAN.md](../roadmap/NATIVE-TOOLS-INTEGRATION-PLAN.md). Study script
`scripts/research/nti47_ocr_study.py`. Date: 2026-12-12.

## Question

`nexus-docconv` reads a PDF's text layer (`NTI-2`). A scanned PDF has only page images, so it converts to nothing.
Which OCR engine should NEXUS run for those pages, and is it good enough to build? The plan's gate is the character
error rate (CER) on a fixture set; GPU engines (such as baidu Unlimited-OCR, tested by its authors on an 80 GB A800)
only under the GPU safety rule on the owner's PC.

## Method

- **Fixture set** (self-made, nothing downloaded): 8 pages of this repository's own feature docs, the first 2 pages
  each (16 pages with prose, lists, tables and code), rendered to born-digital PDFs (pandoc → DOCX → LibreOffice).
  Truth = the page's text layer (`pdftotext -layout`), whitespace collapsed.
- **Two scan qualities** per page: `clean` (300 dpi greyscale) and `scan` (200 dpi, rotated 0.8°, blurred, Gaussian
  noise, JPEG quality 50).
- **Engines (CPU)**: Tesseract 5.3.4 (Ubuntu package `tesseract-ocr` + `tesseract-ocr-eng`, Apache-2.0, C++), and
  ocrs 0.14.0 (`ocrs-cli`, Rust, MIT/Apache-2.0, ONNX models run by `rten`; model SHA-256 in the run's artifacts).
- **Scores**: CER = Levenshtein distance / truth length; WER the same on words; seconds per page on the 4-core cloud
  box.

## Results

Run `HistoryTest/runs/2026-12-12_225848Z_ocr-study_51fa454`:

| Engine / quality | Pages | CER mean | CER median | WER mean | s / page |
|---|---|---|---|---|---|
| Tesseract 5.3.4 / clean | 16 | 8.3% | **1.5%** | 17.1% | 1.75 |
| Tesseract 5.3.4 / scan | 16 | 8.0% | **1.4%** | 16.6% | 1.50 |
| ocrs 0.14.0 / clean | 16 | 15.7% | 13.0% | 33.7% | 1.39 |
| ocrs 0.14.0 / scan | 16 | 14.8% | 13.0% | 27.7% | 1.14 |

Tesseract had the lower CER on 16 of 16 clean pages and 15 of 16 scan pages. The means are pulled up by table pages:
the worst page for both engines (37% Tesseract, 49% ocrs) is a table, where OCR reads across rows in a different
order from the text layer, so the CER there measures reading order more than recognition. WER is high for both
because hyphenated and wrapped words differ from the text layer's line breaks.

What the numbers mean in practice: on prose pages Tesseract makes about 1 to 2 character errors per 100, which keeps
documents searchable and taught passages useful. ocrs (a young pure-Rust engine) confuses letters noticeably
(`INTEGRATTON`, `toO`, `XMfile` on the same page Tesseract got right).

## Decision

- **Build (new row `NTI-104`)**: OCR fallback in `nexus-docconv` for PDF pages without a text layer, using Tesseract
  5 run **inside the helper's jail** (it is C++ parsing untrusted images, so it must stay behind the same seccomp
  isolation as the PDF parser; no network; CPU only; per-page and per-document time caps). Page images come from the
  PDF itself (scanned PDFs embed one image per page) through the Rust PDF reader, so no PDF renderer is added.
  Linux first; Windows with `NTI-70`. Output marked `ocr: tesseract-5` in the converter note, so an answer can say
  the text came from OCR.
- **Not now**: ocrs (memory-safe, but about 9 times the median CER of Tesseract today; re-measure with this script
  when a new model is published). Unlimited-OCR and other GPU OCR models: not measured; they need far more GPU memory
  than a desktop card in the published setup, so they stay a PC study only if the owner wants it.
- **Licences**: Tesseract and its `eng` traineddata are Apache-2.0 (Ubuntu package); ocrs code is MIT/Apache-2.0.

## Limitations

- Synthetic scans of clean digital pages; real scans (skew > 1°, two columns, handwriting, stamps) will be worse.
  `NTI-104` should add a set of real public-domain scans before it ships.
- English only (`-l eng`); other languages need their traineddata files.
- Truth from `pdftotext -layout` penalises reading-order differences in tables for both engines equally.

## Reproduce

```bash
sudo apt-get install tesseract-ocr tesseract-ocr-eng     # 5.3.4 on Ubuntu 24.04
cargo install ocrs-cli@0.14.0 --locked --root /tmp/ocrs  # models download on first run
mkdir -p /tmp/w && python3 -I scripts/research/nti47_ocr_study.py \
  --engine "tesseract=tesseract {img} - -l eng" --engine "ocrs=/tmp/ocrs/bin/ocrs {img}" \
  --docs docs/features/agent-memory.md docs/features/agent-transcripts.md docs/features/document-conversion.md \
         docs/features/nexus-pack.md docs/features/site-learning.md docs/features/catdb-context.md \
         docs/features/experience-memory.md docs/features/browser-agent.md \
  --pages 2 --work /tmp/w --out /tmp/ocr.json
```
