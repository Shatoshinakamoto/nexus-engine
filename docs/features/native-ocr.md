# Native text recognition for image-only pages (`nx:ocr`, `UNX-RUN-14`)

## Overview

A scanned page or a screenshot of text has no text layer, so the document index could not search it and refused it
as `image-page-unreadable`. The runtime now reads such pages itself: it finds the text lines on the picture and reads
each line with a local **TrOCR** model (a vision transformer encoder plus a text decoder). The text it reads is
indexed like any document, so it can be searched and cited, and the reading is also available on its own route.

## How it works

```mermaid
flowchart LR
    A["page picture PNG/JPEG"] --> B["bounded decode image_codec"]
    B --> C["line finder: Otsu ink mask, row profile, bands >= 5 px, padded boxes"]
    C --> D["each line: PIL-style bilinear resize to 384x384, normalise"]
    D --> E["ViT encoder -> TrOCR decoder, greedy, <= 96 tokens"]
    E --> F["byte-level BPE detokenise"]
    F --> G["OcrPage text + line boxes"]
    G --> H["/v1/nexus/ocr answer"]
    G --> I["documents ingest_recognized -> chunks, search, citations"]
```

- `crate::ocr` (`crates/nexus-runtime/src/ocr.rs`): `find_ocr_dir`, `OcrBackend::load`, `recognize_line`,
  `recognize_page`, `segment_lines`, `resize_bilinear_u8`, one cached backend per process.
- `crate::ocr_trocr_model`: the TrOCR network copied from candle-transformers 0.11.1 (`models/trocr.rs`) with one
  change: the decoder applies `layernorm_embedding` after the embeddings, as Hugging Face does for the
  `microsoft/trocr-*` checkpoints (candle 0.11.1 skips it). The ViT encoder is candle's (exact GELU).
- Line finding: grey levels, Otsu threshold, inverted when most of the page is dark (white text on black), rows with
  ink grouped into bands (gaps of 1-2 px merged), bands under 5 px dropped, each band cut to its inked columns and
  padded by a quarter of its height (at least 4 px). Up to 64 lines per page.
- `DocumentIndex::ingest_recognized(name, page_bytes, text, engine)` stores the page under its own name; the page
  bytes are its identity (digest, dedupe) and the recognised text is chunked and searched. The note `ocr:<model>`
  marks it.

## How it is secure

| Threat | Control | Reference |
|---|---|---|
| Path traversal through the model name | Plain folder names only (`A-Z a-z 0-9 - _ .`), symlinks not followed | CWE-22, CWE-59, NIST SP 800-53 SI-10 |
| Oversized pages, endless decoding | Bounded picture decoder, page side <= 8192, <= 64 lines, <= 96 tokens per line, weights <= 2.5 GB, config ranges checked | CWE-400 |
| Wrong model silently giving wrong text | Only a `vision-encoder-decoder` with a `vit` encoder, a `trocr` decoder and exact GELU loads | CWE-20 |
| Error details leaking | Fixed refusal codes (`ocr-model-name-invalid`, `ocr-model-not-found`, `image-invalid`, `image-page-no-text`, ...) | CWE-209 |
| Unknown request fields | `deny_unknown_fields` on `/v1/nexus/ocr` | CWE-20 |
| Blocking the server | Recognition runs on a blocking worker | CWE-400 |

The model is a local, operator-installed folder; nothing is downloaded at run time.

## How to use it

1. Install the model: `python3 -I scripts/real/fetch_models.py fetch trocr-base-printed --allow-large`, then place
   (or hard-link) the folder `trocr-base-printed` inside the runtime's models directory.
2. Read a picture:

```bash
# The picture goes through standard input (-d @-): as a command argument, a file of 100 KB or more is too long.
curl -s -H 'content-type: application/json' http://127.0.0.1:11436/v1/nexus/ocr -d @- <<EOF
{"image": "$(base64 -w0 page.png)"}
EOF
# {"ok":true,"model":"trocr-base-printed","text":"INVOICE NUMBER 4821 ...","lines":[{"text":"...","bbox":[36,31,858,79]}],...}
```

3. Ingest an image-only page into the document index (`text` may be empty; `image` carries the page):

```bash
curl -s -H 'content-type: application/json' http://127.0.0.1:11436/v1/nexus/documents/ingest -d @- <<EOF
{"name": "scan-a.png", "text": "", "image": "$(base64 -w0 page.png)"}
EOF
```

| Field (`/v1/nexus/ocr`) | Type | Required | Meaning |
|---|---|---|---|
| `image` | string | yes | base64 or `data:image/png|jpeg;base64,` |
| `model` | string | no | OCR folder name (default: first `trocr*` folder) |

`/v1/nexus/documents/ingest` gains `image` (the page picture) and `ocr_model` (folder name). The page name must end in
an image extension (`.png`, `.jpg`, ...).

## Dependencies

| Name | Version | Purpose | CVE check |
|---|---|---|---|
| candle-core / candle-nn / candle-transformers | workspace pins (0.11.1) | tensors, ViT encoder, TrOCR network (copied) | existing pins |
| Model `microsoft/trocr-base-printed` | commit 93450be3f1ed (locked in `scripts/real/models.lock.json`) | weights | not code; MIT per the publisher's repository (github.com/microsoft/unilm); the Hub card has no licence field |

No new crates.

## Limitations and known risks

- `trocr-base-printed` was trained on receipts and writes **capital letters**; search is case-insensitive, so
  indexing works, but quoted text comes back in capitals.
- Printed text, one column, horizontal lines. Handwriting needs a handwritten TrOCR checkpoint; multi-column layouts
  and tables are read band by band (columns on the same rows merge into one line).
- About 3-6 s per line on 4 CPU cores (12-layer encoder at 384x384); a full page takes minutes.
- PDF pages are not rasterised here (PDF stays a helper format, `UNX-SR-07`); send page pictures.

## Troubleshooting

| Refusal | Fix |
|---|---|
| `ocr-model-not-found` | Put a `trocr*` folder (config.json, model.safetensors, vocab.json) in the models directory. |
| `ocr-activation-unsupported` | The checkpoint uses another activation; use a microsoft/trocr-* model. |
| `image-page-no-text` | No lines were found or read; check contrast and resolution (text at least ~12 px high). |
| `ocr-needs-an-image-page` | Name the document with an image extension. |

## Test evidence

- Unit tests `ocr::tests` (4): line finding (also inverted pages), byte-level decoding, folder lookup refusals,
  resize.
- Live `tests/real/production/live_ocr.py` 11/11 on two rendered pages (DejaVu Sans and Liberation Sans): every line
  found, case-insensitive character error rate 0.45% (one wrong letter in 5 lines), **identical** to the transformers
  TrOCR reading of the same boxes (`scripts/real/trocr_reference.py`), an ingested `scan-a.png` found by "invoice"
  with a citation, refusals named. HistoryTest run `HistoryTest/runs/2026-12-08_055800Z_unx-run14-ocr_d3751c1`.
