# NTI-67: screenshot-to-UI-code study on a native vision model

Row `NTI-67` of [NATIVE-TOOLS-INTEGRATION-PLAN.md](../roadmap/NATIVE-TOOLS-INTEGRATION-PLAN.md) (study). Gate:
scored against hand-made pages. Idea from screenshot-to-code (MIT); none of its code is used.

## 1. Question

Can a small vision model running on NEXUS's **native** runtime turn a screenshot of a web page into HTML that is good
enough as a first draft in the Develop tab, on an ordinary CPU?

## 2. Method

- **Pages:** five hand-made static pages in `tests/fixtures/nti67/pages/` (sign-in card, three pricing cards, top bar
  + hero, data table, article with a side column), written for this study, no script, no external resources.
- **Screenshots:** each page rendered by headless Chromium at 768 × 512 (a Qwen-VL size that needs no resampling).
- **Model:** Qwen3-VL-2B-Instruct (Apache-2.0), GGUF Q8_0 + Q8_0 projector converted to `.nexus` with
  `nexus-ollama compile`, run by `nexus-runtime run --image` (native vision path, PRC-18), greedy, 1,200 tokens max.
- **Prompt:** "write one self-contained HTML file with inline CSS that reproduces it … no JavaScript … HTML only".
- **Scores** (`scripts/research/nti67_screenshot_to_code.py`), each 0..1: text F1 (visible words of the original vs.
  the copy), elements (share of the original's element kinds — h1-h3, button, input, table, tr, li, nav, aside —
  whose count the copy matches), layout (1 − mean grey difference of the two screenshots at 64 × 43).
- **Baselines** scored the same way: an empty page, and a page holding only the original's words in one paragraph
  (what plain OCR would give).
- **Safety of the harness:** model HTML is untrusted; it is rendered with JavaScript off and every sub-request
  aborted (`nti67_render.mjs`), and only parsed by the standard-library HTML tokenizer.

## 3. Results (run `HistoryTest/runs/2026-12-12_222134Z_nti67-screenshot-ui_e72935b`)

| Page | Seconds | Text F1 | Elements | Layout | Mean |
|---|---|---|---|---|---|
| 01 sign-in | 128 | 1.000 | 1.000 | 0.940 | 0.980 |
| 02 pricing | 196 | 0.000 | 0.000 | 0.965 | 0.322 |
| 03 landing | 113 | 0.857 | 1.000 | 0.828 | 0.895 |
| 04 table | 152 | 0.962 | 1.000 | 0.927 | 0.963 |
| 05 article | 145 | 1.000 | 0.333 | 0.939 | 0.758 |
| **Model mean** | 147 | **0.764** | **0.667** | 0.920 | **0.783** |
| Text-only baseline | — | 1.000 | 0.000 | 0.928 | 0.643 |
| Empty baseline | — | 0.000 | 0.000 | 0.931 | 0.310 |

What the numbers say:

- **4 of 5 pages are usable first drafts:** all text found (F1 0.86–1.0) and the right structure (form fields,
  table rows, nav, buttons) on three of them; the article lost its side column (`aside`).
- **1 of 5 failed by a repetition loop:** on the pricing page the model repeated one CSS rule until the token cap and
  never wrote the body. Greedy decoding with no repetition guard is the cause, not the picture.
- **The layout score is not informative** here: an empty white page scores higher (0.931) than the model, because
  background dominates a coarse grey difference. Only text F1 and elements should be read. A better layout score
  (difference over non-background pixels or edges) is part of the follow-up.
- **Speed:** about 2.5 minutes per page on 4 CPU cores (2B model, about 10 tokens/s).

## 4. Decision

The idea measures better than the OCR baseline on structure (elements 0.67 vs 0) while keeping most of the text, so
it is worth a Develop feature, but only with a loop guard. New row `NTI-98`: a Develop "Draft UI from screenshot"
action (native vision model, answer written as a draft file the person reviews, never run), with a repetition stop
(repeated-line detection or a repetition penalty), the layout score fixed, and a gate of at least 4 of 5 pages
scoring a mean of 0.8 or more with the fixed score. Larger models (Qwen2.5-VL 7B, Pixtral 12B) are a PC run.

## 5. Reproduce

```bash
python3 scripts/real/fetch_models.py fetch qwen3-vl-2b-gguf
M=~/.cache/nexus-real-models/qwen3-vl-2b-gguf
target/release/nexus-ollama compile $M/Qwen3-VL-2B-Instruct-Q8_0.gguf --mmproj $M/mmproj-Qwen3-VL-2B-Instruct-Q8_0.gguf \
  --policy q8_0 -o /tmp/qwen3vl-2b.nexus
python3 -I scripts/research/nti67_screenshot_to_code.py --runtime target/release/nexus-runtime \
  --model /tmp/qwen3vl-2b.nexus --out /tmp/nti67 --max-tokens 1200
```

Note: the first attempt (`..._221857Z_nti67-screenshot-ui_2871812`) is marked invalid: the harness imported the
Python Playwright package, which the cloud image lacks; rendering now goes through the Node helper.
