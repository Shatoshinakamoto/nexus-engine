# ChatML template fidelity: system turn and thinking prefix read from the model's own template (TWL-4b)

## 1. Overview

The native runtime builds chat prompts itself instead of running a model's Jinja template. That stops message text
from forging control tokens (CWE-74). It also means the runtime must write exactly what the template writes, or the
model sees a prompt it was not trained on and scores drop.

A real-model check on TwIL-8B (nexus-database plan, row TWL-4b) found two differences for ChatML models:

1. **Thinking was off by accident.** TwIL's template ends the prompt with `<|im_start|>assistant\n<think>\n` when
   thinking is on, which is its default. NEXUS wrote only `<|im_start|>assistant\n`, so the model closed an empty
   `<think></think>` and answered without reasoning. webAI's published scores, including LiveCodeBench 81.6, were
   measured with thinking on.
2. **A garbled system turn.** The old default-system scan (`chatml_default_system_from_template`) looks for a quoted
   literal after an `else`. In TwIL's template it found `'<|im_start|>assistant\n<|im_end|>\n'` from an unrelated
   branch. As a result, every TwIL prompt began with a system turn containing that text. The template itself writes
   an empty system turn.

## 2. How it works

When a tokenizer with a ChatML template is built, `chatml_probe` renders the template three times in a sandbox, for a
one-message conversation with a marker as the user text:

* without the generation prompt;
* with it;
* with it and `enable_thinking=false`.

Rendering uses Hugging Face's settings (`trim_blocks`, `lstrip_blocks`). From the three outputs it keeps:

* `system_when_none`: the system turn the template writes when the caller sends none (empty for TwIL, the default
  prompt for Qwen2.5 and SmolLM2, none for Qwen3);
* `generation_extra`: the text after `<|im_start|>assistant\n` with the template's defaults (`<think>\n` for TwIL,
  empty for Qwen2.5 and Qwen3);
* `generation_extra_no_thinking`: the same with thinking off (`<think></think>` for TwIL), kept for a later
  per-request switch.

The ChatML renderer then:

* writes the empty system turn when the template does;
* takes the default system prompt from the rendered output instead of the literal scan;
* appends the generation extra after the assistant header. The reasoning markers map to their single vocabulary
  ids; whitespace is encoded as text.

The mid-generation user-turn injection (RCR-4) appends the same extra.

The probe result is used only when the template is plain ChatML:

* the user turn must render as `<|im_start|>user\n<text><|im_end|>\n` at the end;
* the text before it must be nothing or one system turn;
* the generation extra may contain only `<think>`, `</think>` and whitespace, at most 64 bytes.

Anything else, including any render error, leaves the renderer exactly as before.

```mermaid
flowchart LR
  T[chat template from the model file] --> P[chatml_probe: sandboxed minijinja, fuel + size cap]
  P -->|plain ChatML| K[system_when_none, generation_extra]
  P -->|anything else| F[old behaviour]
  K --> R[encode_chatml_chat: control ids from code, message text as text]
```

## 3. How it is secure

| Threat | Control | Reference |
|---|---|---|
| A hostile template loops or allocates without bound | 64 KiB size cap; minijinja fuel limit (200,000); no loader, no filesystem, no network | CWE-400, CWE-835 |
| A template smuggles instructions into every prompt via the generation prompt | Only `<think>`, `</think>` and whitespace are accepted after the assistant header; anything else disables the probe | CWE-74, OWASP LLM01 |
| A user message forges `<think>` to look like reasoning | Message text is always encoded as text; only the template-derived prefix uses the marker id (unit test) | CWE-74 |
| Template errors leak internals | Render errors are ignored; the old renderer is used | CWE-209 |

The template is treated as untrusted code from a file the user chose to load. Its rendered output never reaches the
model directly; only the validated pieces above are used.

## 4. How to use it

Nothing to configure: ChatML models are probed when they load. To check a model, compare the native prompt with its
template:

```bash
# TwIL-8B: reads only the GGUF header and tokenizer (seconds)
NEXUS_TWIL_GGUF=/path/TwIL-8B-Q4_K_M-verbose.gguf \
  cargo test --release -p nexus-runtime --test twil_dbrt_parity_real twil_chat_prompt -- --ignored --nocapture
# any other ChatML GGUF
NEXUS_CHAT_GGUF=/path/model.gguf \
  cargo test --release -p nexus-runtime --test twil_dbrt_parity_real other_chatml -- --ignored --nocapture
```

## 5. Dependencies

`minijinja` `=3.1.0`. It was already a pinned workspace dependency, added 2026-12-08 for the fourth-mode chat
formatter; the OSV check that day was clean. No new dependency.

## 6. Limitations and known risks

* Thinking follows the template's default (on for TwIL). There is no per-request switch yet: `enable_thinking=false`
  is probed and stored but not exposed (follow-up row TWL-4c).
* `low_effort` / `reasoning_effort` in TwIL's template (it appends `{reasoning effort: low}` to the last user turn)
  is not supported.
* Only plain ChatML templates are probed. Other families keep their hand-written renderers.
* minijinja and Python Jinja differ in a few methods (for example `.split()` without `pycompat`). Templates that use
  them in the probed path fail to render, and the old behaviour is kept.

## 7. Troubleshooting

* **A ChatML model now gets a different system prompt.** The rendered template is now the source of truth. Run the
  `NEXUS_CHAT_GGUF` check above. If the native prompt and the template text differ, report the model.
* **A thinking model answers without reasoning.** Check that its template opens `<think>` in the generation prompt.
  Templates like Qwen3's leave it to the model, which then opens it itself.

## 8. Test evidence

* Unit tests in `crates/nexus-runtime/src/tokenizer.rs`:
  * `chatml_probe_reads_think_prefix_and_empty_system`;
  * `chatml_render_matches_template_text_including_think_prefix` (TwIL-, Qwen2.5- and Qwen3-style templates, with
    and without a system message);
  * `chatml_probe_refuses_unexpected_or_hostile_templates`.
* Real models: TwIL-8B Q4_K_M and Qwen2.5-Coder-1.5B, native prompt equal to the template text. HistoryTest run
  listed in the CHANGELOG entry of 2026-12-12 (TWL-4b).
* Runs: [`2026-12-12_131834Z_twil-template_4eedb61`](../../HistoryTest/runs/2026-12-12_131834Z_twil-template_4eedb61/RUN.md)
  (unit suite + real template checks) and
  [`2026-12-12_133759Z_twil-thinking_6239385`](../../HistoryTest/runs/2026-12-12_133759Z_twil-thinking_6239385/RUN.md)
  (TwIL-8B with `--chat` now opens with its reasoning: "We need to compute 17 * 23 ..." then 391).
