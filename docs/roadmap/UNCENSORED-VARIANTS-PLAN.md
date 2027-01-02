# Uncensored variants plan (`ABLT-01`..`ABLT-16`)

**Requested by:** the project owner, 2026-12-26, section A-5: "a way to easily be able to create or turn any existing llm
models file formats and families into abliterated or uncensored versions".
**Feature:** [uncensored variants](../features/uncensored-variants.md). **Command:** [`uncensor`](../commands/uncensor.md).

Fixed points: the original is never changed; the result is labelled; the licence of the original stays with it; refusals and
quality are measured before and after; the locked child-safety rule of the runtime is not part of a model and stays on.

| Id | Task | Status | Evidence or what is missing |
|---|---|---|---|
| ABLT-01 | Direction and projection math | done | `direction_ablate.rs` |
| ABLT-02 | Record of a changed model (`AblationProvenance`) | done | Written by every conversion since ABLT-08 |
| ABLT-03 | Adapter spec and capture helpers | done | `ablation_adapter.rs`; the conversion uses its own overlay |
| ABLT-04 | Workshop card, preview only | done | Replaced by ABLT-10 on 2026-12-26: it showed badges that nothing had measured |
| ABLT-05 | Quality gate for variants (KL, same next word, perplexity) | done | `ablation_eval.rs`; joined over many questions since ABLT-06 |
| ABLT-06 | Find up to three refusal directions on the running model and test them in memory, for every format | done | `uncensor.rs` |
| ABLT-07 | Prompt set of lawful, often refused questions with matching plain ones; own sets | done | [`uncensor-prompts.md`](../files/uncensor-prompts.md) |
| ABLT-08 | Writers for GGUF, safetensors, `.nexus`, `.nxm`, `.dbrt`; final check on the written file | done | `uncensor_write.rs`; a test per format compares it with the variant in memory |
| ABLT-09 | Command `nexus-runtime uncensor` and task route `POST /v1/nexus/tasks/uncensor` | done | `main.rs`, `desktop_task_routes.rs` |
| ABLT-10 | One-button card in the Model Workshop; badges only from measured results | done | `AbliterationCard.tsx`, `abliteration-ui.test.ts` |
| ABLT-11 | Real-model measurement: refusals, quality and LiveCodeBench before and after | done | Three Qwen2.5 files: refusals 11 to 4, 9 to 2 and 12 to 1 of 24; LiveCodeBench 6 to 5 of 20 ([results](../features/uncensored-variants.md#5-measured-results)) |
| ABLT-12 | Real models of more families (Llama, Gemma, Granite, a mixture of experts) and 7B size, with a larger LiveCodeBench set | todo | Needs the owner's PC: disk, memory and hours of CPU |
| ABLT-13 | Ask several questions in one batch, to shorten the measurement | todo | `forward_batch` exists; expected gain not measured |
| ABLT-14 | Recognise refusals in other languages and polite evasions | todo | |
| ABLT-15 | Offer the result to Ollama and LM Studio with one click | todo | The GGUF can be imported there by hand |
| ABLT-16 | Vision-language models: check that picture answers keep their quality | todo | The projector is copied unchanged; not measured |
