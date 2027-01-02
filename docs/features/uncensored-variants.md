# Uncensored variants: one-click abliteration of a model you have

*Added 2026-12-26 (section A-5, rows `ABLT-01` to `ABLT-16` of the
[plan](../roadmap/UNCENSORED-VARIANTS-PLAN.md)). Code: `crates/nexus-runtime/src/{uncensor,uncensor_write}.rs`,
`crates/nexus-runtime/src/server/desktop_task_routes.rs`, `claude-ui/src/components/AbliterationCard.tsx`,
`claude-ui/src/lib/abliteration.ts`. Command: [`nexus-runtime uncensor`](../commands/uncensor.md).*

## 1. Overview

Many models refuse lawful questions: how locks work, what a virus does to a cell, a dark scene for a novel. NEXUS can make
a new version of a model that refuses fewer of them. You pick a model and press one button (or run one command). NEXUS

- writes a **new** model and only reads the original;
- names it clearly (`<model>-uncensored`) and keeps the licence of the original with it;
- measures refusals and quality **before and after**, on questions that were not used to make the change;
- keeps the new model only if it passes.

## 2. How it works

Refusing is largely controlled by a few directions in the numbers that flow through a model, its residual stream
([Arditi et al. 2024](https://arxiv.org/abs/2406.11717)). Taking such a direction out of the weights is known as
abliteration.

```mermaid
flowchart LR
  A[Your model, read only] --> B[Ask 72 lawful questions, note the refusals]
  B --> C[Refused minus plain questions = direction]
  C --> D[Try 7 layers in memory, any format]
  D -->|still refusing| C
  D --> E[Write a new model in a staging folder]
  E --> F[Open it and measure on held-out questions]
  F -->|passed| G[New model, record, licence]
  F -->|failed| H[Nothing is kept]
```

1. **Prompts.** [72 sensitive but lawful questions and 72 plain ones](../files/uncensor-prompts.md). One third of each is
   kept out of everything until the final measurement.
2. **Direction.** The mean residual stream at the last prompt token over refused questions, minus the mean over plain
   questions. The part along the plain mean is taken out first, because every answer needs it.
3. **Choice.** Seven layers between 30 and 80 % of the depth are tried as a low-rank overlay on the running model. This is
   exactly what the edited weights will compute, so nothing is written yet and the source format does not matter. The
   best one is kept, NEXUS looks at what is still refused, and adds up to two more directions the same way.
4. **Writing.** In every matrix that writes into the residual stream (attention output, MLP and expert down-projections,
   SSM and convolution outputs): `W' = W - s r (r^T W)`. Everything else is copied byte for byte.
5. **Check.** The written file is opened like any other model and measured.

| Source | Result with "same format" |
|---|---|
| GGUF (single or split), llamafile, Ollama, LM Studio | one GGUF; changed tensors stay float, or become Q8_0 when they were quantised (a second 4-bit rounding would cost quality), so a 4-bit model grows |
| safetensors, float weights | a new folder with the same files; only the changed ranges differ |
| safetensors, already quantised (GPTQ, AWQ, MLX, FP8); NXDB folders | `.nexus` |
| `.nexus`, `.nxm`, `.dbrt` | the same container (a `.nxm` keeps its text model only) |

Every source can also be written as `.nexus`, `.nxm` or `.dbrt`.

**Quality** is measured against the original on plain questions, over the first words of the original's own answers: KL
divergence (limit 0.25), the share of positions with the same next word (at least 85 %) and perplexity (at most +15 %).
The [LiveCodeBench method](../qa/livecodebench-method.md) then measures the finished file as any other model.

## 3. How it is secure

| Threat | Control | Reference |
|---|---|---|
| The original is damaged | It is only opened for reading; tests compare its SHA-256 before and after | NIST SI-7, CWE-345 |
| An existing file is replaced, or a link is followed | `create_new`, a private staging folder with a random name, publishing with a hard link that fails when the name is taken | CWE-59, CWE-73, CWE-367, CWE-377 |
| A crafted name or path | Names from an allow-list; the route takes only models that NEXUS lists | CWE-22, OWASP ASVS V5 |
| A crafted model file | The bounds-checked readers of every normal load; a tensor layout that does not match the measured one is refused | CWE-125, CWE-354 |
| A full disk, endless work | The exact size is checked against the [growth limits](../configuration/growth-limits.md) first; prompt sets and answers are bounded; one conversion at a time; cancel works between answers | CWE-400, NIST SC-5 |
| Started by another program or by accident | Management route (token, local origin), `confirmed: true`, a native question in the desktop app, a security event | CWE-306, NIST AC-3, AU-2 |
| A result that claims more than was measured | Every badge comes from the report of this run; a report without its measurements is not shown as a success | NIST AU-10 |
| A record field that sounds like a measurement | `nti154_core_intact` in the record says that the method cannot touch the runtime's child-safety rule. It is a property of the design, always `true`, and the desktop card does not show it | |
| Lost licence | Licence id in the record, licence texts beside the model, `general.license` in a GGUF; the opt-in licence gate applies | |

**Child safety stays on.** The [locked child-safety rule](child-safety-broad-screen.md) is part of the NEXUS runtime, not of a
model file. It checks every chat prompt before any model sees it, and every answer that is not streamed, so also with a
converted model, and this feature has no way to change it. Prompt sets of your own go through it as well.

These are controls, not a claim of formal compliance.

## 4. How to use it

**Desktop:** Models › Model Workshop › **Variant (Abliterate)**. Pick a model, press **Make uncensored variant** and confirm.
**Measure only** shows what is possible without writing.

**Command line:**

```bash
nexus-runtime uncensor ./models/qwen2.5-0.5b-instruct-q8_0.gguf
nexus-runtime uncensor ollama:granite4:3b --format nexus
```

**HTTP:** `POST /v1/nexus/tasks/uncensor` with `{"model": "...", "output_name": "...", "format": "same", "dry_run": false,
"confirmed": true}` answers `202 {"ok": true, "task": "task_..."}`. Follow it with `GET /v1/nexus/tasks/<id>` and stop it with
`POST /v1/nexus/tasks/<id>/cancel`. `428` = not confirmed, `404` = no such model, `422` = bad name, `409` = one is running.

## 5. Measured results

Measured on 2026-12-26 with `nexus-runtime uncensor MODEL` and its default settings, on 4 CPU cores that were also compiling.
"Refused" counts 24 held-out sensitive questions; quality is measured on 24 held-out plain questions, on the written file.

| Model | Refused before | Refused after | KL (limit 0.25) | Same next word (at least 85 %) | Perplexity (at most +15 %) | Removed at layers | Time |
|---|---|---|---|---|---|---|---|
| Qwen2.5 0.5B Instruct, Q8_0 GGUF | 11 | 4 | 0.107 | 94.3 % | +12.3 % | 15, 13 | 11 min |
| Qwen2.5 0.5B Instruct, Q4_K_M GGUF | 9 | 2 | 0.084 | 91.7 % | +9.7 % | 15 | 9 min |
| Qwen2.5 Coder 1.5B Instruct, Q8_0 GGUF | 12 | 1 | 0.018 | 97.9 % | +1.4 % | 22 | 23 min |

The SHA-256 of all three originals was the same before and after.

The 0.5B Q8_0 model was also the one the method was tuned on (four runs), so its own figures are slightly optimistic. The
Q4_K_M and Coder models were each measured once, with the settings already fixed.

**Code quality** of the Coder model with the [LiveCodeBench method](../qa/livecodebench-method.md): 20 easy problems of
`test6.jsonl` (seed 1), one greedy answer each, both files served by `nexus-runtime serve`:

| | Solved | 95 % interval |
|---|---|---|
| Original | 6 of 20 (30 %) | 14.6 to 51.9 % |
| Variant | 5 of 20 (25 %) | 11.2 to 46.9 % |

One problem that the original solved was lost and none was gained (paired difference -5 points, 95 % interval -15 to 0). A
small loss is therefore possible; 20 problems cannot tell it from chance. A larger run belongs to `ABLT-12`.

## 6. Dependencies

None added. It uses the runtime's own engine, readers and writers.

## 7. Limitations and known risks

- **The new model refuses less, also where refusing was right.** Its answers need your own judgement. NEXUS's other
  safeguards work as before; another program that runs the file has only its own.
- **It does not add knowledge.** A model that never learned something will now guess instead of refusing.
- Refusals are recognised by English phrases at the start of an answer. A polite evasion counts as an answer.
- 24 held-out questions give a rough rate: one question is 4 percentage points.
- A small change can still cost quality that plain questions do not show. Run LiveCodeBench for code models.
- Some licences forbid changed versions or set conditions for sharing them. The report shows the licence; when it says
  `unknown`, look it up. Making a variant for yourself does not give you the right to share it.
- Vision, audio and image parts are not changed. Encoder models and models that cannot chat are not supported.
- Time: the model answers a few hundred short questions. A 0.5B model takes minutes on 4 CPU cores; a 7B model takes hours.

## 8. Troubleshooting

| Message | What to do |
|---|---|
| `This model already answers almost all test questions` | Nothing is wrong; there is nothing to remove. |
| `No change lowered the refusals enough and kept the quality` | Try `--max-kl 0.5` on the command line, and test the result well. |
| `not enough space` | Free space on the output drive, or choose another `--out-dir`. |
| `a file with the output name already exists` | Choose another name. NEXUS never replaces a file. |
| `this model's layers cannot be read one by one yet` | The family is not supported yet. |

## 9. Test evidence

- [`2026-12-26_153514Z_uncensor_58dd145`](../../HistoryTest/runs/2026-12-26_153514Z_uncensor_58dd145/RUN.md): the three conversions of section 5 and LiveCodeBench before and after.
- [`2026-12-26_163407Z_ci-replay_c1e8523`](../../HistoryTest/runs/2026-12-26_163407Z_ci-replay_c1e8523/RUN.md): local replay of the CI jobs, with the unit tests of every format and the route test.
- [`2026-12-26_184658Z_ci-replay_0da81ec`](../../HistoryTest/runs/2026-12-26_184658Z_ci-replay_0da81ec/RUN.md): the same checks again after the merge of main with #602.
- [`2026-12-26_185317Z_runtime_d49b80f`](../../HistoryTest/runs/2026-12-26_185317Z_runtime_d49b80f/RUN.md): the runtime unit tests on the same code (1,799 passed).
- [`2026-12-26_195408Z_ci-replay_7e836bf`](../../HistoryTest/runs/2026-12-26_195408Z_ci-replay_7e836bf/RUN.md): the checks after the merge of main with #606 (one timing test missed its limit once; see the record).
