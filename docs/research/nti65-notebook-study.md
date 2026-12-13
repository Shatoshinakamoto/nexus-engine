# NTI-65 study: notebook view with cited answers (local model)

Plan row: `NTI-65` in [NATIVE-TOOLS-INTEGRATION-PLAN.md](../roadmap/NATIVE-TOOLS-INTEGRATION-PLAN.md).
Date: 2026-12-12. Evidence: HistoryTest runs `2026-12-12_233654Z_notebook-study_ba9cbd4` (model answers) and
`2026-12-12_235722Z_notebook-study_237e760` (system-side attribution, no model).

## Question

Open Notebook and NotebookLM let a person pick sources, ask questions, and get answers whose citations open the
exact passage, plus a spoken overview. Can NEXUS do this fully locally? Gate: citations resolve to the source, and
the owner listens to one overview (that half is a PC check, `NTI-PC-65`).

## Method

Script: `scripts/research/nti65_notebook_study.py`; questions: `tests/fixtures/nti65/questions.json`.

- **Sources picked**: four feature pages (agent memory, agent transcripts, document conversion, `nexus pack`), split
  into heading sections (ids `file#N`).
- **Questions**: 20 in scope, each with a gold fact and gold file (checked to be in the file before the run), and 4
  out of scope (right answer: "Not in the sources.").
- **Retrieval**: BM25 over the picked sources only, top 4 passages shown as `[S1]`..`[S4]`.
- **Model**: Qwen2.5-1.5B-Instruct Q4_K_M on the native NEXUS runtime (loopback), temperature 0, told to end every
  sentence with its passage label or to answer "Not in the sources."
- **Citation modes**
  - *cite*: the model writes the labels.
  - *verified*: keep only sentences whose labels resolve and whose cited passage supports them.
  - *attributed* (added after the first run): the **system** attaches the label. A sentence is kept and cited only
    if one shown passage contains all its exact spans (numbers with units, `code`, quoted text) and at least 60%
    of its words that are not already in the question. The threshold was chosen on this same data (in sample).

## Results

| Measure | cite (model labels) | verified | attributed (system labels) |
|---|---:|---:|---:|
| In-scope answers right | 14/20 | 0/20 | 10/20 |
| Out-of-scope refused | 4/4 | 4/4 | 4/4 |
| Answers that carry a citation | 1/24 | 1/24 | 14/14 kept answers |
| Citations that resolve to a shown passage | 1/1 | 1/1 | 14/14 |
| Citation points into the gold file | 1 | 1 | 13 |
| Wrong answers removed | - | - | 2 of 6 |
| Right answers lost | - | 14 | 4 of 14 |

Retrieval put the gold file in the top 4 for 20/20 questions. Mean answer time 34 s on the shared cloud CPU (a
mutation run was using the same cores).

What it means:

- **A 1.5B model does not cite.** It answered 14/20 correctly but put a label on 1 answer out of 24, so "citations
  resolve" fails in practice: there is almost nothing to resolve. The one label it wrote sat on a wrong answer.
- **System-side citations always resolve**, because the system only ever points at a passage it showed and that
  contains the sentence's facts. But dropping unsupported sentences also drops right answers phrased loosely, and
  it cannot catch a wrong fact that does appear in a passage (it kept "nexus-html-1" as the converter id).
- Out-of-scope questions were refused in every mode.

## Decision

Build the notebook view as new plan row **`NTI-107`**, with these choices:

1. Citations are attached by the system (the attributed mode), never trusted from the model. A sentence no shown
   passage supports is **shown marked "not found in your sources"**, not silently dropped, so a right but loosely
   worded answer is not lost and the person can see what is unsupported.
2. Sources are what the person picks: catdb documents and categories (NTI-71 teach, NTI-75 Teach a file); retrieval
   is limited to them.
3. The model for answers is chosen by measurement on this question set with the larger local models (7B class);
   gate: at least 90% right in scope, every shown citation resolves, every out-of-scope question refused.
4. The audio overview is a short cited summary read by the existing native `/v1/audio/speech` voice; the owner
   listens to one on the PC (`NTI-PC-65`).

Not built: trusting model-written labels (1/24 at 1.5B), and the "verified" filter on model labels (it removes
every answer when the model does not label).

## Limitations

- 24 questions over our own docs; the attribution threshold was tuned on the same answers (in sample).
- One small model; the 7B gate belongs to `NTI-107`.
- No audio was produced in the cloud (no voice model installed here); that is the PC check.

## Reproduce

```sh
cargo build --release -p nexus-runtime --bin nexus-runtime
./target/release/nexus-runtime serve --models-dir /tmp/nti60/models --port 11560 &   # qwen2.5-1.5b-instruct-q4_k_m.gguf
python3 -I scripts/research/nti65_notebook_study.py run --sources docs/features/agent-memory.md \
  docs/features/agent-transcripts.md docs/features/document-conversion.md docs/features/nexus-pack.md \
  --questions tests/fixtures/nti65/questions.json --model qwen2.5-1.5b-instruct-q4_k_m --out /tmp/nti65.json
python3 -I scripts/research/nti65_notebook_study.py attribute --run /tmp/nti65.json --sources <same four files> \
  --questions tests/fixtures/nti65/questions.json --out /tmp/nti65_attr.json
```
