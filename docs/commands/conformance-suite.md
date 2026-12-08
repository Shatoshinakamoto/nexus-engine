# `conformance-suite.py` — one conformance suite per claimed task (`UNX-QA-03`)

## Usage

```bash
python3 scripts/conformance-suite.py --base-url http://127.0.0.1:8080 \
    [--tasks text-generation,embeddings,generation-schema] \
    [--report docs/qa/conformance-report.md]
```

Exit code 0 when every selected suite passes, 1 on any failure, 2 on an
unknown task name. Standard library only (`urllib`).

| Option | Type | Default | What it does |
|---|---|---|---|
| `--base-url` | URL | required | The runtime to test (loopback in every documented run). |
| `--tasks` | comma list | every suite | Suites to run; an unknown name exits 2. |
| `--report` | path | none | Also write a Markdown report. |
| `--model` | model name | none | Run the live checks of the model-dependent suites against this model instead of reporting them blocked. |
| `--embed-model` | model name | `--model` | Encoder for the `embeddings` and `rerank` live checks (added 2026-12-07), so a chat model and an embedding model can be tested in one run. |
| `--tts-model` | model name | none | Native speech model (for example `vits`) for a live `text-to-speech` check (added 2026-12-07): `POST /v1/audio/speech` must return a WAV (RIFF/WAVE, more than 4 KiB). With it the suite's verdict is `pass`/`fail`, not `declared`. |
| `--image-model` | model name | none | Image model (for example `sd21-base`) for a live `text-to-image` check (added 2026-12-07): `POST /v1/images/generations` at 256x256, 4 steps, seed 7 must return a PNG in `b64_json`. With it the suite's verdict is `pass`/`fail`, not `declared`. Media answers are read with a 64 MiB cap. |
| `--fim-model` | model name | `--model` | Code model for the `fill-in-middle` live check (added 2026-12-07). The check sends the OpenAI `suffix` field on `/v1/completions`; the infill (text before the first blank line) must start with `return` and must not restart the prefix. A model whose vocabulary has no FIM tokens gets a 400 `fim-unsupported`, so the check fails rather than passing on plain continuation. |

## What it does

`scripts/conformance-suite.py` runs one suite per task the bundled backend
claims — the `supported_capabilities` of `nexus-native-nxm` (`text-generation`,
`chat`, `tool-use`, `structured-output`, `reasoning`, `code`, `fill-in-middle`,
`embeddings`), the additive `rerank` surface (`UNX-API-05`), the speculative
preview (`RUN-04`/`N3`), the generation schema (`UNX-API-13`), the adapter
validator (`UNX-RUN-15`) and the taxonomy/stores scan — plus `declared` suites
for the tasks only the isolated backends name (`text-to-image`,
`text-to-speech`), which per `UNX-D6` check the *declared* surface (catalog +
schema support) rather than a live backend.

Suite kinds and verdicts:

| Kind | Verdict when | Meaning |
|---|---|---|
| `executable` | `pass` / `fail` | The suite drives the HTTP surface; every check must hold |
| `blocked-without-model` | `blocked` / `fail` | Generation-heavy suites probe the route and report **blocked — blocked is not pass** — until a model is loaded; a missing route or a malformed answer is a real `fail` |
| `declared` | `declared` | The task names a backend that is declared, never bundled (`UNX-D6`); the suite pins the declaration and the schema support |

Every suite function takes a transport (anything with `get(path)` and
`post(path, body)` returning `(status, body)`), so the same suites run
against the real runtime, a conforming mock, and — as the mirror proves — a
**mutated** mock where each suite must fail exactly the check it breaks.

## What the executable suites pin

- **generation-schema** — `task_id` is `UNX-API-13`, `text-generation` carries
  ≥ 7 neutral parameters, `presence_penalty` is refused with a named reason,
  every isolated backend is declared-not-bundled, `nucleus` → `top_p` and
  `DPM++ 2M Karras` → `dpm++_2m_karras`, and unknown names resolve to `null`,
  never a guess.
- **adapters-validate** — a fitting adapter answers `ok`; a wrong target is
  refused with `field=target` and the "does not exist in the loaded engine"
  reason; an outside vocabulary is refused (`UNX-RUN-15` acceptance).
- **speculative-preview** — prompt-lookup replay answers a report; `ngram_n`
  0 fails closed; token ids above the cap are refused with the cap named.
- **taxonomy-and-stores** — the taxonomy route answers; the stores scan
  reports both `ollama_store_entries` and `optuna_store_entries` (`UNX-FMT-05`).

## Verification of the runner itself

The static mirror at the patches tier executes the runner against a
conforming fake transport and four mutated transports (schema without the
refusal, adapters always-ok, stores without the optuna key, speculative
accepting invalid config) and asserts: every executable suite passes on the
conforming one, fails on its mutation, model-dependent suites stay blocked,
declared suites stay declared, and every claimed capability has exactly one
suite. The registry lives in the runner's `SUITES` table; adding a claimed
task without a suite fails the mirror's coverage check.
