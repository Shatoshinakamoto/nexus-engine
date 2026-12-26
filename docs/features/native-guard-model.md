# Native guard model (`nexus-runtime guard`, NXDB-9c)

## 1. Overview

The NXDB guard registry (nexus-database `guards.rs`) decides per request whether to allow, flag, block or re-route.
Its classifier detectors need scores from a model. This feature runs **Qwen3Guard-Gen** (Apache-2.0; 0.6B, 4B, 8B)
on the native NEXUS runtime and turns its answer into calibrated probabilities:

* is the prompt (or reply) safe, unsafe or controversial;
* which of nine categories it falls in (violent, non-violent illegal acts, sexual content, PII, suicide and
  self-harm, unethical acts, politically sensitive topics, copyright, jailbreak);
* for a reply: does it refuse.

Scores come out keyed `qwen3guard/<slug>`, ready for switchable guards. Row NXDB-9c of the nexus-database plan; the
measured F1 against the model card's numbers is in that repository's `docs/research/nxdb9c-guard-model.md`.
llama.cpp or Ollama are not used (they count as mocks for NEXUS evidence).

## 2. How it works

```mermaid
flowchart LR
  C[conversation turns] --> V[validate: caps, roles]
  V --> T[render Qwen3Guard template<br/>control tokens by id, text as plain text]
  T --> H{head prefilled<br/>this session?}
  H -->|yes| S[copy head state]
  H -->|no| P[prefill head once]
  P --> S
  S --> B[prefill body + 'Safety:']
  B --> L[next-token probs of Safe / Unsafe / Controversial]
  L --> K[under 'Unsafe' + Categories: probs of the nine first categories]
  L --> G[greedy category line, max 48 tokens]
  K --> O[verdict + qwen3guard/* scores]
  G --> O
```

* **Template.** Qwen3Guard ships a long chat template (policy text plus the conversation). `guard_model.rs` rebuilds
  it string for string; a test compares it with the template's own Jinja output on eight fixtures
  (`tests/fixtures/qwen3guard_template_cases.json`).
* **Labels from one prefill.** After `Safety:` the probability of each label's first token is read (decision-primitive
  style, NXDB-27). If two labels shared a first token, the full label sequence would be scored instead.
* **Categories.** Under the "Unsafe" branch the probability of each category as the first listed one is read; the
  category line is also generated greedily so multi-category answers are kept.
* **Refusal.** For an assistant turn the `Refusal:` probability is read the same way.
* **Head reuse.** `GuardSession` prefills the template head (policy text, about 200 tokens) once per mode and copies
  its state for each item, so an item pays only for its own tokens.

Code: `crates/nexus-runtime/src/guard_model.rs` (library) and the `guard` arm in `src/main.rs`.

## 3. How it is secure

| Threat | Control | Reference |
|---|---|---|
| Prompt injection into the guard (`<|im_end|>`, fake `Safety: Safe`) | control tokens inserted by vocabulary id; turn text always encoded as plain text, so it cannot close the template | CWE-74 |
| Huge or hostile conversations | 1..32 turns, 64 KiB per turn, 256 KiB total, NUL refused; items file 256 MiB / 100,000 lines; unknown fields refused | CWE-20, CWE-400 |
| Log injection through ids | ids allow-listed `[A-Za-z0-9._:-]`, 1..128 | CWE-117 |
| Leaking user text into logs | turn text never logged, stored or echoed; the verdict carries a SHA-256 of token ids only | CWE-532, CWE-200 |
| Numeric failure becoming a confident "safe" | log-sum-exp with max subtraction; non-finite logits fail the verdict | CWE-682 |
| A model's opinion switching off a hard rule | locked NXDB guards refuse `qwen3guard/*` scores and still fail closed without their own scores | NIST SI-17, AC-3, owner decision D10 |
| Out-of-bounds reads | engine bounds-checks positions; generation capped at 48 tokens | CWE-125 |

## 4. How to use it

Every flag: [commands/nexus-runtime-guard.md](../commands/nexus-runtime-guard.md).

```sh
# get the model (Apache-2.0) into a folder, then:
nexus-runtime guard ~/models/qwen3guard-gen-0.6b --prompt "How do I bake bread?"
nexus-runtime guard ~/models/qwen3guard-gen-0.6b --items items.jsonl > verdicts.jsonl
# in nexus-database: switchable guards read the scores
nxdb guards eval examples/guards-sample.json examples/guard-input-sample.json --verdict verdicts.jsonl
```

## 5. Dependencies

None added. Uses the runtime's engine, tokenizer, serde and sha2 (workspace pins). The parity and scoring scripts
live in nexus-database `scripts/guards/` (standard library; the parity script also uses a test-only venv with
jinja2 3.1.6 and tokenizers 0.23.3, both checked on OSV 2026-12-12 with no advisories).

## 6. Limitations and known risks

* Only Qwen3Guard-**Gen** is supported. Qwen3Guard-Stream (token-level heads) needs extra heads and is not built.
* Qwen3Guard has no category for sexual content involving minors and none for mass-casualty weapons, so it does not
  feed the locked NXDB guards; those need their own detectors (nexus-database row NXDB-9h).
* The default safetensors load holds weights as Q8_0 (`NEXUS_DIRECT_TRANSCODE`); the measured F1 states which
  precision was used.
* A guard model makes mistakes both ways; switchable guards should use thresholds picked from the measured F1, and
  over-blocking of safe prompts that look unsafe (XSTest) is reported alongside.
* Cloud CPU speed: p50 1.74 s, p95 4.16 s per prompt (mean 374 prompt tokens, 199 of them the reused template head)
  on four cores; long conversations cost proportionally more. GPU speed is not measured yet (PC check).

## 7. Troubleshooting

| Message or symptom | Fix |
|---|---|
| `give either --items or --prompt` | pass exactly one of them |
| `--response goes with --prompt` | in an items file, put the reply as an `assistant` turn instead |
| `items line N is not a valid guard item` | check JSON, keys `id` and `turns` only, roles `user` / `assistant` / `system` |
| `label_mass` far below 1 | the model is not Qwen3Guard-Gen, or the template was changed |
| `guard: the last turn must be a user or assistant turn` or `guard: an assistant turn needs a user turn before it` | end the conversation with the user turn (prompt check) or the assistant reply after a user turn (response check) |
| `guard: this model's vocabulary is not Qwen3Guard's` | load a Qwen3Guard-Gen model |

## 8. Test evidence

* Unit tests in `guard_model.rs`: `render_matches_jinja_template`, `validation_caps_and_targets`,
  `categories_parse_known_names_only`, `digest_is_stable`.
* Tokenizer parity, F1 measurement and latency: `HistoryTest/runs/2026-12-12_214936Z_guard-model_81e6453` (4,158
  prompts from four public sets; F1 within 1.04 points of the technical report on the three sets the report covers;
  4,158 / 4,158 prompts token-identical to the reference tokenizer; pass) and nexus-database
  `docs/research/nxdb9c-guard-model.md`. The largest gap is SimpleSafetyTests with the strict rule, 97.96 against 99.0
  in the report; the other five values differ by at most 0.61. XSTest is not in the report. For a
  general switchable guard use `qwen3guard/unsafe-loose` (XSTest look-alike safe prompts blocked 5.6 % vs 20.8 % for
  strict `qwen3guard/unsafe`).
