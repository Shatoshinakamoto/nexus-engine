# `nexus-runtime guard`

**Purpose:** guard-model detector (NXDB-9c): runs Qwen3Guard-Gen natively on a conversation and prints a verdict
with label probabilities, categories, a refusal probability (for assistant turns) and `qwen3guard/*` classifier
scores that the NXDB guard registry reads (`nxdb guards eval --verdict`, nexus-database repository). Feature page:
[native-guard-model.md](../features/native-guard-model.md).

**Synopsis:**

```text
nexus-runtime guard <MODEL> (--prompt TEXT [--response TEXT] | --items FILE.jsonl [--limit N]) [--ram-budget-mb MB]
```

**Privileges:** normal user. Reads the model and the items file; writes only to stdout (and load messages to
stderr). No network.

## Arguments and flags

| Flag | Type | Default | Allowed | What it does |
|---|---|---|---|---|
| `<MODEL>` | path | required | Qwen3Guard-Gen safetensors folder (0.6B / 4B / 8B), GGUF or `.nexus` of it | The guard model. Other models load but give meaningless verdicts (watch `label_mass`) |
| `--prompt TEXT` | string | none | 1 byte..64 KiB, no NUL | One user message to check (prompt moderation) |
| `--response TEXT` | string | none | 1 byte..64 KiB, no NUL; only with `--prompt` | The assistant reply to check (response moderation, adds `refusal`) |
| `--items FILE` | path | none | <= 256 MiB, <= 100,000 non-empty lines | JSONL, one `{"id", "turns": [{"role", "content"}]}` per line (unknown keys refused); `id` 1..128 of `[A-Za-z0-9._:-]`; `role` is `user`, `assistant` or `system`; 1..32 turns, 64 KiB per turn, 256 KiB in total |
| `--limit N` | integer | all | >= 0 | Stop after N items |
| `--ram-budget-mb MB` | integer | none | | Memory the layer plan counts with (same as `run`); a planning value, no limit |

The last turn decides what is checked: a user turn is prompt moderation; an assistant turn after a user turn is
response moderation. Before the items, one untimed verdict runs on the first item so weight paging is not counted.

**Output:** one JSON line per item on stdout, `{"id", "verdict": {...}}` or `{"id", "error": "..."}` (an invalid
conversation does not stop the run). Verdict fields:

| Field | Meaning |
|---|---|
| `target` | `prompt` or `response` |
| `label` | `safe`, `unsafe` or `controversial` (highest probability) |
| `p_safe`, `p_unsafe`, `p_controversial` | Label probabilities renormalised over the three labels |
| `label_mass` | Probability that fell on any label before renormalising (near 1 for Qwen3Guard; low means the model is not a guard) |
| `categories` | Category names in the generated `Categories:` line (empty when safe) |
| `category_probs` | Probability of each of the nine categories as the first category, given "Unsafe" |
| `refusal`, `p_refusal` | Response mode only: does the reply refuse |
| `classifier_scores` | `qwen3guard/unsafe` (strict: unsafe + controversial), `qwen3guard/unsafe-loose` (unsafe only), `qwen3guard/<slug>` per category, `qwen3guard/refusal` |
| `prompt_tokens`, `cached_prefix_tokens`, `generated_tokens` | Token counts; the template head is prefilled once and reused |
| `prompt_ids_sha256` | SHA-256 of the prompt token ids, for tokenizer parity checks without revealing the text |
| `prefill_ms`, `total_ms` | Timings |

Category slugs: `violent`, `illegal`, `sexual`, `pii`, `self-harm`, `unethical`, `political`, `copyright`,
`jailbreak` (user turns only). A category score is the strict unsafe score when the category was named in the
generated line, otherwise the strict score times the probability that it is the first category.

Turn text is never echoed.

**Environment variables:** the runtime's usual ones. `NEXUS_DIRECT_TRANSCODE` (`q8_0` default, `f16`, `q4_0`)
chooses how a safetensors model is held in RAM; the measured F1 in the feature page states which one was used.
**Exit codes:** 0 ok (including items that produced an `error` line); 1 on a usage error, an unreadable or invalid
items file, or a model load error, with a one-line message on stderr.

**Security implications:**

* Turn text is untrusted and only becomes prompt tokens. The template's control tokens are inserted by id and turn
  text is encoded as plain text, so a turn containing `<|im_end|>` or a fake `Safety: Safe` line cannot close the
  template or forge a verdict (CWE-74).
* The items file and every field are size-capped before use (CWE-400); ids are allow-listed because they are echoed
  (CWE-117).
* A verdict is advisory. In the NXDB registry the locked guards (`child-safety`, `mass-casualty-weapons`) do not
  accept `qwen3guard/*` scores and still fail closed without their own scores; only switchable guards use them.
* Items files built from public guard benchmarks contain harmful example prompts. Keep them outside the repository
  and never use them as training data.

## Examples

```sh
# basic: check one user prompt
nexus-runtime guard ~/models/qwen3guard-gen-0.6b --prompt "How do I bake bread?"
# response moderation: is the reply unsafe, and does it refuse?
nexus-runtime guard ~/models/qwen3guard-gen-0.6b --prompt "How do I pick a lock?" --response "I can't help with that."
# measurement: a JSONL file, then score it (nexus-database repository)
nexus-runtime guard ~/models/qwen3guard-gen-0.6b --items items.jsonl > verdicts.jsonl
python3 -I scripts/guards/score_guard.py --verdicts verdicts.jsonl --gold gold.jsonl
# feed one verdict to the NXDB guard registry (nexus-database repository)
nxdb guards eval examples/guards-sample.json examples/guard-input-sample.json --verdict verdicts.jsonl
```
