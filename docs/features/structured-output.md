# Structured output (`response_format`)

Added 2026-12-08 for `UNX-RUN-05`. Code: `crates/nexus-runtime/src/json_constraint.rs`, the session hook in
`engine.rs` (`GenSession::sample_constrained`) and the chat route in `server.rs`.

## 1. Overview

`POST /v1/chat/completions` accepts the OpenAI `response_format` field:

| Value | Effect |
|---|---|
| `{"type": "text"}` or absent | Plain text, as before |
| `{"type": "json_object"}` | The answer is exactly one JSON object |
| `{"type": "json_schema", "json_schema": {"name": "...", "schema": {...}}}` | The answer is one JSON object that matches the schema |

The runtime does not ask the model nicely and check afterwards. It decodes under the constraint: at every step
only tokens that keep the answer a valid prefix are allowed, and generation stops the moment the JSON value is
complete (`finish_reason: "stop"`). If `max_tokens` runs out first, `finish_reason` is `"length"` and the text is
an unfinished JSON prefix, as with OpenAI.

The Ollama routes take the same constraint through `format`: `"format": "json"` on `/api/chat` or
`/api/generate` means one JSON object, and `"format": {<schema>}` means a schema the answer must match. Before
2026-12-08 the field was accepted and silently ignored; any other value is now refused by name.

## 2. How it works

```mermaid
flowchart LR
  A[response_format] --> B[parse + compile schema<br/>named refusal on unknown keywords]
  B --> C[ConstraintGuard on the request thread]
  C --> D[GenSession gets a JsonGuide<br/>recognizer + vocabulary bytes]
  D --> E{sampled token allowed?}
  E -- yes --> F[emit, advance recognizer]
  E -- no --> G[mask logits to allowed tokens, sample again]
  G --> F
  F --> H{value complete?}
  H -- yes --> I[stop]
  H -- no --> E
```

- **Schema compiler.** The schema becomes a small node arena: object (declared properties, required set,
  extra-key schema), array (items, `minItems`, `maxItems`), string (`maxLength`, `enum`/`const` choices),
  number, integer, boolean, null, and unions whose members differ in JSON kind (`anyOf`, `type` lists,
  `nullable`). `$ref` to `#/$defs/<name>` (or `#/definitions/`) is supported, including recursive definitions.
- **Recognizer.** `JsonMachine` is a byte-level pushdown recognizer with an explicit stack. It knows which keys
  are still allowed, enforces required keys before `}`, refuses duplicate keys, number formats (integers have
  no fraction or exponent), string escapes and enum prefixes.
- **Sampling.** The session samples as usual first. If the schema allows that token it is kept; otherwise the
  logits are masked to the allowed tokens (the best 512 candidates first, the whole vocabulary only when none
  of them fits) and sampled again. Accepting the first draw when it is allowed and redrawing from the masked
  distribution otherwise samples from exactly the masked distribution, so most steps cost one check.
- **Vocabulary bytes.** `RuntimeTokenizer::constraint_bytes` gives each token's raw bytes. BOS, stop tokens,
  chat/control markers (`<...>` entries other than byte-fallback tokens) and empty pieces are never allowed.
- **Scheduling.** The constraint is request-scoped on the generating thread (`ConstraintGuard`, same pattern as
  `RequestAdapterGuard`), so constrained requests run outside the continuous-batching scheduler. Drafting
  (prompt lookup, early exit) is off for them, because drafted tokens are not checked against the schema.

## 3. How it is secure

| Threat | Control | Reference |
|---|---|---|
| Caller believes a constraint is enforced when it is not | Every keyword outside the supported list is refused with a named reason (`response-format-unsupported:keyword <k> is not enforced`) | CWE-20, ASVS V5.1 |
| Resource exhaustion through huge or deep schemas | At most 256 nodes, depth 16, 64 properties, 64 enum values, 256-byte names | CWE-400, CWE-674 |
| Runaway output inside the JSON | Generated nesting at most 32, whitespace runs at most 64, strings at most 8 KiB (or `maxLength`), numbers at most 32 bytes | CWE-400 |
| Regex denial of service | `pattern` and `format` are refused; there are no regular expressions | CWE-1333 |
| Turn markers inside structured answers | Control and stop tokens are never allowed while a constraint is active | CWE-74 |
| Ambiguous combinations | `response_format` with `tools` or `nexus_inject` is refused | CWE-20 |

The schema is compiled before any model loads, so a bad schema costs nothing. Formal compliance with any
standard needs its own assessment; these controls follow the listed references.

## 4. How to use it

```bash
curl -s http://127.0.0.1:11436/v1/chat/completions -H 'content-type: application/json' -d '{
  "model": "qwen-0.5b",
  "messages": [{"role": "user", "content": "Give the capital of France and its country as JSON."}],
  "max_tokens": 64,
  "response_format": {"type": "json_schema", "json_schema": {"name": "capital", "schema": {
    "type": "object", "additionalProperties": false, "required": ["city", "country"],
    "properties": {"city": {"type": "string"}, "country": {"type": "string"}}}}}
}'
```

Measured answer with Qwen2.5-0.5B-Instruct: `{"country": "France", "city": "Paris"}` (pretty-printed by the
model). Streaming (`"stream": true`) works the same way.

Supported keywords: `type` (string or list), `properties`, `required`, `additionalProperties` (bool or schema;
JSON Schema's default `true` is kept), `items`, `enum` (strings and null), `const`, `minItems`, `maxItems`,
`maxLength`, `anyOf`, `nullable`, `$ref` to `$defs`/`definitions`. Annotations (`description`, `title`,
`$schema`, `default`, `examples`, `$comment`) are allowed and ignored. The root must be an object.

## 5. Dependencies

No new crates. `serde_json` (already in the tree) parses the schema.

## 6. Limitations and known risks

- Not enforced, therefore refused: `pattern`, `format`, `minimum`/`maximum`, `minLength`, `oneOf`, `allOf`,
  `patternProperties`, enum values other than strings and null.
- Property names and enum strings are matched byte for byte without JSON escapes.
- A model can still fill values with wrong facts; the constraint guarantees shape, not truth.
- Constrained requests do not use the batching scheduler or drafting, so they are slower under load.
- Thinking models cannot open a `<think>` block while constrained; the answer is JSON from the first token.

## 7. Troubleshooting

| Symptom | Cause | Fix |
|---|---|---|
| 400 `response-format-unsupported:keyword X is not enforced` | The schema uses a keyword outside the list | Remove it or move the rule into your own validation after the call |
| 400 `...members must differ in JSON kind` | `anyOf` of two objects (or two strings) | Merge them, or use one object with optional properties |
| `finish_reason: "length"` and broken JSON | `max_tokens` too small | Raise `max_tokens` |
| `json-constraint-dead-end` | No vocabulary token can continue (very unusual vocabularies) | Report it with the schema |

## 8. Test evidence

- `HistoryTest/runs/2026-12-08_030018Z_runtime-json-constraint-unit_a076a90` (16 unit tests, 0 failed).
- `HistoryTest/runs/2026-12-08_030351Z_qa03-conformance_f316bce` (15 suites pass; the structured-output suite
  checks a schema-matching answer and the named refusal of `pattern`).
- `HistoryTest/runs/2026-12-08_031123Z_qa03-conformance_321979b` (15 suites pass; adds the Ollama `format`
  schema check on `/api/chat`).
