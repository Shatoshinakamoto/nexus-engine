# Fit check files (`share/model-hashes.json`, `share/lineage.json`)

Read and written by `crates/nexus-runtime/src/share_fit.rs` (community sharing hub plan row CSH-44). They live in
`<swarm folder>/share/`, next to the listing index. Feature page:
[features/community-sharing-hub.md](../features/community-sharing-hub.md), section 4c. Security references: CWE-20,
CWE-59, CWE-345, CWE-400, CWE-732, CWE-770, NIST AC-3, NIST SI-7.

| File | What it holds | Written by | Read by | Format |
|---|---|---|---|---|
| `model-hashes.json` | the SHA-256 of each model file that was read for an exact match, with the file's size and change time. Only models that are one file: a model split into several files has no single SHA-256 that an adapter could name, so it is never read for this and never listed here (since 2026-12-22) | `POST /v1/nexus/swarm/share/fit` (the desktop button "Check for an exact match") | the fit routes and the search filter `fits=mine` | JSON object: model file name to `{"bytes", "changed_ms", "sha256"}` |
| `lineage.json` | optional: which model files are the same weights in another format (the graph `nexus-share fit --lineage` reads) | nothing in the runtime writes it; the owner may place it | the fit routes | JSON object: `nodes` (SHA-256 to `name`, `family`, `architecture`) and `edges` (`child`, `parent`, `relation`, `source`) |

Example `model-hashes.json` (placeholder values):

```json
{"qwen2.5-0.5b-q4.gguf": {"bytes": 491400032, "changed_ms": 1797936000000,
                           "sha256": "<64 lowercase hex characters>"}}
```

Example `lineage.json` (placeholder values): a GGUF file that NEXUS converted from a safetensors file.

```json
{"nodes": {"<sha256 of the gguf>": {"name": "demo-q4", "family": "qwen2"},
           "<sha256 of the safetensors>": {"name": "demo", "family": "qwen2"}},
 "edges": [{"child": "<sha256 of the gguf>", "parent": "<sha256 of the safetensors>",
            "relation": "quantized_from", "source": {"type": "nexus_conversion"}}]}
```

`relation` is one of `quantized_from`, `converted_from`, `finetuned_from`, `merged_from`. `source` is
`nexus_conversion`, `gguf_metadata`, `model_card` or `{"type": "publisher", "id": "<key>"}`.

## Limits and checks

| Rule | Value | Why |
|---|---|---|
| `model-hashes.json` size read | 256 KiB | bounded read (CWE-400) |
| Remembered models | 512; when full, the list starts again | bounded growth (CWE-770); the cost is hashing a model again |
| Entry accepted on read | file name without `/`, `\`, `:` or control characters, at most 255 characters; `sha256` exactly 64 lowercase hex; no unknown fields | an edited file cannot inject anything but a digest (CWE-20) |
| A remembered hash counts | only while the model file has the same size and change time | a replaced model is read again (CWE-345) |
| `lineage.json` size read | 4 MiB | bounded read (CWE-400) |
| Lineage edges from a publisher | never counted for "Same weights" | a publisher's own claim is not evidence (OWASP LLM09) |
| File type | a regular file; a link or special file is ignored | CWE-59 |
| `model-hashes.json` permissions | created readable and writable by your account only (0600, or an owner-only DACL on Windows), written through a temporary file and a rename | it names your model files (CWE-732, CWE-200) |

A file that is missing, too large or malformed counts as empty: nothing is remembered and no lineage is used. That
is the safe direction, because the only effect is a lower grade or reading a model again.

## Entries

These files have no fixed entries and nothing ships in them. `model-hashes.json` gets one entry each time the owner
asks for an exact match of a model (added by the runtime, at the owner's request, on that date; the entry's
`changed_ms` is the model file's change time, not the date of the check). `lineage.json` holds only what the owner
put there. The formats were added 2026-12-22 for CSH-44.

## Changing them safely

- Do not edit `model-hashes.json` by hand. To forget everything, delete the file: models are then read again when
  you next ask for an exact match. Nothing else depends on it.
- Add a lineage edge only for files you know are the same weights (for example a conversion you ran yourself). The
  owner of the computer decides; there is no one else to approve it.
- Keep both files readable by your account only.

## Risks of a wrong value

- A wrong `sha256` for a model can make an adapter show "Made for this model" (or hide that it is). The entry is
  tied to the file's size and change time, and the grade is advice only: the adapter library's own verifier still
  checks the base when an adapter is applied.
- A wrong lineage edge can make an adapter show "Same weights, other format" for a model it was not trained on.
  It still has to pass the layer-size check, and applying it is still checked by the adapter library.
- Loosened permissions let other accounts on the computer see which models you have.
