# `verify-qa01-corpus.py` — the public digest test corpus, automated (`UNX-QA-01`)

## Usage

```bash
python3 scripts/verify-qa01-corpus.py
```

Exit code 0 when every check passes, 1 otherwise. Standard library only.

## What it checks

[`registry/unx-test-corpus.json`](../../registry/unx-test-corpus.json) pins
public Hub models by revision digest, expected tags and — since the P1 part
closed on 2026-11-26 — header descriptors. The verifier pins the corpus to the
other registries, so a corpus tag can never name something the tagger cannot
emit, and the licence review is a check, not a claim:

| # | Check | Pinned to |
|---|---|---|
| 1 | Structure validates against the corpus JSON Schema (in-tree draft-2020-12 subset) | [`registry/schemas/unx-test-corpus.schema.json`](../../registry/schemas/unx-test-corpus.schema.json) |
| 2 | Every expected task is a Hub task id or an `nx:` extension | [`registry/unx-hf-tasks.json`](../../registry/unx-hf-tasks.json) |
| 3 | Every expected role, feature and `arch:` id exists in the vocabulary the runtime reads | [`registry/unx-features-and-roles.json`](../../registry/unx-features-and-roles.json), [`registry/unx-license-flags.json`](../../registry/unx-license-flags.json) — the same files `nexus_detect::record::Vocabulary` is built from |
| 4 | Every `spdx_license` resolves to a licence record (by id or SPDX string) — the licence review | [`registry/unx-license-flags.json`](../../registry/unx-license-flags.json) |
| 5 | Every `license_flags` entry is defined, and at least one anchors to that licence's own registry flags | the `flag_definitions` vocabulary added with the P1 closure |
| 6 | Header descriptors name a known parser with a closed field set per parser; `pending_file_record` is exactly true when the referenced file is not yet in the recorded files list (the 2026-11-24 fetch kept at most five files per entry) | [`registry/unx-formats.json`](../../registry/unx-formats.json) parser bindings |
| 7 | No weights in git, corpus ids unique, no path traversal in file names (`UNX-SR-04`, CWE-22) | the corpus itself |

## Corpus changes that came out of the P1 closure

- `schema_version` 1 → 2: `header_descriptors` per entry (parser, closed
  field set, `pending_file_record` pairing) and the `descriptors_note`; the
  descriptor **values** are filled at fetch time from the pinned revision —
  no header bytes or weights are committed (`UNX-SR-04`, `UNX-SR-11`).
- Role `text-embedder` (corpus 03, 10) corrected to the registry id
  `embedder`; the role `masked-lm` (corpus 12, BERT fill-mask) was added to
  [`registry/unx-features-and-roles.json`](../../registry/unx-features-and-roles.json)
  as data (`group: text`, inputs `token_ids`, outputs `logits`, must-match
  `vocab_size`, pipeline-bindable) instead of leaving the corpus tag invalid.
- [`registry/unx-license-flags.json`](../../registry/unx-license-flags.json)
  gained the `flag_definitions` vocabulary (11 flags with meanings), which the
  corpus review flags and the verifier now share.

## Per-file digests (filled 2026-12-07)

All 57 per-file `sha256` fields are filled. `python3 -I scripts/fill-qa01-digests.py`
reads each file's LFS digest at the pinned revision from the Hugging Face API, or
downloads and hashes a small non-LFS file (at most 8 MiB), and cross-checks the
recorded size; it never writes weights to the repository. Since then the verifier
fails on any `null` digest (154 checks). Evidence: run
`HistoryTest/runs/2026-12-07_214456Z_qa01-corpus_b15044d`.
