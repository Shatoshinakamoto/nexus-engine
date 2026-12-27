# The licence flag table and the licence summary (`UNX-SEC-09`)

## What this file documents

The licence vocabulary of the `.nxm` plan lives in one data file, and every
licence claim a Tag Record makes is derived from it through the aggregator.
This page documents both and the upkeep rule that keeps them in step.

## The data file: `registry/unx-license-flags.json`

| Key | Contents |
|---|---|
| `licenses` | One entry per known licence: `id` (lower-case), `spdx` (the SPDX string as recorded, e.g. `Apache-2.0`), and `flags` - the ids from `flag_definitions` that apply. Optional since 2026-12-26: `aliases` (other names on model cards) and `notice` (one sentence about a revenue or user limit, shown before a person accepts) |
| `architectures` | The `arch:*` ids the corpus and records may name (page 03 vocabulary) |
| `base_groups` | The `base:*` ids for derived-from groups |
| `flag_definitions` | The flag vocabulary itself: `permissive`, `commercial-allowed`, `attribution`, `copyleft`, `share-alike`, `non-commercial`, `use-restrictions`, `rail`, `unknown`, plus the corpus-review flags `test-fixture` and `per-voice-dataset-license-varies`, each with its meaning |

Both keys are read as data by the runtime: `nexus_detect::record::Vocabulary`
builds its licence table from this file (`include_str!`), keyed by both the
licence id and the recorded SPDX string, and the task-role tables take their
known-role set from the same files. Adding a licence or a flag is a data edit;
no code changes.

**Also read by NEXUS Desktop Discover (`NTI-127`, 2026-12-13):** `claude-rust/core/src/discover_filters.rs`
compiles this file in (`include_str!`) and serves it as `hub.licences` for the Discover licence picker; the
"Commercial use allowed" filter keeps only ids flagged `commercial-allowed`, and an unknown licence never passes a
licence filter. A flag change here therefore also changes what Discover shows after a rebuild.

### Entries added 2026-12-08 (P2P-AI ADR-056)

Requested by the P2P-AI owner (ADR-056 licence-aware routing, built on the shared registry so P2P-AI and NEXUS keep
one vocabulary); added by the P2P-AI "universal roadmap" thread; mirrored in P2P-AI `internal/licence/licence.go`
and checked by P2P-AI `scripts/licence_mirror_sync_check.py`.

| Entry | Why |
|---|---|
| licence `mnpl-0.1` (`LicenseRef-MNPL-0.1`), flags `non-commercial`, `no-host` | Mistral AI Non-Production License (Codestral): non-production use only and no hosted service even free of charge (3.2). Text fingerprint "mistral ai non-production license" in `licence_detect.rs` |
| flag `no-host` | The model may not be served as a hosted or managed service; a shared network refuses it |
| flag `host-is-distribution` (on `gemma`) | Serving counts as distribution, so the terms pass to the people served (Gemma Terms 1.1(e)) |
| flag `distill-derivative` (on `gemma`) | A model trained on outputs is a derivative under the same terms (Gemma Terms 1.1(b)) |
| flag `output-naming` (on `llama3.1`, `llama3.2`, `qwen`, `qwen-research`; since 2026-12-26 also on `llama3.3` and `llama4`, whose licences have the same clause 1.b.i; requested by plan row DST-13) | Outputs used to train a distributed model oblige a name or notice (Llama 1.b.i, Qwen 4.b) |

### Entries added 2026-12-26 (`LTX-E26`)

Requested by the LTX concepts plan (`docs/roadmap/LTX-CONCEPTS-PLAN.md`), because the weights of the LTX video models are not
under the Apache licence of their code. P2P-AI's mirror (`internal/licence/licence.go`) does not have these ids yet; there
they count as unknown, which refuses them.

| Entry | Why |
|---|---|
| licence `ltx-2-community` (`LicenseRef-LTX-2-Community`), flags `use-restrictions`, `rail`, `attribution`, `share-alike`, `host-is-distribution`, `distill-derivative` | LTX-2 Community License Agreement of January 5, 2026: free below USD 10,000,000 annual revenue, a list of forbidden uses, derivatives only under the same terms |
| licence `ltx-2x-community` (`LicenseRef-LTX-2.x-Community`), the same flags | LTX-2.x Community License Agreement: as above, and it names the Apache licence for the code only |
| `aliases` `ltx-2-community-license-agreement`, `ltx-2.x-community-license-agreement`, `stabilityai-community` | the names used on model cards and in the model fetcher's record. The program does not start when an alias already means another licence |
| `notice` on `llama3.1`, `llama3.2`, `llama3.3`, `llama4`, `qwen`, `stabilityai-ai-community` and both LTX entries | the limits (700 or 100 million monthly users, USD 1 or 10 million annual revenue) are not visible in the flags |

A notice is first-party text and is shown as it is. Read the licence again before changing one: a wrong amount misleads the
person who accepts it.

Risk of misconfiguring: a flag removed from an entry silently widens what a shared network serves; change these
rows only together with the P2P-AI registry and with the licence text re-read.

## The aggregator: `nexus_detect::license_aggregate`

A declared licence may be a full SPDX expression (`MIT OR Apache-2.0`,
`CC-BY-NC-4.0 WITH Font-exception-0.1`). The aggregator
(`crates/nexus-detect/src/license_aggregate.rs`) parses the expression -
`AND` / `OR` / `WITH`, parentheses, `LicenseRef-*` ids and the `+` suffix -
maps **every** part through the flag table, and produces a
`LicenceAggregate`:

- `aggregate_expression` is the entry point for one declared expression; the
  whole expression is kept verbatim as evidence - the record never
  collapses the claim;
- every mapped part contributes its registry flags; the aggregate takes the
  **most-restrictive union** (page 03 vocabulary): the OR of every branch's
  flags, because a user of the artefact must satisfy whichever branch they
  ship, and the union of flags is the honest summary of that obligation;
- unmapped parts surface as `unknown` flags, never silently dropped;
- `restriction_flags_for` reduces a flag set to the restriction-bearing ones
  (the flags that can refuse a bundling or export decision);
- `aggregate_components` runs the same reduction over component lists - the
  `UNX-CMP-06` groundwork for the composite licence summary.

The Tag Record writer routes every non-single-id licence through the
aggregator (record.rs, `UNX-SEC-09` comment): a declared expression is a
claim, and the aggregate is the derived, trust-ranked summary next to it.

## Verification and tests

- `scripts/verify-qa01-corpus.py` (`UNX-QA-01`) pins the corpus side: every
  corpus flag is defined, at least one flag per entry **anchors to the licence's
  own registry flags**, and every `spdx_license` resolves through the same table.
- In-crate unit tests cover the expression parser and the union semantics
  (`license_aggregate.rs` tests, mirrored by `scripts/` static mirrors where a
  Rust toolchain is unavailable).

## Upkeep rule (standing)

New licences, flags and architectures are added **as data** to
`registry/unx-license-flags.json`; the runtime picks them up on rebuild. The
table is reviewed whenever a new corpus entry or backend connection names a
licence the table does not carry, and the corpus verifier fails the build when
a review flag drifts free of the vocabulary. This upkeep is the standing part
of `UNX-SEC-09`; the aggregator itself is done.
