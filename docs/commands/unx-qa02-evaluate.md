# `scripts/unx-qa02-evaluate.py` - tagger accuracy report over the pinned corpus

**Purpose.** Produces the tagger accuracy report of page 04 section 12 (`UNX-QA-02`) over the pinned header corpus of `UNX-QA-01` (`tests/fixtures/unx-headers/`). The script is a line-by-line Python mirror of the engine's decision path - the structural fingerprints of `crates/nexus-detect/src/fingerprint.rs`, the built-in rule pack `registry/unx-rules-v1.json`, `rules::combine` and the per-task modality completion of `tagger.rs` - and compares the emitted layers against the same hand-checked expectation table as the authoritative in-engine test `crates/nexus-detect/tests/rule_pack_v1.rs`, so its numbers predict what CI computes. It exists so the measurement can run without a Rust toolchain; it does not replace the in-engine test.

**Synopsis.**

```
python3 -I scripts/unx-qa02-evaluate.py [--markdown PATH]
```

**Privileges.** An ordinary user. It reads repository files and does nothing else: no network, no writes outside the optional `--markdown` report path, no subprocess. Python 3.9+, standard library only.

## Output

| Part | Content |
|---|---|
| Measure lines | Task agreement with the Hub `pipeline_tag` (target 97 %), roles as exact sets (98 %), modalities as exact sets (99 %), compatibility base group (95 %, never a confident wrong answer), each with a MEETS or MISSES verdict. |
| Unknown task rate | Per family, as page 04 section 12 requires; component files with no derivable task are counted openly, not hidden. |
| Misses | Any fixture whose emitted layer set differs from the hand-checked expectation, stated plainly. |
| Per-fixture table | Every fixture, its family, hit count and the tag layers emitted. |

## Evidence level

The report states its own level up front: it is a **static cross-check over the tuning corpus** (the pack was reviewed against these same fixtures), not a blind benchmark and not an execution of the Rust code. Any disagreement between this script's numbers and CI's `rule_pack_v1.rs` result is a bug in one of the two and must be fixed before either is quoted. The standing generated report lives at [`../qa/unx-tagger-accuracy.md`](../qa/unx-tagger-accuracy.md); regenerate it after touching `fingerprint.rs`, `tagger.rs` or `registry/unx-rules-v1.json`.

## Related

- [`docs-tests.md`](docs-tests.md): the repository's documentation checks, including the master roadmap index.
- Feature documentation of the tagger: [`../features/nexus-detect.md`](../features/nexus-detect.md).
