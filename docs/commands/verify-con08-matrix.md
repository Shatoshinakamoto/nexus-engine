# `verify-con08-matrix.py` — the page 05 §9 backward-compatibility matrix, automated (`UNX-CON-08`)

## Usage

```bash
python3 scripts/verify-con08-matrix.py
```

Exit code 0 when every check passes, 1 otherwise. Standard library only.

## What it checks

The [page 05 §9 matrix](../roadmap/universal-nxm/05-composite-nxm-container.md) states what
today's runtime does with `.nexus` v1, `.nxm` v2 and `.nxm` 2.1 composite files, below and
above the 64 MiB inspect cap, and how a future writer must behave. Each claim is pinned to
the source that makes it true, so the matrix cannot drift away from the code:

| # | Check | Pinned to |
|---|---|---|
| 1 | Reader table with the three file-type columns and today's runtime label | page 05 §9 |
| 2 | Writer table: lossy re-serialisation cell + future-writer preservation rule | page 05 §9 |
| 3 | `MAX_NXM_INSPECT_BYTES = 64 MiB`, used by `open_model_container`, CWE-400 note | `nexus-runtime/src/server.rs` |
| 4 | Above the cap: `/api/tags` reports family `unknown` + empty digest, `/nexus/models/list` skips (`Err(_) => {}`), nothing executes | `nexus-runtime/src/server.rs` |
| 5 | `/v1/nexus/format/verify` registered, constant capability strings, roundtrip in memory | `nexus-runtime/src/server.rs` |
| 6 | No disk rewrite of a parsed container: every `to_page_aligned_bytes()` site sits in a write-free window; creation writes only via `write_fresh_composite_file` | both crates |
| 7 | Old-writer detection: SEG 0 carries `nxm_profile: 2.1-composite` at creation; the reader reports "extension lost" when the key is present but both locator slots are empty (`UNX-SR-07`) | `nexus-ollama/src/composite_v21.rs` + page 05 §6.5 |
| 8 | Future-runtime columns point at `UNX-INV-01` / `UNX-INV-02` register rows | page 05 §9 + page 09 |
| 9 | No-lock-in commitment (unpack restores the original digest) documented | page 05 §9 prose |
| 10 | Matrix cells carry evidence labels (`[R]` / `[P]`) | page 05 §9 |
| 11 | Page 09 `UNX-CON-08` row carries the source-done marker naming this script | page 09 |
| 12 | This doc is indexed (docs README §4 + master roadmap) | both indexes |
| 13 | No implementation claims beyond what these checks pin (banned-phrase guard) | this doc + the marker |

## Security notes

- The check is read-only over the repository tree; it runs no model code and touches nothing
  outside the workspace.
- Claims that are planned rather than built (future-writer preservation, the unpack helper)
  are asserted as *documented commitments* with evidence labels, never as built behavior;
  check 13 fails the run if any of the four banned claim-phrases held by the script slips
  into the marker or this doc.
