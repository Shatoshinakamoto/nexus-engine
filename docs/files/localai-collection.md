# LocalAI gallery collection (`claude-rust/core/model-shelf/localai-collection.json`, `NTI-124`)

## What it is

A checked copy of part of the [LocalAI](https://github.com/mudler/LocalAI) model gallery (MIT licence,
`gallery/index.yaml`), shipped inside NEXUS Desktop so Models › Discover › **LocalAI gallery** can search it with no
network. Each entry names one GGUF model file (plus at most one vision projector) of a public Hugging Face
repository **at a pinned commit**, with every file's size and SHA-256. Opening an entry opens that repository on
Hugging Face at the commit with the entry's file picked; downloads then use the normal Hugging Face path (LFS
SHA-256 per file).

- **Read by:** `claude-rust/core/src/collections.rs` (compiled in with `include_str!`; `hub.search {source: "localai"}`).
- **Integrity:** the file's SHA-256 is pinned in `LOCALAI_COLLECTION_SHA256`; the shell refuses a collection whose
  digest differs (fail closed, NIST SI-7, CWE-494) and re-checks every entry with the Hub patterns (CWE-22). A
  refused file is reported in the search answer; it does not look like a search without results.
- **Line ends:** the digest is taken over LF line ends. `.gitattributes` keeps the file at LF in every checkout, and
  the shell also reads a CRLF copy as LF, so a program built on Windows has the same collection.
- **Written by:** `scripts/research/nti124_localai_collection.py` (see [command page](../commands/nti124-localai-collection.md));
  never edited by hand.
- **Gallery read:** `mudler/LocalAI` commit `35147a67ea05977223ff045626550c1cf8d4b78d`, file `gallery/index.yaml`,
  SHA-256 `780ca1d3d5abe223418f6e3fca7b080695bccc266d2b1c6cb9146dcec1c5ae4c` (read 2026-12-13).

## Format

```json
{
  "about": "fixed notice", "version": 1,
  "gallery": { "repo": "mudler/LocalAI", "commit": "<40 hex>", "path": "gallery/index.yaml", "sha256": "<64 hex>" },
  "entries": [{
    "id": "gallery entry name", "repo": "owner/name", "revision": "<40-hex commit>", "file": "model.gguf",
    "license": "registry licence id", "description": "plain text, at most 300 characters", "tags": ["llm", "..."],
    "sizeBytes": 123,
    "files": [{ "path": "model.gguf", "size": 123, "sha256": "<64 hex>" }]
  }]
}
```

## Entries (added 2026-12-13 by the thread "Add LM Studio-style model management", owner ask to bring every model
source into Discover)

The 990 entries are not hand-picked one by one: an entry is in the file **because it passes every
rule below**, applied by the build script to all 2,160 gallery entries (the gallery itself is reviewed by LocalAI's
maintainers). The reason for every entry is therefore the same: "in LocalAI's gallery, GGUF on Hugging Face, two
independent SHA-256 sources agree, licence known to NEXUS".

1. Every file is a GGUF on `huggingface.co`, all from one repository; one model file plus at most one projector.
2. Every file has a 64-hex SHA-256 in the gallery, and Hugging Face lists the same SHA-256 and a size for that path
   at the pinned commit (unpinned gallery entries are pinned to Hugging Face's current commit only when they agree).
3. The repository is neither gated nor private; the entry is at most 64 GiB.
4. The licence id is in `registry/unx-license-flags.json` and is not `unknown`.

Left out at build time (2026-12-13): 517 licence not in the registry (mostly `other`), 160 not GGUF only, 119 files
not on Hugging Face, 121 not one model file, 118 several repositories, 78 no files, 26 Hugging Face did not answer,
16 digest changed on Hugging Face since the gallery was written, 9 bad or repeated names, 5 larger than 64 GiB, 1
no SHA-256.

| Licence | Entries |
|---|---|
| `apache-2.0` | 777 |
| `mit` | 94 |
| `gemma` | 50 |
| `cc-by-4.0` | 35 |
| `cc-by-nc-4.0` | 16 |
| `llama3.1` | 4 |
| `cc-by-nc-sa-4.0` | 4 |
| `llama3.2` | 2 |
| `agpl-3.0` | 2 |
| `qwen` | 2 |
| `deepseek` | 1 |
| `llama4` | 1 |
| `cc-by-sa-4.0` | 1 |
| `creativeml-openrail-m` | 1 |

Non-commercial licences (`cc-by-nc-*`) stay in the list; Discover's licence filters ("Commercial use allowed", ticked
licences) hide them for people who need that.

## How to change it

Run the build script at a newer gallery commit, review the summary and a diff of the JSON, then update the file and
`LOCALAI_COLLECTION_SHA256` in one commit; `cargo test -p claude-rust-core --lib nti124` must pass and the real gate
`nti124_real_collection` should be re-run. Changes are approved like code (review by the project owner).

## Risks of misconfiguring it

- A hand edit breaks the pinned digest, so the collection shows nothing (safe failure).
- Raising the size cap or accepting `unknown` licences would list models the licence filters cannot judge.
- The gallery's descriptions are third-party text; they are kept as capped plain text and shown as text only.
