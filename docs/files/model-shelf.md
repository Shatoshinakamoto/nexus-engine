# Model shelf (`claude-rust/core/model-shelf/model-shelf.json`, `NTI-33`)

## What it is

The curated list of models NEXUS Desktop shows in Models › Discover › Shelf, also with no network. Each entry names
one exact file (or split GGUF set) of a public, non-gated Hugging Face repository **at a pinned commit**, with every
file's size and the Hub's SHA-256. A download started from the shelf is checked against these fixed hashes.

- **Read by:** `claude-rust/core/src/hub_shelf.rs` (compiled in with `include_str!`; `hub.shelf` and
  `hub.download {shelf}` bridge methods).
- **Integrity:** the file's SHA-256 is pinned in `MODEL_SHELF_SHA256`; the shell refuses a shelf whose digest
  differs (fail closed, NIST SI-7). The shelf's trust is therefore the app's own code signature.
- **Line ends:** the digest is taken over LF line ends. `.gitattributes` keeps the file at LF in every checkout, and
  the shell also reads a CRLF copy as LF, so a program built on Windows has the same shelf.
- **Written by:** `scripts/research/nti33_shelf_build.py` (see [command page](../commands/nti33-shelf-build.md));
  never edited by hand.

## Format

```json
{
  "about": "fixed notice", "version": 1, "built": "YYYY-MM-DD",
  "entries": [{
    "id": "owner/name:LABEL", "repo": "owner/name", "revision": "<40-hex commit>", "label": "Q4_K_M",
    "task": "chat | code | embedding", "family": "qwen2.5", "paramsB": 0.5, "license": "apache-2.0 | mit",
    "why": "one line", "sizeBytes": 123,
    "files": [{ "path": "file.gguf", "size": 123, "sha256": "<64 hex>" }]
  }]
}
```

## Entries (added 2026-12-12 by the thread building NTI-31..37; reason in the "why" column)

| Id | Licence | Task | Size | Commit | Why it is on the shelf |
|---|---|---|---|---|---|
| `Qwen/Qwen2.5-0.5B-Instruct-GGUF:Q4_K_M` | apache-2.0 | chat | 0.49 GB | `9217f5db79a2` | Smallest useful chat model; runs on any PC. |
| `HuggingFaceTB/SmolLM2-1.7B-Instruct-GGUF:Q4_K_M` | apache-2.0 | chat | 1.06 GB | `2d4a76a30b4a` | Small, fully open chat model. |
| `Qwen/Qwen2.5-1.5B-Instruct-GGUF:Q4_K_M` | apache-2.0 | chat | 1.12 GB | `91cad51170dc` | Fast everyday chat on laptops. |
| `Qwen/Qwen2.5-Coder-1.5B-Instruct-GGUF:Q4_K_M` | apache-2.0 | code | 1.12 GB | `f86cb2c1fa58` | Small coding helper. |
| `unsloth/Phi-4-mini-instruct-GGUF:Q4_K_M` | mit | chat | 2.49 GB | `78eb92a46fc3` | MIT-licensed reasoning-focused small model. |
| `Qwen/Qwen3-4B-GGUF:Q4_K_M` | apache-2.0 | chat | 2.50 GB | `bc640142c66e` | Thinking and non-thinking modes in 4B. |
| `Qwen/Qwen2.5-Coder-7B-Instruct-GGUF:Q4_K_M` | apache-2.0 | code | 4.68 GB | `13fb94bfda8c` | Strong local coding model for 16 GB PCs. |
| `Qwen/Qwen2.5-7B-Instruct-GGUF:Q4_K_M` | apache-2.0 | chat | 4.68 GB | `bb5d59e06d95` | General 7B chat; split GGUF set. |
| `Qwen/Qwen3-8B-GGUF:Q4_K_M` | apache-2.0 | chat | 5.03 GB | `7c41481f57cb` | General 8B with thinking mode. |
| `ibm-granite/granite-3.3-8b-instruct-GGUF:Q4_K_M` | apache-2.0 | chat | 4.94 GB | `e40e9dd739c7` | Apache-licensed 8B tuned for tools and RAG. |
| `Qwen/Qwen3-14B-GGUF:Q4_K_M` | apache-2.0 | chat | 9.00 GB | `530227a7d994` | Higher quality for 32 GB PCs. |
| `Qwen/Qwen2.5-Coder-14B-Instruct-GGUF:Q4_K_M` | apache-2.0 | code | 8.99 GB | `d0a692ef765e` | Best coding quality for 32 GB PCs. |
| `Qwen/Qwen3-30B-A3B-GGUF:Q4_K_M` | apache-2.0 | chat | 18.56 GB | `e4d4bafdfb96` | Mixture of experts: 3B active, fast for its size. |
| `Qwen/Qwen3-32B-GGUF:Q4_K_M` | apache-2.0 | chat | 19.76 GB | `938a7432affa` | Large dense model for 64 GB PCs. |
| `nomic-ai/nomic-embed-text-v1.5-GGUF:Q8_0` | apache-2.0 | embedding | 0.15 GB | `0188c9bf4097` | Embeddings for search and catdb. |

## How to change it

1. Edit the `ENTRIES` list in `scripts/research/nti33_shelf_build.py` (Apache-2.0 or MIT, not gated, GGUF).
2. Run it; it pins each repository's current commit, reads file sizes and SHA-256s at that commit from the Hub, and
   prints the new digest.
3. Put the digest in `MODEL_SHELF_SHA256` (`hub_shelf.rs`), run `cargo test -p claude-rust-core hub_shelf`.
4. Review the diff of the JSON (commit, sizes, hashes) like code; a maintainer approves.

## Risks of misconfiguring it

- An entry with a non-permissive licence would be offered without the licence routing check: the builder refuses
  anything but Apache-2.0 / MIT.
- A wrong hash makes the download fail closed (deleted on mismatch), never keeps a bad file.
- Forgetting to update the pinned digest makes the shelf refuse to load (shows an error, never an unchecked list).
