# Credits, notices and citations (`CREDITS.md`, `NOTICE`, `third_party/`, `CITATION.cff`, `references.bib`)

## What these files are

| File | What it holds | Who reads it |
|---|---|---|
| [`CREDITS.md`](../../CREDITS.md) | Every tool, research work, design, reimplemented code and ecosystem the project credits, with licence and link | People; linked from the README |
| [`NOTICE`](../../NOTICE) | The project licence plus the attribution notices that licences require (MIT copyright lines of reimplemented code) and a short list of designs followed | People and packagers; ship it with every release archive |
| [`third_party/licenses/`](../../third_party/README.md) | Unchanged upstream licence texts | People and packagers; ship it with every release archive |
| [`CITATION.cff`](../../CITATION.cff) | How to cite NEXUS Engine (Citation File Format 1.2.0) and the works it builds on | GitHub ("Cite this repository"), Zenodo, reference managers |
| [`docs/references/references.bib`](../references/references.bib) | BibTeX for every work credited | Authors of papers and reports |

None of these files is read by product code.

## Every entry, why it is there, who asked, and when

All entries were added on 2026-11-30 at the request of the project owner, and
checked against the upstream source the same day.

| Entry | Why | Source checked |
|---|---|---|
| Anthropic Claude / Claude Code | Main AI coding assistant; most commits carry its co-author trailer | `git log` trailers; <https://claude.com/claude-code> |
| Google Antigravity | Used for earlier development and end-to-end runs (`scripts/fix-e2e-paths.py`) | <https://antigravity.google/> |
| Arena (arena.ai, formerly LMArena) | Model comparison and diagnosis of validation runs (`scripts/validate-all.py`) | <https://arena.ai/blog/lmarena-is-now-arena/> |
| Cogentic (arXiv:2609.40324) and Google Research `cogentic_research_papers` | `crates/nexus-runtime/src/cogentic.rs` implements the paper's harness | arXiv metadata (authors, date); directory README (Apache-2.0) |
| OpenAI Codex | Sandbox design and agent workflow; P2P-AI vendors its Windows sandbox | `LICENSE` (Apache-2.0) and `NOTICE` in `openai/codex` |
| OpenCode | Agent workflow and permission model | `LICENSE` (MIT) in `anomalyco/opencode` |
| ggml / llama.cpp | Dequantizers, ternary quantizers and type tables reimplemented: MIT notice required | `LICENSE` in `ggml-org/llama.cpp`, copied unchanged |
| Basalt (jesdga95/basalt), with Strata, Infernix, NInfer, ingine-batch | Studied for the `BSL` speed plan (added 2026-12-12 at the owner's request); 2026-12-13 designs of BSL-1/2/5 reimplemented in Rust (no code copied), MIT text in `third_party/licenses/basalt-MIT.txt`, `NOTICE` entry | `LICENSE` and `THIRD_PARTY_LICENSES` at commit `2b9ba7f` (hashes in `third_party/basalt.UPSTREAM.json`) |
| FocusQueue and Kairos-IDE (haelyra) | Ideas for the `FQK` plan (added 2026-12-22 at the owner's request). FocusQueue publishes no licence and Kairos-IDE is AGPL-3.0-only. Ideas only. We read their public documents and some source files. No code was copied and nothing is bundled. No `NOTICE` or `third_party/` entry yet (waits for the owner, plan row FQK-1) | Licence: top-level files, README and `LICENSE` of both repositories at commits `721cbe3` and `70c2dd9`, read 2026-12-22. Behaviour: their documents and some source files at the same commits |
| LiteLLM, OmniRoute, FreeLLMAPI | Read for the router comparison (`docs/research/nti-items/11-router-feature-diff.md`); ideas only. Credited since 2026-12-26 | Licences as written down in that comparison at commits `acb0bc2`, `68b36be` and `dc8228c` (2026-12-12), and in `third_party/litellm.UPSTREAM.json` |
| Decepticon, OpenSandbox | Decepticon: an adapter for a separately installed copy, and an own implementation of its pattern. OpenSandbox: a reference record only. Credited since 2026-12-26 | `third_party/decepticon.UPSTREAM.json` and `third_party/opensandbox.UPSTREAM.json` (commit and hash of `LICENSE`, 2026-12-26) |
| models.dev | Provider data in `claude-ui/src/lib/providerCatalog.ts`. `NOTICE` entry and MIT text in `third_party/licenses/models.dev-MIT.txt` since 2026-12-26 (the licence asks for its text to travel with the data; owner's decision) | `LICENSE` (MIT, Copyright (c) 2025 models.dev), read 2026-12-26 |
| whisper.cpp, OpenAI Whisper, Ollama, LM Studio, safetensors, Candle, Tokenizers, PyTorch, ONNX, Piper, BitNet, MCP, Tauri, Electron, C2PA | Formats, runtimes and dependencies NEXUS works with | Upstream `LICENSE` files; crates.io licence fields |

## How to add, change or remove an entry

1. Confirm the facts at the source: the upstream `LICENSE` file, the paper's
   arXiv or DOI page, the crate or package metadata. Never write a citation,
   author list or licence from memory.
2. Decide which file needs it:
   - Code copied or reimplemented from another project: a header line in the
     source file (`Attribution:`), a row in `CREDITS.md` §3, the copyright
     notice in `NOTICE`, and the unchanged licence text in
     `third_party/licenses/` when the licence requires it (MIT, BSD, Apache-2.0
     section 4).
   - Files copied unchanged: keep them in a `vendor/` folder with the upstream
     `LICENSE` and `NOTICE` beside them, as P2P-AI does for Codex.
   - Design or paper followed: `CREDITS.md` §2, `CITATION.cff` `references`,
     `references.bib`.
   - Tool or ecosystem: `CREDITS.md` §1 or §4.
3. Add a line to `docs/CHANGELOG.md`.
4. Credits are only removed to correct a mistake; say so in the changelog.

The project owner approves changes to `NOTICE` and `third_party/`.

## Risks of getting it wrong

- A missing MIT or Apache-2.0 notice breaks the licence of the reused code
  (licence non-compliance, NIST SP 800-161 supply-chain provenance, SSDF PS.3).
- A copyleft component (GPL, AGPL) copied into this MIT/Apache tree would
  change what the project may ship. External programs such as Piper keep their
  own licence because they are separate programs; do not copy their code here.
- A wrong or invented citation misleads readers. Check every entry.
- Naming a company is not a claim of endorsement; keep the disclaimer in
  `CREDITS.md`.

## Check

```sh
# CITATION.cff is valid
python3 -m pip install cffconvert==2.0.0 && cffconvert --validate
# every local link in CREDITS.md resolves
grep -oE '\]\(([^)#]+)' CREDITS.md | cut -c3- | grep -v '^http' | xargs -I{} test -e {}
```
