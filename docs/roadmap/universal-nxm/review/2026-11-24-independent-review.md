# Independent review of the unified `.nxm` plan (2026-11-24)

**Status:** review record, docs only. Nothing on the plan pages has been changed by this record yet. It is the work list for the follow-up corrections.

Back to the [plan overview](../README.md).

## How this review was done

Four reviewers each checked one dimension of the ten plan pages against the repository (code at `9143454`, unchanged since) and against live public sources on 2026-11-24. A skeptic then tried to refute each finding of reviewer A independently. A completeness critic compared the plan with the owner's original request.

| Key | Dimension | Findings | Skeptic re-check |
|---|---|---|---|
| A | What the repository does today | 36 | done: 32 confirmed, 3 partly, 0 refuted, 1 unverified |
| E | Security rules and container design | 71 | **not done**: stopped by the usage limit; run it before applying these findings |
| B | Model file formats and recognition | 44 | **not done**: stopped by the usage limit; run it before applying these findings |
| C | Tag and capability taxonomy | 30 | **not done**: stopped by the usage limit; run it before applying these findings |

Kinds: `wrong`, `overstated`, `stale`, `misleading`, `contradiction`, `missing`, and `confirmed` (a statement positively verified, so its label can be upgraded to **[L]**). Severity: high would cause a wrong design decision, a security hole or a broken parser.

**Applied so far (2026-11-24).** All findings of reviewer A that the skeptic confirmed or partly confirmed (A-01 to A-30), and the two the skeptic added (SA-M1, SA-M2), are applied to pages 01, 04, 05, 07 and 09, using the skeptic's text where it gave one. A-31 to A-36 needed no change. This adds gaps `UNX-GAP-17` and `UNX-GAP-18` and a seventh visible change on page 09. The high-severity design findings of reviewer E (E-01 to E-15) are also applied to pages 05, 07 and 08 after a design review in this session, with the outside facts they rely on labelled **[K]** until the skeptic re-check confirms them; this adds rule `UNX-SR-19`. The high-severity logic findings of reviewer C (C-01 to C-05) are applied to page 03 in the same way. The other findings of E and C, and those of B and F, are not applied yet.

**How to use this page.** Work through the findings most severe first. For A, apply those the skeptic confirmed, using the skeptic's text where it gives one. For E, B and C, re-check each finding against its source before applying it. When a finding is applied or rejected, note it in the follow-up pull request. Evidence and sources are quoted as the reviewers gave them; local paths are shortened.

## A. What the repository does today

**Coverage (reviewer's words):** Date of live checks: 2026-11-24. Code read at HEAD 0acd8d7 (code identical to 9143454). Nothing was built or run.  Checked fully: page 01 sections 1.1, 1.2, 1.3, 1.5, 3 (gap table), 4 and 5 against the code; all eight priority claims about `from_page_aligned_bytes` / `to_page_aligned_bytes` (verdicts: 1 confirmed; 2 confirmed; 3 confirmed with the `/api/tags` digest consequence in A-19; 4 confirmed but in conflict with an existing test, A-03; 5 confirmed with the silent-omission and extension nuances, A-04 and A-08; 6 confirmed for the listing constants, but `unified_capabilities` is only in the verify route and a second constant set exists, A-05 and A-06; 7 yes, it is the only reader, plus one weaker 3-character check; 8 'extension dropped' is right, the detection claim is unsound, A-02 and A-18). README 3.3 and section 7; page 03 section 10.2; page 05 sections 6.4, 6.5, 6.7, 9 and 11; page 07 section 5 against the desktop redesign plan file (all eleven section names exist; no contradiction found beyond the swarm-graph and Activity notes); page 08 statements labelled [R] about memmap2 and the safeguards locked core; the diff of the five existing docs pages.  Sampled: page 01 section 1.4 (Ollama media types, projector and licence fields, architecture fallback checked; the GGUF and safetensors metadata key lists such as `general.alignment`, `tokenizer.chat_template`, merged `__metadata__` and sibling `config.json` were not checked line by line); page 01 section 2; page 04 current-behaviour statements (two found, both reported); page 05 sections 5.1, 6.2 and 10 (no further current-behaviour error found on reading, not every sentence traced to code); page 07 'NEXUS today' column (rows A1, A3, A9, B7, B11, C2, C4, D2, G5, I1, J1, J3, J4, K3, K4 checked; J1's API playground, J3's loopback default and missing keys, and K4's crash-reporting line were found consistent with the code and NXLLM-ROADMAP line 199); page 09 section 6 and the prerequisite note in section 2 (consistent with the consolidation plan; item 6 covered by A-03).  Not checked: `desktop/rust/src/models.rs`; `PROJECT.md` (UNX-D9); page 07 rows not listed above, including PAR-E1 'Forwarded upstream only', the MCP gateway policy and registry claims in section 2 and the claims in section 8 other than the redesign-plan line; page 07 PAR-G5 'Resource governor for text' beyond noting that there is no eviction; the docs-test and coverage-audit results quoted in the SECURITY-LOG entry.  Outside facts: only the memmap2 advisory was fetched live (OSV). The statements in A-17 about how the Hub cache and the Ollama store name their files rest on the plan's own [K] note and on general knowledge, not on a page fetched in this review.  No findings were dropped for the 45 limit. Thirty-six findings are reported, six of them confirmations. Smaller observations folded into other findings rather than listed separately: the stale `nexus_format.rs` comment that says the write is not atomic; `architecture_kind` appears in PascalCase in listings but snake_case in the manifest; the `lineage_merkle_hash` field is a label string (in A-15).

### A-01 · misleading · high · `01-current-state-and-gaps.md`

- **Section:** 5 (behaviours that must not break), UNX-INV-10
- **Quote:** \| `UNX-INV-10` \| An unknown architecture, operation or format is reported as unknown. It is never silently treated as a generic Transformer or as a known format. \|
- **What is true:** This is listed among existing behaviours to preserve, but the code does the opposite today: an unrecognised architecture falls through to DenseTransformer, a missing GGUF architecture key defaults to "llama", unknown tensor names are passed through unclassified, and the compile path has no unknown-architecture gate. It is a new rule (the principle comes from docs/track2/universal-model-design.md:12), not a current behaviour.
- **Evidence:** crates/nexus-ollama/src/arch.rs:493-498 `_ => ModelArchitectureKind::DenseTransformer`; arch.rs:574 `gguf.architecture().unwrap_or("llama")`; arch.rs `canonicalize_tensor_name` returns `(raw.to_string(), None)` for unknown names; compiler.rs:347-494, 680-749 contain no unknown-architecture refusal.
- **Sources:** crates/nexus-ollama/src/arch.rs, crates/nexus-ollama/src/compiler.rs, docs/track2/universal-model-design.md
- **Proposed text:** \| `UNX-INV-10` \| **[P] New rule, not today's behaviour.** An unknown architecture, operation or format must be reported as unknown. Today the converter silently falls back to `DenseTransformer` and to the family name `llama` **[R]** (`arch.rs`); this is recorded as a gap (add `UNX-GAP-17`) and changing it is a visible change listed on page 09. \|
- **Skeptic:** confirmed. The code does the opposite of the invariant today, and page 01 presents INV-10 under 'Behaviours that must not break'. No gap row and no item in page 09 section 6 (visible changes) records the fallback. Better text: \| `UNX-INV-10` \| **[P] New rule, not today's behaviour.** An unknown architecture, operation or format must be reported as unknown and never silently treated as a generic Transformer or as a known format. **[R]** Today the converter falls back to `DenseTransformer` when no tensor pattern matches and to the family name `llama` when the GGUF architecture key is missing (`crates/nexus-ollama/src/arch.rs`). This is recorded as `UNX-GAP-17`, and ending the fallback is a visible change listed on page 09, section 6. \|

### A-02 · wrong · high · `05-composite-nxm-container.md`

- **Section:** 6.5 (line 189) and 9 (line 296)
- **Quote:** A new reader sees a 2.1 root with no matching directory and reports "extension lost", instead of silently treating the file as plain v2.
- **What is true:** The detection as described cannot work. The root is an opaque 32-byte field that the current code never checks, and legacy files carry arbitrary values in it (tests use [7u8;32] and [0xAB;32]). A reader cannot tell 'a 2.1 root' from any legacy root. What the old writer does preserve byte for byte is SEG0, so detection must rest on a profile marker inside SEG0 together with the missing page-0 locator. In addition the old writer zeroes page 0 beyond byte 175, recomputes all offsets, and drops gaps and trailing bytes.
- **Evidence:** crates/nexus-ollama/src/safetensors_nx.rs:900-949 writer: `dir.extend_from_slice(&self.global_merkle_root)` (carried from struct), `dir.resize(SAFETENSORS_NX_PAGE_ALIGNMENT, 0u8)`; reader L952-1009 `copy_from_slice(&bytes[16..48])` with no comparison; test L1328-1343 `global_merkle_root: [7u8; 32]`; server.rs test L3724-3735 root `[0xAB; 32]`.
- **Sources:** crates/nexus-ollama/src/safetensors_nx.rs, crates/nexus-runtime/src/server.rs
- **Proposed text:** If an old tool rewrites a 2.1 file, page 0 beyond byte 175 is zeroed, offsets are recomputed and everything after the eight legacy segments is dropped **[R]**; SEG0 and the root field are carried over unchanged **[R]**. **[P]** Detection therefore rests on a profile key inside SEG0 (for example `nxm_profile: "2.1"` with the directory digest): a new reader that finds the key but no locator reports "extension lost". The root value alone cannot signal this, because legacy files hold arbitrary roots.
- **Skeptic:** confirmed. The reader copies the 32-byte root without any check and existing files and tests hold arbitrary values, so no reader can recognise 'a 2.1 root'. The old writer carries SEG0 and the root over and zero-fills the rest of page 0, including the seven padding bytes, so a hint in those bytes (page 05 open point 2) would also be lost. Better text: - If an old tool rewrites a 2.1 file, page 0 beyond byte 47 is rebuilt: the seven padding bytes and everything after byte 175 are zeroed, offsets are recomputed, and all bytes outside the eight legacy segments are dropped **[R]**. SEG0 to SEG7, the mask and the root field are carried over unchanged **[R]**. **[P]** Detection therefore rests on a profile key inside SEG0 (for example `nxm_profile: "2.1"` with the directory digest): a new reader that finds the key but no valid locator reports "extension lost". The root value alone cannot signal this, because the current reader never checks it and legacy files hold arbitrary roots **[R]**. A hint in the padding bytes would not survive an old writer either.

### A-03 · contradiction · high · `05-composite-nxm-container.md`

- **Section:** 6.7 (line 206); also page 09 section 6 item 6 and UNX-CON-12
- **Quote:** a non-zero mask must be reported as "encrypted segments are not supported", not ignored.
- **What is true:** The existing unit test writes a container with mask 0b1001_0000 over plaintext segments and requires an exact round trip. Such files are 'valid .nxm v2 files that the current reader accepts', so UNX-INV-02 and the UNX-P1 gate 'Existing tests unchanged and green' forbid rejecting them. The plan does not say whether 'reported as unsupported' means a warning or a refusal. Also the mask is not ignored today: the inspect route returns it.
- **Evidence:** crates/nexus-ollama/src/safetensors_nx.rs:1328-1343 `encrypted_segments_mask: 0b1001_0000` ... `assert_eq!(decoded, container)`; crates/nexus-runtime/src/server.rs:1423-1468 inspect response includes `encrypted_segments_mask`; page 01 line 186 UNX-INV-02; page 09 line 56 'Existing tests unchanged and green'.
- **Sources:** crates/nexus-ollama/src/safetensors_nx.rs, crates/nexus-runtime/src/server.rs
- **Proposed text:** **[R]** The mask byte is stored and returned by the inspect route; no code acts on it, and an existing unit test round-trips a non-zero mask (`0b1001_0000`) over plaintext segments. **[P]** A non-zero mask on a legacy v2 file is still parsed (`UNX-INV-02`) and is surfaced as a warning field "mask set, encryption not supported, segments treated as plaintext". Only files that declare the 2.1 profile are refused when the mask is non-zero. NEXUS writers always write zero.
- **Skeptic:** partly. The facts are right: a unit test round-trips a non-zero mask over plaintext and the inspect route returns the mask. But the plan says 'reported', not 'refused', so it is an ambiguity that could break INV-02 if read as refusal, not a plain contradiction. Medium severity is enough. The proposed text is a sound way to settle it. Better text: **[R]** The mask byte is stored and returned by the inspect route; no code acts on it, and an existing unit test round-trips a non-zero mask (`0b1001_0000`) over plaintext segments. This plan does not add encryption in its first phases. **[P]** NEXUS writers always write zero. A plain v2 file with a non-zero mask is still parsed with the same eight segments (`UNX-INV-02`); the response gains a warning field that says the mask is set, encryption is not supported and the segments were read as plaintext. Only a file that declares the 2.1 profile is refused when its mask is non-zero. (Page 09, `UNX-CON-12` and section 6 item 6: replace "reported as unsupported" with "reported with a warning for plain v2 files, refused for 2.1 files".)

### A-04 · misleading · high · `05-composite-nxm-container.md`

- **Section:** 9 Backward compatibility matrix (line 291)
- **Quote:** Sees eight valid segments and nothing else. Reports the constant capability strings. Files above 64 MiB are refused by the size cap. No component is executed.
- **What is true:** For any 2.1 file over 64 MiB (every packed composite with real weights) today's runtime never parses the segments: `/nexus/models/list` drops the file silently, `/api/tags` lists it with family "unknown" and an empty digest, and only inspect and format/verify return an error. The constant capability strings are returned only by `/v1/nexus/format/verify`. Text generation is refused by file extension, before any byte is read. The matrix cell describes only the small-file case.
- **Evidence:** crates/nexus-runtime/src/server.rs:61 `const MAX_NXM_INSPECT_BYTES: u64 = 64 * 1024 * 1024;`; L1354-1364 `if meta.len() > MAX_NXM_INSPECT_BYTES { return Err(RuntimeError::Security(` ...; L1366-1416 list uses `if let Ok(...)` so a failing .nxm is omitted; L1061-1118 /api/tags falls back to "unknown"; L303-321 `ext.eq_ignore_ascii_case("nxm")`; `unified_capabilities` literals only at L3194, L3206, L3334 inside `handle_v1_nexus_format_verify`.
- **Sources:** crates/nexus-runtime/src/server.rs
- **Proposed text:** \| **Today's runtime (crates at 0.1.0, milestone label v2.9.0)** \| Runs **[R]** \| Inspects up to 64 MiB, refuses text generation by extension **[R]** \| **[R]** Up to 64 MiB: sees eight valid segments and nothing else; the verify route reports the constant strings. Above 64 MiB (any packed composite with real weights): the file is silently missing from `/nexus/models/list`, appears as family `unknown` with an empty digest in `/api/tags`, and inspect and verify return an error. No component is executed. \|
- **Skeptic:** confirmed. Above 64 MiB the container is never parsed, so 'sees eight valid segments' and 'reports the constant strings' hold only for small files. The list handler silently skips, /api/tags falls back to unknown with an empty digest, and inspect and verify return an error. Better text: \| **Today's runtime (`nexus-runtime 0.1.0`, milestone label v2.9.0)** \| Runs **[R]** \| Inspects up to 64 MiB, refuses text generation by file extension **[R]** \| **[R]** Up to 64 MiB: sees eight valid segments and nothing else; `/v1/nexus/format/verify` reports the constant capability strings. Above 64 MiB (any packed composite with real weights): the file is silently left out of `/nexus/models/list`, appears in `/api/tags` with family `unknown` and an empty digest, and inspect and verify return an error. No component is executed. \|

### A-05 · missing · high · `01-current-state-and-gaps.md`

- **Section:** 1.3 runtime table and section 5 UNX-INV-05; page 03 section 10.2
- **Quote:** \| `UNX-INV-05` \| The existing capability strings (`safetensors-nx`, `1.58-bit-ternary`, `mamba-ssm`, `sliced-execution`, `native-nexus`, `mmap-streaming`) remain valid values.
- **What is true:** The six strings are only the runtime's set. The web Studio (packages/nexus-desktop) has its own, different constants, which the plan never mentions: `text`, `self-growing`, `cell-major`, `streaming`, `vision`. There `mamba-ssm` is attached to `.nexus` files (the opposite of the runtime), and `vision` is guessed for Ollama models from a name pattern. Its local fallback returns these under the same field name `unified_capabilities`. Any 'derive the strings' work that touches only the runtime leaves a second, conflicting source.
- **Evidence:** packages/nexus-desktop/src/server.ts:646-648 .nxm `['text','mmap-streaming','self-growing','cell-major','safetensors-nx','1.58-bit-ternary','sliced-execution']`, .nexus `['text','mmap-streaming','native-nexus','1.58-bit-ternary','mamba-ssm','sliced-execution']`; L769-771 runtime-sourced variants incl. `'streaming'`; L693-696 `/vision\|vl\|llava\|gemma3\|minicpm-v\|moondream/i`; L4429-4447 fallback returns `unified_capabilities: scan.capabilities`.
- **Sources:** packages/nexus-desktop/src/server.ts
- **Proposed text:** **[R]** Two components emit capability strings today. The runtime's verify route uses `safetensors-nx`, `1.58-bit-ternary`, `mamba-ssm`, `sliced-execution`, `native-nexus`, `mmap-streaming`. The web Studio (`packages/nexus-desktop/src/server.ts`) has its own constants and adds `text`, `self-growing`, `cell-major`, `streaming` and a name-pattern `vision`; it attaches `mamba-ssm` to `.nexus` files. All eleven strings remain valid values; page 03 section 10.2 maps each one, and a task replaces the Studio constants with the backend's derived values.
- **Skeptic:** confirmed. The web Studio has its own capability constants with five extra strings, attaches `mamba-ssm` to `.nexus` (the runtime attaches it to `.nxm`), and returns them under `unified_capabilities` in its offline fallback. The plan pages do not mention them. Keeping all eleven as valid values is a decision, so it carries [P]. Better text: **[R]** Two components emit capability strings today. The runtime's verify route uses `safetensors-nx`, `1.58-bit-ternary`, `mamba-ssm`, `sliced-execution`, `native-nexus`, `mmap-streaming`. The web Studio (`packages/nexus-desktop/src/server.ts`) has its own constants: it adds `text`, `self-growing`, `cell-major`, `streaming` and a `vision` string guessed from the model name, and it attaches `mamba-ssm` to `.nexus` files, the opposite of the runtime. **[P]** All eleven strings remain valid values; page 03, section 10.2 maps each one, and a task replaces the Studio constants with the values the runtime derives.

### A-06 · misleading · medium · `01-current-state-and-gaps.md`

- **Section:** 1.3 (table 'in listings', line 86)
- **Quote:** \| `unified_capabilities` \| Constant `["native-nexus", "1.58-bit-ternary", "mmap-streaming"]` \| Constant `["safetensors-nx", "1.58-bit-ternary", "mamba-ssm", "sliced-execution"]` \|
- **What is true:** The values and the line numbers are right, but the field exists only in the response of `POST /v1/nexus/format/verify`. `/nexus/models/list` (`NexusModelSummary`) and `/nexus/models/inspect` have no such field, although the row sits in a table whose neighbours are 'in listings'. A third array at L3334 belongs to the synthetic self-check. This matters for scope: making the strings 'present when true' changes one diagnostic route, not the model list.
- **Evidence:** crates/nexus-runtime/src/server.rs:3169-3341 `handle_v1_nexus_format_verify` holds the only literals (L3194, L3206, L3334); `NexusModelSummary` (list, L1366-1416) and the inspect response (L1423-1468) have no `unified_capabilities` field.
- **Sources:** crates/nexus-runtime/src/server.rs
- **Proposed text:** \| `unified_capabilities` (returned only by `POST /v1/nexus/format/verify`; not present in `/nexus/models/list` or `/nexus/models/inspect`) **[R]** \| Constant `["native-nexus", "1.58-bit-ternary", "mmap-streaming"]` \| Constant `["safetensors-nx", "1.58-bit-ternary", "mamba-ssm", "sliced-execution"]` \|
- **Skeptic:** confirmed. The three literals are the only occurrences and all sit in the format-verify handler; the list summary struct and the inspect response have no such field. Better text: \| `unified_capabilities` (returned only by `POST /v1/nexus/format/verify`; not a field of `/nexus/models/list` or `/nexus/models/inspect`) **[R]** \| Constant `["native-nexus", "1.58-bit-ternary", "mmap-streaming"]` \| Constant `["safetensors-nx", "1.58-bit-ternary", "mamba-ssm", "sliced-execution"]` \|

### A-07 · missing · medium · `01-current-state-and-gaps.md`

- **Section:** 1.5 and UNX-GAP-10
- **Quote:** \| `UNX-GAP-10` \| The desktop classifies by file extension and file name \| **[R]** 1.5 \| Pages 04, 07 \|
- **What is true:** Section 1.5 reads only `desktop/electron`. The repository has three desktop surfaces (`desktop/electron`, `desktop/rust`, `packages/nexus-desktop`). The web Studio behaves differently: it has a second magic check (first 3 or 5 characters only, weaker than the Rust reader), it follows symbolic links whose real path stays inside the models folder, and it has its own capability constants. So 'the desktop' is not one behaviour, and the claim that nothing sniffs content is not true for the Studio.
- **Evidence:** packages/nexus-desktop/src/server.ts:4429-4447 reads 64 bytes, `magicStr.startsWith('NEXUS')` / `startsWith('NXM')`; L622-625 symlink followed when realpath is inside the models dir; desktop/electron/src/lib/model-registry.js:21-32 (extension table), L114 (links skipped).
- **Sources:** packages/nexus-desktop/src/server.ts, desktop/electron/src/lib/model-registry.js
- **Proposed text:** All items **[R]**. Three desktop surfaces exist. `desktop/electron` (`model-registry.js`): format by extension only, name-substring hints, links never followed. `packages/nexus-desktop` (`server.ts`): scans one models folder, follows links only when the target stays inside it, has its own capability constants, and its verify fallback checks only the first 3 (`NXM`) or 5 (`NEXUS`) bytes. `desktop/rust`: not reviewed here. `UNX-GAP-10`: no desktop surface identifies a model by its full signature, and the three do not agree.
- **Skeptic:** partly. The omission is real, but section 1.5 states its scope (`desktop/electron`) and never claims that nothing sniffs content. The Studio's prefix check runs only in the verify fallback when the runtime is offline; its scan still classifies by extension. The proposed text leaves `desktop/rust` unreviewed, yet it is easy to read: extension only, links never followed. Better text: All items **[R]**. Three desktop surfaces exist. `desktop/electron` (`model-registry.js`) and `desktop/rust` (`src/models.rs`): format by extension only, architecture hint from the file name, links never followed. `packages/nexus-desktop` (`server.ts`, the web Studio): scans one models folder by extension, follows a link only when its target stays inside that folder, has its own capability constants, and when the runtime is offline its verify fallback checks only the first 3 (`NXM`) or 5 (`NEXUS`) bytes. `UNX-GAP-10`: no desktop surface identifies a model by its full signature, and the three do not agree on links or capability strings.

### A-08 · missing · medium · `01-current-state-and-gaps.md`

- **Section:** 1.3 (line 87)
- **Quote:** \| Output of `/nexus/models/convert` \| Always writes `{name}.nexus` \| Never written by conversion \|
- **What is true:** True for the runtime route. But the web Studio's convert path accepts an output name ending in `.nxm` and runs `nexus-ollama compile` with it, and the compiler does not check the output extension. The result is a file named `.nxm` with `.nexus` v1 content. The runtime then fails its magic check: the file vanishes from `/nexus/models/list`, shows as "unknown" in `/api/tags`, and text generation is refused because of the extension even though the content is a runnable v1 model. This is direct evidence for the 'identify by bytes, not extension' rule and should be recorded.
- **Evidence:** packages/nexus-desktop/src/server.ts:1081 `const safeOutputFilename = /\.(?:nexus\|nxm)$/i.test(rawOutputName) ? rawOutputName : `${rawOutputName}.nexus`;` followed by `nexus-ollama compile <src> --output <outputPath>`; crates/nexus-ollama/src/compiler.rs:295-345 `compile_auto` has no output-extension check; crates/nexus-runtime/src/server.rs:1504 runtime always `{clean_out}.nexus`; L303-321 refusal by extension.
- **Sources:** packages/nexus-desktop/src/server.ts, crates/nexus-ollama/src/compiler.rs, crates/nexus-runtime/src/server.rs
- **Proposed text:** \| Output of `/nexus/models/convert` \| Always writes `{name}.nexus` **[R]** \| Never written by the runtime route **[R]**. The web Studio's convert accepts an output name ending in `.nxm` and passes it to `nexus-ollama compile`, which writes `.nexus` v1 content under that name **[R]**; the runtime then cannot list, inspect or run that file. Add as a gap: extension and content can disagree today. \|
- **Skeptic:** confirmed. The Studio accepts an output name ending in `.nxm` and passes it to the v1 compiler, which has no output-extension check; the runtime dispatches on extension, so such a file fails the `.nxm` parser and is refused for generation. Better text: \| Output of `/nexus/models/convert` \| Always writes `{name}.nexus` **[R]** \| Never written by the runtime route **[R]**. The web Studio's convert accepts an output name ending in `.nxm` and passes it to `nexus-ollama compile`, which writes `.nexus` v1 content under that name **[R]**. The runtime then leaves the file out of `/nexus/models/list`, shows it as `unknown` in `/api/tags` and refuses text generation because of the extension. Recorded as a gap: extension and content can disagree today. \|

### A-09 · wrong · medium · `07-nexus-parity-map.md`

- **Section:** 3, PAR-C2; section 4, BR-20
- **Quote:** \| `PAR-C2` \| Hybrid search with reranking \| Open WebUI \| Full-text search in the store \| Vector index beside full-text; rerank step \| Retrieval settings \| `UNX-P3` \| P2 \|
- **What is true:** The store already does hybrid recall: FTS5 BM25 fused with cosine similarity over embedding BLOB columns, with an optional caller-supplied query embedding. What is missing is a real embedding model (the default is a deterministic feature-hash embedding), a reranker, and an index structure (the scan is over stored BLOBs). BR-20's 'vector index beside full-text search' describes as new something that partly exists.
- **Evidence:** crates/nexus-store/src/lib.rs:1100-1227 `recall_memories`: `let fused_score = 0.55 * bm25_norm + 0.35 * vec_sim + 0.10 * mem.confidence;`; columns `episodic_memories.embedding BLOB`, `tool_cards.embedding BLOB`; default `compute_deterministic_embedding`.
- **Sources:** crates/nexus-store/src/lib.rs
- **Proposed text:** \| `PAR-C2` \| Hybrid search with reranking \| Open WebUI \| **[R]** Hybrid recall already exists in the store: FTS5 BM25 fused with cosine over stored embedding BLOBs (weights 0.55 / 0.35 / 0.10 confidence). The default embedding is a deterministic hash, not a model; no reranker; no approximate index \| Feed real embeddings from `PAR-B5` into the existing fusion; add a rerank step; add an index only if a measurement shows the scan is too slow \| Retrieval settings \| `UNX-P3` \| P2 \|
- **Skeptic:** confirmed. The store fuses FTS5 BM25 with cosine similarity over stored embeddings, so 'Full-text search in the store' understates. Scope note: this recall is over episodic memories, not ingested documents, and the default embedding is a deterministic hash. Better text: \| `PAR-C2` \| Hybrid search with reranking \| Open WebUI \| **[R]** Hybrid recall already exists for episodic memories in the store: FTS5 BM25 fused with cosine similarity over stored embedding BLOBs (weights 0.55 / 0.35, plus 0.10 confidence). The default embedding is a deterministic hash, not a model. No reranker, no approximate index, no document corpus \| Feed real embeddings from `PAR-B5` into the existing fusion and extend it to documents; add a rerank step; add an index only if a measurement shows the scan is too slow \| Retrieval settings \| `UNX-P3` \| P2 \|

### A-10 · wrong · medium · `07-nexus-parity-map.md`

- **Section:** 3, PAR-B11
- **Quote:** \| `PAR-B11` \| Several models behind one server \| llama.cpp, Jan \| One model family at a time \| Capability router and load policy \| Loaded-models panel \| `UNX-P3` \| P1 \|
- **What is true:** The runtime keeps every loaded engine in a name-keyed map and serves any of them by the request's model name. Several models can be loaded at once. What is missing is the opposite: there is no eviction, no unload and no memory budget across loaded engines.
- **Evidence:** crates/nexus-runtime/src/server.rs:170 `engines: RwLock<HashMap<String, Arc<NexusEngine>>>,`; L321-332 `guard.insert(clean, Arc::clone(&arc));` with no removal anywhere in `get_or_load_engine`.
- **Sources:** crates/nexus-runtime/src/server.rs
- **Proposed text:** \| `PAR-B11` \| Several models behind one server \| llama.cpp, Jan \| **[R]** Several `.nexus` text models can be loaded at once (engines cached by name); there is no eviction, unload or cross-model memory budget \| Capability router, load policy with eviction and a budget \| Loaded-models panel \| `UNX-P3` \| P1 \|
- **Skeptic:** confirmed. Engines are cached in a name-keyed map and served by request model name, so several can be loaded at once. One correction to the finding: there is one removal, in the convert handler, which drops the cache entry for a re-converted model. There is no eviction, unload route or memory budget. Better text: \| `PAR-B11` \| Several models behind one server \| llama.cpp, Jan \| **[R]** Several `.nexus` text models can be loaded at once (engines cached by name). An entry is dropped only when the same model is re-converted; there is no eviction, unload route or cross-model memory budget \| Capability router, load policy with eviction and a budget \| Loaded-models panel \| `UNX-P3` \| P1 \|

### A-11 · missing · medium · `07-nexus-parity-map.md`

- **Section:** 3, PAR-K3; BR-33; page 09 UNX-SEC-13
- **Quote:** \| `PAR-K3` \| Offline switch \| ComfyUI, Jan \| Mostly local by design \| One switch that blocks every outbound request \| Visible offline indicator \| `UNX-P1` \| P1 \|
- **What is true:** The runtime already has a named offline control: the `offline_airgap_lockdown` safeguard (off by default) and a `strict_airgap` profile. It is declarative only: no network code consults it, and the runtime has no HTTP client dependency. The desktop redesign plan separately defines a 'Privacy lock' switch. 'One offline switch' as written would create a third control unless it is defined as the enforcement of the existing one.
- **Evidence:** crates/nexus-runtime/src/fourth_mode_safeguards.rs:778-791 `offline_airgap_lockdown` summary "When ON, disables all remote model catalog searches, external HuggingFace queries, and WAN mesh syncing…"; `strict_airgap` profile in the same file; (project shared files) "**Privacy lock**: one switch that blocks every non-loopback request the app itself would make".
- **Sources:** crates/nexus-runtime/src/fourth_mode_safeguards.rs, (project shared files)
- **Proposed text:** \| `PAR-K3` \| Offline switch \| ComfyUI, Jan \| **[R]** Mostly local by design. A safeguard `offline_airgap_lockdown` and a `strict_airgap` profile exist, off by default, but no network code reads them; the redesign plans its own "Privacy lock" \| **[P]** Make the existing safeguard the single switch and enforce it in the runtime, the proxy and the backend supervisor; the desktop privacy lock reads and sets the same state \| Visible offline indicator \| `UNX-P1` \| P1 \|
- **Skeptic:** confirmed. The safeguard and the profile exist, off by default, and nothing outside the safeguards registry, a test and UI text refers to them. The runtime has no HTTP client among its normal dependencies (reqwest is a dev-dependency used in tests). The redesign plan defines a separate Privacy lock. Better text: \| `PAR-K3` \| Offline switch \| ComfyUI, Jan \| **[R]** Mostly local by design. A safeguard `offline_airgap_lockdown` and a `strict_airgap` profile exist, off by default, but no network code reads them; the desktop redesign plans its own "Privacy lock" \| **[P]** Make the existing safeguard the single switch and enforce it in the runtime, the proxy and the backend supervisor; the desktop privacy lock reads and sets the same state \| Visible offline indicator \| `UNX-P1` \| P1 \|

### A-12 · overstated · medium · `07-nexus-parity-map.md`

- **Section:** 3, PAR-J4
- **Quote:** \| `PAR-J4` \| Capability discovery by clients \| Ollama **[K]** \| No \| Taxonomy and capability endpoints \| none \| `UNX-P1` \| P1 \|
- **What is true:** "No" hides three facts. (1) The proxy already serves `/api/show` and relays the upstream Ollama JSON unchanged, so whatever capability list upstream returns already reaches clients for Ollama models. (2) The runtime has no show route at all. (3) The runtime already owns the path namespace `/v1/nexus/capabilities/execute` and `/v1/nexus/capabilities/checklist` with a different meaning (Fourth Mode capability catalogue), so new 'capability endpoints' need a name that does not collide.
- **Evidence:** crates/nexus-proxy/src/routes/tags.rs:159-210 `/api/show` handler ends `Ok(Json(val))` (upstream value passed through); crates/nexus-runtime/src/server.rs:579-727 route table has `/v1/nexus/capabilities/execute`, `/v1/nexus/capabilities/checklist`, `/v1/nexus/format/verify` and no `/api/show`.
- **Sources:** crates/nexus-proxy/src/routes/tags.rs, crates/nexus-runtime/src/server.rs
- **Proposed text:** \| `PAR-J4` \| Capability discovery by clients \| Ollama **[K]** \| **[R]** Partly: the proxy relays upstream `/api/show` unchanged; the runtime has no show route; `/v1/nexus/format/verify` returns constant strings; the paths `/v1/nexus/capabilities/*` exist with a different meaning (Fourth Mode catalogue) \| Taxonomy and model-capability endpoints under a name that does not collide with `/v1/nexus/capabilities/*`; add a show route to the runtime \| none \| `UNX-P1` \| P1 \|
- **Skeptic:** confirmed. The proxy relays upstream `/api/show` JSON unchanged, the runtime has no show route, and `/v1/nexus/capabilities/*` already exists with another meaning. What upstream puts in that JSON was not re-checked and stays [K]. Better text: \| `PAR-J4` \| Capability discovery by clients \| Ollama **[K]** \| **[R]** Partly: the proxy relays the upstream `/api/show` answer unchanged; the runtime has no show route; `/v1/nexus/format/verify` returns constant strings; the paths `/v1/nexus/capabilities/*` exist with a different meaning (the Fourth Mode capability catalogue) \| Taxonomy and model-capability endpoints under a name that does not collide with `/v1/nexus/capabilities/*`; a show route in the runtime \| none \| `UNX-P1` \| P1 \|

### A-13 · misleading · medium · `05-composite-nxm-container.md`

- **Section:** 6.4 (line 177); page 01 UNX-INV-06
- **Quote:** Rolling back means making an earlier directory current again. This generalises `rollback_to_generation` of the cell allocation table **[R]** from cells to components.
- **What is true:** Today's `rollback_to_generation` is a destructive filter, not a return to an earlier snapshot. It deletes cells and growth events newer than the target, it does not bring back cells removed by `surgical_unlearn_by_lineage`, and it truncates the event log, so the log is not append-only. The planned rollback (re-point to an earlier directory, history kept) has different semantics. Also the allocation table is exercised only by the module's unit test; the runtime does not use it.
- **Evidence:** crates/nexus-ollama/src/safetensors_nx.rs:866-873 `self.cells.retain(\|c\| c.generation <= target_generation); self.growth_events.retain(\|e\| e.generation <= target_generation);`; L846-863 unlearn uses `retain` (cells deleted); no use of `CellAllocationTable` outside the module's tests.
- **Sources:** crates/nexus-ollama/src/safetensors_nx.rs
- **Proposed text:** Rolling back means making an earlier directory current again; later generations stay in the ledger. **[R]** The existing `rollback_to_generation` works differently: it deletes cells and growth events newer than the target, does not restore cells removed by unlearning, and is used only in unit tests. **[P]** The component-level rollback is a new, non-destructive operation; `UNX-INV-06` keeps the cell-level function's current results for native ternary components and does not promise more.
- **Skeptic:** confirmed. Today's function deletes cells and events newer than the target and cannot restore cells removed by unlearning. Neither it nor the table type is referenced outside the module, its tests and prose strings. Better text: - Rolling back means making an earlier directory current again; later generations stay in the ledger. **[R]** The existing `rollback_to_generation` works differently: it deletes cells and growth events newer than the target, does not bring back cells removed by unlearning, and is exercised only by unit tests. **[P]** The component-level rollback is therefore a new, non-destructive operation. `UNX-INV-06` keeps the cell-level function's current results for native ternary components and promises no more.

### A-14 · overstated · medium · `05-composite-nxm-container.md`

- **Section:** 11 (table header and rows, lines 321-327)
- **Quote:** \| Digests, hash tree, verified root \| A \| A \| A \| A \| A \| A \| A \|
- **What is true:** The column header marks every mechanism **[R]**, but a verified root does not exist (the root is never recomputed), there is no component-level ledger, and the three-tier placement struct is used only by its unit test. Note 5 softens 'A' to 'defined in this repository', which is still not true for 'verified root' and 'component-level ledger'. SEG3, SEG4, SEG5 and SEG7 are opaque byte slots with no reader of their content.
- **Evidence:** crates/nexus-ollama/src/safetensors_nx.rs:952-1009 reader copies bytes[16..48] and never compares; L422-446 `compute_cells_merkle_root` uses stored leaves; `ThreeTierWaterfallCache`, `CellAllocationTable` referenced only inside the module's tests; crates/nexus-runtime/src/server.rs:3332 `"nxm_v2_roundtrip_ok": nxm_reparsed.global_merkle_root == merkle_root` (field round trip, not verification).
- **Sources:** crates/nexus-ollama/src/safetensors_nx.rs, crates/nexus-runtime/src/server.rs
- **Proposed text:** \| Mechanism (evidence per row) \| ... \| and rows: `\| Per-cell digests and a Merkle helper **[R]**; verified root and hash tree over all blobs **[P]** \| A \| ...`, `\| Cell-level growth log **[R, unit test only]**; component-level ledger and rollback **[P]** \| ...`, `\| Three-tier placement **[R, struct exists, not used by the runtime]** \| ...`. Note 5: an **A** means applicable in principle; the evidence label in the first column says what exists.
- **Skeptic:** confirmed. The header labels every mechanism [R], but the root is never recomputed or compared, there is no component-level ledger, and the three-tier cache is used only by its unit test. Better text: Header cell: `\| Mechanism (evidence label per row) \|`. Rows: `\| Per-cell digests and a Merkle helper **[R]**; hash tree over all blobs and a verified root **[P]** \| A \| A \| A \| A \| A \| A \| A \|`, `\| Cell-level growth log **[R]**, unit test only; component-level ledger and rollback **[P]** \| A \| A \| A \| A \| A \| A \| A \|`, `\| Three-tier placement **[R]**: the struct exists and the runtime does not use it \| A \| A \| A \| A \| A \| A \| A \|`. Note 5: An **A** means the mechanism can apply to such components in principle. The label in the first column says what exists today.

### A-15 · overstated · medium · `01-current-state-and-gaps.md`

- **Section:** 4 (reuse table, line 168)
- **Quote:** \| Per-cell SHA-256 leaves and the Merkle helper **[R]** \| The same construction can cover every blob of every component. \|
- **What is true:** The existing construction is not fit to reuse unchanged as an integrity mechanism. The leaf digest leaves out several cell fields (`super_weights`, `concept_centroid`, `cell_norm_bound`, `lineage_merkle_hash`, `spdx_license`, `generation`), so those can change without changing the leaf. The root helper trusts the stored leaf value instead of recomputing it, duplicates the last node on odd levels (so [A,B,C] and [A,B,C,C] give the same root) and does not bind the leaf count. The so-called lineage hash is a caller-supplied label string, not a computed hash.
- **Evidence:** crates/nexus-ollama/src/safetensors_nx.rs:94-119 leaf digest inputs (layer_idx, cell_id, neuron_start, neuron_count, d_model, gate/up/down packed and scales only); L422-446 uses `c.merkle_leaf_sha256`, and L433-437 `hasher.update(pair[0])` twice for an odd node; field `lineage_merkle_hash: String`.
- **Sources:** crates/nexus-ollama/src/safetensors_nx.rs
- **Proposed text:** \| Per-cell SHA-256 leaves and the Merkle helper **[R]** \| **[P]** The idea carries over, the code does not. Today's leaf omits `super_weights`, the centroid, the norm bound, lineage, licence and generation; the root helper trusts stored leaves, duplicates an odd last node and does not bind the leaf count **[R]**. The 2.1 tree needs domain-separated leaf and node hashes, a bound count, and leaves recomputed from bytes (task under `UNX-CON`). \|
- **Skeptic:** confirmed. The leaf digest covers coordinates and the three packed matrices with scales only; the struct has six more fields left out. The root helper uses stored leaves, hashes an odd last node with itself and does not bind the count. Better text: \| Per-cell SHA-256 leaves and the Merkle helper **[R]** \| **[P]** The idea carries over, the code does not. **[R]** Today's leaf leaves out `super_weights`, the centroid, the norm bound, lineage, licence and generation; the root helper trusts stored leaves, repeats an odd last node and does not bind the leaf count. **[P]** The 2.1 tree needs separate leaf and node prefixes, a bound count, and leaves recomputed from bytes (a task under `UNX-CON`). \|

### A-16 · overstated · medium · `05-composite-nxm-container.md`

- **Section:** 11 (line 331)
- **Quote:** \| Ternary encoding \| R without training-aware quantisation: about 0.78 to 0.85 cosine per matrix measured after the fact **[R]** \| R \| N \| R \| R \| N for now \| R \|
- **What is true:** The repository source is a 'typically' sentence in the format specification, not a recorded measurement with a report, and a second repository page gives a different typical figure (above 0.90). The only computed value, `mean_cosine_similarity`, is an unweighted mean that includes full-precision tensors at 1.0. So 'measured' with an [R] label presents a rule of thumb as a result.
- **Evidence:** docs/specs/nexus-format.md:219 "typically ~0.78–0.85 cosine similarity per weight matrix"; docs/track2/weight-compiler.md:161 "`> 0.90` is typical for well-conditioned layers; below `0.75` suggests…"; crates/nexus-ollama/src/compiler.rs mean cosine is unweighted and includes F32 tensors at 1.0.
- **Sources:** docs/specs/nexus-format.md, docs/track2/weight-compiler.md, crates/nexus-ollama/src/compiler.rs
- **Proposed text:** \| Ternary encoding \| R without training-aware quantisation. **[R]** The repository states two different typical per-matrix cosine figures and records no measurement on a real model: "~0.78–0.85" (`docs/specs/nexus-format.md`) and "> 0.90 … for well-conditioned layers" (`docs/track2/weight-compiler.md`). Treat both as unverified until `UNX-P7` \| R \| N \| R \| R \| N for now \| R \|
- **Skeptic:** confirmed. The source is a 'typically' sentence, not a recorded measurement; a second repository page states a different typical figure; the only computed mean includes full-precision tensors at 1.0. Better text: \| Ternary encoding \| R without training-aware quantisation. **[R]** The repository states two different typical per-matrix cosine figures and records no measurement on a real model: "~0.78–0.85" (`docs/specs/nexus-format.md`) and "> 0.90" for well-conditioned layers (`docs/track2/weight-compiler.md`). Both are unverified until `UNX-P7` \| R \| N \| R \| R \| N for now \| R \|

### A-17 · misleading · medium · `07-nexus-parity-map.md`

- **Section:** 3, PAR-A3
- **Quote:** Scan roots include the Ollama, Hub and LM Studio folders; Ollama manifests are read
- **What is true:** The roots are listed, but the Electron scanner matches by extension and skips every symbolic link. Page 04 itself says the Hub cache stores files as links, so on such systems the Hub root yields nothing; files without a model extension (which is how Ollama names its blobs, by digest; outside fact not re-fetched here) are also not matched. Ollama manifests are read by the `nexus-ollama` crate and CLI, not by the desktop scanner. So today's import from other stores is weaker than the cell suggests.
- **Evidence:** desktop/electron/src/lib/model-registry.js:21-32 extension table, L46-55 default roots, L114 links skipped; crates/nexus-ollama/src/ollama.rs:32-37 manifest media types (separate component); page 04 line 61 "The Hub download cache stores files as links into a sibling `blobs` folder **[K]**".
- **Sources:** desktop/electron/src/lib/model-registry.js, crates/nexus-ollama/src/ollama.rs
- **Proposed text:** **[R]** The Electron scanner lists the Ollama, Hub and LM Studio folders as roots but matches by extension and skips links, so link-based Hub cache entries and extension-less Ollama blobs are not found. Ollama manifests are read separately by `nexus-ollama` (CLI `list` and `inspect`), not by the desktop scan.
- **Skeptic:** confirmed. The Electron scanner matches by extension and skips every link; nothing in it reads Ollama manifests. Manifests are read by the `nexus-ollama` crate. That Hub caches use links and Ollama blobs lack extensions is outside knowledge, which page 04 itself labels [K]. Better text: **[R]** The Electron scanner lists the Ollama, Hub and LM Studio folders as roots, but it matches by extension and skips links, so Hub cache entries stored as links and Ollama blobs named by digest **[K]** are not found. Ollama manifests are read separately by `nexus-ollama` (commands `list` and `inspect`), not by the desktop scan.

### A-18 · missing · medium · `05-composite-nxm-container.md`

- **Section:** 9 (line 296)
- **Quote:** \| Today's v2 writer re-serialising a parsed container \| Extension dropped. Detected by new readers (section 6.5). Documented as not extension-preserving. \|
- **What is true:** 'Extension dropped' is correct (so are gaps and trailing bytes). Two facts are missing. First, no current code path reads an `.nxm` from disk and writes it back; the only re-serialisation is in memory inside `/v1/nexus/format/verify`, so the risk today comes from third-party or future tools, not from the shipped product. Second, that verify route would report a 2.1 file as fine: it compares nothing with the file and only returns `file_size_bytes` and a smaller `roundtrip_bytes`. 'Detected by new readers' depends on the fix in A-02.
- **Evidence:** crates/nexus-runtime/src/server.rs:3169-3341: on-disk .nxm is parsed, `to_page_aligned_bytes` is called in memory, response has `file_size_bytes`, `roundtrip_bytes`, `page_aligned_4k`; no write to disk; crates/nexus-ollama/src/main.rs:246-293 `inspect` has no .nxm branch; grep finds no other caller of `to_page_aligned_bytes` on file-sourced containers.
- **Sources:** crates/nexus-runtime/src/server.rs, crates/nexus-ollama/src/main.rs
- **Proposed text:** \| Today's v2 writer re-serialising a parsed container \| **[R]** Extension, gaps and trailing bytes dropped; SEG0 to SEG7, mask and root carried over. No shipped code path rewrites an `.nxm` on disk today; the verify route re-serialises in memory only and would report a 2.1 file as valid with `roundtrip_bytes` smaller than `file_size_bytes`. **[P]** Detected by new readers through the SEG0 profile key (section 6.5). \|
- **Skeptic:** confirmed. The only re-serialisation of a file-sourced container is in memory in the verify route, which compares nothing with the file. No code writes an `.nxm` to disk outside tests. Better text: \| Today's v2 writer re-serialising a parsed container \| **[R]** Extension, gaps and trailing bytes dropped; SEG0 to SEG7, the mask and the root carried over. No shipped code path rewrites an `.nxm` on disk today; the verify route re-serialises in memory only and would report a 2.1 file as `ok` with `roundtrip_bytes` smaller than `file_size_bytes`. **[P]** New readers detect the loss through the SEG0 profile key (section 6.5). Documented as not extension-preserving. \|

### A-19 · missing · medium · `01-current-state-and-gaps.md`

- **Section:** 1.3 / UNX-GAP-03 (missing consequence)
- **Quote:** \| `UNX-GAP-03` \| The Merkle root is stored but never verified, and its coverage is undefined \| **[R]** 1.2 \| Pages 05, 08 \|
- **What is true:** Confirmed as written. One consequence is missing: the unverified root is already published to clients as the model's `digest` in the Ollama-compatible `/api/tags` response, so clients may treat an unchecked value as an identity. Redefining the root for 2.1 files changes the digest those clients see. In the self-check the root is computed over cells that are not stored in the container at all (SEG2 holds a SafeTensors-NX blob).
- **Evidence:** crates/nexus-runtime/src/server.rs:1061-1118 /api/tags sets `digest` to hex of `global_merkle_root`; L3169-3341 self-check root = `compute_cells_merkle_root(&cells)` while SEG2 holds the SafeTensors-NX bytes.
- **Sources:** crates/nexus-runtime/src/server.rs
- **Proposed text:** \| `UNX-GAP-03` \| The Merkle root is stored but never verified, and its coverage is undefined. It is nevertheless published as the model `digest` in `/api/tags`, and in the self-check it covers cells that are not in the file **[R]** \| **[R]** 1.2, 1.3 \| Pages 05, 08 \|
- **Skeptic:** confirmed. `/api/tags` publishes the unchecked root as `digest`. In the self-check the root is computed over cells while SEG2 holds the SafeTensors-NX bytes. Better text: \| `UNX-GAP-03` \| The Merkle root is stored but never verified, and its coverage is undefined. It is nevertheless published as the model `digest` in `/api/tags`, and in the self-check it is computed over cells that are not stored in the file **[R]** \| **[R]** 1.2, 1.3 \| Pages 05, 08 \|

### A-20 · wrong · low · `01-current-state-and-gaps.md`

- **Section:** 1.3 (line 84)
- **Quote:** \| `mean_cosine_similarity`, `compression_ratio`, `active_param_ratio` \| From the conversion report \| Constants `1.0`, `0.0`, `1.0` \|
- **What is true:** For `.nexus` v1, `active_param_ratio` in the list comes from the tier planner evaluated against the current host's hardware, not from the conversion report. The other two fields and the `.nxm` constants are as stated.
- **Evidence:** crates/nexus-runtime/src/server.rs:1366-1416 `active_param_ratio: tier.active_param_ratio` where `tier` is `TierPlanner::plan(&state.hardware, ...)`; .nxm branch constants `compression_ratio: 0.0`, `mean_cosine_similarity: 1.0`, `active_param_ratio: 1.0`.
- **Sources:** crates/nexus-runtime/src/server.rs
- **Proposed text:** \| `mean_cosine_similarity`, `compression_ratio` \| From the conversion report \| Constants `1.0`, `0.0` \| \| `active_param_ratio` \| Computed per host by the tier planner \| Constant `1.0` \|
- **Skeptic:** confirmed. For `.nexus` the list takes `active_param_ratio` from the tier planner run against the host, not from the conversion report. Better text: \| `mean_cosine_similarity`, `compression_ratio` \| From the conversion report \| Constants `1.0`, `0.0` \| \| `active_param_ratio` \| Computed for this host by the tier planner \| Constant `1.0` \|

### A-21 · missing · low · `01-current-state-and-gaps.md`

- **Section:** 1.3 (line 93)
- **Quote:** `/nexus/models/list`, `/nexus/models/inspect`, `/nexus/models/convert` and the `/v1/nexus/*` family.
- **What is true:** The runtime also serves `/nexus/hardware/profile`, which the list omits. It is relevant because the plan's fit labels (PAR-A5, DR-06) would build on it.
- **Evidence:** crates/nexus-runtime/src/server.rs:579-727 route table includes `/nexus/hardware/profile`.
- **Sources:** crates/nexus-runtime/src/server.rs
- **Proposed text:** `/nexus/models/list`, `/nexus/models/inspect`, `/nexus/models/convert`, `/nexus/hardware/profile` and the `/v1/nexus/*` family.
- **Skeptic:** confirmed. The route exists in the runtime's route table and is not in the page's list. Better text: `/nexus/models/list`, `/nexus/models/inspect`, `/nexus/models/convert`, `/nexus/hardware/profile` and the `/v1/nexus/*` family.

### A-22 · wrong · low · `04-automatic-detection-and-tagging.md`

- **Section:** 3 (line 67)
- **Quote:** \| Layout \| All offsets inside the file; no overlapping tensor ranges, the rule the `.nexus` writer already enforces **[R]** \| Out-of-bounds reads \|
- **What is true:** The overlap and bounds checks are in the `.nexus` reader (`NexusFile::open`), not the writer.
- **Evidence:** crates/nexus-ollama/src/nexus_format.rs:610-709 `NexusFile::open`, overlap check at L691-700; writer `finalize` L475-576 has no overlap check.
- **Sources:** crates/nexus-ollama/src/nexus_format.rs
- **Proposed text:** \| Layout \| All offsets inside the file; no overlapping tensor ranges, the rule the `.nexus` reader already enforces on open **[R]** \| Out-of-bounds reads \|
- **Skeptic:** confirmed. The overlap check is in `NexusFile::open`; the writer's `finalize` has none. Better text: \| Layout \| All offsets inside the file; no overlapping tensor ranges, the rule the `.nexus` reader already enforces on open **[R]** \| Out-of-bounds reads \|

### A-23 · misleading · low · `04-automatic-detection-and-tagging.md`

- **Section:** 3 (line 61)
- **Quote:** The current registry never follows links **[R]**.
- **What is true:** True for the Electron registry. The web Studio scan already follows a link when its real path stays inside the models folder, which is the rule this row proposes.
- **Evidence:** desktop/electron/src/lib/model-registry.js:114 (links skipped); packages/nexus-desktop/src/server.ts:622-625 (link followed if realpath is inside the models dir).
- **Sources:** desktop/electron/src/lib/model-registry.js, packages/nexus-desktop/src/server.ts
- **Proposed text:** The Electron registry never follows links; the web Studio scan already follows a link only when its resolved target stays inside the models folder **[R]**, which is the rule proposed here.
- **Skeptic:** confirmed. True for the Electron and Rust desktop scanners; the web Studio already follows a link whose resolved path stays inside the models folder. Better text: The Electron and Rust desktop scanners never follow links; the web Studio scan already follows a link only when its resolved target stays inside the models folder **[R]**, which is the rule proposed here.

### A-24 · overstated · low · `01-current-state-and-gaps.md`

- **Section:** 1.4 (line 105); page 07 PAR-A9
- **Quote:** The projector path is recorded (`projector_blob_path`) and then used by nothing.
- **What is true:** The projector path and the licence are printed in the JSON output of the `nexus-ollama list` and `inspect` commands. Neither is carried into the `.nexus` manifest, the runtime or any desktop surface, so the conclusion (a converted vision model loses its vision part) stands. PAR-A9 'Licence layer is read, not surfaced' has the same nuance.
- **Evidence:** crates/nexus-ollama/src/ollama.rs:98-103 `OllamaModelEntry` derives Serialize with `projector_blob_path` and `license`; crates/nexus-ollama/src/main.rs:136, 298-302, 325-327 print the entry.
- **Sources:** crates/nexus-ollama/src/ollama.rs, crates/nexus-ollama/src/main.rs
- **Proposed text:** The projector path is recorded (`projector_blob_path`) and shown only in the JSON output of `nexus-ollama list` and `inspect`; the converter, the runtime and the desktop do not use it **[R]**. (PAR-A9: "Licence layer is read and shown only in the `nexus-ollama` command output".)
- **Skeptic:** confirmed. The entry struct carries both fields and the CLI prints the entry as JSON; nothing else consumes them, so the page's conclusion stands. Better text: The projector path is recorded (`projector_blob_path`) and shown only in the JSON output of `nexus-ollama list` and `inspect`; the converter, the runtime and the desktop do not use it **[R]**. A vision model converted today silently loses its vision part. (PAR-A9: "Licence layer is read and shown only in the `nexus-ollama` command output".)

### A-25 · overstated · low · `07-nexus-parity-map.md`

- **Section:** 3, PAR-A1
- **Quote:** \| `PAR-A1` \| Recognise models by content, not extension \| All runners read headers \| Extension and file-name hints only \|
- **What is true:** Mostly right, with two exceptions: the converter probes the 4-byte GGUF magic for files with an unknown extension, and the web Studio's verify fallback checks the first 3 or 5 bytes. Both runtime dispatch and the Electron registry use the extension only.
- **Evidence:** crates/nexus-ollama/src/compiler.rs:315-321 (GGUF magic probe in `compile_auto`); packages/nexus-desktop/src/server.ts:4429-4447; crates/nexus-runtime/src/server.rs:303-321 (extension dispatch).
- **Sources:** crates/nexus-ollama/src/compiler.rs, packages/nexus-desktop/src/server.ts
- **Proposed text:** **[R]** Extension and file-name hints, with two partial exceptions: the converter probes the 4-byte GGUF magic when the extension is unknown, and the web Studio verify fallback checks a 3- or 5-byte prefix.
- **Skeptic:** confirmed. Both exceptions exist; everything else dispatches on extension. Better text: **[R]** Extension and file-name hints, with two partial exceptions: the converter probes the 4-byte GGUF magic when the extension is not recognised, and the web Studio's offline verify fallback checks a 3- or 5-byte prefix.

### A-26 · misleading · low · `07-nexus-parity-map.md`

- **Section:** 3, PAR-B7
- **Quote:** \| `PAR-B7` \| Schema-constrained output \| llama.cpp, LocalAI \| Verifier and schema checks in the proxy \|
- **What is true:** The proxy's verifier validates tool-call arguments against the tool's stored JSON Schema. It does not constrain or validate model output against a caller-supplied schema, which is what the row is about.
- **Evidence:** crates/nexus-proxy/src/verifier.rs:3-10 header "Verifier for JSON Schema argument checking, side-effect safety…"; L197-199 `self.validate_args_against_schema(args, &card.full_schema_json)?;`.
- **Sources:** crates/nexus-proxy/src/verifier.rs
- **Proposed text:** **[R]** The proxy validates tool-call arguments against each tool's JSON Schema. There is no schema-constrained generation and no check of model output against a caller's schema.
- **Skeptic:** confirmed. The verifier checks tool-call arguments against the tool's stored schema. A grep of the proxy source found no validation of model output against a caller's schema. Better text: **[R]** The proxy validates tool-call arguments against each tool's JSON Schema. There is no schema-constrained generation and no check of model output against a caller's schema.

### A-27 · misleading · low · `07-nexus-parity-map.md`

- **Section:** 2 (row I) and PAR-I1; desktop plan check
- **Quote:** \| `PAR-I1` \| Pipelines as saved, shareable data \| ComfyUI \| Swarm graph for topologies \|
- **What is true:** The swarm graph exists only in the old Electron app, and the desktop redesign plan states that no service reads it and that it will not be ported. Counting it as today's asset for workflows conflicts with the plan page 07 defers to for desktop work.
- **Evidence:** (project shared files) "`desktop/electron` keeps a swarm graph in `swarm-graph.json` that no service reads \| Not ported (section 13)"; L989 "The swarm topology editor (`swarm-graph.json`): no service consumed it."
- **Sources:** (project shared files)
- **Proposed text:** **[R]** A swarm-graph editor exists in the old Electron app only; no service reads its file, and the desktop redesign plan (read 2026-11-24) does not port it. Nothing reusable for generative pipelines.
- **Skeptic:** partly. The redesign plan does say no service reads the swarm graph and that it is not ported. But the graph file is not only in the Electron app: the Rust desktop app also keeps `swarm-graph.json`. Better text: **[R]** A swarm-graph editor exists in the two older desktop apps (`desktop/electron`, `desktop/rust`); no service reads its file, and the desktop redesign plan does not port it. Nothing reusable for generative pipelines.

### A-28 · misleading · low · `05-composite-nxm-container.md`

- **Section:** 9 (line 291)
- **Quote:** \| **Today's runtime (v2.9.0)** \| Runs **[R]** \| Inspects up to 64 MiB, refuses text generation **[R]** \|
- **What is true:** The runtime binary and every crate are version 0.1.0. 'v2.9.0' is a milestone and Studio API-docs label used in the README and HANDOFF. The desktop redesign plan also records that the binaries report 0.1.0. A compatibility matrix keyed on 'v2.9.0' cannot be matched to `--version` output.
- **Evidence:** Cargo.toml:28 `version = "0.1.0"`; crates/nexus-runtime/Cargo.toml:15 `version.workspace = true`; README.md:20 "`v0.1.0` pre-release candidate (`v2.9.0` Desktop & Runtime milestone)"; redesign plan L107 "Service binaries report `nexus-proxy 0.1.0` and `nexus-runtime 0.1.0` from `--version`".
- **Sources:** Cargo.toml, README.md, (project shared files)
- **Proposed text:** \| **Today's runtime (`nexus-runtime 0.1.0`, milestone label v2.9.0, commit 9143454)** \| Runs **[R]** \| Inspects up to 64 MiB, refuses text generation **[R]** \|
- **Skeptic:** confirmed. All crates are 0.1.0; v2.9.0 is a milestone label in the README. Better text: \| **Today's runtime (`nexus-runtime 0.1.0`, milestone label v2.9.0, commit `9143454`)** \| Runs **[R]** \| Inspects up to 64 MiB, refuses text generation **[R]** \|

### A-29 · overstated · low · `01-current-state-and-gaps.md`

- **Section:** 5, UNX-INV-08
- **Quote:** \| `UNX-INV-08` \| A SafeTensors-NX file stays readable by an ordinary safetensors reader. \|
- **What is true:** The only test of this reads the file back with the repository's own safetensors reader, not the upstream library. Also only the start of the data section is 4096-aligned; tensors are packed contiguously, and the doc comment refers to an option `page_align_tensors` that does not exist. The invariant is reasonable, but it has not been shown against an ordinary reader.
- **Evidence:** crates/nexus-ollama/src/safetensors_nx.rs:1314-1322 test uses `SafetensorsModel::open` (in-repo reader); L140-229 `current_offset = end_offset` (contiguous packing), header padded with spaces to the alignment.
- **Sources:** crates/nexus-ollama/src/safetensors_nx.rs
- **Proposed text:** \| `UNX-INV-08` \| A SafeTensors-NX file stays readable by an ordinary safetensors reader. **[R]** Today this is tested only with the repository's own reader; a test against the upstream library is added in `UNX-P1` before the invariant is relied on. \|
- **Skeptic:** confirmed. The only test uses the repository's own reader. The doc comment names an option `page_align_tensors` that appears nowhere else. I did not re-check the contiguous-packing detail. Better text: \| `UNX-INV-08` \| A SafeTensors-NX file stays readable by an ordinary safetensors reader. **[R]** Today this is tested only with the repository's own reader. **[P]** A test against the upstream library is added in `UNX-P1` before the invariant is relied on. \|

### A-30 · missing · low · `01-current-state-and-gaps.md`

- **Section:** 1.5 (line 113)
- **Quote:** - The architecture hint is guessed from substrings of the file name (`mamba`, `moe`, `qwen`, `llama`, `phi`, `gemma`).
- **What is true:** The list is incomplete: the code also matches `ssm`, `state-space`, `mixtral`, `mistral` and `deepseek`. Also `.pt`/`.pth` files are marked convertible with the note 'Requires a safetensors export first', and `.ckpt` is not in the extension table, which matters for the plan's refusal messages for pickle formats (page 09 section 6 item 4).
- **Evidence:** desktop/electron/src/lib/model-registry.js:21-32 (extensions; `pytorch` note 'Requires a safetensors export first', `.bin` -> `raw` 'Needs a tensor manifest') and the archHint patterns in the same file.
- **Sources:** desktop/electron/src/lib/model-registry.js
- **Proposed text:** - The architecture hint is guessed from substrings of the file name (`mamba`, `ssm`, `state-space`, `moe`, `mixtral`, `qwen`, `llama`, `phi`, `gemma`, `mistral`, `deepseek`). `.pt` and `.pth` are listed as convertible "after a safetensors export"; `.ckpt` is not recognised at all **[R]**.
- **Skeptic:** confirmed. The code matches five more substrings (and a pattern for MoE active-parameter tags); `.pt`/`.pth` are marked convertible after export and `.ckpt` is absent. Better text: - The architecture hint is guessed from substrings of the file name (`mamba`, `ssm`, `state-space`, `moe`, `mixtral`, `qwen`, `llama`, `phi`, `gemma`, `mistral`, `deepseek`). `.pt` and `.pth` are listed as convertible "after a safetensors export"; `.ckpt` is not recognised at all **[R]**.

### A-31 · confirmed · low · `01-current-state-and-gaps.md`

- **Section:** 1.2 (page-0 table and reader rules)
- **Quote:** \| 176 to 4095 \| Zero fill \| **No.** The reader never looks at these bytes. \|
- **What is true:** Confirmed, together with rows 9 to 15 (not read), 16 to 47 (copied, never recomputed or compared), reader rules 1 to 6 and the writer rules including the 36,864-byte minimum. Two small additions: an empty segment may start exactly at end of file, and empty segments are exempt from the overlap check. `from_page_aligned_bytes` is the only parser of page 0 in the repository; the only other magic check is the weaker 3-character test in the web Studio. No stricter reader exists. README lines 84 and 134 ('bytes the current reader ignores') are therefore correct.
- **Evidence:** crates/nexus-ollama/src/safetensors_nx.rs:952-1009: reads `bytes[0..8]`, `bytes[8]`, `bytes[16..48]`, entries at `48 + i * 16`; `if off < SAFETENSORS_NX_PAGE_ALIGNMENT \|\| off % SAFETENSORS_NX_PAGE_ALIGNMENT != 0 \|\| end > bytes.len()`; `if len > 0 { intervals.push((off, end)); }`; writer L900-949 `padded_len.max(SAFETENSORS_NX_PAGE_ALIGNMENT)`.
- **Sources:** crates/nexus-ollama/src/safetensors_nx.rs
- **Proposed text:** No change needed. Optional addition to rule 2: "An empty segment may start exactly at the end of the file, and empty segments are not part of the overlap check **[R]**."
- **Skeptic:** confirmed. The reader touches bytes 0-8, 16-48 and the eight 16-byte entries from 48, nothing else in page 0; the root is copied and never compared; empty segments skip the overlap check; the writer zero-fills to 4096 and gives each segment at least one page.

### A-32 · confirmed · low · `01-current-state-and-gaps.md`

- **Section:** 1.2 (mask row) and 1.3
- **Quote:** \| 8 \| `encrypted_segments_mask` (one bit per segment) \| Stored and returned. No encryption or decryption code was found in `crates/nexus-ollama/src` or `crates/nexus-runtime/src`. \|
- **What is true:** Confirmed: no code acts on the mask. Also confirmed in 1.3: whole-file read with the 64 MiB cap, text generation refused for `.nxm` (by extension), runtime conversion always writes `.nexus`, listing constants `NxmV2MicroCell`, `ternary-cell-major`, `1.0`, `0.0`, `1.0`, SEG0 keys and default family, the literal line numbers 3194/3206/3334, and the self-check SEG0 keys.
- **Evidence:** crates/nexus-runtime/src/server.rs:61, 303-321, 1354-1416, 1504, 3194, 3206, 3334; grep for encrypt/decrypt in both crates finds no cipher code.
- **Sources:** crates/nexus-runtime/src/server.rs, crates/nexus-ollama/src/safetensors_nx.rs
- **Proposed text:** No change needed.
- **Skeptic:** confirmed. Re-read: size cap, refusal by extension, `.nexus` output, list constants, SEG0 keys and default family, literal lines 3194/3206/3334, self-check SEG0 keys all match. The mask is only stored and returned in the code I read. I did not run a separate search for cipher code.

### A-33 · confirmed · low · `01-current-state-and-gaps.md`

- **Section:** 1.1, 1.4, 4 (line 172), UNX-GAP-12, UNX-GAP-14
- **Quote:** \| Hardened `.nexus` publication: alias checks, exclusive temp files, atomic rename, overlap detection **[R]**
- **What is true:** Confirmed: `.nexus` v1 constants and header, manifest-only SHA-256 (no payload hash), exclusive staging file, `sync_all` and rename; four architecture kinds; six Ollama media types; the ten Electron extensions, roots, depth 6, 5000 entries; the four catalog sources and host allow-list; `load_universal` exists only as an open item in the consolidation plan (no code).
- **Evidence:** crates/nexus-ollama/src/nexus_format.rs:35-49, 475-576 (`create_new(true)`, `sync_all()`, `fs::rename`), 610-709; arch.rs:26-35; ollama.rs:32-37; desktop/electron/src/lib/model-registry.js:21-55; catalog.js `HF_HOSTS`; docs/track2/unified-nxm-format-consolidation-plan.md:54; grep finds no `load_universal` in code.
- **Sources:** crates/nexus-ollama/src/nexus_format.rs, docs/track2/unified-nxm-format-consolidation-plan.md
- **Proposed text:** No change needed.
- **Skeptic:** confirmed. Checked the publication discipline and the `load_universal` point; the other listed items (media types, roots, depth, entry cap) matched where I came across them. The catalog host allow-list was not re-opened.

### A-34 · confirmed · low · `08-security-and-supply-chain.md`

- **Section:** 9 (line 232) and 8 (line 220); docs/SECURITY-LOG.md added entry
- **Quote:** `memmap2` is pinned at 0.9.12 in `Cargo.lock` **[R]**. Advisory RUSTSEC-2026-0186 (unchecked pointer offset) is fixed in 0.9.11 **[L]**, so the pinned version is not affected.
- **What is true:** Confirmed on 2026-11-24: the lockfile pins 0.9.12, the OSV record for RUSTSEC-2026-0186 exists with that title, and an OSV query for memmap2 0.9.12 returned no vulnerability. The 'locked core' of the safeguards registry also exists (12 configurable safeguards plus one locked).
- **Evidence:** Cargo.lock:1195-1196 memmap2 0.9.12; https://api.osv.dev/v1/vulns/RUSTSEC-2026-0186 summary "Unchecked pointer offset in crate `memmap2`" (fetched 2026-11-24); crates/nexus-runtime/src/fourth_mode_safeguards.rs:614, 810-823 `core_runtime_memory_and_sandbox_integrity`.
- **Sources:** https://api.osv.dev/v1/vulns/RUSTSEC-2026-0186, Cargo.lock, crates/nexus-runtime/src/fourth_mode_safeguards.rs
- **Proposed text:** No change needed. Optionally add "re-checked 2026-11-24".
- **Skeptic:** confirmed. Re-fetched on 2026-11-24: the advisory exists with that title and a fixed version of 0.9.11; an OSV query for 0.9.12 returned no vulnerabilities; the lockfile pins 0.9.12. The safeguards 'locked core' was not re-checked.

### A-35 · confirmed · low · `07-nexus-parity-map.md`

- **Section:** 5 (desktop requirements, lines 226-271) and 8 (line 346)
- **Quote:** Sections named in the second column are those of the desktop redesign plan (Home, Chat, Models, Tools, Workflows, Memory, Runtime, Activity, Settings, Connections, Help).
- **What is true:** All eleven section names exist in section 5 of the redesign plan file. Create and Gallery do not exist there and are correctly marked 'New'. The statements about that plan hold: a Memory page is planned; the API playground is a later phase (phase 7, item P30); accessibility is a stated goal (WCAG 2.2 AA, full keyboard use); Help contains an 'API reference with copyable curl'; the shared UI talks through a `Bridge` interface. One caution: the redesign's Activity section is defined as approvals, audit log and service events, so DR-22 (job list) extends it and should say so. The 'read on 2026-11-23' date cannot be checked from the file.
- **Evidence:** (project shared files) (table of Home … Help); L126 "**Accessible.** WCAG 2.2 AA contrast in both themes, full keyboard use"; L910 phase 7 "API playground (P30)"; L353 "API reference with copyable curl"; L147 "**Bridge interface** (`Bridge` in TypeScript…)"; L350 Activity = "Approvals inbox (pending), audit log of every approved/declined action, service events".
- **Sources:** (project shared files)
- **Proposed text:** No change needed to the section names. For `DR-22`, write the section as "Activity (extends it: the redesign defines Activity as approvals, audit log and service events)".
- **Skeptic:** confirmed. All eleven section names are in the redesign plan's table; Activity is defined as approvals, audit log and service events, so DR-22 extends it. Accessibility goal, API playground phase and Bridge interface are as stated. Better text: \| `DR-22` \| Job list with progress, previews, cancel and retry \| Activity (extends it: the redesign defines Activity as approvals, audit log and service events) \| J2 \| `UNX-P5` \|

### A-36 · confirmed · low · `docs/roadmap/NXLLM-ROADMAP.md, docs/README.md, docs/ROADMAP_STATUS.md, docs/CHANGELOG.md (added text); README.md section 7`

- **Section:** text added by the change
- **Quote:** - It builds on N2 (ingestion) and N6 (vision ingest, signing). It replaces
- **What is true:** The added text makes no false statement about current behaviour. N2 is the ingestion phase and N6 lists vision ingest and a signed model registry; Stage 2 of the consolidation plan is the single loader and compiling into `.nxm`; the brainstorm does name Ed25519 for SEG0 and the 8-segment layout; the universal-model-design page does state the three reused principles. All added entries say plainly that nothing is built.
- **Evidence:** docs/roadmap/NXLLM-ROADMAP.md:164 "### N2 — GGUF/Ollama ingestion", L196-198 "Vision: image encoder ingest…", "Model registry with signing (SHA-256 + detached signature)"; docs/track2/unified-nxm-format-consolidation-plan.md:51-57; docs/track2/fourth-mode-and-nextgen-format-brainstorm.md:52-56 "SEG 0: SUPERBLOCK & CAPABILITY MANIFEST (4096B aligned, SHA-256 + Ed25519)"; docs/track2/universal-model-design.md:12, 209, 232.
- **Sources:** docs/roadmap/NXLLM-ROADMAP.md, docs/track2/unified-nxm-format-consolidation-plan.md, docs/track2/fourth-mode-and-nextgen-format-brainstorm.md, docs/track2/universal-model-design.md
- **Proposed text:** No change needed.
- **Skeptic:** unverified. Not checked: low severity and no change proposed. I confirmed only docs/track2/universal-model-design.md:11-12 while checking A-01.

**Could not be decided:**

- `docs/SECURITY-LOG.md (added entry)`: (4) `python3 scripts/coverage-audit.py --check` passed (31 features, 27 routes, 13 CLI commands) (The hard rules forbid running product scripts beyond small read-only look-ups, and no archived output of this run was found to compare against. The counts and the pass result were not reproduced.)
- `docs/SECURITY-LOG.md (added entry)`: All 55 ids were returned by the OSV database on 2026-11-23 (Only RUSTSEC-2026-0186 was re-queried in this review (it is the one id that concerns this repository). The other 54 advisory ids belong to another reviewer's dimension and were not re-fetched here.)
- `07-nexus-parity-map.md`: - The desktop redesign plan, read from the project's shared files on 2026-11-23. It is not on `main`, so it is not linked. (The file exists and its content matches what page 07 says about it, but the date it was read cannot be checked, and whether it is on `main` was checked only by its absence from the local checkout.)
- `07-nexus-parity-map.md`: \| `PAR-E1` \| Images in chat, run locally \| llama.cpp, KoboldCpp, LocalAI \| Forwarded upstream only \| (The proxy's chat handler was not read far enough to confirm how image fields are handled before forwarding; the runtime has no image input, which is consistent, but the exact proxy behaviour was not traced.)
- `07-nexus-parity-map.md`: \| `PAR-G5` \| Memory sharing with a loaded language model \| ComfyUI, LocalAI \| Resource governor for text \| (A governor module exists in the runtime, but whether it actually limits memory for loaded text engines or only reports and plans targets was not traced. The engine cache itself has no eviction (see A-10).)

**Found by the skeptic, missed by the reviewer:**

- **SA-M1** (missing, low, `05-composite-nxm-container.md`): The current writer always writes the seven padding bytes as zero and the current reader never reads them, so a hint placed there is erased by any old-tool rewrite, exactly like the locator slots. It cannot serve as the 'extension lost' signal; only content inside SEG0 to SEG7 survives an old writer. Proposed: Exact offsets of the two locator slots in page 0. **[R]** The seven padding bytes are written as zero by today's writer and are not read by today's reader, so a profile hint there does not survive an old-tool rewrite; the durable profile marker belongs in SEG0 (section 6.5).
- **SA-M2** (missing, low, `01-current-state-and-gaps.md`): A third desktop surface, `desktop/rust`, has its own model scanner with the same behaviour (format by extension, architecture hint from the file name, links never followed) and also keeps a `swarm-graph.json`. Neither page 01 nor finding A-07's proposed text covers it. Proposed: All items **[R]**, from `desktop/electron/src/lib/model-registry.js` and `catalog.js`. The Rust desktop app (`desktop/rust/src/models.rs`) has a scanner with the same rules: format by extension, name-based architecture hint, links never followed.

## E. Security rules and container design

**Coverage (reviewer's words):** Date of all live checks: 2026-11-24 (EPSS score date reported by the interface: 2026-11-23). Read-only; nothing in the repository was changed. Scratch files are in (scratch) (the compact advisory table is (scratch)).  Checked fully: page 05 (all sections) and page 08 (all sections), read in full; page 04 sections 3 and 13; page 07 section 6. Code read for the old-reader and old-writer promises: crates/nexus-ollama/src/safetensors_nx.rs lines 418-446 and 880-1010 (to_page_aligned_bytes, from_page_aligned_bytes, the Merkle helper, rollback_to_generation), crates/nexus-runtime/src/server.rs (64 MiB inspect cap, the format-verify route), crates/nexus-ollama/src/nexus_format.rs (manifest cap, sync and rename). The statements in page 05 section 5.1 about today's reader hold: it reads only bytes 0 to 175 of page 0, does not check the root, allows gaps and trailing bytes, and the runtime refuses files above 64 MiB.  Part 1 (design): every item on the list was examined; findings E-01 to E-23 and E-28 to E-32. Part 2 (references): all 42 CWE numbers, all 800-53 and 800-218 ids, the ASVS 4.0.3 and API 2023 entries, FIPS 186-5 and 204 and SP 800-38D were checked against primary sources; all ids and titles are right (E-41, E-42, E-44, E-45), the one substantive error is the AES-GCM-per-blob proposal (E-12); the STRIDE table has no threat in a wrong category but is incomplete (E-34). CWE numbers occur only on page 08. FIPS 203 and 205, SP 800-57 and SP 800-131A are named on the pages only as references without a checkable statement, so nothing was reported; I did not fetch them. Part 3 (advisories): all 58 ids on page 08 were fetched from OSV in one scripted pass and all exist; descriptions, products and version bounds were compared (mismatches E-36, E-37, E-38; the rest agree, E-40). EPSS was fetched for all 56 CVE ids: no printed value differs from today's by more than 0.01, so there is no stale finding; the 26 cells marked 'not fetched' are confirmed one per id in E-46 to E-71, and the seven ids listed without details are in E-39. No advisory id was added that is not already on the page, except the alias CVE-2026-12484, which the OSV record for PYSEC-2026-3634 returned today. Part 4 (gaps): E-24, E-26, E-27, E-30 to E-33.  Sampled only: page 02 section 2 and page 04 section 4 and line 190 (read for the sniffing rules that the polyglot findings depend on); page 01 lines 160-190 and page 09 task rows UNX-CON, UNX-SEC, UNX-RUN-01/02 (read for cross-references). Not checked: the rest of pages 01, 02, 03, 06, 07, 09 and the README; the Known Exploited Vulnerabilities catalogue; the package-count claims; page 08 section 8 (people, content, licences) was read but not tested against outside sources.  Dropped to stay within the limit (45 non-EPSS findings, E-01 to E-45): (1) generation records on generated media may carry prompts or reference-clip names and need the same no-local-details rule as UNX-SR-11; (2) UNX-SR-14 and the existing writer lack a flush of the parent directory after rename (folded into E-22); (3) the worked example in page 05 section 7.2 omits the `encoding` and `storage` fields its own schema requires; (4) views selected by tensor-name prefix need a rule that a view on a blob is only valid for formats of safety class S0 or S1 and that the prefix match is done on the verified header; (5) the converter sandbox on page 08 section 6 makes the same undelivered isolation promises as the backend row (same fix as E-10); (6) ASVS 5.0 exists and renumbers chapters, which I did not verify live, so the 4.0.3 numbering is left as the page states it. One caution on E-24: the proposed cell text ends with a stray note 'CWE-350 is not claimed'; it should simply keep the page's existing CWE list (CWE-306, CWE-284, CWE-942, CWE-352).

### E-01 · overstated · high · `05-composite-nxm-container.md`

- **Section:** 6.5 Integrity
- **Quote:** The **root** is the SHA-256 of the canonical directory without its `signatures` section. Verifying the root therefore covers everything.
- **What is true:** The root, the locator digest and every blob digest are unkeyed hashes stored in the same file, so anyone who changes a blob can recompute digest, directory, locator and root. Verifying them proves self-consistency (accidental damage), not authenticity; only a signature by a trusted key or a root pinned outside the file detects deliberate change.
- **Evidence:** Page 05 6.1 lists the locator fields (generation, offset, length, 'Directory SHA-256') and 6.5 the root; none is keyed. Scenario: attacker swaps a packed GGUF, rewrites its digest in a new directory, writes a locator with generation+1 and the new directory hash; an unsigned file then verifies cleanly and 08 UNX-SR-06 ('Any mismatch stops the operation') never fires. Task UNX-CON-04 on page 09 repeats the claim: 'A flipped bit anywhere is detected'.
- **Sources:** docs/roadmap/universal-nxm/05-composite-nxm-container.md:126-136,187, docs/roadmap/universal-nxm/09-roadmap-goals-and-tasks.md:144
- **Proposed text:** The **root** is the SHA-256 of the directory bytes as stored (section 6.1). Verifying the root shows that the file is self-consistent: it detects accidental damage to anything the directory lists. It does not show who made the file, because whoever alters a blob can recompute every digest. Deliberate change is detected only by a signature from a key the user trusts (section 6.6) or by a root recorded outside the file (the component store keeps the last root it saw for each file). The interface therefore shows three integrity states, never one: "not covered" (plain v2), "self-consistent, unsigned", and "signed by <key name>". **[P]**

### E-02 · missing · high · `05-composite-nxm-container.md`

- **Section:** 6.5 Integrity
- **Quote:** The directory lists the digests of all blobs and of the eight legacy segments.
- **What is true:** Several bytes that influence loading are covered by nothing, which contradicts requirement R6: the legacy header fields in page 0 (mask byte at offset 8, the seven padding bytes, the eight offset and length pairs), the two locator slots, the rest of page 0, gaps and padding between segments and blobs, leftovers after the current directory, and any stored hash-tree nodes.
- **Evidence:** Today's header layout: safetensors_nx.rs:912 '8B magic + 1B enc_mask + 7B pad + 32B merkle_root + 8 * (8B offset + 8B len) = 176 bytes, padded to 4096B'. The directory's `legacy` section holds only 'Digests of the eight legacy segments' (05:142). Scenario: on a signed composite an attacker flips the mask byte or points a segment offset at other bytes with the same length; the signature still verifies because neither byte is under the root. Uncovered slack is also where polyglot content can hide (see E-07).
- **Sources:** crates/nexus-ollama/src/safetensors_nx.rs:912-917,956-986, docs/roadmap/universal-nxm/05-composite-nxm-container.md:142,186
- **Proposed text:** The directory's `legacy` section records, for each of the eight segments, its offset, length and SHA-256, and also the mask byte. A 2.1 reader compares these with page 0 and refuses the file on any difference. A 2.1 reader also requires every byte of page 0 outside the 176-byte legacy header and the two locator slots to be zero, and every padding byte between a segment or blob end and the next page boundary to be zero; a 2.1 writer zero-fills them. Not covered by the root, by design, and stated as such: the two locator slots (they select the directory), the legacy root field, and bytes after the current directory. **[P]**

### E-03 · wrong · high · `05-composite-nxm-container.md`

- **Section:** 6.5 Integrity
- **Quote:** A new reader sees a 2.1 root with no matching directory and reports "extension lost", instead of silently treating the file as plain v2.
- **What is true:** A 32-byte root in the legacy field cannot be told apart from an ordinary v2 root value, so a reader cannot recognise 'a 2.1 root' by itself; and the mirror is only 'best effort' (step 4). A deliberate stripper zeroes the locator slots (and edits SEG0 if a marker is there), leaving a perfectly valid unsigned v2 file: a signed composite can be silently downgraded.
- **Evidence:** The v2 reader treats the field as opaque: safetensors_nx.rs:957-958 'global_merkle_root.copy_from_slice(&bytes[16..48]);' with no check, and the v2 writer emits whatever value it holds (line 917) and zero-fills the rest of page 0 (line 932 'dir.resize(SAFETENSORS_NX_PAGE_ALIGNMENT, 0u8);'). Page 05 6.3 step 4: 'Update the legacy root field as a mirror. Best effort.' Page 05 6.6: 'Unsigned files remain usable.' Nothing on pages 05 or 08 names stripping or downgrade as a threat.
- **Sources:** crates/nexus-ollama/src/safetensors_nx.rs:917,932,957-958, docs/roadmap/universal-nxm/05-composite-nxm-container.md:166,189,202
- **Proposed text:** If an old tool rewrites a 2.1 file, the locator slots are zeroed and the extension is lost. A new reader detects this only through a marker that the old writer carries over: SEG0 carries the additive key `nxm_profile` with the last directory root, and a reader that finds this key without a valid locator reports "extension lost". This detects accidents, not attacks: someone who removes the key as well leaves a valid plain v2 file, and nothing inside the file can show that it was once a signed composite. Downgrade is therefore detected outside the file: the component store records, per file identity, the highest generation, the root and the signer it has seen, and reports "was signed, now unsigned" or "extension removed" when a known file comes back weaker. A policy "require signature" refuses unsigned files outright. **[P]**

### E-04 · missing · high · `05-composite-nxm-container.md`

- **Section:** 6.3 Growing
- **Quote:** 3. Write the locator slot that is not current, with generation plus one and the new directory's digest. Flush.
- **What is true:** The commit point is an in-place rewrite of page 0, which also holds the other locator slot and the legacy header, and step 4 rewrites bytes 16 to 47 of the same page again. The locator has no checksum of its own, the generation is not bound to the directory, and the reader's behaviour for two valid, one valid and no valid slot is not specified.
- **Evidence:** Locator fields on 05:128-135 contain no self-check. Page 0 is one 4096-byte page (safetensors_nx.rs:932). Scenarios: (a) power loss while page 0 is being rewritten: on a device that does not write the whole page atomically the write can tear inside slot B or, if both slots share a sector, damage slot A and the legacy offsets too, leaving no valid slot and possibly an unreadable v2 header; (b) a torn slot whose generation field is new but whose offset, length and digest are still old points at the old directory, verifies, and is accepted with the wrong generation, so the next writer picks the wrong 'not current' slot and overwrites the only good one; (c) crash between step 3 and step 4 leaves the mirror stale and the page does not say whether that is an error. [K] for device write atomicity, not re-checked.
- **Sources:** docs/roadmap/universal-nxm/05-composite-nxm-container.md:126-136,161-168, crates/nexus-ollama/src/safetensors_nx.rs:912-932
- **Proposed text:** 3. Write the locator slot that is not current. Flush. Rules for the slots **[P]**: (a) slot A and slot B lie in different 512-byte sectors of page 0, neither in the sector that holds bytes 0 to 175, and a commit writes exactly one slot's sector and nothing else in page 0; (b) each slot ends with a SHA-256 over its own fields, and a slot whose own digest fails is treated as absent; (c) the directory repeats the generation number and the reader requires locator generation = directory generation; (d) reader decision table: two valid slots, use the higher generation whose directory verifies, else the other; one valid slot, use it and report "recovered from an interrupted write"; no valid slot but SEG0 carries the profile marker, report "extension lost" and open nothing from the extension; (e) step 4 is removed: the legacy root field is written once at creation and never rewritten in place.

### E-05 · contradiction · high · `05-composite-nxm-container.md`

- **Section:** 6.4 Removing, replacing, compacting
- **Quote:** Rolling back means making an earlier directory current again.
- **What is true:** This conflicts with three other statements on the page: the locator rule 'Generation number: Higher wins', the append rule that bytes after the current directory are overwritten, and the ledger being append-only. Re-pointing a slot at an older directory either loses to the other slot's higher generation or, if both slots are rewritten, lets the next append destroy the newer generations and erases their ledger entries.
- **Evidence:** 05:131 '\| Generation number \| Higher wins \|'; 05:168 'Bytes after that directory are leftovers and are overwritten by the next append.'; 05:52 'The append-only history of changes, one generation per change'; example 7.3 row 6 'Roll back to generation 4'. The code it says it generalises is destructive: safetensors_nx.rs:868-870 'self.cells.retain(\|c\| c.generation <= target_generation); self.growth_events.retain(\|e\| e.generation <= target_generation);'.
- **Sources:** docs/roadmap/universal-nxm/05-composite-nxm-container.md:52,131,168,177,272, crates/nexus-ollama/src/safetensors_nx.rs:866-872
- **Proposed text:** Rolling back is itself a change and gets a new generation: the writer appends a new directory whose component, binding and pipeline tables equal those of the target generation, whose ledger keeps every earlier entry and adds one entry "rolled back to generation N", and commits it with generation plus one. No locator ever points backwards and no ledger entry is ever dropped. In example 7.3 the last row becomes generation 7 with the capabilities of generation 4. This differs on purpose from `rollback_to_generation` of the cell allocation table **[R]**, which discards later generations. The next append always starts after the highest byte referenced by either valid locator's directory, never merely after the current one. **[P]**

### E-06 · missing · high · `05-composite-nxm-container.md`

- **Section:** 6.3 Growing
- **Quote:** If the process dies at any step, the reader finds the highest-generation locator whose directory digest verifies and uses it.
- **What is true:** The same rule makes rollback and freeze attacks invisible: zeroing or corrupting the newer slot, restoring an old copy of page 0, or truncating the file to an earlier commit all leave an older generation that verifies and, if it was signed, still carries a valid signature. The design does not detect this and neither page 05 nor page 08 says so.
- **Evidence:** Scenario: generation 5 removed a component and was signed; an attacker zeroes slot B. The reader falls back to generation 4, whose directory digest and signature both verify, and the removed component is back in use; this is indistinguishable from the crash case the rule was written for. Page 08 section 3 Tampering lists only 'A model is altered after download; a linked file is swapped; an old tool drops the extension'.
- **Sources:** docs/roadmap/universal-nxm/05-composite-nxm-container.md:168, docs/roadmap/universal-nxm/08-security-and-supply-chain.md:72
- **Proposed text:** Add after the paragraph: "Known limit: an older generation that is still in the file, or an older copy of the whole file, verifies exactly like the current one, including its signature. A file cannot prove by itself that it is the newest version. Rollback and freeze are detected outside the file: the component store records the highest generation and root seen for each file identity (the root of generation 1) and reports 'older than last seen' when a known file comes back with a lower generation. A reader that falls back to the lower slot always reports it, and never does so silently. Signed updates state the generation they replace." **[P]** Add to page 08 section 3, Tampering: "an older signed generation is put back (rollback), or the extension is removed (downgrade)".

### E-07 · missing · high · `05-composite-nxm-container.md`

- **Section:** 4. Where the bytes live
- **Quote:** \| **Packed** \| The original bytes, unchanged, at a page-aligned offset \|
- **What is true:** A composite with packed bytes can also be a valid file of another format for another tool. ZIP readers find the archive from the end of the file and tolerate prepended data, and HDF5 readers search for the superblock at offsets 0, 512, 1024, 2048 and so on, which includes the unused part of page 0 and every 4096-byte page boundary where a blob starts. The page has no ordering, trailer or check against this, and the statement in section 10 that 'A packed composite needs NEXUS, or `unpack`' is then not true.
- **Evidence:** CPython zipfile (3.12): '# "concat" is zero, unless zip was concatenated to another file / concat = endrec[_ECD_LOCATION] - size_cd - offset_cd', and the end record is searched in the last 'ZIP_MAX_COMMENT + sizeEndCentDir' bytes. HDF5 file format specification: 'The superblock is located by searching for the HDF5 file signature at byte offset 0, byte offset 512 and at successive locations in the file, each a multiple of two of the previous location'. Scenario: a packed ZIP-based checkpoint is the last blob and the directory after it is smaller than 64 KiB; a tool that opens the .nxm with a ZIP reader finds the checkpoint's end record and unpickles it. Reassuring direction, checked: the .nxm magic read as a safetensors header length is 8,595,003,470, above the reference parser's limit 'const MAX_HEADER_SIZE: usize = 100_000_000;', and the first four bytes are not 'GGUF', so a composite cannot be a safetensors or GGUF file. All fetched 2026-11-24.
- **Sources:** https://raw.githubusercontent.com/python/cpython/3.12/Lib/zipfile/__init__.py, https://support.hdfgroup.org/documentation/hdf5/latest/_f_m_t3.html, https://raw.githubusercontent.com/huggingface/safetensors/main/safetensors/src/tensor.rs, crates/nexus-ollama/src/safetensors_nx.rs:881
- **Proposed text:** Add a subsection "4.1 A composite must not be a second file format" **[P]**: (1) Start-located formats: the fixed `.nxm` magic already prevents a composite from being read as GGUF or safetensors **[L]** (safetensors reference parser, header limit 100,000,000 bytes, 2026-11-24). (2) End-located formats: a commit is complete only when the last 65,557 bytes of the file (the ZIP end-record search window **[L]**, CPython zipfile, 2026-11-24) contain no blob bytes: the writer pads with zeros after the directory when needed, truncates leftovers, and refuses to commit if the byte sequence `PK\x05\x06` or `PK\x06\x07` occurs in that window. (3) Offset-located formats: page 0 outside the legacy header and locator slots is zero (section 6.5), and a blob whose first eight bytes are the HDF5 signature is not placed at an offset that is 512 times a power of two **[L]** (HDF5 format specification, 2026-11-24). (4) Formats of safety class S2 are never packed or linked into a composite. (5) `verify` runs the sniffer of page 02 over the whole composite and fails if it matches any format other than `.nxm`.

### E-08 · misleading · high · `05-composite-nxm-container.md`

- **Section:** 6.5 Integrity
- **Quote:** Linked blobs are verified against their recorded digest before first use and whenever size or modification time changes.
- **What is true:** Size and modification time are not a security check (both can be kept or reset when a file is replaced), and section 4 lets a helper backend 'open it by path', so the bytes the backend reads need not be the bytes that were hashed. Verification and use must be tied to one open handle.
- **Evidence:** 05:76 'A helper backend can open it by path.' Scenario: the runtime hashes a linked 20 GB file, then another process replaces it (or swaps a symbolic link on the path) and restores the old modification time; the backend opens the path and parses unverified bytes, defeating UNX-SR-06. The plan's own table shows this class: OSV record CVE-2026-45804 (fetched 2026-11-24): 'download() validates model_index.json and custom pipeline code before later loading from a cached folder that can change'. The page also does not say what a full hash of a 100 GB linked file costs before 'first use'.
- **Sources:** docs/roadmap/universal-nxm/05-composite-nxm-container.md:76,191, https://api.osv.dev/v1/vulns/CVE-2026-45804
- **Proposed text:** Linked blobs **[P]**: the runtime opens the linked file once, without following a final symbolic link out of the approved root, checks on the open handle that it is a regular file and that its size equals the recorded size, and verifies it through that handle: the whole digest on import, and each chunk against the hash tree as it is read afterwards. The backend receives that handle (or a read-only copy-on-write clone made from it), never the path. Size, modification time and file identity are only a hint for skipping a full re-hash in the store's cache; they are not accepted as proof. Files inside the component store are made read-only when they are imported. A missing or changed linked file sets the component to `missing` or `changed` and nothing is loaded from it.

### E-09 · missing · high · `05-composite-nxm-container.md`

- **Section:** 6.8 Large files
- **Quote:** map or range-read blob extents instead of copying them to the heap;
- **What is true:** A memory-mapped file that another process can write or truncate changes under the reader after verification, and truncation turns reads into a fault that kills the process. The plan has no rule for this, although both the in-process readers and the backends depend on mapped model files.
- **Evidence:** 05:323 lists 'Page alignment, memory mapping' as applying to every component kind; 08 section 9 notes the plan 'relies on memory mapping' and pins memmap2 0.9.12. Scenario: the runtime verifies a blob range, maps it, and another process then overwrites or truncates the file; an in-process Rust parser now reads bytes that changed after their bounds were checked (a double fetch, undefined behaviour for a shared slice), or the runtime dies on the truncated mapping. [K] for the operating-system behaviour, not re-checked.
- **Sources:** docs/roadmap/universal-nxm/05-composite-nxm-container.md:213,323, docs/roadmap/universal-nxm/08-security-and-supply-chain.md:232
- **Proposed text:** - map or range-read blob extents instead of copying them to the heap, under these rules **[P]**: metadata (page 0, the directory, any third-party header or tensor table) is always copied into owned memory with a size cap before it is parsed, never parsed from a mapping; only weight payloads are mapped, read-only; the file is opened so that other processes cannot write it where the platform allows (deny-write sharing on Windows, an advisory lock plus read-only store files elsewhere); a mapped range is treated as untrusted on every read, so a length or offset taken from it is never reused without re-checking; the trusted runtime does not map files outside the store, a helper backend does that; a fault on a truncated mapping ends the backend, not the runtime. Add to page 08 as rule `UNX-SR-19` (CWE-367).

### E-10 · overstated · high · `07-nexus-parity-map.md`

- **Section:** 6. The backend protocol in outline
- **Quote:** No network by default. Read-only access to the model bytes it was given. One scratch folder. Memory, time and GPU-memory limits. Operating-system isolation features on each platform.
- **What is true:** A separate process running as the same user has none of these properties by default on Windows, Linux or macOS: it can open sockets, read and write every file the user can, and in the usual desktop configuration inspect other processes of the same user. Each promise needs a named mechanism per platform, and the mechanisms differ in what they can deliver; the page names none, and says nothing about what happens where a mechanism is missing.
- **Evidence:** Same row group: 'A crash, hang or compromise of a backend does not take the runtime with it.' Linux kernel documentation (fetched 2026-11-24): 'Network rules (since ABI v4 for TCP and v10 for UDP)', so on kernels with an older Landlock version an unprivileged process cannot be denied UDP that way and a network namespace or system-call filter is needed. Microsoft documentation (fetched 2026-11-24): 'Granular access can be granted for Internet access, Intranet access, and acting as a server', which is a property of an AppContainer, not of an ordinary child process. No mechanism for a per-process GPU-memory limit is named and I could not confirm one exists on consumer platforms. Page 08 UNX-SR-07 repeats the promises ('least privilege, no network by default, read-only model access, resource limits') and page 08 section 10 requires 'Isolation tests per backend (no network, no extra file access)'.
- **Sources:** https://docs.kernel.org/userspace-api/landlock.html, https://learn.microsoft.com/en-us/windows/win32/secauthz/appcontainer-isolation, docs/roadmap/universal-nxm/07-nexus-parity-map.md:283, docs/roadmap/universal-nxm/08-security-and-supply-chain.md:168
- **Proposed text:** \| Privilege \| Target **[P]**: no network, read-only access to the model bytes it was given, one scratch folder, memory and time limits, no access to other processes of the user. A separate process alone gives none of this. `UNX-RUN-01` must name, per platform, the mechanism for each of the five properties and test it (candidates **[K]**: Windows AppContainer or restricted token with a job object; Linux user and network namespaces, a system-call filter and Landlock, with control groups for memory; macOS App Sandbox entitlements). Where a mechanism is missing on the user's system (for example unprivileged namespaces disabled, or a Landlock version without UDP rules **[L]** kernel documentation, 2026-11-24), the backend either does not start or runs labelled "not isolated" after an explicit user choice; it never runs silently unconfined. GPU memory: no per-process limit is assumed; the supervisor enforces a budget by refusing loads and by ending the backend. What a compromised backend can still reach is written down per platform: the GPU driver, the model bytes and user content it was sent, its scratch folder, and the protocol channel. \|

### E-11 · missing · high · `07-nexus-parity-map.md`

- **Section:** 6. The backend protocol in outline
- **Quote:** The supervisor checks the backend binary against a pinned digest before starting it.
- **What is true:** Hashing a path and then starting that path is a time-of-check to time-of-use gap, and the digest covers only the main executable, not the libraries it loads (GPU runtimes, plug-ins found through the search path or environment).
- **Evidence:** Scenario: the backend lives in a user-writable folder; a local process replaces the file between the hash and the start, or drops a library with a searched name next to it, or sets a library search variable; the supervisor then runs unpinned code inside the process that receives the user's content. The registry of allowed backends ('a documented file') has no stated protection either. UNX-SR-07 on page 08 has the same wording: 'binary checked against a pinned digest before start'.
- **Sources:** docs/roadmap/universal-nxm/07-nexus-parity-map.md:282, docs/roadmap/universal-nxm/08-security-and-supply-chain.md:168
- **Proposed text:** \| Identity \| The supervisor opens the backend executable, hashes it through that handle and starts the process from the same handle (or holds it open with writing denied until the process has started), so the bytes checked are the bytes run. The pinned set covers every library the backend loads, not only the main file. Backends and the registry of allowed backends live in a location the unprivileged user account cannot write, or the registry is signed. The supervisor starts the backend with a fixed, minimal environment: no inherited library search paths, no inherited handles other than the protocol channel. **[P]** \|

### E-12 · wrong · high · `08-security-and-supply-chain.md`

- **Section:** 7. Cryptography
- **Quote:** \| Future encryption of blobs \| AES-256-GCM per blob, keys outside the file \| Not in the first phases (page 05, section 6.7) \|
- **What is true:** One AES-GCM invocation may encrypt at most 2^39 - 256 bits, about 64 GiB. Requirement R8 on page 05 is blobs and files of '100 GB and more', and per-blob GCM also cannot be decrypted by range or verified before the whole blob is read. The proposal as written cannot be implemented for the plan's own sizes.
- **Evidence:** NIST SP 800-38D, section 5.2.1.1 (fetched 2026-11-24): 'len(P) <= 2^39-256' (printed as 'len(P) ≤ 239-256;' in the text extraction). Page 05 R8: 'Files of 100 GB and more are handled without reading them into memory.' Page 05 6.7 repeats 'authenticated encryption per blob'.
- **Sources:** https://nvlpubs.nist.gov/nistpubs/Legacy/SP/nistspecialpublication800-38d.pdf, docs/roadmap/universal-nxm/05-composite-nxm-container.md:22,206
- **Proposed text:** \| Future encryption of blobs \| AES-256-GCM per chunk, not per blob: each fixed-size chunk is its own authenticated message with a unique nonce derived from a per-blob random value and the chunk index, and the chunk index, the final-chunk flag and the blob digest as associated data, so chunks cannot be reordered, dropped or moved between blobs. One GCM message is limited to 2^39 - 256 bits, about 64 GiB **[L]** (NIST SP 800-38D, 2026-11-24), below the blob sizes this plan targets. Keys outside the file. \| Not in the first phases (page 05, section 6.7) \|

### E-13 · missing · high · `05-composite-nxm-container.md`

- **Section:** 6.1 File layout sketch
- **Quote:** **Extension directory** (canonical JSON, size-capped, strictly parsed: no duplicate keys, bounded depth):
- **What is true:** 'Canonical JSON' is not a defined encoding here: key order, number form, string escaping, Unicode normalisation and whitespace are all open, so two implementations will compute different roots for the same directory. Removing the `signatures` section before hashing also forces a parse and re-serialise of untrusted data before the root can be checked. Offsets above 2^53 are not portable JSON numbers.
- **Evidence:** 05:187 defines the root as 'the SHA-256 of the canonical directory without its `signatures` section', and 05:352 leaves canonicalisation as open question 1, while the root, the signature and the locator digest all depend on it. A published scheme exists: RFC 8785 (fetched 2026-11-24) sorts properties after converting names to 'UTF-16 code units' and fixes number and string serialisation. Scenario: implementation A sorts keys by UTF-8 bytes, B by UTF-16 code units; a directory with a non-ASCII component id verifies in A and fails in B; or a file with a duplicate key is read differently by a lenient third-party tool than by the signer.
- **Sources:** https://www.rfc-editor.org/rfc/rfc8785.txt, docs/roadmap/universal-nxm/05-composite-nxm-container.md:137,187,352
- **Proposed text:** **Extension directory** (JSON, size-capped, strictly parsed) **[P]**. The digest and the root are always taken over the directory bytes exactly as stored; a reader never re-serialises before hashing. Signatures are not inside those bytes: they are a separate signature block that follows the directory and is located by its own offset and length in the locator. In addition the stored bytes must be in one fixed form, and a reader rejects any other: UTF-8 without a byte-order mark; the JSON Canonicalization Scheme of RFC 8785 for key order, numbers and string escapes **[L]** (RFC 8785, 2026-11-24); no duplicate keys at any depth; no insignificant whitespace; nesting depth at most 8; offsets, lengths and counts written as decimal strings matching `^(0\|[1-9][0-9]{0,19})$` and parsed with overflow checks, never as JSON numbers; no floating-point values; ids restricted to `[a-z0-9._-]`, at most 64 bytes; free-text strings stored as given, not normalised, and never compared for identity.

### E-14 · missing · high · `05-composite-nxm-container.md`

- **Section:** 6.5 Integrity
- **Quote:** Each blob has a SHA-256 digest and a hash tree over fixed-size chunks, so a range can be verified without hashing the whole blob.
- **What is true:** The tree construction is not specified (leaf and node separation, odd node, empty input, binding of blob length and chunk size), nor where the tree nodes are stored: with only a 'chunk-tree root' in the directory a range cannot be verified without re-hashing the whole blob. Page 01 proposes reusing the existing Merkle helper, which duplicates the last node on odd levels and returns all zeros for an empty list, so different inputs share a root.
- **Evidence:** safetensors_nx.rs:423-424 'if cells.is_empty() { return [0u8; 32]; }' and 433-437 'if pair.len() == 2 { hasher.update(pair[1]); } else { hasher.update(pair[0]); }': the lists [a,b,c] and [a,b,c,c] give the same root. Page 01 line 168: 'The same construction can cover every blob of every component.' RFC 6962 section 2.1 (fetched 2026-11-24): 'MTH({d(0)}) = SHA-256(0x00 \|\| d(0))' and 'This domain separation is required to give second preimage resistance.' Chunk size is supplied by the untrusted directory (05:143) with no bounds.
- **Sources:** crates/nexus-ollama/src/safetensors_nx.rs:422-446, docs/roadmap/universal-nxm/01-current-state-and-gaps.md:168, https://www.rfc-editor.org/rfc/rfc6962.txt
- **Proposed text:** Each blob has a SHA-256 digest of its whole content and a hash tree over fixed-size chunks **[P]**. The tree is the Merkle tree of RFC 6962 section 2.1 **[L]** (2026-11-24): leaf = SHA-256(0x00 \|\| chunk), node = SHA-256(0x01 \|\| left \|\| right), an unpaired node is promoted, never duplicated, and the empty blob has the root SHA-256 of the empty string. The existing `compute_cells_merkle_root` **[R]** is not reused for blobs, because it duplicates an unpaired node and returns zeros for an empty list. The directory records blob length, chunk size and tree root together, and a reader checks that the chunk count equals the length divided by the chunk size, rounded up. Chunk size is a power of two between 64 KiB and 16 MiB. The leaf hashes are stored as a blob of their own, listed in the directory with its digest, so one range is verified by reading its leaves and recomputing the path. Whole-blob digest and tree root are both checked on import; afterwards the tree alone is used.

### E-15 · missing · high · `05-composite-nxm-container.md`

- **Section:** 12. Open questions for the specification task
- **Quote:** 7. Limits: maximum components, bindings, directory size.
- **What is true:** The list of limits omits the ones a hostile directory would abuse first: where an extent may lie, overlap, alignment, overflow in offset plus length, and bounds on every count and string the directory supplies. Section 6 states none of them, although the v2 reader already enforces the equivalent rules for segments.
- **Evidence:** The v2 reader's checks, which the extension has no counterpart for: safetensors_nx.rs:972-977 'let end = off.checked_add(len)...; if off < SAFETENSORS_NX_PAGE_ALIGNMENT \|\| off % SAFETENSORS_NX_PAGE_ALIGNMENT != 0 \|\| end > bytes.len()' and 989-992 'Overlapping .nxm v2 segment ranges'. Scenarios: a blob extent that covers page 0 or the directory itself; two blobs with overlapping extents; a locator whose directory offset plus length wraps; a view with thousands of prefixes; a path hint of several megabytes; a ledger with millions of entries.
- **Sources:** crates/nexus-ollama/src/safetensors_nx.rs:968-993, docs/roadmap/universal-nxm/05-composite-nxm-container.md:137-150,358
- **Proposed text:** 7. Limits. The specification fixes at least these, and a reader refuses a file that breaks any **[P]**: directory size (proposal: 16 MiB); counts of blobs, components, bindings, pipelines, steps per pipeline, roles per component, prefixes per view, ledger entries, licences and signatures; length of every string; nesting depth. For every in-file extent, including the directory's own: offset and length parsed as unsigned 64-bit with checked addition; offset a multiple of 4096 and at least the end of the last legacy segment; end not beyond the file length read from the open handle; no overlap with page 0, with any legacy segment, with the directory, with the signature block or with any other extent; no two blob rows with the same digest. The locator's directory offset and length obey the same rules before the directory is read, and the directory length is checked against the cap before allocation.

### E-16 · misleading · medium · `05-composite-nxm-container.md`

- **Section:** 6.6 Signatures
- **Quote:** A signature covers the root. Verification happens before any component is opened.
- **What is true:** A signature over a bare 32-byte value has no context: it does not bind the algorithm identifier, the key identifier, the purpose or the profile version, and the page uses two different hashes of the directory (the locator's 'Directory SHA-256' and the root 'without its `signatures` section') without saying which one a reader compares with what. Signatures can also be removed without changing the root, which is by design but is not stated as a downgrade path.
- **Evidence:** 05:133 '\| Directory SHA-256 \| The directory is trusted only if this matches \|' versus 05:187 root definition versus 05:150 '`signatures` \| Algorithm id, key id, signature over the root'. Scenario: a key that also signs other 32-byte digests (release hashes, another product's objects) yields a signature that can be replayed as a model signature; or the algorithm identifier next to the signature is changed to a weaker scheme the verifier still accepts.
- **Sources:** docs/roadmap/universal-nxm/05-composite-nxm-container.md:133,150,187,197-198
- **Proposed text:** - A signature is computed over a fixed structure, not over the bare root **[P]**: the ASCII label `nxm-composite-signature-v1`, the algorithm identifier, the key identifier, the profile version, the generation number and the root. A verifier rebuilds this structure itself and accepts only algorithm identifiers on its own allow-list. There is one directory hash: the root is the SHA-256 of the stored directory bytes, the locator's digest field holds that same value, and signatures live in a separate block (section 6.1). Removing the signature block leaves a self-consistent unsigned file; that downgrade is caught by policy and by the store's record of what it saw before (section 6.5), not by the file. Verification happens before any component is opened.

### E-17 · overstated · medium · `05-composite-nxm-container.md`

- **Section:** 6.6 Signatures
- **Quote:** Each growth step by a different party adds a signature over the new root; the ledger keeps the previous root, so the chain of who added what can be followed.
- **What is true:** An earlier party's signature is over an earlier root and does not verify against the new directory. The chain can be followed only while every earlier directory is still in the file; compaction removes them (6.4), after which the earlier signatures can no longer be checked against any content, and the ledger entries that name earlier signers are just claims by the last signer.
- **Evidence:** 05:176 'Compaction rewrites the file without unreferenced bytes.' The directory sketch (05:148-150) holds 'previous root' in the ledger and signatures 'over the root' only. Scenario: party B takes A's signed composite, swaps a component, writes ledger text 'generation 1 by A' and signs; after compaction a reader shows a chain 'A, then B' although nothing A signed is verifiable.
- **Sources:** docs/roadmap/universal-nxm/05-composite-nxm-container.md:148-150,176,200
- **Proposed text:** - Each growth step by a different party adds a signature over the new root. That signature vouches for the whole directory of that generation, including every earlier component. An earlier party's signature covers only its own generation's root, so each ledger entry stores that generation's root, signer key id and signature, and a reader can check each of them only while that generation's directory bytes are still present. Compaction keeps the directory bytes of every signed generation (they are small) unless the user asks to drop history, and after such a drop the interface shows earlier signers as "claimed, not verifiable". **[P]**

### E-18 · misleading · medium · `05-composite-nxm-container.md`

- **Section:** 6.1 File layout sketch
- **Quote:** \| `ledger` \| Generation, time, action, component, capability diff, previous root \|
- **What is true:** The ledger and the licence texts sit inside a directory that is size-capped and rewritten in full at every generation. An append-only ledger therefore grows without bound until the directory hits its cap and the file can no longer be changed, and the total bytes spent on directories grow with the square of the number of generations.
- **Evidence:** 05:137 'size-capped'; 05:164 'Append a new directory that includes the new component, the recomputed Tag Record and a ledger entry'; page 04 line 315 'Every recomputation appends an entry to the composite's growth ledger', so a rule-pack update or a linked-file re-hash also adds entries. The `time` field is also wall-clock data supplied by the writer and proves nothing about when a change happened.
- **Sources:** docs/roadmap/universal-nxm/05-composite-nxm-container.md:137,148-149,164, docs/roadmap/universal-nxm/04-automatic-detection-and-tagging.md:315
- **Proposed text:** \| `ledger` \| The entries of this generation only (generation, time as claimed by the writer, action, component, capability diff) plus the root and offset of the previous directory. Older entries are read by walking that chain; a reader bounds the walk by the ledger entry limit and verifies each directory's digest before following it. Compaction folds the chain into one ledger blob listed by digest. Licence texts are blobs listed by digest, never inline. Re-tagging with a new rule pack does not create a generation: the result is kept in the local overlay (page 04, section 9). **[P]** \|

### E-19 · misleading · medium · `05-composite-nxm-container.md`

- **Section:** 6.7 Confidentiality
- **Quote:** Until then the mask must be zero in files NEXUS writes, and a non-zero mask must be reported as "encrypted segments are not supported", not ignored.
- **What is true:** The rule says 'reported' but not whether the flagged segments are still parsed, and it sits next to invariant UNX-INV-02, which requires every v2 file today's reader accepts to be accepted with the same eight segments. Today's reader accepts any mask value and the repository's own round-trip test uses a non-zero one. The mask byte is also outside the root (E-02).
- **Evidence:** safetensors_nx.rs:956 'let encrypted_segments_mask = bytes[8];' with no check, and the test at line 1337 'encrypted_segments_mask: 0b1001_0000,'. Page 01 line 186: 'Every valid `.nxm` v2 file that the current reader accepts is accepted by every future reader, with the same eight segments returned byte for byte.' Page 09 UNX-CON-12 gate: 'A non-zero mask is reported as unsupported'.
- **Sources:** crates/nexus-ollama/src/safetensors_nx.rs:956,1337, docs/roadmap/universal-nxm/01-current-state-and-gaps.md:186, docs/roadmap/universal-nxm/09-roadmap-goals-and-tasks.md:152
- **Proposed text:** Until then the mask must be zero in files NEXUS writes. For a file with a non-zero mask a future reader still returns the eight segments byte for byte (`UNX-INV-02`), but fails closed on use **[P]**: a segment whose bit is set is never parsed, executed or tagged, the file's state is "encrypted segments are not supported", and no capability is derived from it. In profile 2.1 the mask value is recorded in the directory and a difference from page 0 is an integrity failure. Today's reader accepts any mask value without acting on it **[R]**.

### E-20 · misleading · medium · `05-composite-nxm-container.md`

- **Section:** 9. Backward compatibility matrix
- **Quote:** \| Today's v2 writer re-serialising a parsed container \| Extension dropped. Detected by new readers (section 6.5). Documented as not extension-preserving. \|
- **What is true:** 'Extension dropped' understates it: today's writer emits page 0 and the eight segments only, so every packed blob is gone as well, and if the output replaces the input the user's packed models are destroyed. Detection is not guaranteed either (E-03). Today's verify route also answers 'ok: true' for a composite because it only round-trips the eight segments.
- **Evidence:** safetensors_nx.rs:934-947: the output buffer is built from 'dir' plus the eight segments and nothing else. server.rs:3182-3187: 'let roundtrip = container.to_page_aligned_bytes()...; return Ok(Json(serde_json::json!({ "ok": true, "mode": "disk_model_verify"'. The old reader facts on 05 5.1 and the 64 MiB cap do hold: server.rs:61 'const MAX_NXM_INSPECT_BYTES: u64 = 64 * 1024 * 1024;' and 1356-1362.
- **Sources:** crates/nexus-ollama/src/safetensors_nx.rs:900-949, crates/nexus-runtime/src/server.rs:61,1354-1364,3181-3195
- **Proposed text:** \| Today's v2 writer re-serialising a parsed container \| The output holds page 0 and the eight segments only **[R]**: the extension, every packed blob and every signature are gone. If the output replaces the input, packed components are lost for good. New readers detect the accidental case through the SEG0 marker (section 6.5); a deliberate removal is not detectable from the file. Today's format-verify route reports `ok: true` for a composite, because it only round-trips the eight segments **[R]**; that answer says nothing about the extension. \|

### E-21 · contradiction · medium · `05-composite-nxm-container.md`

- **Section:** 11. Which existing `.nxm` mechanisms apply to which components
- **Quote:** \| Digests, hash tree, verified root \| A \| A \| A \| A \| A \| A \| A \|
- **What is true:** The table header marks every mechanism as existing in the repository ('Mechanism **[R]**') and 'A' means 'applies as it is', but section 6.5 of the same page says the root is never verified, and no hash tree over blob chunks exists in the code: there is only a Merkle helper over cell leaves.
- **Evidence:** 05:183 'Today the root field is written and never checked **[R]** (`UNX-GAP-03`).' The reader copies the root without checking it: safetensors_nx.rs:957-958. The only tree code is `compute_cells_merkle_root` over `CellMajorMicroCell` leaves (line 422).
- **Sources:** docs/roadmap/universal-nxm/05-composite-nxm-container.md:183,321,324, crates/nexus-ollama/src/safetensors_nx.rs:422,957-958
- **Proposed text:** \| Per-cell digests and the Merkle helper **[R]**; blob hash tree and a verified root **[P]** (section 6.5: today the root is written and never checked) \| A once built \| A once built \| A once built \| A once built \| A once built \| A once built \| A once built \|

### E-22 · overstated · medium · `05-composite-nxm-container.md`

- **Section:** 6.3 Growing
- **Quote:** This is the same commit discipline the `.nexus` writer applies with temporary files and atomic rename **[R]**, adapted to appending.
- **What is true:** The existing writer builds a complete new file, calls sync_all and renames it; it never modifies a live file. The append protocol rewrites page 0 of the live file in place, which is a different and weaker discipline with different failure modes (E-04). The existing writer also does not flush the parent directory after the rename, so 'atomic rename' is atomic but not yet durable.
- **Evidence:** nexus_format.rs:560 'inner_file.sync_all()?;' then 570 'if let Err(err) = fs::rename(&final_temp, final_output) {' and nothing after it that opens and syncs the directory. Page 08 UNX-SR-14 has the same gap: 'Temporary file, flush, atomic rename for whole-file writes'.
- **Sources:** crates/nexus-ollama/src/nexus_format.rs:540-575, docs/roadmap/universal-nxm/08-security-and-supply-chain.md:175
- **Proposed text:** The `.nexus` writer never changes a live file: it writes a temporary file, syncs it and renames it **[R]**. Appending cannot do that, so this protocol is new and has its own risk: step 3 rewrites part of page 0 in place. Its safety rests on the slot rules above and on crash-injection tests at every step, including a torn write inside a slot (`UNX-CON-03`). "Flush" in every step means a flush to the storage device (`sync_all` or the platform's full-flush call), not a buffer flush. Whole-file writes also flush the parent directory after the rename, which the current writer does not do **[R]**. **[P]**

### E-23 · missing · medium · `05-composite-nxm-container.md`

- **Section:** 6.3 Growing
- **Quote:** Bytes after that directory are leftovers and are overwritten by the next append.
- **What is true:** The protocol assumes one writer and no reader at the same time, but says so nowhere. Two processes that append concurrently both start at the same offset and both write the 'not current' slot; a reader that has mapped the leftover area sees it change. Leftovers are also never truncated, which leaves stale bytes (possibly a whole discarded blob) at the end of the file for other tools to find.
- **Evidence:** Scenario: the desktop app and a command-line compose run add a component to the same file; both append at the end of generation N, both write slot B with generation N+1; the slot now points at one directory while the bytes at the other's blob offset are a mix of both. The page mentions no lock, and UNX-SR-14 only says 'input and output may not be the same file'.
- **Sources:** docs/roadmap/universal-nxm/05-composite-nxm-container.md:161-170, docs/roadmap/universal-nxm/08-security-and-supply-chain.md:175
- **Proposed text:** Bytes after the current directory and its signature block are leftovers. Before a new append the writer truncates the file to the end of the highest extent referenced by either valid locator, then appends. Only one writer may work on a file **[P]**: the writer takes an exclusive lock on the file for the whole of steps 1 to 3 and re-reads both locator slots after taking it; if the lock cannot be taken the operation fails with "file is in use". Readers take a shared lock while they hold extents open. Network file systems where locks are unreliable are documented as unsupported for in-place growth; compose there writes a new file.

### E-24 · missing · medium · `08-security-and-supply-chain.md`

- **Section:** 5. The rules
- **Quote:** Management actions (import, delete, compose, convert, install) always need authorisation when the API is reachable beyond loopback, and never accept cross-origin browser requests.
- **What is true:** The rule leaves loopback without any authorisation and relies on rejecting cross-origin requests. A web page that re-binds its own host name to 127.0.0.1 is same-origin from the browser's point of view, so an origin rule alone does not stop it; the server must also check the Host header. Generation routes are not management actions but spend the user's machine and can read loaded models, and any other local process can call everything.
- **Evidence:** The plan's own advisory shows the browser path: OSV record CVE-2026-115917 (fetched 2026-11-24): 'A malicious web page can use a victim's browser to reach an unauthenticated vLLM server on localhost, an internal network, or a VPN'. Page 08 section 12 lists 'Jan release notes for the trusted-hosts fix', a Host-header control, but the rule does not require one. ASVS 4.0.3 has a matching section, 'V14.5 HTTP Request Header Validation' (fetched 2026-11-24).
- **Sources:** https://api.osv.dev/v1/vulns/CVE-2026-115917, https://raw.githubusercontent.com/OWASP/ASVS/v4.0.3/4.0/en/0x22-V14-Config.md, docs/roadmap/universal-nxm/08-security-and-supply-chain.md:169,299
- **Proposed text:** `UNX-SR-08` **The local API is closed by default.** Loopback only unless the user changes it. Every request is refused unless its Host header is on an allow-list (by default `127.0.0.1`, `[::1]` and `localhost` with the configured port), which blocks DNS rebinding; requests that carry an Origin header are refused unless the origin is on an allow-list, for all routes, not only management ones. No wildcard origins. Management actions (import, delete, compose, convert, install) need a token even on loopback: the desktop app receives a per-install secret through a file only the user can read. Beyond loopback every route needs authorisation. \| CWE-306, CWE-284, CWE-942, CWE-352, CWE-350 is not claimed \|

### E-25 · misleading · medium · `04-automatic-detection-and-tagging.md`

- **Section:** 3. Stage 0: acquire safely
- **Quote:** A symbolic link or junction is followed only when its resolved target stays inside the same approved root.
- **What is true:** Resolving a link, checking the result and then opening the path is a race: the link can be changed between the check and the open. The rule also only works for the Hub cache if the approved root is the repository folder or the cache, because the links in `snapshots/<revision>/` point into the sibling `blobs` folder two levels up; a user who approves a single snapshot folder gets every file skipped. The cache-layout statement itself is correct.
- **Evidence:** Hugging Face Hub cache guide (fetched 2026-11-24): 'The `snapshots` folder contains symlinks to the blobs mentioned above.' and 'That `README.md` file is actually a symlink linking to the blob that has the hash of the file.' The plan lists the race class itself: OSV record CVE-2026-49114 (fetched 2026-11-24): 'opens it for writing without O_NOFOLLOW/O_EXCL, after a non-atomic os.path.isfile() check'.
- **Sources:** https://raw.githubusercontent.com/huggingface/huggingface_hub/main/docs/source/en/guides/manage-cache.md, https://api.osv.dev/v1/vulns/CVE-2026-49114
- **Proposed text:** \| Links \| A symbolic link or junction is followed only when its target stays inside the same approved root, and the check is made on the opened file, not on the path **[P]**: open relative to a handle on the root with link-escape refused by the operating system where it offers that, otherwise open, then compare the opened file's real path with the root, then read only through that handle. The opened object must be a regular file. Otherwise it is skipped and reported. \| The Hub download cache stores files in `snapshots/<revision>/` as links into the sibling `blobs` folder **[L]** (Hugging Face Hub cache guide, 2026-11-24), so "never follow" would miss them and "always follow" would escape the root. Consequence: for a Hub cache the approved root must be the repository folder or the cache folder, not one snapshot folder; the folder picker says so. The current registry never follows links **[R]**. \|

### E-26 · missing · medium · `04-automatic-detection-and-tagging.md`

- **Section:** 3. Stage 0: acquire safely
- **Quote:** Only the directory of a ZIP is read. Member names with parent-folder or absolute paths are rejected. Nothing is extracted to disk.
- **What is true:** A ZIP has two descriptions of every member, the central directory and the local headers, and tools disagree on which one wins. A tagger that reads only the central directory can list harmless names while the loader a user later runs follows the local headers. The plan's own advisories describe exactly this trick.
- **Evidence:** OSV record CVE-2025-1944 (fetched 2026-11-24): 'By modifying the filename in the ZIP header while keeping the original filename in the directory listing, an attacker can make PickleScan raise a BadZipFile error. However, PyTorch's more forgiving ZIP implementation' still loads it. CVE-2025-1945: 'By flipping specific bits in the ZIP file headers, an attacker can embed malicious pickle files that remain undetected'. Page 02 section 2 also recognises ZIP only by `PK\x03\x04` at the start, while the archive is defined from its end record.
- **Sources:** https://api.osv.dev/v1/vulns/CVE-2025-1944, https://api.osv.dev/v1/vulns/CVE-2025-1945, docs/roadmap/universal-nxm/02-model-format-landscape.md:54
- **Proposed text:** \| Archives \| A ZIP is recognised by its end record, found from the end of the file, as well as by `PK\x03\x04` at the start. The central directory is read with caps on entry count and name length, and for each entry the local header is read too (headers only, no payload): name, sizes, flags and compression method must agree. Any disagreement, more than one end record, data before the first local header, encrypted or multi-disk flags, or a member name with a parent-folder or absolute path makes the file `inconsistent-archive`: class S2, no tags, a finding. Nothing is extracted to disk. **[P]** \| Path traversal, decompression bombs, and scanners fooled by a directory that differs from the local headers **[L]** (OSV CVE-2025-1944, CVE-2025-1945, 2026-11-24) \|

### E-27 · missing · medium · `04-automatic-detection-and-tagging.md`

- **Section:** 13. Abuse cases the tagger must survive
- **Quote:** \| One file valid as two formats \| Polyglot flag, no confident tag \| `UNX-SR-02` \|
- **What is true:** The control has no stated check. The signature table on page 02 looks at the first bytes only, and the rule-pack sentence on page 04 fires only when 'rules from two unrelated families' match, which happens after one format was already chosen. Formats that are found at other positions are never looked for: ZIP from the end, HDF5 at offsets 0, 512, 1024, 2048 and so on.
- **Evidence:** HDF5 file format specification (fetched 2026-11-24): 'The superblock is located by searching for the HDF5 file signature at byte offset 0, byte offset 512 and at successive locations in the file, each a multiple of two of the previous location'. Page 02 line 56 gives the HDF5 signature with no offset rule and line 54 gives ZIP as `PK\x03\x04`. Scenario: a valid GGUF with a pickle ZIP appended is sniffed as GGUF, tagged S0 and shown as safe; a Python tool opening the same file as a ZIP unpickles it.
- **Sources:** https://support.hdfgroup.org/documentation/hdf5/latest/_f_m_t3.html, docs/roadmap/universal-nxm/02-model-format-landscape.md:54,56, docs/roadmap/universal-nxm/04-automatic-detection-and-tagging.md:190
- **Proposed text:** \| One file valid as two formats \| The sniffer does not stop at the first match. For every file it tests all start signatures, searches the last 65,557 bytes for a ZIP end record, tests the HDF5 signature at offsets 0, 512, 1024, 2048 and each further doubling up to the file size **[L]** (HDF5 format specification, 2026-11-24), and compares the length the recognised format accounts for with the file length. A second match, or more than one page of bytes the format does not account for, sets the polyglot flag: no tag above `guessed`, safety class S2 until a user decides. **[P]** \| `UNX-SR-02` \|

### E-28 · missing · medium · `07-nexus-parity-map.md`

- **Section:** 6. The backend protocol in outline
- **Quote:** Pipes or local sockets, not a listening network port. If a platform forces a port, it is loopback-only with a per-session secret.
- **What is true:** The transport and handshake rules leave out the parts an attacker on the same machine would use: who may connect to a local socket or named pipe, how the secret reaches the backend, and that the handshake is a self-description by the less trusted side with no version, no message limits and no check of who is on the other end.
- **Evidence:** Handshake row: 'The backend states its name, version, the (role, format, encoding) combinations it can load, the tasks and features it offers, and its limits. The runtime uses this to compute `available` and `no-runtime`.' Scenarios: another local process creates the pipe or socket name first and impersonates the backend or the runtime; the secret is passed on the command line or in the environment, where other processes of the user can read it; a loopback port is reachable from a browser page; a compromised backend sends a multi-gigabyte handshake or claims every task. The plan's own row shows the stakes: OSV record CVE-2024-42479, 'llama.cpp allows write-what-where in rpc_server::set_tensor' (fetched 2026-11-24).
- **Sources:** docs/roadmap/universal-nxm/07-nexus-parity-map.md:284-285, https://api.osv.dev/v1/vulns/CVE-2024-42479
- **Proposed text:** \| Transport \| An anonymous pipe pair or socket pair created by the supervisor and inherited by the backend, so there is no name another process could open **[P]**. A named local socket or named pipe is allowed only with owner-only permissions, creation that fails if the name exists, and a check of the peer's process identity. A loopback port is the last resort: bound to 127.0.0.1 on a random port, with a per-session secret from the operating system's random source, delivered over the inherited channel and never on the command line or in the environment, compared in constant time, and required on every connection. \|  \| Handshake \| Fixed-size, length-prefixed messages with a stated maximum; a protocol version, with unknown versions refused; a plain data encoding with a schema, no object serialisation. The backend's self-description is a claim: it is checked against the registry entry for that pinned binary, and anything the entry does not list is ignored. `available` additionally needs a passed conformance run. \|

### E-29 · missing · medium · `07-nexus-parity-map.md`

- **Section:** 6. The backend protocol in outline
- **Quote:** Inputs and outputs pass through size-capped channels. Outputs are checked (type, dimensions, duration) before they leave the runtime.
- **What is true:** Checking 'type, dimensions, duration' of an encoded image or audio file means decoding attacker-influenced media inside the trusted runtime or passing it to the desktop's decoder; and nothing limits what a backend keeps between requests. A backend that loaded a hostile model must be assumed compromised from then on.
- **Evidence:** Page 08 section 2 treats 'Backend to runtime \| Generated text, images, audio \| Untrusted until validated', but no rule says in which form outputs cross. The scratch folder ('One scratch folder') has no lifetime or quota, and no rule separates sessions. Scenario: a hostile model takes over an image backend; the backend returns a crafted encoded file that the runtime or the desktop web view decodes; or it writes later users' prompts and reference voice clips to the scratch folder, where the next model's code path, or the next session, picks them up.
- **Sources:** docs/roadmap/universal-nxm/07-nexus-parity-map.md:283,287, docs/roadmap/universal-nxm/08-security-and-supply-chain.md:60
- **Proposed text:** \| Data \| Inputs and outputs pass through size-capped channels. Media crosses in raw form only **[P]**: pixels with declared width, height and channel count, or audio samples with declared rate, channels and length; the runtime checks that the byte count matches the declared shape and the job's limits and does the encoding to PNG, JPEG, WAV and so on itself. A backend never returns an encoded media file or a file path. Text is length-capped and treated as untrusted (page 08, `UNX-SR-10`). The scratch folder is created per backend start, has a size quota and is deleted when the backend ends. A backend process serves one set of loaded models; it is ended and restarted before components from a different, unverified source are loaded, and after any crash or protocol violation. \|

### E-30 · missing · medium · `05-composite-nxm-container.md`

- **Section:** 4. Where the bytes live
- **Quote:** \| **Linked** \| Digest, size, relative path hints \|
- **What is true:** Path hints come from the composite, which may come from a stranger. Nothing says what the reader may open on the strength of a hint: a hint can name a device, a named pipe, a network share or a very large unrelated file, and the reader would then block or hash it. The same class is in the plan's own advisory list.
- **Evidence:** OSV record CVE-2024-39721 (fetched 2026-11-24), one of the ids listed on page 08 without details: 'The req.Path parameter is user-controlled and can be set to /dev/random, which is blocking, causing the goroutine to run infinitely'. Open question 5 on page 05 covers only what a hint leaks ('relative to a named root, never absolute'), not what following one may do. Scenario: a shared composite lists a linked blob with a hint that resolves to a 200 GB file in the model folder; opening the composite starts a full hash of it; or the hint is a UNC path and opening it sends the user's credentials to a remote host on Windows.
- **Sources:** https://api.osv.dev/v1/vulns/CVE-2024-39721, docs/roadmap/universal-nxm/05-composite-nxm-container.md:76,356
- **Proposed text:** Add below the table: "Path hints are untrusted **[P]**. A hint is a relative path of bounded length made of plain name segments (no `..`, no drive, no leading separator, no device or share syntax) under a named, user-approved root. Linked blobs are looked up first in the component store by digest; a hint is tried only if that fails. The target must open as a regular local file inside the root and its size must equal the recorded size before any byte is hashed; otherwise the component is `missing`. Hashing a hinted file is a background job with progress and a cancel button, and a composite that is merely listed or inspected never triggers it."

### E-31 · missing · medium · `08-security-and-supply-chain.md`

- **Section:** 5. The rules
- **Quote:** A present signature is verified before load.
- **What is true:** The rules say a signature is verified but not against which keys. A signature that verifies under a key found in, or named by, the same file proves nothing about who made it, yet section 1 says a 'signed' badge 'has to be true'. Trust anchors, the display of signer identity, and the outcome for an unknown or revoked key are missing; task UNX-SEC-04 covers key storage, rotation and revocation only.
- **Evidence:** 08:20 '\| The meaning of a tag \| If a badge says "verified" or "signed", that has to be true. \|'; 08:167 UNX-SR-06; 05:150 signatures hold 'Algorithm id, key id, signature over the root' (no key source). Page 09 line 230: 'Signature library choice, key storage, rotation and revocation design'. Scenario: an attacker re-signs a modified composite with a fresh key; the file shows 'signed'.
- **Sources:** docs/roadmap/universal-nxm/08-security-and-supply-chain.md:20,167, docs/roadmap/universal-nxm/09-roadmap-goals-and-tasks.md:230-231
- **Proposed text:** Add to `UNX-SR-06`: "A signature counts only if it verifies under a public key in the user's local trust list; a key carried in the file is never a trust anchor. The interface never shows a bare 'signed': it shows 'signed by <name in the trust list>', 'signed by an unknown key <fingerprint>' (treated as unsigned by policy), or 'signature invalid' (load refused). A revoked or expired key is shown as such and treated as unknown. Adding a key to the trust list is a deliberate user action and a logged security event (`UNX-SR-17`)." **[P]** Add "trust list and signer display" to the scope of `UNX-SEC-04`.

### E-32 · missing · medium · `05-composite-nxm-container.md`

- **Section:** 6.1 File layout sketch
- **Quote:** \| `tag_record` \| The composite's intrinsic Tag Record (page 04, section 9) \|
- **What is true:** A composite received from someone else carries a Tag Record, component roles, safety classes, licence ids and pipelines that its author wrote. Nothing on page 05 says these are claims to be re-derived on import, so a hostile file can present a code-carrying blob as class S0, hide a restrictive licence, or declare capabilities its parts do not have, which requirement R12 forbids.
- **Evidence:** 05:144 components carry 'roles, encoding, format, safety class ... licence id'; 05:26 R12 'The file never claims a capability its parts cannot support.' Page 08 UNX-SR-09 says 'Declared metadata never overrides structural evidence' but the directory is not named as declared metadata anywhere. Page 04 line 296 keeps only machine-dependent status out of the record.
- **Sources:** docs/roadmap/universal-nxm/05-composite-nxm-container.md:26,144,147, docs/roadmap/universal-nxm/08-security-and-supply-chain.md:170
- **Proposed text:** \| `tag_record` \| The composite's intrinsic Tag Record (page 04, section 9), as computed by whoever wrote this generation. For a reader it is declared metadata (`UNX-SR-09`) **[P]**: on import and on first use the tagger re-derives format, safety class, roles, bindings and capabilities from the blobs themselves and uses its own result; any difference from the stored record is shown as a finding. A stored trust level above `declared` is never taken over from a file, and a stored safety class can only be made stricter by re-derivation, never weaker. \|

### E-33 · missing · medium · `08-security-and-supply-chain.md`

- **Section:** 5. The rules
- **Quote:** Downloads are verified against a digest before use.
- **What is true:** The rule does not say where the expected digest comes from. A digest delivered by the same server in the same session only detects transfer errors; and the piece-by-piece verification promised on page 05 needs a chunk-tree root that no public hub publishes, so on a first download only the whole-file digest can be checked, after the last byte.
- **Evidence:** 05:185 'This also makes downloads resumable and verifiable piece by piece.' Page 09 UNX-CMP-07 gate: 'An interrupted download resumes; a wrong byte is caught'. CWE-494 (cited by the rule) is 'Download of Code Without Integrity Check' (cwe.mitre.org, fetched 2026-11-24).
- **Sources:** docs/roadmap/universal-nxm/05-composite-nxm-container.md:185, docs/roadmap/universal-nxm/09-roadmap-goals-and-tasks.md:165, https://cwe.mitre.org/data/definitions/494.html
- **Proposed text:** Downloads are verified against a digest before use, and the record states where that digest came from **[P]**: `publisher-signed` (a signed composite or signed manifest), `user-supplied` (pasted or from a file the user already trusts), or `same-origin` (reported by the host that served the bytes; this proves an intact transfer and nothing else, and is shown as such). A partial download is kept outside the store, is never opened by a parser or backend, and enters the store only after the whole-file digest matches. Piece-by-piece verification applies only when a trusted chunk-tree root is known beforehand, for example from a signed composite.

### E-34 · missing · low · `08-security-and-supply-chain.md`

- **Section:** 3. Threats by category
- **Quote:** \| Tampering \| A model is altered after download; a linked file is swapped; an old tool drops the extension \| `UNX-SR-06`, `UNX-SR-14` \|
- **What is true:** No threat is in a wrong STRIDE category, but the table is not a full map: rules UNX-SR-02, 08, 10, 13, 15, 16 and 18 appear in no row, and several threats the plan itself documents have no row entry: a web page driving the local API, instructions hidden in model-card text, a replaced backend binary, rollback and downgrade, and a hostile file that is valid in two formats.
- **Evidence:** Rules cited in section 3: SR-01, 03, 05, 06, 07, 09, 11, 12, 14, 17 only (08:71-76). The API threat is in the plan's own table 4.1 (CVE-2026-115917, rule UNX-SR-08).
- **Sources:** docs/roadmap/universal-nxm/08-security-and-supply-chain.md:69-76,94
- **Proposed text:** \| Spoofing \| A file claims to be a known model or carries a forged signature; a look-alike download site; a file valid as two formats; a replaced backend binary; a local process posing as a backend \| `UNX-SR-02`, `UNX-SR-06`, `UNX-SR-07`, `UNX-SR-09`, `UNX-SR-12` \| \| Tampering \| A model is altered after download; a linked file is swapped after it was checked; an old tool drops the extension; an older signed generation is put back or the extension is removed on purpose; a dependency is replaced \| `UNX-SR-06`, `UNX-SR-14`, `UNX-SR-15` \| \| Elevation of privilege \| Code execution through unpickling, templates, custom operators, extensions or a parser overflow; a web page driving the local API through the user's browser; model-card text read as instructions by an agent; a hostile upload reaching a media decoder \| `UNX-SR-01`, `UNX-SR-05`, `UNX-SR-07`, `UNX-SR-08`, `UNX-SR-10`, `UNX-SR-13` \|

### E-35 · missing · low · `08-security-and-supply-chain.md`

- **Section:** 5. The rules
- **Quote:** \| CWE-79, CWE-116, CWE-117 \|
- **What is true:** For UNX-SR-10 the three ids are valid but miss the two weaknesses the rule text is mostly about: text placed where an AI agent reads it as instructions is CWE-1427, and direction-changing or invisible characters in names are CWE-451. CWE-117 is about logs, which is UNX-SR-17's subject.
- **Evidence:** cwe.mitre.org, fetched 2026-11-24 (CWE version 5.0): 'CWE-1427: Improper Neutralization of Input Used for LLM Prompting'; 'CWE-451: User Interface (UI) Misrepresentation of Critical Information'; 'CWE-117: Improper Output Neutralization for Logs'.
- **Sources:** https://cwe.mitre.org/data/definitions/1427.html, https://cwe.mitre.org/data/definitions/451.html, https://cwe.mitre.org/data/definitions/117.html
- **Proposed text:** \| CWE-79, CWE-116, CWE-451, CWE-1427 \|

### E-36 · misleading · low · `08-security-and-supply-chain.md`

- **Section:** 4.2 Parsers for "safe" formats
- **Quote:** \| CVE-2025-52566 \| llama.cpp \| Signed versus unsigned heap overflow in the tokenizer \|
- **What is true:** The record describes a flaw reached through text given to the tokenizer at inference time, not through parsing a model file, so it does not belong in a table of file-parser flaws. It supports the rule on bounded handling of request inputs.
- **Evidence:** OSV record (fetched 2026-11-24): 'there is a signed vs. unsigned integer overflow in llama.cpp's tokenizer implementation (llama_vocab::tokenize) ... Allowing heap-overflowing llama.cpp inferencing engine with carefully manipulated text input'. Fixed 'Prior to version b5721'.
- **Sources:** https://api.osv.dev/v1/vulns/CVE-2025-52566
- **Proposed text:** Move the row to section 4.4 and reword: "\| CVE-2025-52566 \| llama.cpp before b5721 \| Signed versus unsigned heap overflow in the tokenizer, reached through crafted text input at inference time, not through the model file \| `CVSS:3.1/AV:L/AC:L/PR:N/UI:R/S:C/C:H/I:H/A:H` \| 0.004 (33rd percentile) \| `UNX-SR-03`, `UNX-SR-07` \|"

### E-37 · overstated · low · `08-security-and-supply-chain.md`

- **Section:** 4.2 Parsers for "safe" formats
- **Quote:** A data-only format is only as safe as its parser. GGUF and ONNX cannot carry code by design, and their parsers were still exploited.
- **What is true:** The records show that the parsers had exploitable flaws, some with public proof-of-concept code; the plan's own catalogue check says none of these ids is in the Known Exploited Vulnerabilities list, so 'were exploited' goes beyond the evidence. One row is also imprecise: CVE-2025-62608 is an out-of-bounds read of 13 bytes in MLX's NumPy `.npy` loader, not a GGUF or ONNX parser.
- **Evidence:** OSV record CVE-2025-62608 (fetched 2026-11-24): 'heap buffer overflow in mlx::core::load() when parsing malicious NumPy .npy files. Attacker-controlled file causes 13-byte out-of-bounds read, leading to crash or information disclosure', 'Prior to version 0.29.4'. Page 08 line 84: the catalogue 'lists none of the ids below'.
- **Sources:** https://api.osv.dev/v1/vulns/CVE-2025-62608, docs/roadmap/universal-nxm/08-security-and-supply-chain.md:84,105
- **Proposed text:** A data-only format is only as safe as its parser. GGUF, ONNX and `.npy` cannot carry code by design, and their parsers still had memory-safety and path flaws that an attacker could use; none of these ids is in the known-exploited catalogue **[L]**. Row: "\| CVE-2025-62608 \| MLX before 0.29.4 \| Out-of-bounds heap read of 13 bytes in its NumPy `.npy` loader \| (vector unchanged) \| 0.006 \| `UNX-SR-03` \|"

### E-38 · wrong · low · `08-security-and-supply-chain.md`

- **Section:** 4.3 Code-carrying formats and their guards
- **Quote:** \| PYSEC-2026-3634 \| Keras \| A wrapper layer can load unsafe pickle data \| `CVSS:3.0/AV:L/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H` \| not applicable \|
- **What is true:** The record has a CVE alias, CVE-2026-12484, so an EPSS value does exist: 0.00304, percentile 0.2357. Affected versions per the record: keras before 3.12.3, and 3.13.0 up to but not including 3.15.0.
- **Evidence:** OSV record PYSEC-2026-3634 (fetched 2026-11-24): aliases 'CVE-2026-12484', 'GHSA-v2w2-w228-c444'; affected PyPI keras 'introduced=0 fixed=3.12.3 introduced=3.13.0 fixed=3.15.0'. FIRST EPSS interface for CVE-2026-12484: epss 0.003040000, percentile 0.235700000, score date 2026-11-23, fetched 2026-11-24.
- **Sources:** https://api.osv.dev/v1/vulns/PYSEC-2026-3634, https://api.first.org/data/v1/epss?cve=CVE-2026-12484
- **Proposed text:** \| PYSEC-2026-3634 (CVE-2026-12484) \| Keras before 3.12.3, and 3.13.0 to before 3.15.0 \| A wrapper layer can load unsafe pickle data \| `CVSS:3.0/AV:L/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H` \| 0.003 (24th percentile) **[L]** 2026-11-24 \| `UNX-SR-01` \|

### E-39 · confirmed · low · `08-security-and-supply-chain.md`

- **Section:** 4.4 Templates, helper processes and extensions
- **Quote:** Also recorded for Ollama and verified as existing ids, without their details being re-read: CVE-2024-39719, CVE-2024-39720, CVE-2024-39721, CVE-2024-39722, CVE-2025-51471, CVE-2025-0312.
- **What is true:** All six ids and CVE-2024-5187 exist in OSV and are about Ollama (the last about onnx). Their details and EPSS can now be stated. CVE-2025-51471 has EPSS 0.19148 (97.4th percentile), the third highest on the whole page, and two of the six teach rules the page needs (a blocking device path, and a credential sent to a host named by the server).
- **Evidence:** OSV and FIRST EPSS, fetched 2026-11-24 (EPSS score date 2026-11-23). CVE-2024-39719 'Ollama through 0.3.14. File existence disclosure can occur via api/create', EPSS 0.04240/0.9127. CVE-2024-39720 'before 0.1.46 ... malformed GGUF file containing just 4 bytes' crash, 0.02443/0.8473. CVE-2024-39721 'before 0.1.34 ... can be set to /dev/random, which is blocking', 0.02665/0.8610. CVE-2024-39722 'before 0.1.46 ... path traversal in the api/push route', 0.03972/0.9074. CVE-2025-51471 'Cross-Domain Token Exposure ... in Ollama 0.6.7 ... via a malicious realm value in a WWW-Authenticate header returned by the /api/pull endpoint', 0.19148/0.9739. CVE-2025-0312 'versions <=0.3.14 ... customized GGUF model file ... unchecked null pointer dereference', 0.00644/0.5186. CVE-2024-5187 'download_model_with_test_data ... onnx ... version 1.16.0 ... malicious tar files', 0.01168/0.6818.
- **Sources:** https://api.osv.dev/v1/vulns/CVE-2025-51471, https://api.osv.dev/v1/vulns/CVE-2024-39721, https://api.first.org/data/v1/epss?cve=CVE-2024-39719,CVE-2024-39720,CVE-2024-39721,CVE-2024-39722,CVE-2025-51471,CVE-2025-0312,CVE-2024-5187
- **Proposed text:** Also recorded for Ollama **[L]** (OSV and FIRST EPSS, 2026-11-24): CVE-2024-39719 (through 0.3.14, file-existence disclosure through the create route, EPSS 0.042); CVE-2024-39720 (before 0.1.46, crash from a 4-byte GGUF, 0.024); CVE-2024-39721 (before 0.1.34, a user-supplied path naming a blocking device hangs the server, 0.027; rule `UNX-SR-04`); CVE-2024-39722 (before 0.1.46, path traversal in the push route, 0.040); CVE-2025-51471 (0.6.7, an authentication token sent to a host named by the registry's reply, 0.191, 97th percentile; rule `UNX-SR-12`: credentials go only to the host the user chose); CVE-2025-0312 (up to 0.3.14, null dereference from a crafted GGUF, 0.006). A file-overwrite flaw through tar extraction in an onnx 1.16.0 helper is CVE-2024-5187 (`CVSS:3.0/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H`, EPSS 0.012).

### E-40 · confirmed · low · `08-security-and-supply-chain.md`

- **Section:** 4. What real advisories teach
- **Quote:** \| CVE-2026-7482 \| Ollama \| Heap out-of-bounds read while parsing GGUF tensors, disclosing process memory to remote callers \|
- **What is true:** All 58 advisory ids on the page are returned by OSV today, and apart from the rows in E-36 to E-38 every one-line description and every printed version bound agrees with its record. Most rows print no version bound although the records give one; these can be added with an [L] label.
- **Evidence:** OSV records fetched 2026-11-24, quoted bounds: CVE-2026-7482 'Ollama before 0.17.1'; CVE-2026-7020 'Ollama up to 0.20.2'; CVE-2026-115912, -115913, -115915, -115917 'Prior to 0.32.0' (vLLM); CVE-2025-49847 'Prior to version b5662'; CVE-2024-42479 'fixed in b3561'; CVE-2025-62609 'Prior to version 0.29.4'; CVE-2026-49114 'ONNX before 1.21.0'; CVE-2026-115922 'Prior to 1.22.0'; CVE-2026-63632 'From 1.3.0 until 1.22.0'; CVE-2025-32434 'version 2.5.1 and prior ... patched in version 2.6.0'; CVE-2026-24747 'Prior to version 2.10.0'; CVE-2026-4538 'PyTorch 2.10.0'; CVE-2026-12481 'version 3.14.0'; CVE-2026-9335 'versions <= 3.14.0'; CVE-2026-12570 'versions <= 3.15.0'; CVE-2026-12482 'version 3.12.0' (tar archives); CVE-2023-6730 and CVE-2023-7018 'prior to 4.36'; CVE-2026-80047 'versions 4.57.0 to 5.16.1'; CVE-2026-9856 'versions <=5.8.0.dev0'; CVE-2026-44513, -44827, -45804 'Prior to 0.38.0'; CVE-2025-1716 'before 0.0.21'; CVE-2025-1889 'before 0.0.22'; CVE-2025-1944 and -1945 'before 0.0.23'; CVE-2026-56315 'before 1.0.4'. CVE-2024-21574's affected repository in the record is the ComfyUI-Manager project, matching the row.
- **Sources:** https://api.osv.dev/v1/vulns/CVE-2026-7482, https://api.osv.dev/v1/vulns/CVE-2026-7020, https://api.osv.dev/v1/vulns/CVE-2026-115917, https://api.osv.dev/v1/vulns/CVE-2026-24747, (scratch)
- **Proposed text:** Add the bounds to the Product column **[L]** (OSV, 2026-11-24), for example: "\| CVE-2026-7482 \| Ollama before 0.17.1 \|", "\| CVE-2026-7020 \| Ollama up to 0.20.2 \|", "\| CVE-2026-115917 \| vLLM before 0.32.0 \|" (the same bound for CVE-2026-115912, CVE-2026-115913, CVE-2026-115915), "\| CVE-2025-49847 \| llama.cpp before b5662 \|", "\| CVE-2024-42479 \| llama.cpp before b3561 \|", "\| CVE-2025-62609 \| MLX before 0.29.4 \|", "\| CVE-2026-49114 \| onnx before 1.21.0 \|", "\| CVE-2026-115922 \| onnx before 1.22.0 \|", "\| CVE-2026-63632 \| onnx 1.3.0 to before 1.22.0 \|", "\| CVE-2025-32434 \| PyTorch up to 2.5.1 \|", "\| CVE-2026-24747 \| PyTorch before 2.10.0 \|", "\| CVE-2026-44513, CVE-2026-44827 \| Diffusers before 0.38.0 \|", "\| CVE-2026-56315 \| picklescan before 1.0.4 \|".

### E-41 · confirmed · low · `08-security-and-supply-chain.md`

- **Section:** 5. The rules
- **Quote:** \| CWE-125, CWE-787, CWE-190, CWE-400, CWE-770, CWE-409, CWE-1333 \|
- **What is true:** All 42 distinct CWE numbers used on page 08 (no other page uses any) exist in CWE version 5.0 and their names fit the rule they are attached to. The only weak fits are CWE-117 on UNX-SR-10 (see E-35) and CWE-434 on UNX-SR-02, which is about uploads and is a loose fit for format identification.
- **Evidence:** Titles fetched from cwe.mitre.org on 2026-11-24, for example: 'CWE-409: Improper Handling of Highly Compressed Data (Data Amplification)', 'CWE-1333: Inefficient Regular Expression Complexity', 'CWE-436: Interpretation Conflict', 'CWE-1336: Improper Neutralization of Special Elements Used in a Template Engine', 'CWE-354: Improper Validation of Integrity Check Value', 'CWE-668: Exposure of Resource to Wrong Sphere', 'CWE-942: Permissive Cross-domain Security Policy with Untrusted Domains', 'CWE-1395: Dependency on Vulnerable Third-Party Component', 'CWE-1104: Use of Unmaintained Third Party Components', 'CWE-829: Inclusion of Functionality from Untrusted Control Sphere', 'CWE-73: External Control of File Name or Path', 'CWE-59: Improper Link Resolution Before File Access', 'CWE-494: Download of Code Without Integrity Check', 'CWE-778: Insufficient Logging'.
- **Sources:** https://cwe.mitre.org/data/definitions/409.html, https://cwe.mitre.org/data/definitions/436.html, https://cwe.mitre.org/data/definitions/1336.html, https://cwe.mitre.org/data/definitions/942.html
- **Proposed text:** Add under the rules table: "The CWE numbers in this table were checked against the names in CWE version 5.0 **[L]** (cwe.mitre.org, 2026-11-24)."

### E-42 · confirmed · low · `08-security-and-supply-chain.md`

- **Section:** 11. Standards the design aims at
- **Quote:** SI-7 integrity; SI-10 input validation; SI-3 malicious code protection; SC-13 cryptographic protection; SC-12 key management; SC-39 process isolation; SC-7 boundary protection;
- **What is true:** Every NIST SP 800-53 Rev. 5 control id in the row matches its real title, and every NIST SP 800-218 practice id in the row above matches too. The current catalogue is release 5.2.0. AU-9, which the project standards cite for protecting records, is not in the list although the growth ledger and security log are audit information.
- **Evidence:** NIST OSCAL catalogue, version 5.2.0, last modified 2026-10-22, fetched 2026-11-24: 'si-7 Software, Firmware, and Information Integrity', 'si-10 Information Input Validation', 'si-3 Malicious Code Protection', 'sc-13 Cryptographic Protection', 'sc-12 Cryptographic Key Establishment and Management', 'sc-39 Process Isolation', 'sc-7 Boundary Protection', 'ac-3 Access Enforcement', 'ac-6 Least Privilege', 'cm-7 Least Functionality', 'cm-14 Signed Components', 'au-2 Event Logging', 'au-3 Content of Audit Records', 'au-10 Non-repudiation', 'ra-5 Vulnerability Monitoring and Scanning', 'sr-3 Supply Chain Controls and Processes', 'sr-4 Provenance', 'sr-11 Component Authenticity', 'sa-11 Developer Testing and Evaluation', 'au-9 Protection of Audit Information'. NIST SP 800-218 (PDF fetched 2026-11-24): 'Design Software to Meet Security Requirements and Mitigate Security Risks (PW.1)', 'Reuse Existing, Well-Secured Software When Feasible Instead of Duplicating Functionality (PW.4)', 'Create Source Code by Adhering to Secure Coding Practices (PW.5)', 'Review and/or Analyze Human-Readable Code ... (PW.7)', 'Test Executable Code ... (PW.8)', 'Provide a Mechanism for Verifying Software Release Integrity (PS.2)', 'Identify and Confirm Vulnerabilities on an Ongoing Basis (RV.1)'.
- **Sources:** https://raw.githubusercontent.com/usnistgov/oscal-content/main/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json, https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-218.pdf
- **Proposed text:** \| Controls (NIST SP 800-53 Rev. 5, titles checked against catalogue release 5.2.0 **[L]** 2026-11-24) \| SI-7 integrity; SI-10 input validation; SI-3 malicious code protection; SC-13 cryptographic protection; SC-12 key management; SC-39 process isolation; SC-7 boundary protection; AC-3 and AC-6 access enforcement and least privilege; CM-7 least functionality; CM-14 signed components; AU-2, AU-3, AU-9 and AU-10 audit, protection of audit information and non-repudiation; RA-5 vulnerability monitoring; SR-3, SR-4 and SR-11 supply chain controls, provenance and component authenticity; SA-11 developer testing \|

### E-43 · confirmed · low · `08-security-and-supply-chain.md`

- **Section:** 9. Dependencies and how the live check was done
- **Quote:** Advisory RUSTSEC-2026-0186 (unchecked pointer offset) is fixed in 0.9.11 **[L]**, so the pinned version is not affected.
- **What is true:** Correct on both counts: the advisory is fixed in 0.9.11 and Cargo.lock pins 0.9.12. The advisory concerns range arguments of the advise and flush calls; it says nothing about the risk the plan actually takes with mapping, a file that changes underneath a map (E-09).
- **Evidence:** OSV record RUSTSEC-2026-0186 (fetched 2026-11-24): 'Unchecked pointer offset in crate `memmap2`', affected crates.io memmap2 'introduced=0.0.0-0 fixed=0.9.11', details: 'did not perform enough validation on the `offset` and `len` parameters of `Mmap::[unchecked_]advise_range()`'. Cargo.lock:1195-1196 'name = "memmap2"' 'version = "0.9.12"'.
- **Sources:** https://api.osv.dev/v1/vulns/RUSTSEC-2026-0186, Cargo.lock:1195-1196
- **Proposed text:** Advisory RUSTSEC-2026-0186 (unchecked pointer offset in the advise-range and flush-range calls) is fixed in 0.9.11 **[L]** (OSV, re-checked 2026-11-24), so the pinned version is not affected. The advisory does not cover the separate risk of a mapped file being changed by another process; that is rule `UNX-SR-19`.

### E-44 · confirmed · low · `08-security-and-supply-chain.md`

- **Section:** 11. Standards the design aims at
- **Quote:** V1 architecture; V5 validation and encoding, including V5.5 deserialisation prevention; V6 stored cryptography; V10 malicious code; V12 files and resources; V14 configuration and dependencies
- **What is true:** The ASVS 4.0.3 chapter numbers and the four OWASP API Security Top 10 2023 entries match their real titles. Two entries the plan plainly touches are absent from the API row: API7:2023 Server Side Request Forgery (downloads by URL, hub lookups) and, in ASVS, V14.5 on request-header validation (E-24).
- **Evidence:** ASVS tag v4.0.3, fetched 2026-11-24: '# V1 Architecture, Design and Threat Modeling', '# V5 Validation, Sanitization and Encoding', '## V5.5 Deserialization Prevention', '# V6 Stored Cryptography', '# V10 Malicious Code', '# V12 Files and Resources', '# V14 Configuration', '## V14.2 Dependency', '## V14.5 HTTP Request Header Validation'. OWASP API Security 2023 edition, fetched 2026-11-24: '# API2:2023 Broken Authentication', '# API4:2023 Unrestricted Resource Consumption', '# API5:2023 Broken Function Level Authorization', '# API8:2023 Security Misconfiguration', '# API7:2023 Server Side Request Forgery'.
- **Sources:** https://raw.githubusercontent.com/OWASP/ASVS/v4.0.3/4.0/en/0x13-V5-Validation-Sanitization-Encoding.md, https://raw.githubusercontent.com/OWASP/ASVS/v4.0.3/4.0/en/0x22-V14-Config.md, https://raw.githubusercontent.com/OWASP/API-Security/master/editions/2023/en/0xa7-server-side-request-forgery.md
- **Proposed text:** \| API risks (OWASP API Security Top 10, 2023; titles checked **[L]** 2026-11-24) \| API2 broken authentication; API4 unrestricted resource consumption; API5 broken function level authorisation; API7 server-side request forgery (downloads by address, `UNX-SR-12`); API8 security misconfiguration \|

### E-45 · confirmed · low · `08-security-and-supply-chain.md`

- **Section:** 7. Cryptography
- **Quote:** Owner decision `UNX-D4` covers Ed25519. A post-quantum signature can be added through the identifier.
- **What is true:** Nothing the pages say about ECDSA P-256 or Ed25519 is wrong, but the decision text leaves out a fact the owner needs: FIPS 186-5 approves both ECDSA and EdDSA, so Ed25519 is not excluded by the federal signature standard; it is only absent from the project's own approved list. FIPS 204 does specify the ML-DSA signature scheme, as the page's section 11 says.
- **Evidence:** FIPS 186-5, published February 3, 2023 (PDF fetched 2026-11-24): 'The Edwards Curve Digital Signature Algorithm (EdDSA) is specified in IETF RFC 8032 [6]. FIPS 186-5 approves the use of EdDSA and specifies additional requirements.' FIPS 204 page (fetched 2026-11-24): 'This standard specifies ML-DSA, a set of algorithms that can be used to generate and verify digital signatures.' Project list: CLAUDE.md 'ECDSA/ECDH P-256+'. The brainstorm does name Ed25519: fourth-mode-and-nextgen-format-brainstorm.md:56 'SHA-256 + Ed25519'.
- **Sources:** https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.186-5.pdf, https://csrc.nist.gov/pubs/fips/204/final, docs/track2/fourth-mode-and-nextgen-format-brainstorm.md:56
- **Proposed text:** \| Signatures \| ECDSA P-256 with SHA-256 by default, algorithm identifier stored with each signature \| Owner decision `UNX-D4` covers Ed25519. FIPS 186-5 approves both ECDSA and EdDSA **[L]** (NIST, 2026-11-24); Ed25519 is simply not on the project's own list today, and whether a given validated module offers it has to be checked for the chosen library (`UNX-SEC-04`). A post-quantum signature (ML-DSA, FIPS 204 **[L]**) can be added through the identifier. \|

### E-46 · confirmed · low · `08-security-and-supply-chain.md`

- **Section:** 4.1 Model stores and management APIs
- **Quote:** \| CVE-2026-115917 \| vLLM \| Permissive default cross-origin rules \|
- **What is true:** EPSS for CVE-2026-115917 is 0.00301, percentile 0.2322.
- **Evidence:** FIRST EPSS interface, fetched 2026-11-24: epss 0.003010000, percentile 0.232220000, score date 2026-11-23.
- **Sources:** https://api.first.org/data/v1/epss?cve=CVE-2026-115917
- **Proposed text:** EPSS cell: 0.003 (23rd percentile) **[L]** 2026-11-24

### E-47 · confirmed · low · `08-security-and-supply-chain.md`

- **Section:** 4.2 Parsers for "safe" formats
- **Quote:** \| CVE-2025-52566 \| llama.cpp \| Signed versus unsigned heap overflow in the tokenizer \|
- **What is true:** EPSS for CVE-2025-52566 is 0.00379, percentile 0.3257.
- **Evidence:** FIRST EPSS interface, fetched 2026-11-24: epss 0.003790000, percentile 0.325690000, score date 2026-11-23.
- **Sources:** https://api.first.org/data/v1/epss?cve=CVE-2025-52566
- **Proposed text:** EPSS cell: 0.004 (33rd percentile) **[L]** 2026-11-24

### E-48 · confirmed · low · `08-security-and-supply-chain.md`

- **Section:** 4.2 Parsers for "safe" formats
- **Quote:** \| CVE-2025-62609 \| MLX \| Wild pointer dereference in its GGUF loader \|
- **What is true:** EPSS for CVE-2025-62609 is 0.00403, percentile 0.3534.
- **Evidence:** FIRST EPSS interface, fetched 2026-11-24: epss 0.004030000, percentile 0.353440000, score date 2026-11-23.
- **Sources:** https://api.first.org/data/v1/epss?cve=CVE-2025-62609
- **Proposed text:** EPSS cell: 0.004 (35th percentile) **[L]** 2026-11-24

### E-49 · confirmed · low · `08-security-and-supply-chain.md`

- **Section:** 4.2 Parsers for "safe" formats
- **Quote:** \| CVE-2026-49114 \| onnx \| Following symbolic links and path traversal leading to arbitrary file write \|
- **What is true:** EPSS for CVE-2026-49114 is 0.00159, percentile 0.0505.
- **Evidence:** FIRST EPSS interface, fetched 2026-11-24: epss 0.001590000, percentile 0.050540000, score date 2026-11-23.
- **Sources:** https://api.first.org/data/v1/epss?cve=CVE-2026-49114
- **Proposed text:** EPSS cell: 0.002 (5th percentile) **[L]** 2026-11-24

### E-50 · confirmed · low · `08-security-and-supply-chain.md`

- **Section:** 4.2 Parsers for "safe" formats
- **Quote:** \| CVE-2026-115922 \| onnx \| Denial of service through unchecked expansion of packed tensors \|
- **What is true:** EPSS for CVE-2026-115922 is 0.00131, percentile 0.0268.
- **Evidence:** FIRST EPSS interface, fetched 2026-11-24: epss 0.001310000, percentile 0.026840000, score date 2026-11-23.
- **Sources:** https://api.first.org/data/v1/epss?cve=CVE-2026-115922
- **Proposed text:** EPSS cell: 0.001 (3rd percentile) **[L]** 2026-11-24

### E-51 · confirmed · low · `08-security-and-supply-chain.md`

- **Section:** 4.2 Parsers for "safe" formats
- **Quote:** \| CVE-2026-63632 \| onnx \| Heap over-read in a version converter \|
- **What is true:** EPSS for CVE-2026-63632 is 0.00168, percentile 0.0603.
- **Evidence:** FIRST EPSS interface, fetched 2026-11-24: epss 0.001680000, percentile 0.060260000, score date 2026-11-23.
- **Sources:** https://api.first.org/data/v1/epss?cve=CVE-2026-63632
- **Proposed text:** EPSS cell: 0.002 (6th percentile) **[L]** 2026-11-24

### E-52 · confirmed · low · `08-security-and-supply-chain.md`

- **Section:** 4.3 Code-carrying formats and their guards
- **Quote:** \| CVE-2026-4538 \| PyTorch \| Deserialisation flaw when loading exported programs \|
- **What is true:** EPSS for CVE-2026-4538 is 0.00281, percentile 0.2086.
- **Evidence:** FIRST EPSS interface, fetched 2026-11-24: epss 0.002810000, percentile 0.208590000, score date 2026-11-23.
- **Sources:** https://api.first.org/data/v1/epss?cve=CVE-2026-4538
- **Proposed text:** EPSS cell: 0.003 (21st percentile) **[L]** 2026-11-24

### E-53 · confirmed · low · `08-security-and-supply-chain.md`

- **Section:** 4.3 Code-carrying formats and their guards
- **Quote:** \| CVE-2026-12481 \| Keras \| Deserialisation of untrusted data \|
- **What is true:** EPSS for CVE-2026-12481 is 0.00719, percentile 0.5481.
- **Evidence:** FIRST EPSS interface, fetched 2026-11-24: epss 0.007190000, percentile 0.548110000, score date 2026-11-23.
- **Sources:** https://api.first.org/data/v1/epss?cve=CVE-2026-12481
- **Proposed text:** EPSS cell: 0.007 (55th percentile) **[L]** 2026-11-24

### E-54 · confirmed · low · `08-security-and-supply-chain.md`

- **Section:** 4.3 Code-carrying formats and their guards
- **Quote:** \| CVE-2026-9335 \| Keras \| External links in HDF5 files not handled \|
- **What is true:** EPSS for CVE-2026-9335 is 0.00767, percentile 0.5646.
- **Evidence:** FIRST EPSS interface, fetched 2026-11-24: epss 0.007670000, percentile 0.564560000, score date 2026-11-23.
- **Sources:** https://api.first.org/data/v1/epss?cve=CVE-2026-9335
- **Proposed text:** EPSS cell: 0.008 (56th percentile) **[L]** 2026-11-24

### E-55 · confirmed · low · `08-security-and-supply-chain.md`

- **Section:** 4.3 Code-carrying formats and their guards
- **Quote:** \| CVE-2026-12570 \| Keras \| Denial of service through HDF5 shape bombs \|
- **What is true:** EPSS for CVE-2026-12570 is 0.00190, percentile 0.0866.
- **Evidence:** FIRST EPSS interface, fetched 2026-11-24: epss 0.001900000, percentile 0.086590000, score date 2026-11-23.
- **Sources:** https://api.first.org/data/v1/epss?cve=CVE-2026-12570
- **Proposed text:** EPSS cell: 0.002 (9th percentile) **[L]** 2026-11-24

### E-56 · confirmed · low · `08-security-and-supply-chain.md`

- **Section:** 4.3 Code-carrying formats and their guards
- **Quote:** \| CVE-2026-12482 \| Keras \| Path traversal through symbolic-link names in archives \|
- **What is true:** EPSS for CVE-2026-12482 is 0.00330, percentile 0.2665.
- **Evidence:** FIRST EPSS interface, fetched 2026-11-24: epss 0.003300000, percentile 0.266520000, score date 2026-11-23.
- **Sources:** https://api.first.org/data/v1/epss?cve=CVE-2026-12482
- **Proposed text:** EPSS cell: 0.003 (27th percentile) **[L]** 2026-11-24

### E-57 · confirmed · low · `08-security-and-supply-chain.md`

- **Section:** 4.3 Code-carrying formats and their guards
- **Quote:** \| CVE-2023-6730, CVE-2023-7018 \| Transformers \| Deserialisation of untrusted data \|
- **What is true:** EPSS for CVE-2023-6730 is 0.00921, percentile 0.6120.
- **Evidence:** FIRST EPSS interface, fetched 2026-11-24: epss 0.009210000, percentile 0.612030000, score date 2026-11-23.
- **Sources:** https://api.first.org/data/v1/epss?cve=CVE-2023-6730
- **Proposed text:** EPSS cell: 0.009 (61st percentile) for CVE-2023-6730 and 0.007 (55th percentile) for CVE-2023-7018 **[L]** 2026-11-24

### E-58 · confirmed · low · `08-security-and-supply-chain.md`

- **Section:** 4.3 Code-carrying formats and their guards
- **Quote:** \| CVE-2023-6730, CVE-2023-7018 \| Transformers \| Deserialisation of untrusted data \|
- **What is true:** EPSS for CVE-2023-7018 is 0.00727, percentile 0.5512.
- **Evidence:** FIRST EPSS interface, fetched 2026-11-24: epss 0.007270000, percentile 0.551150000, score date 2026-11-23.
- **Sources:** https://api.first.org/data/v1/epss?cve=CVE-2023-7018
- **Proposed text:** See E-57 for the combined cell text.

### E-59 · confirmed · low · `08-security-and-supply-chain.md`

- **Section:** 4.3 Code-carrying formats and their guards
- **Quote:** \| CVE-2024-11392, CVE-2024-11393, CVE-2024-11394 \| Transformers \| Code execution through deserialisation in three model loaders \|
- **What is true:** EPSS for CVE-2024-11392 is 0.07721, percentile 0.9476. This is the fourth-highest score on the page and should not stay hidden behind 'not fetched'.
- **Evidence:** FIRST EPSS interface, fetched 2026-11-24: epss 0.077210000, percentile 0.947600000, score date 2026-11-23.
- **Sources:** https://api.first.org/data/v1/epss?cve=CVE-2024-11392
- **Proposed text:** EPSS cell: 0.077 (95th percentile), 0.033 (89th percentile) and 0.027 (86th percentile) in the order of the ids **[L]** 2026-11-24

### E-60 · confirmed · low · `08-security-and-supply-chain.md`

- **Section:** 4.3 Code-carrying formats and their guards
- **Quote:** \| CVE-2024-11392, CVE-2024-11393, CVE-2024-11394 \| Transformers \| Code execution through deserialisation in three model loaders \|
- **What is true:** EPSS for CVE-2024-11393 is 0.03272, percentile 0.8873.
- **Evidence:** FIRST EPSS interface, fetched 2026-11-24: epss 0.032720000, percentile 0.887300000, score date 2026-11-23.
- **Sources:** https://api.first.org/data/v1/epss?cve=CVE-2024-11393
- **Proposed text:** See E-59 for the combined cell text.

### E-61 · confirmed · low · `08-security-and-supply-chain.md`

- **Section:** 4.3 Code-carrying formats and their guards
- **Quote:** \| CVE-2024-11392, CVE-2024-11393, CVE-2024-11394 \| Transformers \| Code execution through deserialisation in three model loaders \|
- **What is true:** EPSS for CVE-2024-11394 is 0.02731, percentile 0.8646.
- **Evidence:** FIRST EPSS interface, fetched 2026-11-24: epss 0.027310000, percentile 0.864600000, score date 2026-11-23.
- **Sources:** https://api.first.org/data/v1/epss?cve=CVE-2024-11394
- **Proposed text:** See E-59 for the combined cell text.

### E-62 · confirmed · low · `08-security-and-supply-chain.md`

- **Section:** 4.3 Code-carrying formats and their guards
- **Quote:** \| CVE-2025-1716, CVE-2025-1889, CVE-2025-1944, CVE-2025-1945 \| picklescan \|
- **What is true:** EPSS for CVE-2025-1716 is 0.01723, percentile 0.7811.
- **Evidence:** FIRST EPSS interface, fetched 2026-11-24: epss 0.017230000, percentile 0.781080000, score date 2026-11-23.
- **Sources:** https://api.first.org/data/v1/epss?cve=CVE-2025-1716
- **Proposed text:** EPSS cell: 0.017 (78th percentile), 0.004 (34th), 0.003 (27th) and 0.006 (47th) in the order of the ids **[L]** 2026-11-24

### E-63 · confirmed · low · `08-security-and-supply-chain.md`

- **Section:** 4.3 Code-carrying formats and their guards
- **Quote:** \| CVE-2025-1716, CVE-2025-1889, CVE-2025-1944, CVE-2025-1945 \| picklescan \|
- **What is true:** EPSS for CVE-2025-1889 is 0.00395, percentile 0.3449.
- **Evidence:** FIRST EPSS interface, fetched 2026-11-24: epss 0.003950000, percentile 0.344920000, score date 2026-11-23.
- **Sources:** https://api.first.org/data/v1/epss?cve=CVE-2025-1889
- **Proposed text:** See E-62 for the combined cell text.

### E-64 · confirmed · low · `08-security-and-supply-chain.md`

- **Section:** 4.3 Code-carrying formats and their guards
- **Quote:** \| CVE-2025-1716, CVE-2025-1889, CVE-2025-1944, CVE-2025-1945 \| picklescan \|
- **What is true:** EPSS for CVE-2025-1944 is 0.00330, percentile 0.2663.
- **Evidence:** FIRST EPSS interface, fetched 2026-11-24: epss 0.003300000, percentile 0.266250000, score date 2026-11-23.
- **Sources:** https://api.first.org/data/v1/epss?cve=CVE-2025-1944
- **Proposed text:** See E-62 for the combined cell text.

### E-65 · confirmed · low · `08-security-and-supply-chain.md`

- **Section:** 4.3 Code-carrying formats and their guards
- **Quote:** \| CVE-2025-1716, CVE-2025-1889, CVE-2025-1944, CVE-2025-1945 \| picklescan \|
- **What is true:** EPSS for CVE-2025-1945 is 0.00554, percentile 0.4715.
- **Evidence:** FIRST EPSS interface, fetched 2026-11-24: epss 0.005540000, percentile 0.471530000, score date 2026-11-23.
- **Sources:** https://api.first.org/data/v1/epss?cve=CVE-2025-1945
- **Proposed text:** See E-62 for the combined cell text.

### E-66 · confirmed · low · `08-security-and-supply-chain.md`

- **Section:** 4.3 Code-carrying formats and their guards
- **Quote:** \| CVE-2026-56315 \| picklescan \| Code execution through standard-library modules the scanner did not block \|
- **What is true:** EPSS for CVE-2026-56315 is 0.01147, percentile 0.6760.
- **Evidence:** FIRST EPSS interface, fetched 2026-11-24: epss 0.011470000, percentile 0.676020000, score date 2026-11-23.
- **Sources:** https://api.first.org/data/v1/epss?cve=CVE-2026-56315
- **Proposed text:** EPSS cell: 0.011 (68th percentile) **[L]** 2026-11-24

### E-67 · confirmed · low · `08-security-and-supply-chain.md`

- **Section:** 4.4 Templates, helper processes and extensions
- **Quote:** \| CVE-2024-42479 \| llama.cpp \| Write-what-where in its remote procedure server \|
- **What is true:** EPSS for CVE-2024-42479 is 0.02607, percentile 0.8578.
- **Evidence:** FIRST EPSS interface, fetched 2026-11-24: epss 0.026070000, percentile 0.857780000, score date 2026-11-23.
- **Sources:** https://api.first.org/data/v1/epss?cve=CVE-2024-42479
- **Proposed text:** EPSS cell: 0.026 (86th percentile) **[L]** 2026-11-24

### E-68 · confirmed · low · `08-security-and-supply-chain.md`

- **Section:** 4.4 Templates, helper processes and extensions
- **Quote:** \| CVE-2026-115912 \| vLLM \| A forged shared-memory handle reaches an unpickling call in a worker \|
- **What is true:** EPSS for CVE-2026-115912 is 0.00550, percentile 0.4694.
- **Evidence:** FIRST EPSS interface, fetched 2026-11-24: epss 0.005500000, percentile 0.469380000, score date 2026-11-23.
- **Sources:** https://api.first.org/data/v1/epss?cve=CVE-2026-115912
- **Proposed text:** EPSS cell: 0.006 (47th percentile) **[L]** 2026-11-24

### E-69 · confirmed · low · `08-security-and-supply-chain.md`

- **Section:** 4.4 Templates, helper processes and extensions
- **Quote:** \| CVE-2026-115915 \| vLLM \| An untrusted image format handed to an external renderer gives denial of service or code execution \|
- **What is true:** EPSS for CVE-2026-115915 is 0.00652, percentile 0.5217.
- **Evidence:** FIRST EPSS interface, fetched 2026-11-24: epss 0.006520000, percentile 0.521740000, score date 2026-11-23.
- **Sources:** https://api.first.org/data/v1/epss?cve=CVE-2026-115915
- **Proposed text:** EPSS cell: 0.007 (52nd percentile) **[L]** 2026-11-24

### E-70 · confirmed · low · `08-security-and-supply-chain.md`

- **Section:** 4.4 Templates, helper processes and extensions
- **Quote:** \| CVE-2026-115913 \| vLLM \| One maximum-length audio input exhausts memory \|
- **What is true:** EPSS for CVE-2026-115913 is 0.00329, percentile 0.2655.
- **Evidence:** FIRST EPSS interface, fetched 2026-11-24: epss 0.003290000, percentile 0.265530000, score date 2026-11-23.
- **Sources:** https://api.first.org/data/v1/epss?cve=CVE-2026-115913
- **Proposed text:** EPSS cell: 0.003 (27th percentile) **[L]** 2026-11-24

### E-71 · confirmed · low · `08-security-and-supply-chain.md`

- **Section:** 4.4 Templates, helper processes and extensions
- **Quote:** \| CVE-2024-21575 \| A ComfyUI node pack \| Path traversal through an uploaded file name \|
- **What is true:** EPSS for CVE-2024-21575 is 0.01000, percentile 0.6368.
- **Evidence:** FIRST EPSS interface, fetched 2026-11-24: epss 0.010000000, percentile 0.636780000, score date 2026-11-23.
- **Sources:** https://api.first.org/data/v1/epss?cve=CVE-2024-21575
- **Proposed text:** EPSS cell: 0.010 (64th percentile) **[L]** 2026-11-24

**Could not be decided:**

- `08-security-and-supply-chain.md`: the CISA catalogue of 2026-11-23 (version 2026.11.23, 1792 entries) lists none of the ids below (I did not fetch the catalogue; it was outside the look-ups asked of this reviewer. The statement is used as given in E-37.)
- `07-nexus-parity-map.md`: Memory, time and GPU-memory limits. (I found no primary source in the time available that says whether a per-process GPU-memory limit can be enforced by the operating system on Windows, Linux or macOS consumer drivers. E-10 treats it as not assumed and asks the specification to name the mechanism; it is not reported as wrong.)
- `05-composite-nxm-container.md`: 3. Write the locator slot that is not current, with generation plus one and the new directory's digest. Flush. (The torn-write scenario in E-04 rests on general knowledge that storage devices guarantee atomic writes at most per sector and not always then; I did not fetch a primary source for that, so the device behaviour is labelled [K] in the finding. The design gaps (no slot checksum, two slots and the header in one page, no reader decision table) are read directly from the page.)
- `05-composite-nxm-container.md`: map or range-read blob extents instead of copying them to the heap; (The operating-system behaviour of a shared mapping when the file is truncated or rewritten (E-09) is general knowledge, not re-checked against a primary source.)
- `08-security-and-supply-chain.md`: The OSV database holds 92 advisories for the scanner alone **[L]**. (I did not run the package query for picklescan today; only the per-id records were fetched.)

## B. Model file formats and recognition

**Coverage (reviewer's words):** Date of all live checks: 2026-11-24. No findings were dropped; 44 are reported.  Checked fully (every statement compared with a primary source or a real file): - Page 02 section 6 (GGUF): header, version history, value types, alignment, required keys, general.* keys, source and base_model keys, file_type list, architecture keys, architecture list, tokenizer keys, naming convention, sidecar and shard rules, general.type / adapter.type, split keys, tensor type ids. Sources: the GGUF specification and current llama.cpp sources, plus two real GGUF headers (a projector file and an image-model file). The general.*, source.*, base_model.* key table, the architecture-key list, the value-type range, the version history and the naming components all matched the specification; I raised findings only where something was wrong, missing or stricter elsewhere. - Page 02 section 2 (signature table): rows for .nexus and .nxm (repository), GGUF, legacy GGML, safetensors, ZIP, pickle, HDF5, NumPy, ONNX, TFLite, ONNX Runtime format, ExecuTorch, OpenVINO IR, Core ML package, CTranslate2, Ollama blob name, TensorRT. Not fully checked: SavedModel folder marker names, SentencePiece, llamafile ZIP half (see unverifiable). - safetensors (specification and reference parser) and ONNX (onnx.proto and ExternalData.md). - Page 04 section 3 rows on links, layout and external references; section 4.1 shard row; section 4.2 rows for config.json, safetensors metadata, Ollama manifest, model card.  Checked by sampling (some rows confirmed on real files or reference code, others not): - Page 02 section 1.1 and 3.1/3.2 safety classes: verified TensorFlow SavedModel, TensorRT, joblib/scikit-learn, NumPy, TorchScript, Keras v3 archive members, PyTorch legacy tar. Not independently verified: Keras Lambda and safe-mode advisories and the ONNX path-traversal advisory (labelled [L], they belong to page 08), ExecuTorch delegates, Core ML custom layers, TFLite custom operators, OpenVINO extensions, MLC-LLM, gradient-boosting formats. - Page 02 section 3.3 layouts: Transformers auto_map, Diffusers, Sentence-Transformers, PEFT, MLX, timm, Transformers.js, GGUF repository, Ollama store, LM Studio, ComfyUI folders, model card, Hub cache all checked. OpenCLIP only weakly. - Page 02 section 3.4 and page 04 section 5.3: all-in-one checkpoints (two real headers), autoencoder, LoRA variants, ControlNet, DiT block names, guidance key, tiny autoencoder key layout (real header read, numeric Sequential keys, no finding). Not checked: textual inversion on a real file, hypernetwork, IP-adapter, T2I-adapter, upscalers, motion module on a real file, inpainting channel counts beyond the reference table. FLUX and SD3 safetensors files could not be read (the Hub returned 401 for the gated repositories); FLUX keys were confirmed from a public GGUF conversion and from reference code instead. - Page 02 section 3.5 and page 04 section 5.4: Whisper (three containers on real files), Piper, Kokoro, Silero VAD first bytes. Not checked: voice conversion, codecs, vocoders, diarisation, music models. - Page 02 section 3.8 and section 4: EXL2/EXL3, Transformers quantisation methods, MLX, GGML type ids and the safetensors dtype list (which includes F8_E5M2 and F8_E4M3, supporting the 8-bit float row). Not checked: Nunchaku, CTranslate2 int8/float16, NF4 details. - Page 04 section 5.1 and 5.2: GGUF names, Transformers decoder names and BERT encoder names confirmed on real headers (SmolLM2-135M and bert-base-uncased); projector marker confirmed. Mixture-of-experts and state-space rows are [R] and were not checked.  Not checked: page 04 section 9 (the Tag Record example) beyond noting that `q4_k_m` is a valid file_type label; the `hf_tasks` version string in it was not verified. Page 04 section 11 was read; only the noise-prediction row was tied to a source (modelspec.prediction_type, in finding B-36). Page 02 sections 5, 7 and 8 are proposals; only the section 8 path rule was assessed (B-13). Repository [R] statements were spot-checked only (magic values, 64 MiB manifest cap, five tensor types, registry not following links, six Ollama media types: all match the code).  Scratch files are in (scratch) (fetched sources in dl/, file headers in hdr/, scripts in bin/). Nothing in the repository was changed.

### B-01 · wrong · high · `02-model-format-landscape.md`

- **Section:** 3.2 Graph and compiled formats
- **Quote:** \| TensorFlow SavedModel \| W G \| S1 with caution \| Medium \| T3 metadata only \| Graph operators can read and write files. Never executed in the main process. \|
- **What is true:** TensorFlow's own security policy says a SavedModel or GraphDef is a program and that loading an untrusted one is equivalent to running untrusted code. By the page's own scale (section 1.1) that is S2, not S1.
- **Evidence:** SECURITY.md of tensorflow, lines 19-20 and 29-32: "Since models are practically programs that TensorFlow executes, using untrusted models or graphs is equivalent to running untrusted code." and "When loading untrusted serialized computation graphs (in form of a `GraphDef`, `SavedModel`, or equivalent on-disk format) ... TensorFlow process effectively executes arbitrary code." Fetched 2026-11-24.
- **Sources:** https://raw.githubusercontent.com/tensorflow/tensorflow/master/SECURITY.md
- **Proposed text:** \| TensorFlow SavedModel \| W G C \| **S2** \| Medium \| T4 for execution; T3 for reading `saved_model.pb` metadata only \| The TensorFlow security policy states that untrusted graphs and SavedModels are equivalent to untrusted code **[L]** (tensorflow SECURITY.md, 2026-11-24). Graph operators can read and write files. Never executed in the main process. \|

### B-02 · wrong · high · `04-automatic-detection-and-tagging.md`

- **Section:** 6. Stage 4: the rule pack
- **Quote:** "format": ["safetensors", "gguf"],
- **What is true:** The same rule cannot be applied to GGUF as written. GGUF stores tensor dimensions in reverse order to PyTorch/safetensors, image GGUF files have the `model.diffusion_model.` prefix stripped, and some converters store reshaped tensors with the original shape kept in `comfy.gguf.orig_shape.<name>` metadata. `axis 1 equals 768` and the `key_exists` name would both miss on GGUF.
- **Evidence:** gguf-py gguf_writer.py line 272: `ti_data += self._pack("Q", ti.shape[n_dims - 1 - j])` (dims written reversed). Real file city96/FLUX.1-schnell-gguf flux1-schnell-Q4_K_S.gguf (first 200 kB read 2026-11-24): general.architecture = flux, tensor `double_blocks.0.img_attn.qkv.weight` dims (3072, 9216), no `model.diffusion_model.` prefix. Real mmproj file: `v.patch_embd.weight` dims (14, 14, 3, 1152). ComfyUI-GGUF tools/convert.py lines 186 and 293-295: `for pfx in ["model.diffusion_model.", "model."]` strip, and `writer.add_array(f"comfy.gguf.orig_shape.{key}", ...)`.
- **Sources:** https://raw.githubusercontent.com/ggml-org/llama.cpp/master/gguf-py/gguf/gguf_writer.py, https://raw.githubusercontent.com/city96/ComfyUI-GGUF/main/tools/convert.py, https://raw.githubusercontent.com/city96/ComfyUI-GGUF/main/loader.py, https://huggingface.co/city96/FLUX.1-schnell-gguf/resolve/main/flux1-schnell-Q4_K_S.gguf
- **Proposed text:** "format": ["safetensors"],  Add under the example: "Rules are written against one normalised view of the tensor table. Before rules run, the GGUF reader must (a) reverse the stored dimension order, because GGUF writes dimensions last-to-first compared with safetensors **[L]** (llama.cpp gguf_writer.py, 2026-11-24), (b) treat a missing `model.diffusion_model.` prefix as normal, because image GGUF converters strip it **[L]** (ComfyUI-GGUF convert.py), and (c) use `comfy.gguf.orig_shape.<tensor>` when present, because some converters store reshaped tensors **[L]**. For image GGUF files `general.architecture` carries values such as `flux`, `sd1`, `sdxl`, `sd3` **[L]** and is declared evidence."

### B-03 · missing · high · `04-automatic-detection-and-tagging.md`

- **Section:** 4.2 Declared metadata sources
- **Quote:** \| `config.json` \| `architectures`, `model_type`, sizes, label maps, quantisation config; presence of `auto_map` marks custom code \| declared; `auto_map` raises the safety class to S2 \|
- **What is true:** `auto_map` is not only in `config.json`. Transformers also reads it from `tokenizer_config.json`, `preprocessor_config.json` and `processor_config.json`, and each can point at repository Python code. A detector that checks only `config.json` will class a repository with a custom tokenizer or processor as S0.
- **Evidence:** transformers tokenization_auto.py lines 825-830: `if "auto_map" in tokenizer_config: ... tokenizer_auto_map = tokenizer_config["auto_map"].get("AutoTokenizer", None)`. processing_auto.py lines 252-253: `if "AutoProcessor" in config_dict.get("auto_map", {})`. feature_extraction_auto.py lines 334-335: `if "AutoFeatureExtractor" in config_dict.get("auto_map", {})`. Real example of repository code beside weights: OpenVINO/Phi-3-mini-4k-instruct-int4-ov lists `configuration_phi3.py` (Hub API, 2026-11-24).
- **Sources:** https://raw.githubusercontent.com/huggingface/transformers/main/src/transformers/models/auto/tokenization_auto.py, https://raw.githubusercontent.com/huggingface/transformers/main/src/transformers/models/auto/processing_auto.py, https://raw.githubusercontent.com/huggingface/transformers/main/src/transformers/models/auto/feature_extraction_auto.py, https://huggingface.co/api/models/OpenVINO/Phi-3-mini-4k-instruct-int4-ov
- **Proposed text:** \| `config.json`, `tokenizer_config.json`, `preprocessor_config.json`, `processor_config.json` \| `architectures`, `model_type`, sizes, label maps, quantisation config; an `auto_map` key in **any** of these files marks custom code **[L]** (transformers auto classes, 2026-11-24); any `.py` file in the repository is reported \| declared; `auto_map` in any of them raises the safety class of the repository to S2 \|

### B-04 · overstated · high · `02-model-format-landscape.md`

- **Section:** 3.3 Repository and folder layouts
- **Quote:** The complete pipeline, its component classes and scheduler: the richest source for image, video and audio generators \| S0 with safetensors weights \|
- **What is true:** A Diffusers repository can name custom pipeline or component classes that live in Python files inside the repository and are loaded with `trust_remote_code=True`. Safetensors weights alone do not make the layout S0. The marker file and its fields are confirmed: `model_index.json` holds `_class_name`, `_diffusers_version` and one `[library, class]` pair per component.
- **Evidence:** diffusers pipeline_loading_utils.py lines 369-371: "Diffusers does not import a module just because the repository names one, because importing it would run its code. If it is custom code that ships with the repository, put it in the component's own folder and load with `trust_remote_code=True`." and line 65 `CUSTOM_PIPELINE_FILE_NAME = "pipeline.py"`. Real model_index.json of stabilityai/stable-diffusion-xl-base-1.0: `"_class_name": "StableDiffusionXLPipeline"`, `"unet": ["diffusers", "UNet2DConditionModel"]`. Fetched 2026-11-24.
- **Sources:** https://raw.githubusercontent.com/huggingface/diffusers/main/src/diffusers/pipelines/pipeline_loading_utils.py, https://raw.githubusercontent.com/huggingface/diffusers/main/docs/source/en/using-diffusers/custom_pipeline_overview.md, https://huggingface.co/stabilityai/stable-diffusion-xl-base-1.0/raw/main/model_index.json
- **Proposed text:** The complete pipeline, its component classes and scheduler: the richest source for image, video and audio generators. Each component entry is a `[library, class]` pair **[L]** (Diffusers, 2026-11-24) \| S0 only when every weight file is safetensors **and** every `[library, class]` pair names a class from the fixed allow-list of known libraries. S2 when `_class_name` or a component names a class that is not on the allow-list, or when the repository holds `pipeline.py` or other `.py` files (custom code, loaded upstream only with `trust_remote_code`) **[L]** \|

### B-05 · overstated · medium · `02-model-format-landscape.md`

- **Section:** 3.3 Repository and folder layouts
- **Quote:** \| Sentence-Transformers \| `modules.json`, `1_Pooling/config.json`, `config_sentence_transformers.json` \| Embedding model, pooling mode, output size, prompts \| S0 with safetensors weights \|
- **What is true:** The marker files are confirmed. But each entry of `modules.json` has a `type` that is a Python class reference; it can point at a custom module in the repository, which upstream loads only with `trust_remote_code`. Such a repository is S2.
- **Evidence:** Real modules.json of sentence-transformers/all-MiniLM-L6-v2: `{'idx': 1, 'name': '1', 'path': '1_Pooling', 'type': 'sentence_transformers.models.Pooling'}`; 1_Pooling/config.json: `{'word_embedding_dimension': 384, 'pooling_mode_mean_tokens': True}`. sentence_transformers/base/model.py lines 146-148: "trust_remote_code ... Whether to allow for custom models defined on the Hub in their own modeling files ... it will execute code present on the Hub on your local machine"; lines 1387-1391 resolve `class_ref = module_config["type"]` through `_load_module_class_from_ref(..., trust_remote_code, ...)`. Fetched 2026-11-24.
- **Sources:** https://huggingface.co/sentence-transformers/all-MiniLM-L6-v2/raw/main/modules.json, https://huggingface.co/sentence-transformers/all-MiniLM-L6-v2/raw/main/1_Pooling/config.json, https://raw.githubusercontent.com/huggingface/sentence-transformers/main/sentence_transformers/base/model.py
- **Proposed text:** \| Sentence-Transformers \| `modules.json` (list of `idx`, `name`, `path`, `type`), `1_Pooling/config.json` (`word_embedding_dimension`, `pooling_mode_*`), `config_sentence_transformers.json` **[L]** (real repository and library source, 2026-11-24) \| Embedding model, pooling mode, output size, prompts \| S0 with safetensors weights and only built-in `sentence_transformers.*` module types. S2 when a `type` in `modules.json` names any other class, because that is repository code **[L]** \|

### B-06 · overstated · medium · `02-model-format-landscape.md`

- **Section:** 3.3 Repository and folder layouts
- **Quote:** \| MLX repository \| `config.json` plus safetensors or `.npz` weights in MLX layout \| Apple Silicon variant of a Transformers model \| S0 \|
- **What is true:** An MLX repository can ask for a custom architecture file through a `model_file` key in `config.json`; mlx-lm runs it only with `trust_remote_code=True`. The quantisation marker is confirmed: `quantization` (and `quantization_config`) with `group_size` and `bits` in `config.json`.
- **Evidence:** mlx_lm/utils.py lines 445-446: "trust_remote_code (bool): If ``True``, allow executing a custom model architecture file specified by the config's ``model_file`` key." and line 471 `if (model_file := config.get("model_file")) is not None:`; download patterns include `"model*.safetensors"` and `"*.py"` (lines 267-268). Real config of mlx-community/Llama-3.2-3B-Instruct-4bit: `'quantization': {'group_size': 64, 'bits': 4}`. Fetched 2026-11-24.
- **Sources:** https://raw.githubusercontent.com/ml-explore/mlx-lm/main/mlx_lm/utils.py, https://huggingface.co/mlx-community/Llama-3.2-3B-Instruct-4bit/raw/main/config.json
- **Proposed text:** \| MLX repository \| `config.json` plus `model*.safetensors` weights (older repositories: `.npz`); quantised variants carry `quantization: {group_size, bits}` in `config.json` **[L]** (mlx-lm source and a real repository, 2026-11-24) \| Apple Silicon variant of a Transformers model \| S0. S2 when `config.json` has a `model_file` key or the repository holds `.py` files, because mlx-lm then loads repository code (only with `trust_remote_code`) **[L]** \|

### B-07 · misleading · medium · `02-model-format-landscape.md`

- **Section:** 3.2 Graph and compiled formats
- **Quote:** \| TensorRT engine \| compiled \| Opaque \| None \| T3 by name only \| Not portable between machines. \|
- **What is true:** A TensorRT plan is an executable artefact, not just opaque data: version-compatible plans embed a copy of the lean runtime and plans may package plugin libraries, both of which run in the loading process. By the page's own scale this is S2. Also "tied to one TensorRT version and one GPU model" (section 2) is only the default; version-compatible and hardware-compatible builds exist.
- **Evidence:** NVIDIA TensorRT documentation, Engine Compatibility page: "By default, TensorRT engines are compatible only with the version of TensorRT used to build them."; "Because version-compatible plans contain executable code that runs in the context of the owning process, you should only deserialize trusted plans this way."; "Engine files are executable artifacts that contain compiled CUDA tactics." Fetched 2026-11-24.
- **Sources:** https://docs.nvidia.com/deeplearning/tensorrt/latest/inference-library/engine-compatibility.html
- **Proposed text:** \| TensorRT engine \| compiled, may embed a runtime and plugin libraries \| **S2** \| None \| T3 by name only; never deserialised \| NVIDIA states that engine files are executable artefacts and that version-compatible plans contain executable code that runs in the loading process **[L]** (TensorRT engine-compatibility page, 2026-11-24). By default tied to the TensorRT version and GPU it was built for. \|

### B-08 · misleading · medium · `02-model-format-landscape.md`

- **Section:** 2. Recognising a file by its bytes
- **Quote:** \| HDF5 \| `\x89HDF\r\n\x1a\n` \| Legacy Keras `.h5` \|
- **What is true:** The 8 signature bytes are correct (89 48 44 46 0d 0a 1a 0a), but the HDF5 signature need not be at offset 0. A file may start with a user block; readers look for the signature at offsets 0, 512, 1024, 2048 and so on. A sniffer that checks only offset 0 will miss such a Keras file, and the user block can hold bytes that look like another format (a polyglot).
- **Evidence:** HDF5 File Format Specification Version 3.0: "The superblock is located by searching for the HDF5 file signature at byte offset 0, byte offset 512 and at successive locations in the file, each a multiple of two of the previous location" and "Hexadecimal: 89 48 44 46 0d 0a 1a 0a". Fetched 2026-11-24.
- **Sources:** https://support.hdfgroup.org/documentation/hdf5/latest/_f_m_t3.html
- **Proposed text:** \| HDF5 \| `\x89HDF\r\n\x1a\n` (hex 89 48 44 46 0d 0a 1a 0a) at offset 0, or at offset 512, 1024, 2048 and each further doubling when the file has a user block **[L]** (HDF5 file format specification 3.0, 2026-11-24) \| Legacy Keras `.h5`. The sniffer checks all of these offsets up to a fixed limit. A signature found at a non-zero offset is reported and the file is flagged as a possible polyglot. \|

### B-09 · misleading · medium · `02-model-format-landscape.md`

- **Section:** 2. Recognising a file by its bytes
- **Quote:** \| ZIP container \| `PK\x03\x04` \|
- **What is true:** `PK\x03\x04` at offset 0 is what PyTorch itself checks, but a ZIP archive is defined by its end-of-central-directory record, and general ZIP readers (Python `zipfile`, used for `.keras` and `.npz`) accept archives with other bytes in front. A file can therefore pass another format's offset-0 signature and still open as a ZIP in the consuming library.
- **Evidence:** torch/serialization.py lines 430-436 and 439: "This is a stricter implementation than zipfile.is_zipfile(). zipfile.is_zipfile() is True if the magic number appears anywhere in the binary." and `local_header_magic_number = b"PK\x03\x04"`. PKWARE APPNOTE 4.3.1: "A ZIP file MUST contain an \"end of central directory record\"." Fetched 2026-11-24.
- **Sources:** https://raw.githubusercontent.com/pytorch/pytorch/main/torch/serialization.py, https://pkware.cachefly.net/webdocs/casestudies/APPNOTE.TXT
- **Proposed text:** \| ZIP container \| `PK\x03\x04` at offset 0 **[L]** (the check PyTorch uses, 2026-11-24). In addition the sniffer looks for an end-of-central-directory record (`PK\x05\x06`) in the last 64 KiB of every file: a file that has one but does not start with `PK\x03\x04` is reported as a possible polyglot, because general ZIP readers open such files **[L]** (torch/serialization.py comment; ZIP APPNOTE 4.3.1) \|

### B-10 · misleading · medium · `02-model-format-landscape.md`

- **Section:** 2. Recognising a file by its bytes
- **Quote:** Look at member names without extracting: `data.pkl` means a PyTorch checkpoint, `.npy` members mean `.npz`, `config.json` plus `model.weights.h5` means Keras v3
- **What is true:** In a PyTorch ZIP the member is `<archive name>/data.pkl`, not `data.pkl` at the root, and a TorchScript archive also contains `data.pkl`. PyTorch tells TorchScript apart by the presence of `constants.pkl` (and a `code/` folder). Keras v3 archives hold `config.json`, `metadata.json` and `model.weights.h5` (confirmed).
- **Evidence:** First ZIP member of a real PyTorch file (hexgrad/Kokoro-82M voices/af_heart.pt, first 256 bytes read 2026-11-24): `af_heart/data.pkl`. torch/serialization.py line 2257-2258: `def _is_torchscript_zip(zip_file): return "constants.pkl" in zip_file.get_all_records()`. torch/csrc/jit/docs/serialization.md lines 37-44 list `code/`, `data.pkl`, `constants.pkl`. keras/src/saving/saving_lib.py lines 44-47: `_CONFIG_FILENAME = "config.json"`, `_METADATA_FILENAME = "metadata.json"`, `_VARS_FNAME_H5 = f"{_VARS_FNAME}.h5"` with `_VARS_FNAME = "model.weights"`.
- **Sources:** https://raw.githubusercontent.com/pytorch/pytorch/main/torch/serialization.py, https://raw.githubusercontent.com/pytorch/pytorch/main/torch/csrc/jit/docs/serialization.md, https://raw.githubusercontent.com/keras-team/keras/master/keras/src/saving/saving_lib.py, https://huggingface.co/hexgrad/Kokoro-82M/resolve/main/voices/af_heart.pt
- **Proposed text:** Look at member names without extracting **[L]** (PyTorch and Keras sources and a real file, 2026-11-24): a member whose name ends in `/data.pkl` (it sits one folder down, for example `archive/data.pkl`) means a PyTorch pickle archive; if `constants.pkl` or a `code/` folder is also present it is TorchScript; `.npy` members mean `.npz`; `config.json` plus `metadata.json` plus `model.weights.h5` at the root means Keras v3

### B-11 · missing · medium · `04-automatic-detection-and-tagging.md`

- **Section:** 3. Stage 0: acquire safely
- **Quote:** \| Layout \| All offsets inside the file; no overlapping tensor ranges, the rule the `.nexus` writer already enforces **[R]** \| Out-of-bounds reads \|
- **What is true:** For safetensors the specification demands more than "inside the file and not overlapping": the tensor ranges must cover the whole byte buffer with no holes, the file must end exactly at the end of the buffer, and duplicate JSON keys are disallowed. The specification gives the reason: it prevents polyglot files. Without these checks a safetensors file with a second format appended passes.
- **Evidence:** safetensors README lines 85 and 100-101: "Duplicate keys are disallowed. Not all parsers may respect this." and "The byte buffer needs to be entirely indexed, and cannot contain holes. This prevents the creation of polyglot files." safetensors/src/tensor.rs lines 493-494: `if buffer_end + N_LEN + n != buffer_len { return Err(SafeTensorError::MetadataIncompleteBuffer); }`. Fetched 2026-11-24.
- **Sources:** https://raw.githubusercontent.com/huggingface/safetensors/main/README.md, https://raw.githubusercontent.com/huggingface/safetensors/main/safetensors/src/tensor.rs
- **Proposed text:** \| Layout \| All offsets inside the file; no overlapping tensor ranges, the rule the `.nexus` writer already enforces **[R]**. For safetensors also: tensor ranges cover the data buffer completely with no holes, the file ends exactly where the buffer ends, and a header with a duplicate JSON key is rejected **[L]** (safetensors README and tensor.rs, 2026-11-24). Trailing bytes after the last tensor of any format are reported. \| Out-of-bounds reads, polyglot files, parser disagreement \|

### B-13 · contradiction · medium · `02-model-format-landscape.md`

- **Section:** 8. What "supported" must mean before the word is used
- **Quote:** The parser is memory-safe, bounded in time and memory, fuzzed, and never follows a path outside the model folder.
- **What is true:** This disagrees with page 04 section 3, which allows a link to be followed when its target "stays inside the same approved root", and with the Hub cache layout, where every file in a snapshot folder is a link to a path outside that folder. The same conflict affects "external references confined to the model's own folder" (page 02 section 1.2 rule 2 and page 04 section 3): an ONNX file and its external-data file in a Hub cache both resolve into `blobs/`.
- **Evidence:** Page 04 section 3: "A symbolic link or junction is followed only when its resolved target stays inside the same approved root." Page 02 section 8: "never follows a path outside the model folder". Hub cache guide line 166: `README.md -> ../../blobs/d7edf6bd2a681fb0175f7735299831ee1b22b812`. ONNX ExternalData.md: `"location"` is a "file path relative to the filesystem directory where the ONNX protobuf model was stored".
- **Sources:** https://raw.githubusercontent.com/huggingface/huggingface_hub/main/docs/source/en/guides/manage-cache.md, https://raw.githubusercontent.com/onnx/onnx/main/docs/ExternalData.md
- **Proposed text:** The parser is memory-safe, bounded in time and memory, fuzzed, and never follows a path outside the approved root (page 04, section 3). An external reference inside a model file is checked in two steps: the *written* path must be a plain relative name with no `..`, no absolute path and no drive or scheme, resolved against the folder the model file was listed in; the *resolved* target, after links, must stay inside the approved root.

### B-14 · misleading · medium · `02-model-format-landscape.md`

- **Section:** 6. GGUF in detail
- **Quote:** **Required keys.** `general.architecture`, `general.quantization_version`, `general.alignment`.
- **What is true:** The specification lists the three under "Required" but in the same lines says `general.quantization_version` is not required for unquantised models and that writers may omit `general.alignment` (assume 32). Real files omit `general.alignment`. A detector that rejects a file for a missing key would reject valid files.
- **Evidence:** GGUF spec lines 389-390: "Not required if the model is not quantized (i.e. no tensors are quantized)." and "Some writers may not write the alignment. If the alignment is **not** specified, assume it is `32`." Real file city96/FLUX.1-schnell-gguf (read 2026-11-24) has 3 key-values in total: general.architecture, general.quantization_version, general.file_type. llama.cpp gguf.cpp line 612: `ctx->alignment = alignment_idx == -1 ? GGUF_DEFAULT_ALIGNMENT : gguf_get_val_u32(ctx, alignment_idx);`.
- **Sources:** https://raw.githubusercontent.com/ggml-org/ggml/master/docs/gguf.md, https://raw.githubusercontent.com/ggml-org/llama.cpp/master/ggml/src/gguf.cpp, https://huggingface.co/city96/FLUX.1-schnell-gguf/resolve/main/flux1-schnell-Q4_K_S.gguf
- **Proposed text:** **Keys listed as required.** `general.architecture`; `general.quantization_version` (only when a tensor is quantised); `general.alignment` (writers may omit it, the reader then assumes 32). Real files omit `general.alignment`, so the detector must not reject a file for a missing key; a missing `general.architecture` gives the tag unknown **[L]** (GGUF specification, llama.cpp gguf.cpp and a real file, 2026-11-24).

### B-15 · misleading · medium · `02-model-format-landscape.md`

- **Section:** 6. GGUF in detail
- **Quote:** padding to `general.alignment` (a multiple of 8, default 32)
- **What is true:** Two sources disagree: the specification says a multiple of 8; the reference reader in llama.cpp rejects any alignment that is not a power of two. By the plan's own rule the stricter reading applies. The reader also takes the type as uint32 only.
- **Evidence:** GGUF spec line 390: "it must be a multiple of 8". llama.cpp ggml/src/gguf.cpp lines 614-615: `if (ctx->alignment == 0 \|\| (ctx->alignment & (ctx->alignment - 1)) != 0) { GGML_LOG_ERROR("%s: alignment %zu is not a power of 2\n", ...` and line 605 requires `GGUF_TYPE_UINT32`. gguf-py constants.py line 12: `GGUF_DEFAULT_ALIGNMENT = 32`. Fetched 2026-11-24.
- **Sources:** https://raw.githubusercontent.com/ggml-org/ggml/master/docs/gguf.md, https://raw.githubusercontent.com/ggml-org/llama.cpp/master/ggml/src/gguf.cpp, https://raw.githubusercontent.com/ggml-org/llama.cpp/master/gguf-py/gguf/constants.py
- **Proposed text:** padding to `general.alignment` (default 32; the specification says a multiple of 8, the llama.cpp reader accepts only a non-zero power of two of type uint32; NEXUS uses the stricter reading and also applies an upper cap **[L]**, 2026-11-24)

### B-17 · missing · medium · `02-model-format-landscape.md`

- **Section:** 6. GGUF in detail
- **Quote:** key-value metadata; tensor descriptors; padding to
- **What is true:** The file-structure paragraph leaves out the limits and conventions a tensor-table parser needs: a tensor name is at most 64 bytes, a tensor has at most 4 dimensions, dimensions are written in reverse of the PyTorch order, a metadata key is at most 65535 bytes of ASCII, tensor offsets are relative to the start of the data section and must be multiples of the alignment, and a big-endian file cannot be told from its header.
- **Evidence:** GGUF spec lines 263-266 and 312-329: key "must be at most 2^16-1/65535 bytes long"; tensor name "must be at most 64 bytes long"; n_dimensions "Currently at most 4"; "This offset is relative to `tensor_data`, not to the start of the file"; line 151: "At the time of writing, there is no way to determine if a model is big-endian". ggml.h: `#define GGML_MAX_DIMS 4`, `#define GGML_MAX_NAME 64`. gguf_writer.py line 272 writes `ti.shape[n_dims - 1 - j]`. Fetched 2026-11-24.
- **Sources:** https://raw.githubusercontent.com/ggml-org/ggml/master/docs/gguf.md, https://raw.githubusercontent.com/ggml-org/llama.cpp/master/gguf-py/gguf/gguf_writer.py, https://raw.githubusercontent.com/ggml-org/whisper.cpp/master/ggml/include/ggml.h
- **Proposed text:** Add after the file-structure paragraph: "**Limits and conventions a parser must apply [L]** (GGUF specification and llama.cpp sources, 2026-11-24): a metadata key is ASCII and at most 65535 bytes; a string has a 64-bit length; a tensor name is at most 64 bytes; a tensor has at most 4 dimensions; dimensions are stored in reverse of the PyTorch order; each tensor offset is relative to the start of the tensor-data section and must be a multiple of the alignment; a big-endian file is not marked in the header, so a version field that reads as 0x03000000 is reported as probably big-endian and not parsed."

### B-19 · overstated · medium · `02-model-format-landscape.md`

- **Section:** 6. GGUF in detail
- **Quote:** This lets a scanner group shards and pair sidecars before opening anything.
- **What is true:** The specification itself says the convention is not reliably parsable in the field, and real projector files do not carry the base model's name. Only the shard suffix is fixed by code. The file name is a hint; grouping must be confirmed from inside the files.
- **Evidence:** GGUF spec line 23: "It is not intended to be perfectly parsable in the field due to the diversity of existing gguf filenames." Real projector file name: `mmproj-model-f16.gguf` in ggml-org/gemma-3-4b-it-GGUF (no base name). llama.cpp src/llama.cpp line 545: `SPLIT_PATH_FORMAT = "%s-%05d-of-%05d.gguf"`. Fetched 2026-11-24.
- **Sources:** https://raw.githubusercontent.com/ggml-org/ggml/master/docs/gguf.md, https://raw.githubusercontent.com/ggml-org/llama.cpp/master/src/llama.cpp, https://huggingface.co/ggml-org/gemma-3-4b-it-GGUF/resolve/main/mmproj-model-f16.gguf
- **Proposed text:** This gives a scanner a first guess for grouping shards and pairing sidecars before opening anything. The specification says the convention is "not intended to be perfectly parsable in the field" **[L]**, and published projector files often have names such as `mmproj-model-f16.gguf` with no base name **[L]**; only the shard suffix `-NNNNN-of-NNNNN.gguf` is fixed by llama.cpp code **[L]** (2026-11-24). Every grouping is therefore confirmed from keys inside the files (page 04, section 4.1).

### B-21 · missing · medium · `04-automatic-detection-and-tagging.md`

- **Section:** 4.2 Declared metadata sources
- **Quote:** \| Ollama manifest \| Layer media types: model, projector, template, system, params, licence **[R]** \| declared \|
- **What is true:** The six types are what this repository reads (correct as [R]). Upstream Ollama defines more layer media types that a scanner will meet: `adapter`, `embed`, `prompt`, `messages`, `tensor`, `json` and `draft`. `adapter` matters for the "model plus adapter" group. Upstream also has a second manifest folder, `manifests-v2`, beside `manifests`. Blob file names are `sha256-<64 hex>` (confirmed).
- **Evidence:** Repository: crates/nexus-ollama/src/ollama.rs lines 32-37 define only `application/vnd.ollama.image.model`, `.template`, `.system`, `.params`, `.projector`, `.license`. Upstream ollama manifest/layer.go lines 22-31: `MediaTypeImageTensor = "application/vnd.ollama.image.tensor"`, `MediaTypeImageJSON`, `MediaTypeImageDraft`, `MediaTypeImageAdapter = "application/vnd.ollama.image.adapter"`, `MediaTypeImageEmbed`; server/images.go lines 840-880 handle `.adapter`, `.prompt`, `.messages`. manifest/paths.go lines 23-24 and 32: `legacyDirName = "manifests"`, `v2DirName = "manifests-v2"`, digest pattern `^sha256[:-][0-9a-fA-F]{64}$`. Fetched 2026-11-24.
- **Sources:** https://raw.githubusercontent.com/ollama/ollama/main/manifest/layer.go, https://raw.githubusercontent.com/ollama/ollama/main/server/images.go, https://raw.githubusercontent.com/ollama/ollama/main/manifest/paths.go
- **Proposed text:** \| Ollama manifest \| Layer media types read today: model, projector, template, system, params, licence **[R]**. Upstream also defines adapter, embed, prompt, messages, tensor, json and draft layers, and a second manifest folder `manifests-v2` **[L]** (ollama sources, 2026-11-24). An unknown media type is listed as an unknown layer, never guessed. An `adapter` layer feeds the model-plus-adapter group. \| declared \|

### B-22 · misleading · medium · `04-automatic-detection-and-tagging.md`

- **Section:** 5.1 Text models
- **Quote:** \| GGUF tensors named like `token_embd.weight`, `blk.N.attn_q.weight`, `output.weight` \| Decoder language model, role `llm` \|
- **What is true:** The names are confirmed, but `token_embd` and `blk.N.attn_q` are shared by encoder architectures in the same table (for example `bert`), so they do not prove a decoder. Encoder-decoder models use `enc.blk.N.*` and `dec.blk.N.*`. The decision needs `general.architecture` or the presence of an output head, not these two names alone.
- **Evidence:** gguf-py constants.py lines 1823, 1831, 1848: `MODEL_TENSOR.TOKEN_EMBD: "token_embd"`, `MODEL_TENSOR.OUTPUT: "output"`, `MODEL_TENSOR.ATTN_Q: "blk.{bid}.attn_q"`; lines 2088, 2106: `"dec.blk.{bid}.attn_q"`, `"enc.blk.{bid}.attn_q"`; the tensor list for `MODEL_ARCH.BERT` contains `MODEL_TENSOR.TOKEN_EMBD` and `MODEL_TENSOR.ATTN_Q`; `MODEL_ARCH.BERT: "bert"` (line 1640). Fetched 2026-11-24.
- **Sources:** https://raw.githubusercontent.com/ggml-org/llama.cpp/master/gguf-py/gguf/constants.py
- **Proposed text:** \| GGUF tensors named `token_embd.weight` and `blk.N.attn_q.weight` **[L]** (llama.cpp constants.py, 2026-11-24) \| A transformer text model. It is a decoder language model, role `llm`, only when an output head (`output.weight`, or a tied embedding stated by the architecture) is present and `general.architecture` is not an encoder family; encoder architectures such as `bert` use the same two names **[L]**. `enc.blk.N.*` together with `dec.blk.N.*` means an encoder-decoder model. \|

### B-23 · misleading · medium · `04-automatic-detection-and-tagging.md`

- **Section:** 5.3 Image generation
- **Quote:** \| Hint-block and zero-convolution key groups \| `controlnet` \|
- **What is true:** This describes only the original layout (`input_hint_block.*`, `zero_convs.*`, optionally under `control_model.`). ControlNet files in Diffusers layout, which are common on the Hub, have neither name: they use `controlnet_cond_embedding.*` and `controlnet_down_blocks.*`. Newer transformer control models use `controlnet_blocks.*`.
- **Evidence:** Real file lllyasviel/control_v11p_sd15_canny diffusion_pytorch_model.safetensors (header read 2026-11-24): keys `controlnet_cond_embedding.conv_in.weight` [16, 3, 3, 3], `controlnet_down_blocks.0.weight` [320, 320, 1, 1]; no `input_hint_block` or `zero_convs` key. ComfyUI comfy/controlnet.py lines 741 and 809: `if "controlnet_cond_embedding.conv_in.weight" in controlnet_data: #diffusers format` and `pth_key = 'control_model.zero_convs.0.0.weight'`; line 443 `input_hint_block.0.weight`; line 791 `"controlnet_blocks.0.weight"`.
- **Sources:** https://huggingface.co/lllyasviel/control_v11p_sd15_canny/resolve/main/diffusion_pytorch_model.safetensors, https://raw.githubusercontent.com/comfyanonymous/ComfyUI/master/comfy/controlnet.py
- **Proposed text:** \| Original layout: `input_hint_block.*` and `zero_convs.*` (sometimes under `control_model.`). Diffusers layout: `controlnet_cond_embedding.*` and `controlnet_down_blocks.*`. Transformer control models: `controlnet_blocks.*` **[L]** (ComfyUI controlnet.py and a real file, 2026-11-24) \| `controlnet`; the channel count of the first hint convolution gives the number of hint channels \|

### B-24 · misleading · medium · `04-automatic-detection-and-tagging.md`

- **Section:** 5.3 Image generation
- **Quote:** \| Encoder and decoder convolution stacks with quantisation convolutions \| `vae`; the decoder's input channels give the latent size \|
- **What is true:** `quant_conv` and `post_quant_conv` are present in the first- and second-generation autoencoders (confirmed on real files) but are optional in the Diffusers autoencoder class, and reference detection code keys on `decoder.conv_in.weight`, not on the quantisation convolutions. A rule that requires them will miss newer autoencoders. The latent channel count is dimension 1 of `decoder.conv_in.weight` (confirmed: 4).
- **Evidence:** Real file stabilityai/sdxl-vae sdxl_vae.safetensors (read 2026-11-24): `quant_conv.bias [8]`, `post_quant_conv.weight [4, 4, 1, 1]`, `decoder.conv_in.weight [512, 4, 3, 3]`. diffusers autoencoder_kl.py lines 95-96 and 126: `use_quant_conv: bool = True, use_post_quant_conv: bool = True` and `self.quant_conv = nn.Conv2d(...) if use_quant_conv else None`. ComfyUI comfy/sd.py lines 657-660: `elif "decoder.conv_in.weight" in sd: ... self.latent_channels = ddconfig['z_channels'] = sd["decoder.conv_in.weight"].shape[1]`.
- **Sources:** https://huggingface.co/stabilityai/sdxl-vae/resolve/main/sdxl_vae.safetensors, https://raw.githubusercontent.com/huggingface/diffusers/main/src/diffusers/models/autoencoders/autoencoder_kl.py, https://raw.githubusercontent.com/comfyanonymous/ComfyUI/master/comfy/sd.py
- **Proposed text:** \| `encoder.*` and `decoder.*` convolution stacks with `decoder.conv_in.weight` present (alone, or under `first_stage_model.` or `vae.`); `quant_conv` and `post_quant_conv` are present in older autoencoders and absent in newer ones, so they are supporting evidence only **[L]** (real file, Diffusers and ComfyUI sources, 2026-11-24) \| `vae`; dimension 1 of `decoder.conv_in.weight` gives the latent channel count \|

### B-25 · misleading · medium · `04-automatic-detection-and-tagging.md`

- **Section:** 5.4 Speech
- **Quote:** \| A file of fixed-size vectors keyed by voice names \| `voice-pack` \|
- **What is true:** For the Kokoro family named on page 02, the official voice files are one PyTorch pickle archive per voice (`voices/<name>.pt`, a ZIP with `<name>/data.pkl`), so by the plan's own rules they are S2 and tier T4. The ONNX community repository ships one headerless `.bin` per voice, and the kokoro-onnx package loads a single combined file with `np.load`. Only the last is "keyed by voice names".
- **Evidence:** Hub file list of hexgrad/Kokoro-82M (2026-11-24): `kokoro-v1_0.pth`, `voices/af_alloy.pt`, `voices/af_heart.pt`, ... First bytes of voices/af_heart.pt: `50 4b 03 04`, first member `af_heart/data.pkl`. Hub file list of onnx-community/Kokoro-82M-v1.0-ONNX: `onnx/model.onnx`, `voices/af_heart.bin`. kokoro_onnx/__init__.py line 74: `self.voices: np.ndarray = np.load(voices_path)`.
- **Sources:** https://huggingface.co/api/models/hexgrad/Kokoro-82M, https://huggingface.co/hexgrad/Kokoro-82M/resolve/main/voices/af_heart.pt, https://huggingface.co/api/models/onnx-community/Kokoro-82M-v1.0-ONNX, https://raw.githubusercontent.com/thewh1teagle/kokoro-onnx/main/src/kokoro_onnx/__init__.py
- **Proposed text:** \| A voice-vector file next to a speech model. Three containers are seen for the same content **[L]** (Hub listings and file bytes, 2026-11-24): one PyTorch pickle archive per voice (`voices/<name>.pt`: S2, T4, convert before use), one headerless float `.bin` per voice (no signature: recognised only by folder and size), or one NumPy archive holding all voices keyed by name (read with pickle loading forbidden) \| `voice-pack` \|

### B-26 · missing · medium · `02-model-format-landscape.md`

- **Section:** 2. Recognising a file by its bytes
- **Quote:** \| Pickle stream \| First byte `0x80` followed by the protocol number for protocol 2 and later \| Older protocols have no reliable signature \|
- **What is true:** The row is correct for a bare pickle (confirmed). Two common pickle carriers are not covered by any row: joblib files are often compressed, so the first bytes are a compressor prefix and not `0x80`; and the oldest PyTorch checkpoints are tar archives, which PyTorch can only load with unsafe unpickling. Both would fall through to "unknown" instead of S2.
- **Evidence:** cpython Lib/pickle.py line 151 and 516: `PROTO = b'\x80'  # identify pickle protocol` and `self.write(PROTO + pack("<B", self.proto))`. joblib/compressor.py lines 38-44: `_ZFILE_PREFIX = b"ZF"`, `_ZLIB_PREFIX = b"\x78"`, `_GZIP_PREFIX = b"\x1f\x8b"`, `_BZ2_PREFIX = b"BZ"`, `_XZ_PREFIX = b"\xfd\x37\x7a\x58\x5a"`, `_LZMA_PREFIX = b"\x5d\x00"`, `_LZ4_PREFIX = b"\x04\x22\x4d\x18"`. torch/serialization.py lines 1741-1748: `tarfile.open(fileobj=f, mode="r:", format=tarfile.PAX_FORMAT)` and "Cannot use ``weights_only=True`` with files saved in the legacy .tar format." scikit-learn model_persistence.rst lines 33-38: joblib is a "Pickle based format" where "Loading can execute arbitrary code". Fetched 2026-11-24.
- **Sources:** https://raw.githubusercontent.com/python/cpython/main/Lib/pickle.py, https://raw.githubusercontent.com/joblib/joblib/main/joblib/compressor.py, https://raw.githubusercontent.com/pytorch/pytorch/main/torch/serialization.py, https://raw.githubusercontent.com/scikit-learn/scikit-learn/main/doc/model_persistence.rst
- **Proposed text:** \| Pickle stream \| First byte `0x80` followed by the protocol number for protocol 2 and later **[L]** (cpython pickle.py, 2026-11-24) \| Older protocols have no reliable signature \| \| Compressed pickle (joblib) \| A compressor prefix at offset 0: `ZF`, `0x78` (zlib), `1f 8b` (gzip), `BZ`, `fd 37 7a 58 5a` (xz), `5d 00` (lzma), `04 22 4d 18` (lz4) **[L]** (joblib compressor.py) \| The file is not decompressed. A compressed file with a `.pkl`, `.joblib` or `.sav` name is treated as S2. \| \| Legacy PyTorch tar checkpoint \| A tar archive (`ustar` at offset 257) with members `storages`, `tensors`, `pickle` **[L]** for the tar path in torch/serialization.py; member names **[K]** \| S2. PyTorch cannot load it in weights-only mode **[L]**. \|

### B-27 · missing · medium · `02-model-format-landscape.md`

- **Section:** 4. Number encodings
- **Quote:** \| GGML K-quants and I-quants \| Q2_K to Q6_K, IQ1 to IQ4 variants \| none (the Python prototype reads Q4_K **[R]**) \| Passthrough first. A decoder per type is a separate, tested task. \|
- **What is true:** The table is behind the current GGML type list. As of 2026-11-24 the specification and llama.cpp also define Q8_1 (9), Q8_K (15), MXFP4 (39), NVFP4 (40), Q1_0 (41), Q2_0 (42) and F8_E4M3 (43), besides the listed families; TQ1_0 (34) and TQ2_0 (35) are confirmed. Ids 4, 5, 31-33 and 36-38 are removed and must be rejected, not guessed. A passthrough store needs the block size of every id, so an unknown id cannot be stored blindly.
- **Evidence:** GGUF spec enum ggml_type: `GGML_TYPE_Q8_1 = 9`, `GGML_TYPE_Q8_K = 15`, `GGML_TYPE_IQ1_M = 29`, `GGML_TYPE_BF16 = 30`, `GGML_TYPE_TQ1_0 = 34`, `GGML_TYPE_TQ2_0 = 35`, `GGML_TYPE_MXFP4 = 39, // MXFP4 (1 block)`, `GGML_TYPE_NVFP4 = 40`, `GGML_TYPE_Q1_0 = 41`, `GGML_TYPE_Q2_0 = 42`, `GGML_TYPE_F8_E4M3 = 43`; "// GGML_TYPE_Q4_2 = 4, support has been removed". gguf-py constants.py GGMLQuantizationType has the same ids. Fetched 2026-11-24.
- **Sources:** https://raw.githubusercontent.com/ggml-org/ggml/master/docs/gguf.md, https://raw.githubusercontent.com/ggml-org/llama.cpp/master/gguf-py/gguf/constants.py
- **Proposed text:** \| GGML K-quants and I-quants \| Q2_K to Q6_K, Q8_K, IQ1_S, IQ1_M, IQ2_XXS, IQ2_XS, IQ2_S, IQ3_XXS, IQ3_S, IQ4_NL, IQ4_XS **[L]** \| none (the Python prototype reads Q4_K **[R]**) \| Passthrough first. A decoder per type is a separate, tested task. \| \| GGML newer low-bit and float types \| MXFP4 (39), NVFP4 (40), Q1_0 (41), Q2_0 (42), F8_E4M3 (43), Q8_1 (9) **[L]** (GGUF specification and llama.cpp constants.py, 2026-11-24) \| none \| Passthrough only when the block size of the type id is known to the reader. An unknown or removed type id (4, 5, 31 to 33, 36 to 38) makes the file inspect-only: sizes cannot be checked, so nothing is packed. \|

### B-28 · stale · low · `02-model-format-landscape.md`

- **Section:** 6. GGUF in detail
- **Quote:** Enumerated values include all-F32, mostly-F16, Q4_0, Q4_1, Q8_0, Q5_0, Q5_1, Q2_K, Q3_K small, medium and large, Q4_K small and medium, Q5_K small and medium, Q6_K
- **What is true:** That is the list on the specification page (values 0 to 18). Current llama.cpp writes values up to 42: the IQ family (19 to 31), BF16 (32), TQ1_0 (36), TQ2_0 (37), MXFP4_MOE (38), NVFP4 (39), Q1_0 (40), Q2_0 (41), F8_E4M3 (42), and 1024 for "guessed". A detector with only 0 to 18 would label most recent low-bit files unknown.
- **Evidence:** gguf-py constants.py class LlamaFileType: `MOSTLY_IQ2_XXS = 19` ... `MOSTLY_IQ1_M = 31`, `MOSTLY_BF16 = 32`, `MOSTLY_TQ1_0 = 36`, `MOSTLY_TQ2_0 = 37`, `MOSTLY_MXFP4_MOE = 38`, `MOSTLY_NVFP4 = 39`, `MOSTLY_Q1_0 = 40`, `MOSTLY_Q2_0 = 41`, `MOSTLY_F8_E4M3 = 42`, `GUESSED = 1024 # not specified in the model file`. Spec lines 414-432 stop at `MOSTLY_Q6_K = 18`. Fetched 2026-11-24.
- **Sources:** https://raw.githubusercontent.com/ggml-org/llama.cpp/master/gguf-py/gguf/constants.py, https://raw.githubusercontent.com/ggml-org/ggml/master/docs/gguf.md
- **Proposed text:** Enumerated values on the specification page run from 0 to 18: all-F32, mostly-F16, Q4_0, Q4_1, Q8_0, Q5_0, Q5_1, Q2_K, Q3_K small, medium and large, Q4_K small and medium, Q5_K small and medium, Q6_K. llama.cpp defines further values up to 42 (the IQ family 19 to 31, BF16 32, TQ1_0 36, TQ2_0 37, MXFP4 38, NVFP4 39, Q1_0 40, Q2_0 41, F8_E4M3 42) and 1024 for "guessed" **[L]** (llama.cpp constants.py, 2026-11-24). The value is a declared label; the real encoding is read per tensor from the tensor table.

### B-29 · missing · low · `02-model-format-landscape.md`

- **Section:** 6. GGUF in detail
- **Quote:** **Architectures named on the page:** llama, mpt, gptneox, gptj, gpt2, bloom, falcon, mamba, rwkv.
- **What is true:** The list is correct for the specification page. The page also states architecture names contain only `[a-z0-9]+`, but llama.cpp uses names with hyphens and underscores (`modern-bert`, `nomic-bert-moe`, `command-r`, `hrm_text`), projector files use `clip`, and image converters use `flux`, `sd1`, `sdxl`, `sd3`, `wan` and others. A validator built on the specification's character rule would reject real files.
- **Evidence:** GGUF spec line 379: "All lowercase ASCII, with only `[a-z0-9]+` characters allowed." gguf-py constants.py lines 1627-1700: `MODEL_ARCH.MMPROJ: "clip"`, `MODEL_ARCH.MODERN_BERT: "modern-bert"`, `MODEL_ARCH.NOMIC_BERT_MOE: "nomic-bert-moe"`, `MODEL_ARCH.HRM_TEXT: "hrm_text"`, `MODEL_ARCH.COMMAND_R: "command-r"`. ComfyUI-GGUF tools/convert.py: `arch = "flux"`, `arch = "sd3"`, `arch = "sdxl"`, `arch = "sd1"`, `arch = "wan"`. Fetched 2026-11-24.
- **Sources:** https://raw.githubusercontent.com/ggml-org/ggml/master/docs/gguf.md, https://raw.githubusercontent.com/ggml-org/llama.cpp/master/gguf-py/gguf/constants.py, https://raw.githubusercontent.com/city96/ComfyUI-GGUF/main/tools/convert.py
- **Proposed text:** **Architectures named on the page:** llama, mpt, gptneox, gptj, gpt2, bloom, falcon, mamba, rwkv. The page limits names to `[a-z0-9]+`, but llama.cpp uses well over a hundred names, some with `-` or `_` (`modern-bert`, `nomic-bert-moe`, `hrm_text`), uses `clip` for projector files, and image converters write `flux`, `sd1`, `sdxl`, `sd3`, `wan` and others **[L]** (llama.cpp constants.py, ComfyUI-GGUF convert.py, 2026-11-24). The detector accepts `[a-z0-9_-]` up to a length cap and treats any name outside its own table as unknown.

### B-38 · overstated · low · `04-automatic-detection-and-tagging.md`

- **Section:** 6. Stage 4: the rule pack
- **Quote:** { "layer": "base", "value": "first-generation" }
- **What is true:** A 768-wide cross-attention key under the diffusion-model prefix does not single out the first-generation base at confidence 0.97. Reference tables list other models with the same width: an image-to-3D model and the instruction-edit variant, both with 8 input channels. The key `input_blocks.1.1...` is also absent in the extra-large generation (its first attention block is `input_blocks.4.1`), which shows that block positions are family-specific. The example needs an input-channel condition.
- **Evidence:** ComfyUI supported_models.py: `class SD15 ... "context_dim": 768`; `class Stable_Zero123 ... "context_dim": 768 ... "in_channels": 8`; `class SD15_instructpix2pix(SD15) ... "context_dim": 768 ... "in_channels": 8`. Real headers (2026-11-24): SD 1.5 `model.diffusion_model.input_blocks.0.0.weight [320, 4, 3, 3]`; SDXL has no key matching `input_blocks.1.1.transformer` and has `input_blocks.4.1.transformer_blocks.0.attn2.to_k.weight [640, 2048]`.
- **Sources:** https://raw.githubusercontent.com/comfyanonymous/ComfyUI/master/comfy/supported_models.py, https://huggingface.co/stabilityai/stable-diffusion-xl-base-1.0/resolve/main/sd_xl_base_1.0.safetensors
- **Proposed text:** Add a second condition to the example and lower the stated confidence: `"shape_at_2": { "key": "model.diffusion_model.input_blocks.0.0.weight", "axis": 1, "equals": 4 }` and `"confidence": 0.9`, with the note: "768-wide cross-attention alone is shared by other models (an image-to-3D model and the instruction-edit variant, both with 8 input channels) **[L]** (ComfyUI supported_models.py, 2026-11-24), so the rule also requires 4 input channels. Block positions differ per family, so each family needs its own key."

### B-12 · confirmed · medium · `04-automatic-detection-and-tagging.md`

- **Section:** 3. Stage 0: acquire safely
- **Quote:** The Hub download cache stores files as links into a sibling `blobs` folder **[K]**, so "never follow" would miss them, and "always follow" would escape the root.
- **What is true:** Confirmed, with three details an implementer needs. Links are relative (`../../blobs/<hash>`), so the target is outside the `snapshots/<revision>` folder. Where symbolic links are not available (common on Windows) the files are real files in `snapshots/` and there is no `blobs` use. With Xet storage the `blobs/<etag>` entry can itself be a link to `<CACHE_DIR>/blobs/<prefix>/<xet_hash>`, which is outside the `models--org--name` folder.
- **Evidence:** huggingface_hub manage-cache guide lines 166-167: `README.md -> ../../blobs/d7edf6bd2a681fb0175f7735299831ee1b22b812`; lines 187-189: "symlinks are not supported on all machines. This is a known limitation especially on Windows. When this is the case, `huggingface_hub` does not use the `blobs/` directory but directly stores the files in the `snapshots/` directory instead."; line 209: "A Xet file downloaded through `hf_xet` is stored once at `<CACHE_DIR>/blobs/<prefix>/<xet_hash>`, and the repo's `blobs/<etag>` entry is a relative symlink to it." Fetched 2026-11-24.
- **Sources:** https://raw.githubusercontent.com/huggingface/huggingface_hub/main/docs/source/en/guides/manage-cache.md
- **Proposed text:** The Hub download cache stores files in `snapshots/<revision>/` as relative links (`../../blobs/<hash>`) **[L]** (huggingface_hub cache guide, 2026-11-24), so "never follow" would miss them, and "always follow" would escape the root. Three cases must be handled: where links are unavailable (common on Windows) the snapshot holds real files and no `blobs` entry; with Xet storage a `blobs/<etag>` entry may itself be a link to `<cache>/blobs/<prefix>/<hash>` outside the `models--org--name` folder; so the approved root for a Hub cache must be the cache folder itself, never a single snapshot folder, and a chain of links is followed only while every hop stays inside that root.

### B-16 · confirmed · medium · `02-model-format-landscape.md`

- **Section:** 6. GGUF in detail
- **Quote:** **Not confirmed on that page:** `general.type` and `adapter.type`, which current llama.cpp tooling uses to mark adapters and projectors **[K]**.
- **What is true:** Confirmed in current llama.cpp, with one correction for projectors. Adapters: `general.type` = `adapter` and `adapter.type` = `lora` are enforced by the loader. Projectors: the current converter writes `general.type` = `mmproj`, but published projector files exist without `general.type`; what they all carry is `general.architecture` = `clip` plus `clip.*` keys (`clip.projector_type`, `clip.has_vision_encoder`, `clip.has_audio_encoder`) and tensors named `v.*`, `a.*` and `mm.*`.
- **Evidence:** gguf-py constants.py: `TYPE = "general.type"` (line 23), `TYPE = "adapter.type"` (448), `class GGUFType: MODEL = "model"; ADAPTER = "adapter"; IMATRIX = "imatrix"; MMPROJ = "mmproj"` (603-607), `MODEL_ARCH.MMPROJ: "clip"` (1627). llama-adapter.cpp lines 206-218: `expect general.type to be 'adapter'` and `expect adapter.type to be 'lora'`. conversion/base.py line 3279: `self.gguf_writer.add_type(gguf.GGUFType.MMPROJ)`. Real file ggml-org/gemma-3-4b-it-GGUF mmproj-model-f16.gguf (read 2026-11-24): 16 keys, no general.type; `general.architecture = clip`, `clip.projector_type = gemma3`, `clip.has_vision_encoder = True`; tensors `mm.input_projection.weight`, `v.patch_embd.weight`.
- **Sources:** https://raw.githubusercontent.com/ggml-org/llama.cpp/master/gguf-py/gguf/constants.py, https://raw.githubusercontent.com/ggml-org/llama.cpp/master/src/llama-adapter.cpp, https://raw.githubusercontent.com/ggml-org/llama.cpp/master/conversion/base.py, https://huggingface.co/ggml-org/gemma-3-4b-it-GGUF/resolve/main/mmproj-model-f16.gguf
- **Proposed text:** **Not on the specification page, confirmed in llama.cpp sources [L] (2026-11-24):** `general.type` takes `model`, `adapter`, `imatrix` or `mmproj`. An adapter has `general.type` = `adapter` and `adapter.type` = `lora` (plus `adapter.lora.alpha`); the loader refuses anything else. A projector is recognised by `general.architecture` = `clip` together with `clip.*` keys (`clip.projector_type`, `clip.has_vision_encoder`, `clip.has_audio_encoder`) and tensors named `v.*`, `a.*`, `mm.*`; newer files also carry `general.type` = `mmproj`, older published files do not, so `general.type` alone is not a reliable projector test.

### B-18 · confirmed · medium · `02-model-format-landscape.md`

- **Section:** 6. GGUF in detail
- **Quote:** **Tokenizer keys** (summary): `tokenizer.ggml.model`, `tokens`, `scores`, `token_type`, `merges`, `added_tokens`, special token ids, `tokenizer.huggingface.json`, `tokenizer.chat_template`.
- **What is true:** All listed keys are on the specification page (the "summary" caveat can be dropped). One addition matters for security: current llama.cpp also defines named templates, `tokenizer.chat_template.{name}` and the list `tokenizer.chat_templates`. Each is further untrusted Jinja text and must get the same handling as `tokenizer.chat_template`.
- **Evidence:** GGUF spec lines 686-716 list `tokenizer.ggml.model`, `.tokens`, `.scores`, `.token_type`, `.merges`, `.added_tokens`, `bos_token_id` to `padding_token_id`, `tokenizer.huggingface.json`, and "`tokenizer.chat_template : string`: a Jinja template that specifies the input format expected by the model". gguf-py constants.py lines 423-425: `CHAT_TEMPLATE = "tokenizer.chat_template"`, `CHAT_TEMPLATE_N = "tokenizer.chat_template.{name}"`, `CHAT_TEMPLATES = "tokenizer.chat_templates"`. Fetched 2026-11-24.
- **Sources:** https://raw.githubusercontent.com/ggml-org/ggml/master/docs/gguf.md, https://raw.githubusercontent.com/ggml-org/llama.cpp/master/gguf-py/gguf/constants.py
- **Proposed text:** **Tokenizer keys [L]** (2026-11-24): `tokenizer.ggml.model`, `tokens`, `scores`, `token_type`, `merges`, `added_tokens`, special token ids (`bos_token_id`, `eos_token_id`, `unknown_token_id`, `separator_token_id`, `padding_token_id`), `tokenizer.huggingface.json`, `tokenizer.chat_template`. Not on the specification page but defined in llama.cpp: `tokenizer.chat_templates` (a list of names) and `tokenizer.chat_template.{name}` (one named template each). Every one of these is untrusted template text (page 08).

### B-30 · confirmed · medium · `02-model-format-landscape.md`

- **Section:** 2. Recognising a file by its bytes
- **Quote:** \| safetensors \| No magic. First 8 bytes are a little-endian length N, followed by N bytes of JSON starting with `{` \| Reject an N above a fixed cap before allocating \|
- **What is true:** Confirmed against the specification and the reference parser, with exact values: N is an unsigned 64-bit little-endian integer; the header must begin with `{` (0x7B) and may be padded at the end with spaces (0x20); the reference parser rejects N above 100,000,000 bytes; `__metadata__` is a string-to-string map only; tensor entries have `dtype`, `shape` and `data_offsets` relative to the start of the byte buffer.
- **Evidence:** safetensors README lines 76-83: "8 bytes: `N`, an unsigned little-endian 64-bit integer, containing the size of the header"; "The header data MUST begin with a `{` character (0x7B)."; "The header data MAY be trailing padded with whitespace (0x20)."; "A special key `__metadata__` is allowed to contain free form string-to-string map. Arbitrary JSON is not allowed, all values must be strings." tensor.rs line 11: `const MAX_HEADER_SIZE: usize = 100_000_000;`. Real files checked 2026-11-24 (for example v1-5-pruned-emaonly.safetensors: first 8 bytes `1c63020000000000`, byte 8 `{`).
- **Sources:** https://raw.githubusercontent.com/huggingface/safetensors/main/README.md, https://raw.githubusercontent.com/huggingface/safetensors/main/safetensors/src/tensor.rs
- **Proposed text:** \| safetensors \| No magic. First 8 bytes are an unsigned 64-bit little-endian length N, followed by N bytes of UTF-8 JSON that must start with `{` (0x7B) and may end with space padding (0x20) **[L]** (safetensors README and tensor.rs, 2026-11-24) \| Reject an N above a fixed cap before allocating. The reference parser's cap is 100,000,000 bytes **[L]**; the NEXUS cap of 64 MiB (page 04) is stricter, so a valid file with a larger header is reported as "header over NEXUS limit", not as malformed. `__metadata__` values are strings only. \|

### B-31 · confirmed · medium · `02-model-format-landscape.md`

- **Section:** 2. Recognising a file by its bytes
- **Quote:** \| Legacy GGML family \| 4-byte magics `ggml`, `ggmf`, `ggjt`, and `ggla` for adapters, stored little-endian so they appear reversed in a hex dump \|
- **What is true:** Confirmed for `ggml` and `ggla` with values, and for whisper.cpp on a real file: the magic is the 32-bit value 0x67676d6c, so the file starts with bytes 6c 6d 67 67 (`lmgg`). `ggmf` and `ggjt` are named as predecessor formats in the GGUF specification; their numeric values were not found in a current source. whisper.cpp files share the unversioned `ggml` magic with the oldest language-model files, so the magic alone does not say which kind it is.
- **Evidence:** whisper.cpp ggml.h line 43: `#define GGML_FILE_MAGIC   0x67676d6c // "ggml"`; whisper.cpp src/whisper.cpp lines 1506-1528 read magic, then `n_vocab`, ..., `n_mels`, `ftype`. First 16 bytes of ggerganov/whisper.cpp ggml-tiny.bin (2026-11-24): `6c 6d 67 67 99 ca 00 00 dc 05 00 00 80 01 00 00` (0xca99 = 51865). llama.h line 41: `#define LLAMA_FILE_MAGIC_GGLA 0x67676c61u // 'ggla'`. GGUF spec line 5: "It is a successor file format to GGML, GGMF and GGJT".
- **Sources:** https://raw.githubusercontent.com/ggml-org/whisper.cpp/master/ggml/include/ggml.h, https://raw.githubusercontent.com/ggml-org/whisper.cpp/master/src/whisper.cpp, https://huggingface.co/ggerganov/whisper.cpp/resolve/main/ggml-tiny.bin, https://raw.githubusercontent.com/ggml-org/llama.cpp/master/include/llama.h, https://raw.githubusercontent.com/ggml-org/ggml/master/docs/gguf.md
- **Proposed text:** \| Legacy GGML family \| A 32-bit little-endian magic: `ggml` = 0x67676d6c, so the file starts with bytes `6c 6d 67 67` (`lmgg`) **[L]**; `ggla` = 0x67676c61 for adapters **[L]**; `ggmf` and `ggjt` are named in the GGUF specification as predecessors **[L]**, their values are **[K]** (2026-11-24) \| Pre-GGUF. Also the container of whisper.cpp model files **[L]**: after the magic come 32-bit fields starting with the vocabulary size (51864, 51865 or 51866). The same unversioned `ggml` magic was used by the oldest language-model files, so the kind is decided from the fields that follow, with range checks, not from the magic. \|

### B-36 · confirmed · medium · `04-automatic-detection-and-tagging.md`

- **Section:** 4.2 Declared metadata sources
- **Quote:** \| safetensors `__metadata__` \| Free-form strings; some trainers write a model specification, a base-model version and a network module name **[K]** \| declared \|
- **What is true:** Confirmed, and the key names can be given. Stability ModelSpec keys all start with `modelspec.`: `sai_model_spec`, `architecture` (for example `stable-diffusion-xl-v1-base`, or `<base>/lora`), `implementation`, `title`, `resolution`, `prediction_type` (`v` or `epsilon`), `hash_sha256`, `license`, `merged_from`, `thumbnail` (an embedded data-URL image). kohya trainer keys start with `ss_`: `ss_base_model_version`, `ss_network_module`, `ss_network_dim`, `ss_network_alpha`, `ss_v2`, `ss_sd_model_name`; `ss_dataset_dirs`, `ss_tag_frequency` and `ss_datasets` hold local folder names and captions. `modelspec.prediction_type` is the declared source for the noise-prediction row in section 11.
- **Evidence:** Real header of stabilityai/stable-diffusion-xl-base-1.0 sd_xl_base_1.0.safetensors (read 2026-11-24): metadata keys `modelspec.architecture`, `modelspec.hash_sha256`, `modelspec.implementation`, `modelspec.prediction_type`, `modelspec.resolution`, `modelspec.sai_model_spec`, `modelspec.thumbnail`, `modelspec.title`, ... ModelSpec README line 87: "`prediction_type` \| **CAN** \| In Stable Diffusion, `v` or `epsilon`."; line 75: thumbnail "in data-image format". kohya sd-scripts train_network.py contains `"ss_base_model_version"`, `"ss_network_module"`, `"ss_dataset_dirs"`, `"ss_tag_frequency"`, `"ss_sd_model_name"`, `"ss_v2"`.
- **Sources:** https://huggingface.co/stabilityai/stable-diffusion-xl-base-1.0/resolve/main/sd_xl_base_1.0.safetensors, https://raw.githubusercontent.com/Stability-AI/ModelSpec/master/README.md, https://raw.githubusercontent.com/kohya-ss/sd-scripts/main/train_network.py, https://raw.githubusercontent.com/kohya-ss/sd-scripts/main/library/sai_model_spec.py
- **Proposed text:** \| safetensors `__metadata__` \| String-to-string map. Known key families **[L]** (ModelSpec README, kohya sd-scripts source and a real file, 2026-11-24): `modelspec.*` (`architecture`, `implementation`, `title`, `resolution`, `prediction_type`, `license`, `merged_from`, `hash_sha256`; `thumbnail` is an embedded image and is never decoded during tagging) and `ss_*` from kohya trainers (`ss_base_model_version`, `ss_network_module`, `ss_network_dim`, `ss_network_alpha`, `ss_v2`). `ss_dataset_dirs`, `ss_datasets`, `ss_tag_frequency`, `ss_sd_model_name` and similar hold local paths and captions and are never shown raw (page 08). Many files carry only `format`. \| declared \|

### B-37 · confirmed · medium · `02-model-format-landscape.md`

- **Section:** 3.4 Image-generation files
- **Quote:** \| All-in-one checkpoint (denoiser, autoencoder and text encoders together) \| safetensors, `.ckpt` \| Key prefixes for all three parts present \|
- **What is true:** Confirmed on real files, and the prefixes can be named. First generation: `model.diffusion_model.` (denoiser), `first_stage_model.` (autoencoder), `cond_stage_model.transformer.` (one text encoder, 768 wide). Second generation: `cond_stage_model.model.` (a different encoder family, 1024 wide). Extra-large generation: `conditioner.embedders.0.transformer.` (768) and `conditioner.embedders.1.model.` (1280), with 2048-wide cross-attention. Third generation in one file: `text_encoders.clip_l.`, `text_encoders.clip_g.`. Other denoiser prefixes used by reference code: `model.model.` (audio models), `net.`, `model.`.
- **Evidence:** Header of v1-5-pruned-emaonly.safetensors (2026-11-24): 686 keys under `model.diffusion_model`, 197 under `cond_stage_model.transformer`, 244 under `first_stage_model.*`; `model.diffusion_model.input_blocks.1.1.transformer_blocks.0.attn2.to_k.weight [320, 768]`. Header of sd_xl_base_1.0.safetensors: `conditioner.embedders.0.transformer.text_model.embeddings.position_embedding.weight [77, 768]`, `conditioner.embedders.1.model.positional_embedding [77, 1280]`, `model.diffusion_model.input_blocks.4.1.transformer_blocks.0.attn2.to_k.weight [640, 2048]`. diffusers single_file_utils.py lines 78-84: `"clip": "cond_stage_model.transformer.text_model.embeddings.position_embedding.weight"`, `"open_clip": "cond_stage_model.model.token_embedding.weight"`, `"clip_sd3": "text_encoders.clip_l.transformer..."`. ComfyUI model_detection.py lines 1417-1419: `"model.diffusion_model.", #ldm/sgm models`, `"model.model.", #audio models`, `"net.", #cosmos`.
- **Sources:** https://huggingface.co/stable-diffusion-v1-5/stable-diffusion-v1-5/resolve/main/v1-5-pruned-emaonly.safetensors, https://huggingface.co/stabilityai/stable-diffusion-xl-base-1.0/resolve/main/sd_xl_base_1.0.safetensors, https://raw.githubusercontent.com/huggingface/diffusers/main/src/diffusers/loaders/single_file_utils.py, https://raw.githubusercontent.com/comfyanonymous/ComfyUI/master/comfy/model_detection.py
- **Proposed text:** \| All-in-one checkpoint (denoiser, autoencoder and text encoders together) \| safetensors, `.ckpt` \| Key prefixes for all three parts present **[L]** (real files, Diffusers and ComfyUI sources, 2026-11-24): denoiser `model.diffusion_model.`; autoencoder `first_stage_model.`; text encoders `cond_stage_model.transformer.` (first generation), `cond_stage_model.model.` (second generation), `conditioner.embedders.0.` and `conditioner.embedders.1.` (extra-large generation), `text_encoders.<name>.` (third generation) \|

### B-20 · confirmed · low · `04-automatic-detection-and-tagging.md`

- **Section:** 4.1 Sniff and group
- **Quote:** \| GGUF shard set \| The shard suffix in the file name **[L]**, confirmed by matching split keys inside the files \|
- **What is true:** The split keys exist and can be named: `split.no` (uint16, zero-based index of this shard), `split.count` (uint16, number of shards) and `split.tensors.count` (int32, tensors in the whole model). The file-name pattern is `<prefix>-%05d-of-%05d.gguf` with the shard number starting at 00001.
- **Evidence:** gguf-py constants.py lines 314-316: `LLM_KV_SPLIT_NO = "split.no"`, `LLM_KV_SPLIT_COUNT = "split.count"`, `LLM_KV_SPLIT_TENSORS_COUNT = "split.tensors.count"`. gguf-split.cpp lines 243-245: `gguf_set_val_u16(ctx_out, LLM_KV_SPLIT_NO, i_split); gguf_set_val_u16(ctx_out, LLM_KV_SPLIT_COUNT, 0); gguf_set_val_i32(ctx_out, LLM_KV_SPLIT_TENSORS_COUNT, n_tensors);`. src/llama.cpp line 545: `"%s-%05d-of-%05d.gguf"`. GGUF spec line 52: "Shard number always starts from `00001` onwards". Fetched 2026-11-24.
- **Sources:** https://raw.githubusercontent.com/ggml-org/llama.cpp/master/gguf-py/gguf/constants.py, https://raw.githubusercontent.com/ggml-org/llama.cpp/master/tools/gguf-split/gguf-split.cpp, https://raw.githubusercontent.com/ggml-org/llama.cpp/master/src/llama.cpp
- **Proposed text:** \| GGUF shard set \| The shard suffix `-NNNNN-of-NNNNN.gguf` in the file name (five digits, first shard 00001) **[L]**, confirmed by the keys `split.no` (uint16, zero-based), `split.count` (uint16) and `split.tensors.count` (int32) inside every shard **[L]** (llama.cpp sources, 2026-11-24). All shards must agree on `split.count` and `split.tensors.count`, every index must be present exactly once, and the summed tensor counts must equal `split.tensors.count`. \|

### B-32 · confirmed · low · `02-model-format-landscape.md`

- **Section:** 2. Recognising a file by its bytes
- **Quote:** \| ExecuTorch `.pte` \| FlatBuffers identifier beginning `ET` at bytes 4 to 7 \| Verify the exact value upstream \|
- **What is true:** Verified upstream: the identifier is `ET` followed by two ASCII decimal digits, currently `ET12`. A file may also have an extended header at byte 8 whose magic is `eh` plus two digits, followed by its size and the 64-bit program and segment sizes; segment data follows the FlatBuffer.
- **Evidence:** executorch schema/program.fbs line 13: `file_identifier "ET12";`. docs/source/pte-file-format.md lines 59-63: "[4..7] File magic bytes: \"ET\" followed by two ASCII decimal digits." and "[8..11] Extended header magic bytes: \"eh\" followed by two ASCII decimal digits." Fetched 2026-11-24.
- **Sources:** https://raw.githubusercontent.com/pytorch/executorch/main/schema/program.fbs, https://raw.githubusercontent.com/pytorch/executorch/main/docs/source/pte-file-format.md
- **Proposed text:** \| ExecuTorch `.pte` \| FlatBuffers identifier `ET` plus two ASCII digits at bytes 4 to 7, currently `ET12`; optional extended header at bytes 8 to 11 with magic `eh` plus two digits **[L]** (executorch program.fbs and pte-file-format.md, 2026-11-24) \| The extended header gives the program size and the offset of segment data that follows the FlatBuffer; both are bounds-checked against the file size. \|

### B-33 · confirmed · low · `02-model-format-landscape.md`

- **Section:** 2. Recognising a file by its bytes
- **Quote:** \| TFLite \| FlatBuffers file identifier `TFL3` at bytes 4 to 7 \| \|
- **What is true:** Confirmed: the TFLite schema declares the file identifier `TFL3` and the extension `tflite`. The ONNX Runtime format row is confirmed the same way: its schema declares `ORTM` (checked in the v1.20.0 schema; the file was not reachable on the main branch).
- **Evidence:** tensorflow/compiler/mlir/lite/schema/schema.fbs lines 33 and 35: `file_identifier "TFL3";` and `file_extension "tflite";`. onnxruntime v1.20.0 onnxruntime/core/flatbuffers/schema/ort.fbs line 325: `file_identifier "ORTM";`. Fetched 2026-11-24.
- **Sources:** https://raw.githubusercontent.com/tensorflow/tensorflow/master/tensorflow/compiler/mlir/lite/schema/schema.fbs, https://cdn.jsdelivr.net/gh/microsoft/onnxruntime@v1.20.0/onnxruntime/core/flatbuffers/schema/ort.fbs
- **Proposed text:** \| TFLite \| FlatBuffers file identifier `TFL3` at bytes 4 to 7 **[L]** (TensorFlow Lite schema.fbs, 2026-11-24) \| \| \| ONNX Runtime format \| FlatBuffers identifier `ORTM` at bytes 4 to 7 **[L]** (onnxruntime ort.fbs at tag v1.20.0, 2026-11-24) \| \|

### B-34 · confirmed · low · `02-model-format-landscape.md`

- **Section:** 2. Recognising a file by its bytes
- **Quote:** \| NumPy `.npy` \| `\x93NUMPY` then a version \| Object arrays inside are pickle and make the file S2 \|
- **What is true:** Confirmed: the first 6 bytes are `\x93NUMPY`, followed by a major and a minor version byte, then a header that is a Python literal dictionary. Arrays whose dtype contains Python objects are stored as a pickle. NumPy loads with `allow_pickle=False` by default and limits the header to 10000 bytes by default.
- **Evidence:** numpy/lib/_format_impl.py line 93: "The first 6 bytes are a magic string: exactly ``\\x93NUMPY``."; line 129: "(i.e. ``dtype.hasobject is True``), then the data is a Python pickle"; line 197: `_MAX_HEADER_SIZE = 10000`. numpy/lib/_npyio_impl.py line 318: `def load(file, mmap_mode=None, allow_pickle=False, fix_imports=True,`. Fetched 2026-11-24.
- **Sources:** https://raw.githubusercontent.com/numpy/numpy/main/numpy/lib/_format_impl.py, https://raw.githubusercontent.com/numpy/numpy/main/numpy/lib/_npyio_impl.py
- **Proposed text:** \| NumPy `.npy` \| `\x93NUMPY`, then a major and a minor version byte, then a length-prefixed header that is a text dictionary with `descr`, `fortran_order` and `shape` **[L]** (numpy format source, 2026-11-24) \| A `descr` that contains an object type (`O`) means the data is a pickle and makes the file S2 **[L]**. The header is parsed as data with a size cap (NumPy's own default is 10000 bytes), never evaluated. \|

### B-35 · confirmed · low · `02-model-format-landscape.md`

- **Section:** 2. Recognising a file by its bytes
- **Quote:** \| ONNX \| No magic. It is a Protocol Buffers message \| Identify by a strict, size-limited parse \|
- **What is true:** Confirmed. The top-level message is ModelProto: `ir_version` is field 1, `producer_name` 2, `graph` 7, `opset_import` 8, `metadata_props` 14, `functions` 25. Real exported files start with byte 0x08 (field 1, varint) but that is not guaranteed. External data is a per-tensor key-value list with `location` (required, relative path, `..` disallowed), `offset`, `length` and `checksum` (SHA-1).
- **Evidence:** onnx/onnx.proto lines 453-522: `optional int64 ir_version = 1;`, `repeated OperatorSetIdProto opset_import = 8;`, `optional string producer_name = 2;`, `optional GraphProto graph = 7;`, `repeated StringStringEntryProto metadata_props = 14;`; lines 777 and 788: `repeated StringStringEntryProto external_data = 13;`, `optional DataLocation data_location = 14;`. docs/ExternalData.md: "`\"location\"` (required) - file path relative to the filesystem directory where the ONNX protobuf model was stored. Up-directory path components such as .. are disallowed and should be stripped when parsing." First bytes of two real files (2026-11-24): `08 08 12 07 70 79 74 6f 72 63 68` (a Piper voice) and `08 08 12 06 73 69 6c 65 72 6f` (Silero VAD).
- **Sources:** https://raw.githubusercontent.com/onnx/onnx/main/onnx/onnx.proto, https://raw.githubusercontent.com/onnx/onnx/main/docs/ExternalData.md
- **Proposed text:** \| ONNX \| No magic. It is a Protocol Buffers `ModelProto`: `ir_version` (field 1), `producer_name` (2), `graph` (7), `opset_import` (8), `metadata_props` (14) **[L]** (onnx.proto, 2026-11-24). Files usually start with byte `0x08`, which is a hint only \| Identify by a strict, size-limited parse that requires `ir_version`, at least one `opset_import` and a `graph`. External data is listed per tensor as `location` (relative path), `offset`, `length`, `checksum`; a `location` with `..`, an absolute path or a drive is rejected, not stripped **[L]** (ExternalData.md says such components are disallowed). \|

### B-39 · confirmed · low · `04-automatic-detection-and-tagging.md`

- **Section:** 5.3 Image generation
- **Quote:** \| Paired "double" and "single" transformer block groups, or "joint" block groups \| `denoiser-dit` of the newer transformer families \|
- **What is true:** Confirmed with key names: `double_blocks.N.` and `single_blocks.N.` for the FLUX family and relatives (seen in a real GGUF file), `joint_blocks.N.` for the SD3 family. The guidance row is confirmed too: reference code tests for `guidance_in.in_layer.weight`. Its presence means the model takes a guidance value as input (the guidance-distilled variant); its absence, within the same family, is the few-step variant. The two outcomes should not be merged.
- **Evidence:** ComfyUI model_detection.py line 54: `if '{}joint_blocks.0.context_block.attn.qkv.weight'.format(key_prefix) in state_dict_keys: #mmdit model`; lines 327-328 count `double_blocks.` and `single_blocks.`; line 360: `dit_config["guidance_embed"] = "{}guidance_in.in_layer.weight".format(key_prefix) in state_dict_keys`. Real file city96/FLUX.1-schnell-gguf (2026-11-24): tensors `double_blocks.0.img_attn.qkv.weight` etc.
- **Sources:** https://raw.githubusercontent.com/comfyanonymous/ComfyUI/master/comfy/model_detection.py, https://huggingface.co/city96/FLUX.1-schnell-gguf/resolve/main/flux1-schnell-Q4_K_S.gguf
- **Proposed text:** \| `double_blocks.N.` together with `single_blocks.N.` key groups, or `joint_blocks.N.` key groups **[L]** (ComfyUI model_detection.py and a real file, 2026-11-24) \| `denoiser-dit` of the newer transformer families \| \| `guidance_in.in_layer.weight` present \| The model takes a guidance value as an input (guidance-distilled variant) **[L]** \| \| `guidance_in.*` absent in the same family \| Few-step variant without a guidance input **[L]** for the test, **[K]** for the interpretation \|

### B-40 · confirmed · low · `04-automatic-detection-and-tagging.md`

- **Section:** 5.3 Image generation
- **Quote:** Names ending in paired down and up matrices with an optional alpha, with a trainer prefix naming denoiser or text-encoder modules
- **What is true:** Confirmed with the real suffixes and prefixes. kohya layout: `<prefix>.lora_down.weight`, `<prefix>.lora_up.weight`, `<prefix>.alpha`, optional `.lora_mid.weight` and `.dora_scale`, with prefixes `lora_unet_`, `lora_te_`, `lora_te1_`, `lora_te2_`. Diffusers and PEFT layouts: `.lora_A.weight` / `.lora_B.weight`, `.lora.down.weight` / `.lora.up.weight`, `.lora_linear_layer.down.weight` / `.up.weight`. Other variants: `hada_w1_a`, `hada_w1_b`, `hada_w2_a`, `hada_w2_b` (LoHa) and `lokr_w1`, `lokr_w2` with `_a`/`_b` forms (LoKr).
- **Evidence:** Real file latent-consistency/lcm-lora-sdv1-5 pytorch_lora_weights.safetensors (2026-11-24): `lora_unet_down_blocks_0_attentions_0_proj_in.lora_down.weight F16 [64, 320, 1, 1]`, `...proj_in.alpha F16 []`. ComfyUI weight_adapter/lora.py lines 161-166: `"{}_lora.up.weight"`, `"{}.lora_B.weight"`, `"{}.lora.up.weight"`, `"{}.lora_linear_layer.up.weight"`; line 19 `dora_scale`. comfy/lora.py lines 117-145: `lora_te_text_model_encoder_layers_{}_{}`, `lora_te1_...`, `lora_te2_...`. weight_adapter/loha.py: `hada_w1_a`; lokr.py: `lokr_w1`, `lokr_w1_a`.
- **Sources:** https://huggingface.co/latent-consistency/lcm-lora-sdv1-5/resolve/main/pytorch_lora_weights.safetensors, https://raw.githubusercontent.com/comfyanonymous/ComfyUI/master/comfy/weight_adapter/lora.py, https://raw.githubusercontent.com/comfyanonymous/ComfyUI/master/comfy/lora.py, https://raw.githubusercontent.com/comfyanonymous/ComfyUI/master/comfy/weight_adapter/loha.py, https://raw.githubusercontent.com/comfyanonymous/ComfyUI/master/comfy/weight_adapter/lokr.py
- **Proposed text:** Key pairs `<module>.lora_down.weight` and `<module>.lora_up.weight` with optional `<module>.alpha` and `<module>.dora_scale`, under the prefixes `lora_unet_`, `lora_te_`, `lora_te1_`, `lora_te2_` (kohya layout); or `<module>.lora_A.weight` and `<module>.lora_B.weight`, or `<module>.lora.down.weight` and `<module>.lora.up.weight` (Diffusers and PEFT layouts) **[L]** (a real file and ComfyUI sources, 2026-11-24). Keys `hada_w1_a` / `hada_w2_a` mark the LoHa variant and `lokr_w1` / `lokr_w2` the LoKr variant **[L]**.

### B-41 · confirmed · low · `04-automatic-detection-and-tagging.md`

- **Section:** 5.4 Speech
- **Quote:** \| Mel-bin count of the first convolution, encoder width and vocabulary size \| Size class, generation, and multilingual versus English-only \|
- **What is true:** Confirmed. The first convolution has shape [width, mel bins, 3] (tiny: [384, 80, 3]). A vocabulary of 51865 or more means multilingual; 51864 is English-only; 51866 is the third large generation. The same numbers sit in the whisper.cpp file header as 32-bit fields.
- **Evidence:** Real header of openai/whisper-tiny model.safetensors (2026-11-24): `model.encoder.conv1.weight F32 [384, 80, 3]`, `model.encoder.conv2.weight [384, 384, 3]`, `model.decoder.embed_tokens.weight [51865, 384]`. openai/whisper model.py lines 310-311: `def is_multilingual(self): return self.dims.n_vocab >= 51865`. whisper.cpp src/whisper.cpp lines 415 and 1553: `int n_vocab = 51864;` and `if (hparams.n_vocab == 51866) { mver = " v3"; }`.
- **Sources:** https://huggingface.co/openai/whisper-tiny/resolve/main/model.safetensors, https://raw.githubusercontent.com/openai/whisper/main/whisper/model.py, https://raw.githubusercontent.com/ggml-org/whisper.cpp/master/src/whisper.cpp
- **Proposed text:** \| Second dimension of the first convolution (mel bins), its first dimension (encoder width) and the row count of the decoder token embedding (vocabulary size) **[L]** (a real file, the reference implementation and whisper.cpp, 2026-11-24) \| Size class from the width; multilingual when the vocabulary is 51865 or more, English-only at 51864, third large generation at 51866 **[L]** \|

### B-42 · confirmed · low · `02-model-format-landscape.md`

- **Section:** 3.8 Engine-specific quantised formats
- **Quote:** \| AWQ, GPTQ, bitsandbytes 4-bit, HQQ \| Transformers ecosystem \| S0 container with a quantisation config \| T3 \| Recognise the scheme from `config.json`. \|
- **What is true:** Confirmed with the field: `config.json` has `quantization_config.quant_method`, with values `awq`, `gptq`, `bitsandbytes`, `hqq` (and many more, for example `aqlm`, `quanto`, `torchao`, `compressed-tensors`, `auto-round`, `gguf`). The EXL2 and EXL3 row can use the same field: real repositories carry `quant_method` `exl2` or `exl3` with `bits` and `version`.
- **Evidence:** transformers utils/quantization_config.py lines 44-62: `BITS_AND_BYTES = "bitsandbytes"`, `GPTQ = "gptq"`, `AWQ = "awq"`, `HQQ = "hqq"`, `COMPRESSED_TENSORS = "compressed-tensors"`, `AUTOROUND = "auto-round"`. Real config.json of turboderp/Llama-3.1-8B-Instruct-exl3 (branch 4.0bpw): `'quantization_config': {'quant_method': 'exl3', 'version': '0.0.0', 'bits': 4.0, ...}`; of turboderp/Llama-3.1-8B-Instruct-exl2: `{'quant_method': 'exl2', 'version': '0.1.7', 'bits': 4.0, 'head_bits': 6, ...}`. Fetched 2026-11-24.
- **Sources:** https://raw.githubusercontent.com/huggingface/transformers/main/src/transformers/utils/quantization_config.py, https://huggingface.co/turboderp/Llama-3.1-8B-Instruct-exl3/raw/4.0bpw/config.json, https://huggingface.co/turboderp/Llama-3.1-8B-Instruct-exl2/raw/4.0bpw/config.json
- **Proposed text:** \| EXL2, EXL3 \| ExLlama engines \| S0 container (safetensors) with a custom encoding \| T3 \| Recognise from `config.json`: `quantization_config.quant_method` is `exl2` or `exl3`, with `bits` and `version` **[L]** (real repositories, 2026-11-24). No runtime planned. \| \| AWQ, GPTQ, bitsandbytes 4-bit, HQQ and others \| Transformers ecosystem \| S0 container with a quantisation config \| T3 \| Recognise the scheme from `config.json`: `quantization_config.quant_method` (`awq`, `gptq`, `bitsandbytes`, `hqq`, `aqlm`, `quanto`, `torchao`, `compressed-tensors`, `auto-round`, ...) **[L]** (transformers quantization_config.py, 2026-11-24). An unknown value is tagged as an unknown scheme. \|

### B-43 · confirmed · low · `02-model-format-landscape.md`

- **Section:** 3.3 Repository and folder layouts
- **Quote:** `adapter_config.json` (`peft_type`, `base_model_name_or_path`, `task_type`), `adapter_model.safetensors`
- **What is true:** File and field names are confirmed. One caveat for the class column: PEFT also defines the pickle weight file `adapter_model.bin`; an adapter folder with only that file is S2, not S0.
- **Evidence:** peft/utils/constants.py lines 400-402: `WEIGHTS_NAME = "adapter_model.bin"`, `SAFETENSORS_WEIGHTS_NAME = "adapter_model.safetensors"`, `CONFIG_NAME = "adapter_config.json"`. peft/config.py line 34: `MIN_EXPECTED_CONFIG_KEYS = {"peft_type"}`; lines 108-109 define `task_type` and `peft_type`; line 222 shows `base_model_name_or_path` and `revision` among the fields. Fetched 2026-11-24.
- **Sources:** https://raw.githubusercontent.com/huggingface/peft/main/src/peft/utils/constants.py, https://raw.githubusercontent.com/huggingface/peft/main/src/peft/config.py
- **Proposed text:** \| PEFT adapter \| `adapter_config.json` (`peft_type` is the only key PEFT itself requires; `base_model_name_or_path`, `revision`, `task_type`), `adapter_model.safetensors` or the pickle file `adapter_model.bin` **[L]** (peft constants.py and config.py, 2026-11-24) \| Adapter kind and the base model it fits \| S0 with `adapter_model.safetensors`; S2 when only `adapter_model.bin` is present \|

### B-44 · confirmed · low · `02-model-format-landscape.md`

- **Section:** 3.3 Repository and folder layouts
- **Quote:** \| LM Studio store \| `publisher/model/file.gguf` folders \| Publisher and model name from the path \| S0 \|
- **What is true:** Confirmed by LM Studio's own documentation: models live under `~/.lmstudio/models/publisher/model/model-file.gguf`. Several other layout rows were confirmed the same day and can be relabelled [L]: Core ML `.mlpackage` has `Manifest.json`; OpenVINO IR is an XML file with root `<net name=... version=...>` and a `.bin`, named `openvino_model.xml`/`.bin` in Hub exports; CTranslate2 folders hold `model.bin`, `config.json` and vocabulary files; Transformers.js repositories hold an `onnx/` folder; Piper voices are `<name>.onnx` plus `<name>.onnx.json`; the ComfyUI folder names listed all exist (with legacy `unet` and `clip` folders also read); the model-card fields listed all exist (plus `license_name`, `license_link`, and `base_model` may be a list).
- **Evidence:** LM Studio docs: "~/.lmstudio/models/ └── publisher/ └── model/ └── model-file.gguf". coremltools ModelPackage.cpp line 36: `kModelPackageManifestFileName = "Manifest.json"`. OpenVINO docs: `<net name="model_file_name" version="10">` and "`.bin` - Contains the weights and binary data."; Hub listing OpenVINO/Phi-3-mini-4k-instruct-int4-ov: `openvino_model.xml`, `openvino_model.bin`. CTranslate2 docs conversion.md lines 21-24: `config.json`, `model.bin`, `source_vocabulary.json`; first bytes of Systran/faster-whisper-tiny model.bin: `06 00 00 00 0c 00 57 68 69 73 70 65 72 53 70 65` (version 6, "WhisperSpec"). Hub listing Xenova/all-MiniLM-L6-v2: `onnx/model.onnx`. Piper: file `en_US-lessac-medium.onnx.json` with `audio.sample_rate`, `phoneme_id_map`, `num_speakers`; piper voice.py lines 548-562 feed `input`, `input_lengths`, `scales`, `sid`. ComfyUI folder_paths.py lines 25-41. hub-docs modelcard.md lines 3-21 and model-cards.md line 205 (`pipeline_tag`). All fetched 2026-11-24.
- **Sources:** https://lmstudio.ai/docs/app/advanced/import-model, https://raw.githubusercontent.com/apple/coremltools/main/modelpackage/src/ModelPackage.cpp, https://raw.githubusercontent.com/openvinotoolkit/openvino/master/docs/articles_en/documentation/openvino-ir-format.rst, https://raw.githubusercontent.com/OpenNMT/CTranslate2/master/docs/conversion.md, https://huggingface.co/api/models/Xenova/all-MiniLM-L6-v2, https://huggingface.co/rhasspy/piper-voices/raw/main/en/en_US/lessac/medium/en_US-lessac-medium.onnx.json, https://raw.githubusercontent.com/OHF-Voice/piper1-gpl/main/src/piper/voice.py, https://raw.githubusercontent.com/comfyanonymous/ComfyUI/master/folder_paths.py, https://raw.githubusercontent.com/huggingface/hub-docs/main/modelcard.md, https://raw.githubusercontent.com/huggingface/hub-docs/main/docs/hub/model-cards.md
- **Proposed text:** \| LM Studio store \| `~/.lmstudio/models/publisher/model/file.gguf` folders **[L]** (LM Studio documentation, 2026-11-24) \| Publisher and model name from the path \| S0 \|  And mark these existing rows **[L]** (2026-11-24) with their sources: Core ML `Manifest.json` (coremltools source); OpenVINO IR root element `net` with `name` and `version` plus `.bin`, usually named `openvino_model.xml` and `openvino_model.bin` (OpenVINO documentation and a Hub listing); CTranslate2 `model.bin` (starts with a 32-bit format version, then the model spec name), `config.json` and vocabulary files (CTranslate2 documentation and a real file); Transformers.js `onnx/` folder (Hub listing); Piper `<voice>.onnx` plus `<voice>.onnx.json` with graph inputs `input`, `input_lengths`, `scales` and optional `sid` (Piper source and a real voice); ComfyUI folder names, where `unet` and `clip` are legacy names for `diffusion_models` and `text_encoders` (ComfyUI folder_paths.py); model-card fields, plus `license_name`, `license_link` and a `base_model` that may be a list (Hub documentation).

**Could not be decided:**

- `02-model-format-landscape.md`: \| Executable bundle (llamafile) \| Starts like a Windows executable and is also a ZIP \| S2. Never run, never unpack \| (The first half is confirmed: the Actually Portable Executable specification gives the magic `MZqFpD='` (hex 4d 5a 71 46 70 44 3d 27) at https://raw.githubusercontent.com/jart/cosmopolitan/master/ape/specification.md. I found no primary passage in the fetched llamafile README or the APE specification that states the file is also a ZIP archive, so that half stays [K].)
- `02-model-format-landscape.md`: \| Speech recognition (Whisper family and others) \| Pickle `.pt` (original release), safetensors (Transformers), legacy GGML `.bin` (whisper.cpp), CTranslate2 folder (faster-whisper), GGUF, ONNX \| `asr` \| (`.pt`, safetensors, GGML `.bin` and CTranslate2 were confirmed on real files. GGUF as a container for speech recognition could not be confirmed: the current whisper.cpp source (src/whisper.cpp, fetched 2026-11-24) contains no reference to GGUF and reads only the `ggml` magic. Other projects may publish such files; I did not find a primary source either way.)
- `02-model-format-landscape.md`: \| OpenCLIP, timm \| `open_clip_config.json`; `config.json` with `pretrained_cfg` \| Vision or vision-text encoder, input size, normalisation \| S0 with safetensors weights \| (timm is confirmed (timm/models/_hub.py handles `pretrained_cfg` and `architecture` in config.json, weights `model.safetensors` or `pytorch_model.bin`). For OpenCLIP I only found the file name `open_clip_config.json` in a docstring of open_clip/factory.py, not the code that reads it or a real repository file, so that half is weakly supported.)
- `02-model-format-landscape.md`: \| Voice conversion \| Pickle `.pth` plus a similarity index file \| `voice-converter` \| Pickle, so T4 until converted. Consent rules apply (page 08). \| (Not checked against a primary source; no voice-conversion project source or real file was fetched.)
- `02-model-format-landscape.md`: \| SentencePiece model \| Protocol Buffers `.model` \| A tokenizer, not weights \| (The schema file sentencepiece_model.proto exists upstream (fetched), which supports the statement, but I did not check a real `.model` file or the field numbers a sniffer would need to tell it from an ONNX file, which is also a bare Protocol Buffers message.)
- `04-automatic-detection-and-tagging.md`: \| Residual-dense or attention upscaler layouts \| `upscaler`; the scale factor follows from the upsampling layers \| (No upscaler source or real file was checked. The same applies to the rows for textual-inversion tensors (only the loader keys `string_to_param` and `emb_params`-style lookups were seen in ComfyUI sd1_clip.py, not a real file), IP-adapter, T2I-adapter, motion-module (Diffusers lists `motion_modules.N.temporal_transformer` keys, no real file read), vocoder, audio-codec and state-space rows.)
- `02-model-format-landscape.md`: \| PyTorch `.pt2` exported program \| W G \| S2 until proven otherwise \| Medium \| T4 \| A live advisory exists for its loading path **[L]** (page 08). \| (I confirmed only that PyTorch defines a `.pt2` archive layout (torch/export/pt2_archive/constants.py). The advisory claim belongs to page 08 and was not re-checked here.)

## C. Tag and capability taxonomy

**Coverage (reviewer's words):** Date of all live checks: 2026-11-24. Read-only; nothing was written inside the repository. Scratch files are under (scratch) (scripts parse.py and hf.py, downloads in dl/).  Checked fully: - Section 4.1: every one of the 57 ids, its modality group and the seven group counts, by script against src/pipelines.ts of @huggingface/tasks 0.21.28 and 0.22.26 (still the newest version; the two files are byte-identical). Result: exact match, no id in a wrong group, nothing added, removed or renamed (C-11). - Section 4.2: every row and the order of subtasks, by script. The 20 rows match; two tasks with subtasks are missing (C-10). The removed-pipelines sentence is out of date since 0.21.55 (C-09), found by bisecting the published versions. - Section 10.1: all 28 keys and every task list, by script, against LIBRARY_TASK_MAPPING in both versions. Exact match; the mapping is unchanged in 0.22.26. "No MLX entry" is true. The meaning of the table is narrower than the page says (C-12). - Section 4.3: each nx: id searched against all Hub task and subtask ids. None duplicates a Hub task or subtask; two have a questionable nearest id (C-13, C-14). nx:image-outpainting, nx:frame-interpolation, nx:voice-chat and nx:unknown have no Hub counterpart. - Sections 9.1 and 9.2: every status and every rule row, logic review, with Diffusers model_index.json files, Hub API records and a Piper voice config as outside evidence. - Section 10.2 and the repository statements of section 7 and 8, against the code (C-29). - Hub model-card fields: pipeline_tag, library_name, base_model, base_model_relation, license, license_name, license_link, language, tags, datasets, new_version, gated, against the Hub documentation and API. - Section 10.3 rows for Ollama (source file on the main branch), ComfyUI (folder_paths.py) and Civitai model types (public API validation message), and the GGUF row. - README section 4 glossary: read in full; one contradiction (C-21).  Sampled: - Sections 5 and 6 (features and roles): compared with Ollama's capability list, LM Studio model.yaml, nine Diffusers pipelines (SD 1.5, SDXL, SVD, Wan T2V and I2V, CogVideoX, Stable Cascade), a few vision-language, speech and reranker models on the Hub. Not an exhaustive survey of every pipeline class. - Sections 2, 3, 7, 8, 11: read and judged for consistency; only the statements with an outside fact were looked up.  Not checked: - OpenAI-style modality names: the page has no such row, so there was nothing to verify. - Civitai base-model names (the source file could not be fetched; curl returned 404 for the paths tried). - The Jan labels ("Fits", "May be slow", "Won't fit"), which belong to page 06. - The "in to out" and "Planned" columns of 4.1 are proposals; I did not review each phase assignment. - Whether Hub search still accepts the five hideInModels ids in a URL.  I report 30 findings and dropped none. Where a finding rests partly on general knowledge it says so in the text.

### C-01 · contradiction · high · `03-capability-and-tag-taxonomy.md`

- **Section:** 9.1 Capability status
- **Quote:** The first two depend only on the file (intrinsic). The last three depend on the machine and the policy (environmental) and are never written into a file that will be shared.
- **What is true:** The first status, `available`, is defined two lines above as needing "a backend on this machine", so it is environmental, and page 04 lists it as machine-dependent. Only `incomplete` (and a not-yet-named "complete" state) is intrinsic. Section 5 repeats the mix-up: feature `vision` is called intrinsic but defined as "Alias of task `image-text-to-text` being available".
- **Evidence:** 03 line 280: "`available` \| All required roles are present and bound, and a backend on this machine can run the pipeline." 04-automatic-detection-and-tagging.md line 296: "Machine-dependent status (`available`, `no-runtime`, `verified`) is kept in a local overlay keyed by the record's digest." 03 line 201: "`vision` \| intrinsic \| Accepts images. Alias of task `image-text-to-text` being available".
- **Sources:** docs/roadmap/universal-nxm/03-capability-and-tag-taxonomy.md:280, docs/roadmap/universal-nxm/04-automatic-detection-and-tagging.md:296
- **Proposed text:** Only the completeness verdict depends on the file alone (intrinsic): `complete` (all required roles present and bound) or `incomplete`. It may be written into a shared file. `available`, `no-runtime`, `blocked` and `unverified` depend on the machine and the policy (environmental) and are never written into a file that will be shared. Feature `vision` is intrinsic and means "the roles for `image-text-to-text` are complete and bound", not that the task is `available`.

### C-02 · wrong · high · `03-capability-and-tag-taxonomy.md`

- **Section:** 9.2 Example emergence rules
- **Quote:** \| `text-to-image` \| `text-encoder` (one or more), `denoiser-unet` or `denoiser-dit`, `vae`, `scheduler-config` \|
- **What is true:** A text encoder cannot be used without its tokenizer, and the rule does not require one, so it would announce text-to-image for a set that cannot encode a prompt. Real Diffusers pipelines list one tokenizer per text encoder (SDXL: two of each). The same rule makes `scheduler-config` mandatory, which would mark all-in-one single-file checkpoints as incomplete if they carry no scheduler file (that last point is general knowledge, not re-checked).
- **Evidence:** model_index.json of stable-diffusion-v1-5/stable-diffusion-v1-5 (StableDiffusionPipeline) has keys: feature_extractor, safety_checker, scheduler, text_encoder, tokenizer, unet, vae. stabilityai/stable-diffusion-xl-base-1.0 (StableDiffusionXLPipeline): scheduler, text_encoder, text_encoder_2, tokenizer, tokenizer_2, unet, vae. Fetched 2026-11-24. The page's own text-generation rule does require `tokenizer` (line 294).
- **Sources:** https://huggingface.co/stable-diffusion-v1-5/stable-diffusion-v1-5/resolve/main/model_index.json, https://huggingface.co/stabilityai/stable-diffusion-xl-base-1.0/resolve/main/model_index.json
- **Proposed text:** \| `text-to-image` \| `text-encoder` (one or more) each with its own `tokenizer`, `denoiser-unet` or `denoiser-dit`, `vae`; `scheduler-config` if present, otherwise the registered default for the `base:` group and prediction type \| Each tokenizer vocabulary matches its text encoder; encoder output width equals denoiser cross-attention width; latent channels equal; same `base:` group \| Diffusers lists one tokenizer per text encoder (SD 1.5: 1, SDXL: 2) **[L]** (model_index.json on the Hub, 2026-11-24). If the scheduler is defaulted, the record says so. \|

### C-03 · wrong · high · `03-capability-and-tag-taxonomy.md`

- **Section:** 9.2 Example emergence rules
- **Quote:** \| `text-to-video`, `image-to-video` \| Text encoder, video denoiser, video `vae` \| As for image \| \|
- **What is true:** The two tasks do not share one role set. Stable Video Diffusion (image-to-video) has no text encoder at all; it needs an image encoder and an image preprocessor. Wan 2.1 image-to-video needs a text encoder, a tokenizer and additionally an image encoder and image processor. The rule as written would mark SVD incomplete for ever and would announce image-to-video for a text-to-video kit that has no image-conditioning path.
- **Evidence:** model_index.json, fetched 2026-11-24: stabilityai/stable-video-diffusion-img2vid-xt (StableVideoDiffusionPipeline): feature_extractor, image_encoder, scheduler, unet, vae. Wan-AI/Wan2.1-I2V-14B-480P-Diffusers (WanImageToVideoPipeline): image_encoder, image_processor, scheduler, text_encoder, tokenizer, transformer, vae. Wan-AI/Wan2.1-T2V-1.3B-Diffusers (WanPipeline): scheduler, text_encoder, tokenizer, transformer, vae.
- **Sources:** https://huggingface.co/stabilityai/stable-video-diffusion-img2vid-xt/resolve/main/model_index.json, https://huggingface.co/Wan-AI/Wan2.1-I2V-14B-480P-Diffusers/resolve/main/model_index.json, https://huggingface.co/Wan-AI/Wan2.1-T2V-1.3B-Diffusers/resolve/main/model_index.json
- **Proposed text:** \| `text-to-video` \| `text-encoder` with `tokenizer`, video denoiser, video `vae`, scheduler as for image \| As for image \| \| \| `image-to-video` \| Video denoiser, video `vae` with its encoder half, plus whatever the denoiser is conditioned on: a conditioning `vision-encoder` with its `image-processor` (Stable Video Diffusion has no text encoder), or `text-encoder` with `tokenizer` and a `vision-encoder` with `image-processor` (Wan 2.1 image-to-video) \| Image-encoder output width equals the denoiser's image-conditioning width; latent channels equal; same `base:` group \| Role sets read from Diffusers model_index.json **[L]** (Hub, 2026-11-24). A text-to-video kit does not gain image-to-video unless its denoiser was built for image conditioning. \|

### C-04 · contradiction · high · `03-capability-and-tag-taxonomy.md`

- **Section:** 9.2 Example emergence rules
- **Quote:** \| `any-to-any` \| A `router`, at least three input modalities and three output modalities each `available` \| \| Strict on purpose.
- **What is true:** The rule cannot be met by the models the Hub itself tags `any-to-any`: they are single jointly trained models with no router, and typically have two output modalities (Qwen2.5-Omni: text and speech; Janus-Pro: text and image). So a Hub `any-to-any` tag imported unchanged (design rule 1, goal UNX-G2) could never become a capability, while a cascade with a router could, which is the opposite of what the note intends.
- **Evidence:** Hub API, 2026-11-24: https://huggingface.co/api/models/Qwen/Qwen2.5-Omni-7B returns pipeline_tag "any-to-any", library_name "transformers"; https://huggingface.co/api/models/deepseek-ai/Janus-Pro-7B returns pipeline_tag "any-to-any". pipelines.ts 0.22.26: "any-to-any": { name: "Any-to-Any", modality: "multimodal" } with no further definition.
- **Sources:** https://huggingface.co/api/models/Qwen/Qwen2.5-Omni-7B, https://huggingface.co/api/models/deepseek-ai/Janus-Pro-7B, https://cdn.jsdelivr.net/npm/@huggingface/tasks@0.22.26/src/pipelines.ts
- **Proposed text:** \| `any-to-any` \| Only a single component (or jointly trained component set) whose own task is `any-to-any`, declared or derived, with its encoders and decoders bound \| As declared by the component \| Never produced from a cascade. A `router` over separate models yields the individual capabilities plus a composition note "orchestrated" (level C3), not the Hub id `any-to-any`. Hub models with this tag have no router and often only two output modalities (for example Qwen2.5-Omni, Janus-Pro) **[L]** (Hub API, 2026-11-24). \|

### C-05 · misleading · high · `03-capability-and-tag-taxonomy.md`

- **Section:** 9.2 Example emergence rules
- **Quote:** Projector output width equals language-model embedding width; projector family matches
- **What is true:** Width equality is far too weak: many unrelated language models share an embedding width, and a projector trained for one of them produces garbage with another. "Projector family matches" is undefined. The rule also does not bind the vision encoder to the projector (encoder output width equals projector input width), does not require `tokenizer`, the image placeholder in the chat template, or the image preprocessing settings, all of which the pipeline needs. The same weakness is copied to `audio-text-to-text` ("Widths as above").
- **Evidence:** Logic review of 03 lines 295-296; the page's own section 6 says "`mm-projector` takes vision features of one width and gives language-model embeddings of another", i.e. two widths, but the rule checks one. The text-generation rule on line 294 requires `tokenizer`; the vision rule does not. No outside source needed.
- **Sources:** docs/roadmap/universal-nxm/03-capability-and-tag-taxonomy.md:295
- **Proposed text:** \| `image-text-to-text` \| `llm`, `tokenizer`, `chat-template` with an image placeholder, `vision-encoder`, `mm-projector`, `image-processor` settings \| Vision-encoder output width equals projector input width; projector output width equals language-model embedding width; and the projector is tied to this language model by lineage: same `derived-from` or declared base model, or a pairing declared by the source (same repository, same manifest). Width equality alone gives `incomplete` with the reason "projector not proven to belong to this language model"; a user may force a try, which can only become `available` after a conformance run. \| Adds feature `vision`. \|

### C-06 · misleading · medium · `03-capability-and-tag-taxonomy.md`

- **Section:** 9.2 Example emergence rules
- **Quote:** \| `text-to-speech` \| `tts-acoustic`, `vocoder` or `audio-codec`, optional `voice-pack` \| Sample rate; feature dimensions \| \|
- **What is true:** The rule has no text front end. Common local voices need a phonemizer outside the weights (Piper voices declare espeak phonemes and a phoneme id map), so the rule would announce speech for a model that cannot turn text into its input symbols. It also makes a separate vocoder mandatory, which marks end-to-end synthesizers (one network from symbols to waveform) as incomplete; that second point is general knowledge, not re-checked.
- **Evidence:** Piper voice config fetched 2026-11-24 contains: 'audio': {'sample_rate': 22050, 'quality': 'medium'}, 'espeak': {'voice': 'en-us'}, 'phoneme_type': 'espeak', 'phoneme_id_map': {...}, 'num_speakers': 1. Section 6 role list has no phonemizer or text-front-end role.
- **Sources:** https://huggingface.co/rhasspy/piper-voices/resolve/main/en/en_US/lessac/medium/en_US-lessac-medium.onnx.json
- **Proposed text:** \| `text-to-speech` \| A text front end (`tokenizer`, or `phonemizer` with its symbol map), then either `tts-end-to-end` alone, or `tts-acoustic` with `vocoder` or `audio-codec`; optional `voice-pack`; `speaker-encoder` for `voice-cloning` \| Symbol table of the front end equals the model's; sample rate; feature dimensions \| If the phonemizer is an external program (for example espeak for Piper voices **[L]**, voice config on the Hub, 2026-11-24), the capability is `no-runtime` until a backend that provides it is present. \| Add to section 6, Speech and audio: `phonemizer`, `tts-end-to-end`.

### C-07 · stale · medium · `03-capability-and-tag-taxonomy.md`

- **Section:** 10.3 Other ecosystems
- **Quote:** \| Ollama \| Capabilities `completion`, `tools`, `insert`, `vision`, `embedding`, `thinking` \| Features in section 5 \|
- **What is true:** Ollama's source now defines ten capability names: completion, tools, insert, vision, embedding, thinking, image, audio, decision, speech. `image` means image generation (its error text is "image generation"). The same six-name list is repeated in section 5 ("How other tools name the same things").
- **Evidence:** types/model/capability.go on the main branch, fetched 2026-11-24: "CapabilityImage = Capability(\"image\")", "CapabilityAudio = Capability(\"audio\")", "CapabilityDecision = Capability(\"decision\")", "CapabilitySpeech = Capability(\"speech\")" next to the six on the page. server/images.go: errCapabilityImage = errors.New("image generation"). No release version is shown in the file.
- **Sources:** https://raw.githubusercontent.com/ollama/ollama/main/types/model/capability.go, https://raw.githubusercontent.com/ollama/ollama/main/server/images.go
- **Proposed text:** \| Ollama \| Capabilities `completion`, `tools`, `insert`, `vision`, `embedding`, `thinking`, `image` (image generation), `audio`, `decision`, `speech` **[L]** (types/model/capability.go, main branch, 2026-11-24) \| `completion` to task `text-generation`; `tools`, `insert`, `thinking`, `vision` to the features of the same name; `embedding` to `feature-extraction`; `audio` to feature `audio-in`; `image` to task `text-to-image`; `speech` and `decision`: meaning not examined, kept as declared raw strings \|

### C-08 · overstated · medium · `03-capability-and-tag-taxonomy.md`

- **Section:** 5. Layer 3: features
- **Quote:** The feature names above were chosen so these map one to one.
- **What is true:** They do not map one to one. Ollama's `completion` has no feature in the table at all; Ollama's `audio` corresponds to `audio-in` under a different name; and four names Ollama defines today (`image`, `audio`, `decision`, `speech`) are absent from the sentence. LM Studio's own field for tool use is `trainedForToolUse`, not `tools`.
- **Evidence:** Feature table lines 199-218 contains no `completion`. Ollama capability.go (2026-11-24) lists ten constants (see C-07). LM Studio model.yaml documentation shows "metadataOverrides: ... vision: false / reasoning: true / trainedForToolUse: true".
- **Sources:** https://raw.githubusercontent.com/ollama/ollama/main/types/model/capability.go, https://lmstudio.ai/docs/app/modelyaml
- **Proposed text:** **How other tools name the same things:** Ollama defines the capabilities `completion`, `tools`, `insert`, `vision`, `embedding`, `thinking`, `image`, `audio`, `decision` and `speech` **[L]** (types/model/capability.go, main branch, 2026-11-24). LM Studio's model.yaml carries `vision`, `reasoning` and `trainedForToolUse` **[L]** (lmstudio.ai/docs/app/modelyaml, 2026-11-24). Jan shows "Fits", "May be slow" and "Won't fit" **[L]**, which is a resource verdict, not a capability. `tools`, `insert`, `vision`, `embedding` and `thinking` keep Ollama's names; the others need the mapping in section 10.3 (`completion` is the task `text-generation`, `audio` is `audio-in`, `reasoning` is `thinking`, `trainedForToolUse` is `tools`).

### C-09 · stale · medium · `03-capability-and-tag-taxonomy.md`

- **Section:** 4.2 Hub subtasks
- **Quote:** the same package lists `image-to-text`, `summarization` and `translation` as pipelines removed in version 5 of the Transformers library
- **What is true:** True for 0.21.28. From 0.21.55 (published 2026-09-29) through the newest version 0.22.26 the list has six entries: image-to-image, image-to-text, question-answering, summarization, translation, visual-question-answering. Three of them carry phase plans on this page (`image-to-image` UNX-P5, `visual-question-answering` UNX-P3).
- **Evidence:** src/library-to-tasks.ts 0.21.28: "REMOVED_IN_V5_TRANSFORMERS_PIPELINES: PipelineType[] = [\"image-to-text\", \"summarization\", \"translation\"]". 0.22.26: the array is "image-to-image", "image-to-text", "question-answering", "summarization", "translation", "visual-question-answering". Bisecting the published versions: 0.21.54 has the old list, 0.21.55 the new one. The comment above it reads "Pipeline types that were supported in legacy transformers versions (<5.0.0)".
- **Sources:** https://cdn.jsdelivr.net/npm/@huggingface/tasks@0.21.28/src/library-to-tasks.ts, https://cdn.jsdelivr.net/npm/@huggingface/tasks@0.22.26/src/library-to-tasks.ts, https://cdn.jsdelivr.net/npm/@huggingface/tasks@0.21.55/src/library-to-tasks.ts, https://registry.npmjs.org/@huggingface%2Ftasks
- **Proposed text:** the same package (`src/library-to-tasks.ts`) lists pipelines removed in version 5 of the Transformers library: `image-to-text`, `summarization` and `translation` in 0.21.28, and since 0.21.55 also `image-to-image`, `question-answering` and `visual-question-answering` (six in 0.22.26) **[L]** (checked 2026-11-24). A backend built on Transformers 5 or later cannot be assumed to offer these six as pipelines.

### C-10 · missing · medium · `03-capability-and-tag-taxonomy.md`

- **Section:** 4.2 Hub subtasks
- **Quote:** \| `question-answering` \| extractive-qa, open-domain-qa, closed-domain-qa \|
- **What is true:** The table omits two tasks that have a subtask in the file: `visual-question-answering` (subtask visual-question-answering) and `document-question-answering` (subtask document-question-answering). All 20 rows that are on the page match the file exactly, in order, in both 0.21.28 and 0.22.26. So 22 tasks have subtasks, not 20. Note also that `closed-domain-qa` appears under both `question-answering` and `text-generation`, so a bare subtask name is not unique; the `task/subtask` form is required.
- **Evidence:** Script comparison of the page with src/pipelines.ts (0.21.28 and 0.22.26 are byte-identical): the only differences reported were "visual-question-answering pkg ['visual-question-answering'] page None" and "document-question-answering pkg ['document-question-answering'] page None".
- **Sources:** https://cdn.jsdelivr.net/npm/@huggingface/tasks@0.21.28/src/pipelines.ts, https://cdn.jsdelivr.net/npm/@huggingface/tasks@0.22.26/src/pipelines.ts
- **Proposed text:** Add two rows: \| `visual-question-answering` \| visual-question-answering \| \| `document-question-answering` \| document-question-answering \| Add below the table: 22 tasks have subtasks. `closed-domain-qa` is listed under both `question-answering` and `text-generation`, so a subtask is only unique in the `task/subtask` form **[L]** (pipelines.ts 0.22.26, 2026-11-24).

### C-12 · misleading · medium · `03-capability-and-tag-taxonomy.md`

- **Section:** 10.1 Hub library to tasks
- **Quote:** **[L]** From `src/library-to-tasks.ts` of `@huggingface/tasks` 0.21.28. Used as *declared* evidence: if a model card names a library and no task, these are the candidates.
- **What is true:** The 28 keys and every row match `LIBRARY_TASK_MAPPING` exactly, and the mapping is unchanged in 0.22.26 (confirmed). But the source says what the mapping is: the (library, task) pairs for which the serverless Inference API is enabled, not the tasks a library's models can have. It is therefore a floor for tasks too, not only for libraries: `diffusers` lists only image-to-image and text-to-image (no video or audio), `peft` only text-generation, and `pyannote-audio` only automatic-speech-recognition although its models are diarization and voice-activity models.
- **Evidence:** Source comment: "Mapping from library name to its supported tasks. HF-Inference API (serverless) should be disabled for all other (library, task) pairs beyond this mapping." Script comparison: 28 keys in the package, 28 on the page, no row differs. Hub API 2026-11-24: pyannote/segmentation-3.0 has pipeline_tag "voice-activity-detection", library_name "pyannote-audio".
- **Sources:** https://cdn.jsdelivr.net/npm/@huggingface/tasks@0.22.26/src/library-to-tasks.ts, https://huggingface.co/api/models/pyannote/segmentation-3.0
- **Proposed text:** **[L]** From `LIBRARY_TASK_MAPPING` in `src/library-to-tasks.ts` of `@huggingface/tasks` 0.21.28; 28 keys, unchanged in 0.22.26 (checked 2026-11-24). The package describes it as the (library, task) pairs for which its serverless inference service is enabled, not as the full set of tasks a library's models can have. It is used only as a weak hint (`guessed`, never `declared`): a library name alone must not produce a task tag when the list has more than one entry, and a task outside the list is not a contradiction.

### C-13 · misleading · medium · `03-capability-and-tag-taxonomy.md`

- **Section:** 4.3 NEXUS extensions
- **Quote:** \| `nx:speaker-diarization` \| Who spoke when \| `voice-activity-detection` \|
- **What is true:** The Hub has no diarization task or subtask, so the extension does not duplicate one. But the mapping back is not single-valued: the best-known diarization pipeline is tagged `automatic-speech-recognition` on the Hub, its segmentation model `voice-activity-detection`, and both carry the free tag `speaker-diarization`. A detector that maps only from `voice-activity-detection` will miss the pipeline, and one that trusts `pipeline_tag` will label a diarizer as a speech recogniser.
- **Evidence:** Hub API 2026-11-24: pyannote/speaker-diarization-3.1: pipeline_tag "automatic-speech-recognition", library_name "pyannote-audio", tags include "speaker-diarization", "voice-activity-detection". pyannote/segmentation-3.0: pipeline_tag "voice-activity-detection", same tags. library-to-tasks.ts: "\"pyannote-audio\": [\"automatic-speech-recognition\"]".
- **Sources:** https://huggingface.co/api/models/pyannote/speaker-diarization-3.1, https://huggingface.co/api/models/pyannote/segmentation-3.0, https://cdn.jsdelivr.net/npm/@huggingface/tasks@0.22.26/src/library-to-tasks.ts
- **Proposed text:** \| `nx:speaker-diarization` \| Who spoke when \| `voice-activity-detection`; on import, the free Hub tag `speaker-diarization` decides, because Hub diarization pipelines are also found under `automatic-speech-recognition` **[L]** (Hub API, pyannote models, 2026-11-24). A model with that free tag is never tagged `automatic-speech-recognition` from `pipeline_tag` alone. \|

### C-14 · misleading · medium · `03-capability-and-tag-taxonomy.md`

- **Section:** 4.3 NEXUS extensions
- **Quote:** \| `nx:ocr` \| Read text out of an image or a page \| `image-to-text` \|
- **What is true:** No Hub task or subtask is named OCR, so there is no duplicate. But current OCR models on the Hub are tagged `image-text-to-text` with the free tag `ocr`; only older encoder-decoder recognisers use `image-to-text`, which the package now lists as a pipeline removed from Transformers 5. A single nearest id of `image-to-text` would miss most new OCR models on import and export them under a legacy id.
- **Evidence:** Hub API 2026-11-24: deepseek-ai/DeepSeek-OCR pipeline_tag "image-text-to-text", tag "ocr"; PaddlePaddle/PaddleOCR-VL "image-text-to-text", tag "ocr"; stepfun-ai/GOT-OCR2_0 "image-text-to-text"; microsoft/trocr-base-printed "image-to-text". pipelines.ts has no task or subtask containing "ocr" (script search).
- **Sources:** https://huggingface.co/api/models/deepseek-ai/DeepSeek-OCR, https://huggingface.co/api/models/PaddlePaddle/PaddleOCR-VL, https://huggingface.co/api/models/microsoft/trocr-base-printed, https://cdn.jsdelivr.net/npm/@huggingface/tasks@0.22.26/src/pipelines.ts
- **Proposed text:** \| `nx:ocr` \| Read text out of an image or a page \| `image-text-to-text` for prompt-driven OCR models, `image-to-text` for plain recognisers; the free Hub tag `ocr` is the import signal **[L]** (Hub API, 2026-11-24). `nx:ocr` is added next to the Hub task id, never instead of it. \|

### C-15 · misleading · medium · `03-capability-and-tag-taxonomy.md`

- **Section:** 5. Layer 3: features
- **Quote:** \| `rerank` \| intrinsic \| Alias of `text-ranking` \| Single-score classification head or declared pooling type \|
- **What is true:** `text-ranking` is a real Hub id, but widely used rerankers are still tagged `text-classification` on the Hub. An importer that waits for `text-ranking` will miss them, and the page-04 target of agreeing with the Hub's own `pipeline_tag` will count a correct structural `text-ranking` as a disagreement. Section 9.2 also has no emergence rule that produces `text-ranking`, although the task is planned for UNX-P3 and the role `reranker` exists.
- **Evidence:** Hub API 2026-11-24: BAAI/bge-reranker-v2-m3 returns pipeline_tag "text-classification", library_name "sentence-transformers". pipelines.ts: "text-ranking": { name: "Text Ranking", modality: "nlp" }. 9.2 lists rules for feature-extraction, sentence-similarity and text-retrieval only.
- **Sources:** https://huggingface.co/api/models/BAAI/bge-reranker-v2-m3, https://cdn.jsdelivr.net/npm/@huggingface/tasks@0.22.26/src/pipelines.ts
- **Proposed text:** \| `rerank` \| intrinsic \| Alias of `text-ranking` \| Single-score classification head or declared pooling type. Hub rerankers are often declared as `text-classification` **[L]** (for example BAAI/bge-reranker-v2-m3, Hub API, 2026-11-24): a declared `text-classification` plus a single-score head is recorded as derived `text-ranking`, with the declared value kept and not counted as a contradiction. \| Add to 9.2: \| `text-ranking` \| `reranker`, `tokenizer` \| Vocabulary size \| Adds feature `rerank`. \|

### C-16 · overstated · medium · `03-capability-and-tag-taxonomy.md`

- **Section:** 1. Design rules
- **Quote:** A model tagged by NEXUS can be searched for on the Hub with the same word, and a Hub tag can be imported without a translation table.
- **What is true:** Five of the 57 ids are flagged `hideInModels: true` in the package (they are dataset-side tasks, not offered as model filters): `tabular-to-text`, `table-to-text`, `multiple-choice`, `text-retrieval`, `other`. Of these, `text-retrieval` is planned as a real capability (UNX-P3) and `other` is the stated nearest id of `nx:unknown`. Five more are hidden for datasets (`audio-text-to-text`, `document-question-answering`, `keypoint-detection`, `video-to-video`, `other`), which does not affect models. Whether the Hub search URL still accepts a hidden id was not tested.
- **Evidence:** pipelines.ts 0.22.26: "text-retrieval": { name: "Text Retrieval", subtasks: [...], modality: "nlp", hideInModels: true }, and "table-to-text": { name: "Table to Text", modality: "nlp", hideInModels: true }. Script list of hideInModels: tabular-to-text, table-to-text, multiple-choice, text-retrieval, other.
- **Sources:** https://cdn.jsdelivr.net/npm/@huggingface/tasks@0.22.26/src/pipelines.ts
- **Proposed text:** A model tagged by NEXUS can be searched for on the Hub with the same word for the 52 ids the Hub offers as model filters, and a Hub tag can be imported without a translation table. Five ids are marked `hideInModels` in the package (`tabular-to-text`, `table-to-text`, `multiple-choice`, `text-retrieval`, `other`) **[L]** (pipelines.ts 0.22.26, 2026-11-24): they stay valid tags, but the Hub does not list them as model tasks, so `text-retrieval` as a NEXUS pipeline capability has no Hub counterpart to search by.

### C-18 · missing · medium · `03-capability-and-tag-taxonomy.md`

- **Section:** 8. Layer 7: governance tags
- **Quote:** \| `license:<id>` \| Licence, using the Hub's licence ids where they exist \| Declared (GGUF key, model card, Ollama licence layer **[R]**) \|
- **What is true:** The three sources do not give the same kind of value. The Hub uses its own lower-case identifiers (`apache-2.0`) and, for `license: other`, the extra fields `license_name` and `license_link`, which the plan never names (pages 02 and 04 list only `license`). GGUF `general.license` is an SPDX licence expression that can combine licences ("MIT OR Apache-2.0") and has `general.license.name` and `general.license.link`. The Ollama licence layer is free text, read here as a text snippet, so it cannot yield an id without matching. Without a stated normalisation, `license:<id>` and the licence-flag lookup will not work across sources.
- **Evidence:** Hub docs: "you can also specify a custom license by adding `other` as the license value and specifying the name and a link to the license in the metadata" with example license_name / license_link; licence table row "Apache license 2.0 \| `apache-2.0`". GGUF spec: "`general.license: string`: License of the model, expressed as a SPDX license expression (e.g. `"MIT OR Apache-2.0`)". Repo: crates/nexus-ollama/src/ollama.rs:37 `pub const MEDIA_TYPE_LICENSE: &str = "application/vnd.ollama.image.license";` and :309 `license = read_small_text_blob(&blob_path)?;`.
- **Sources:** https://huggingface.co/docs/hub/model-cards.md, https://huggingface.co/docs/hub/repositories-licenses.md, https://raw.githubusercontent.com/ggml-org/ggml/master/docs/gguf.md, crates/nexus-ollama/src/ollama.rs:309
- **Proposed text:** \| `license:<id>` \| Licence, as a Hub licence id in lower case where one exists \| Declared. Model card: `license`, and for `license: other` also `license_name` and `license_link` **[L]**. GGUF: `general.license` is an SPDX expression that may combine several licences, plus `general.license.name` and `general.license.link` **[L]**; each licence in the expression becomes one tag after case folding. Ollama licence layer **[R]**: free text, so it yields `license:unknown` with the text kept as evidence unless it matches a known licence text exactly. (Hub documentation and GGUF specification, 2026-11-24.) \|

### C-19 · stale · medium · `03-capability-and-tag-taxonomy.md`

- **Section:** 10.3 Other ecosystems
- **Quote:** \| Model sharing sites for image models \| Checkpoint, LoRA and its variants, Textual Inversion, Hypernetwork, ControlNet, VAE, Upscaler, Motion Module \| Roles in section 6, with the site's base-model field mapped to `base:` \|
- **What is true:** Civitai's public API accepts 23 model type values today. The eight on the page exist (spelled Checkpoint, LORA, LoCon, DoRA, TextualInversion, Hypernetwork, Controlnet, VAE, Upscaler, MotionModule). Missing from the page: AestheticGradient, TextEncoder, UNet, CLIPVision, CLIP, Detection, VisionLanguage, LLM, Poses, Wildcards, Workflows, ComfyWorkflows, Other. Several of the missing ones are not model weights at all (Poses, Wildcards, Workflows, ComfyWorkflows) and must not get a role; others map to roles the plan already has (TextEncoder, UNet, CLIPVision, LLM).
- **Evidence:** GET https://civitai.com/api/v1/models?limit=1&types=Zzz on 2026-11-24 returns a validation error listing the allowed values: "Checkpoint", "TextualInversion", "Hypernetwork", "AestheticGradient", "LORA", "LoCon", "DoRA", "Controlnet", "Upscaler", "MotionModule", "VAE", "TextEncoder", "UNet", "CLIPVision", "Poses", "Wildcards", "Workflows", "ComfyWorkflows", "Detection", "VisionLanguage", "CLIP", "LLM", "Other". The base-model name list was not verified (the source file could not be fetched).
- **Sources:** https://civitai.com/api/v1/models?limit=1&types=Zzz
- **Proposed text:** \| Civitai model types **[L]** (public API validation list, 2026-11-24) \| `Checkpoint` to `checkpoint-bundle`; `LORA`, `LoCon`, `DoRA` to `lora`; `TextualInversion` to `textual-inversion`; `Hypernetwork` to `hypernetwork`; `Controlnet` to `controlnet`; `VAE` to `vae`; `Upscaler` to `upscaler`; `MotionModule` to `motion-module`; `TextEncoder`, `CLIP` to `text-encoder`; `UNet` to `denoiser-unet` or `denoiser-dit`; `CLIPVision` to `vision-encoder`; `Detection` to `detector`; `LLM`, `VisionLanguage` to `llm` (with projector check); `AestheticGradient`, `Other` to role unknown; `Poses`, `Wildcards`, `Workflows`, `ComfyWorkflows` are not model weights and get no role \| Declared roles, with the site's base-model field mapped to `base:` **[K]** \|

### C-20 · misleading · medium · `03-capability-and-tag-taxonomy.md`

- **Section:** 10.3 Other ecosystems
- **Quote:** \| ComfyUI model folders \| `checkpoints`, `diffusion_models`, `vae`, `text_encoders`, `loras`, `controlnet`, `upscale_models`, `embeddings`, `clip_vision` \| Declared roles \|
- **What is true:** All nine names exist (confirmed). Three things a folder-based detector would trip over are missing: (1) legacy folder aliases are still read: `clip` for text_encoders, `unet` for diffusion_models, and `t2i_adapter` shares the `controlnet` category, so a file under `controlnet` is not necessarily a ControlNet; (2) further model categories exist that map to roles the plan has: `vae_approx` (vae-tiny), `hypernetworks`, `style_models`, `gligen`, `photomaker`, `latent_upscale_models`, `model_patches`, `audio_encoders`, `frame_interpolation`, `detection`, `diffusers` (a folder layout), and also `background_removal`, `geometry_estimation`, `optical_flow`, `classifiers`; (3) `configs` and `custom_nodes` are not weights, and `custom_nodes` is code.
- **Evidence:** folder_paths.py on master, fetched 2026-11-24: `folder_names_and_paths["text_encoders"] = ([os.path.join(models_dir, "text_encoders"), os.path.join(models_dir, "clip")], supported_pt_extensions)`; `folder_names_and_paths["diffusion_models"] = ([os.path.join(models_dir, "unet"), os.path.join(models_dir, "diffusion_models")], ...)`; `folder_names_and_paths["controlnet"] = ([os.path.join(models_dir, "controlnet"), os.path.join(models_dir, "t2i_adapter")], ...)`; plus the other categories named above.
- **Sources:** https://raw.githubusercontent.com/comfyanonymous/ComfyUI/master/folder_paths.py
- **Proposed text:** \| ComfyUI model folders **[L]** (folder_paths.py, master, 2026-11-24) \| `checkpoints`, `diffusion_models` (also the older folder `unet`), `vae`, `vae_approx`, `text_encoders` (also the older folder `clip`), `loras`, `controlnet` (the same category also reads the folder `t2i_adapter`), `upscale_models`, `latent_upscale_models`, `embeddings`, `clip_vision`, `hypernetworks`, `style_models`, `gligen`, `photomaker`, `model_patches`, `audio_encoders`, `frame_interpolation`, `detection`, `diffusers` \| Roles at trust level `guessed` (a folder name is a weak pattern, section 3). A file under `controlnet` may be a `t2i-adapter`. `configs` holds no weights; `custom_nodes` is code and is never inspected as a model. \|

### C-21 · contradiction · medium · `README.md`

- **Section:** 4. Words used in this folder
- **Quote:** \| **Capability** \| Something the whole can do for a user. It has a status: available, incomplete, no runtime, or blocked by policy. \|
- **What is true:** Page 03 section 9.1 defines five statuses; the glossary lists four and leaves out `unverified`. The README also says (section 3.2 step 5) that a capability is only shown as available after a backend "has passed a conformance check", while 9.1 defines `available` without any conformance condition and puts the unchecked case in the separate status `unverified`. An implementer cannot tell whether complete parts plus a backend without a conformance run is `available` or `unverified`.
- **Evidence:** 03 line 284: "`unverified` \| Would be available, but the conformance check for it has not been run yet." 03 line 280: "`available` \| All required roles are present and bound, and a backend on this machine can run the pipeline." README line 79: "A capability is only shown as available when a backend that can run it is present and has passed a conformance check (page 07)."
- **Sources:** docs/roadmap/universal-nxm/README.md:99, docs/roadmap/universal-nxm/README.md:79, docs/roadmap/universal-nxm/03-capability-and-tag-taxonomy.md:280
- **Proposed text:** README glossary: \| **Capability** \| Something the whole can do for a user. It has a status: available, incomplete, no runtime, blocked by policy, or unverified (page 03, section 9.1). \| Page 03, 9.1: \| `available` \| All required roles are present and bound, a backend on this machine can run the pipeline, and the conformance check for this task and backend version has passed. \|

### C-22 · missing · medium · `03-capability-and-tag-taxonomy.md`

- **Section:** 9.1 Capability status
- **Quote:** \| `incomplete` \| Some required role is missing. The record says which. \|
- **What is true:** There is no status for "all roles are present but they do not fit" (wrong width, wrong `base:` group, projector for another model), which is the case most of the "Must match" column exists for. Page 09 already assumes it is reported as incomplete. The five statuses are also not mutually exclusive (a kit can be incomplete and blocked, or blocked and without runtime) and no precedence is given, so two implementations would report different statuses for the same file.
- **Evidence:** 09-roadmap-goals-and-tasks.md line 128: "`UNX-DET-06` \| Compatibility checker \| ... \| Mismatched parts yield \"incomplete\" with a readable reason". 03 line 281 defines incomplete only as a missing role. No sentence in 9.1 orders the statuses.
- **Sources:** docs/roadmap/universal-nxm/09-roadmap-goals-and-tasks.md:128, docs/roadmap/universal-nxm/03-capability-and-tag-taxonomy.md:281
- **Proposed text:** \| `incomplete` \| Some required role is missing, or all are present but a "must match" condition fails. The record says which role or which condition. \| Add below the table: A capability has exactly one status, chosen in this order: `incomplete`, then `blocked`, then `no-runtime`, then `unverified`, then `available`. The record keeps every reason that applies, not only the first.

### C-23 · missing · medium · `03-capability-and-tag-taxonomy.md`

- **Section:** 9.2 Example emergence rules
- **Quote:** **[P]** Illustrative. The real rule pack is task `UNX-DET-05`.
- **What is true:** Several capabilities that section 4.1 gives a phase (not "tag") have no rule, so nothing in the plan says which parts produce them: `text-ranking` (P3), `image-to-text` and `nx:ocr` (P3), `visual-question-answering` (P3, "served by image-text-to-text models" but no alias rule), `image-feature-extraction` and `zero-shot-image-classification` (P3; the latter needs a paired text encoder and vision encoder from one contrastive model), `voice-activity-detection` (P4), `nx:speaker-diarization`, `image-text-to-image` (P5), `depth-estimation`, `keypoint-detection`, `mask-generation` (P5), `video-text-to-text`, `image-text-to-video`, `video-to-video`, `text-to-audio`, `audio-to-audio` (P6). The image-prompt adapter (`ip-adapter` role) also has no rule although it needs an extra image encoder. The ASR rule ("`asr`" alone) names no tokenizer or audio feature settings, unlike the text rule.
- **Evidence:** Comparison of the "Planned" column in 4.1 (lines 76-139) with the 16 rule rows in 9.2 (lines 294-309). Wan 2.1 I2V model_index.json lists image_encoder and image_processor as separate components, showing that conditioning image encoders are real pipeline parts.
- **Sources:** docs/roadmap/universal-nxm/03-capability-and-tag-taxonomy.md:294, https://huggingface.co/Wan-AI/Wan2.1-I2V-14B-480P-Diffusers/resolve/main/model_index.json
- **Proposed text:** **[P]** Illustrative and not complete. The real rule pack is task `UNX-DET-05`; it must contain at least one rule for every task that section 4.1 gives a phase. Still without a rule here: `text-ranking`, `image-to-text`, `nx:ocr`, `visual-question-answering` (alias of `image-text-to-text`), `image-feature-extraction`, `zero-shot-image-classification`, `voice-activity-detection`, `nx:speaker-diarization`, `image-text-to-image`, `depth-estimation`, `keypoint-detection`, `mask-generation`, `video-text-to-text`, `image-text-to-video`, `video-to-video`, `text-to-audio`, `audio-to-audio`, and the image-prompt adapter (text-to-image set plus `ip-adapter` plus a conditioning `vision-encoder`).

### C-24 · missing · medium · `03-capability-and-tag-taxonomy.md`

- **Section:** 6. Layer 4: component roles
- **Quote:** \| Image and video generation \| `denoiser-unet`, `denoiser-dit`, `vae`, `vae-tiny`, `scheduler-config`, `controlnet`, `t2i-adapter`, `ip-adapter`, `lora`, `textual-inversion`, `hypernetwork`, `upscaler`,
- **What is true:** Real pipelines contain parts that have no role here: an image preprocessor configuration (Diffusers `feature_extractor` / `image_processor`; also needed by every vision-language model and by speech recognisers for audio features); a conditioning image encoder for image-to-video and image-prompt adapters (the existing `vision-encoder` can serve if its contract says so); two-stage generators whose stages are not unet plus vae (Stable Cascade: `decoder` and `vqgan`, with a separate prior); a second text encoder and tokenizer per pipeline; and a watermarker flag (SDXL `add_watermarker`). ComfyUI additionally has categories `style_models`, `gligen`, `photomaker`, `latent_upscale_models` and `model_patches` with no matching role. The speech group lacks a phonemizer and an end-to-end synthesizer (see C-06).
- **Evidence:** model_index.json, 2026-11-24: SD 1.5: feature_extractor, safety_checker, scheduler, text_encoder, tokenizer, unet, vae. SVD: feature_extractor, image_encoder, scheduler, unet, vae. Wan I2V: image_encoder, image_processor, ... stabilityai/stable-cascade (StableCascadeDecoderPipeline): decoder, latent_dim_scale, scheduler, text_encoder, tokenizer, vqgan. SDXL: add_watermarker, text_encoder_2, tokenizer_2. ComfyUI folder_paths.py: style_models, gligen, photomaker, latent_upscale_models, model_patches.
- **Sources:** https://huggingface.co/stabilityai/stable-cascade/resolve/main/model_index.json, https://huggingface.co/stabilityai/stable-video-diffusion-img2vid-xt/resolve/main/model_index.json, https://huggingface.co/stabilityai/stable-diffusion-xl-base-1.0/resolve/main/model_index.json, https://raw.githubusercontent.com/comfyanonymous/ComfyUI/master/folder_paths.py
- **Proposed text:** Add to "Vision input": `image-processor` (preprocessing settings: size, normalisation; no weights). Add to "Image and video generation": `prior` (first stage of a two-stage generator), `latent-decoder` (a second-stage decoder that is not a `vae`, for example the Stable Cascade `decoder` and `vqgan`), `refiner`, `latent-upscaler`, `style-model`, `grounding-adapter`, `identity-adapter`, `watermarker`. Add to "Speech and audio": `audio-feature-config`, `phonemizer`, `tts-end-to-end`. State in the `vision-encoder` contract that it also serves as the conditioning image encoder of image-to-video pipelines and of `ip-adapter`. Role names are **[P]**; the parts they stand for were read from Diffusers model_index.json files and ComfyUI folder_paths.py **[L]** (2026-11-24).

### C-25 · missing · low · `03-capability-and-tag-taxonomy.md`

- **Section:** 5. Layer 3: features
- **Quote:** \| `audio-in`, `video-in` \| intrinsic \| Accepts audio or video as input \| Encoder present and bound \|
- **What is true:** The table has input-side features for a language model but none for the output side that a reference runner already reports: Ollama defines `image` (image generation) and `speech` as model capabilities, and `decision`. It also has no feature for plain completion versus chat. Because tasks cover most of this (`text-to-image`, `text-to-speech`), the gap is in the mapping, but a language model that natively emits speech or images (the Hub's `any-to-any` models) has no feature to say so.
- **Evidence:** Ollama types/model/capability.go (main, 2026-11-24): CapabilityImage = Capability("image"), CapabilitySpeech = Capability("speech"), CapabilityDecision = Capability("decision"). What `speech` and `decision` mean in detail was not examined.
- **Sources:** https://raw.githubusercontent.com/ollama/ollama/main/types/model/capability.go
- **Proposed text:** Add rows: \| `audio-out`, `image-out` \| intrinsic \| A language model that itself emits speech or images, without a separate synthesizer \| Output head or codec decoder present and bound; or declared (Hub `any-to-any`) \| \| `chat` \| intrinsic \| Has a chat template; without it only raw completion is offered \| `chat-template` component present \|

### C-26 · wrong · low · `03-capability-and-tag-taxonomy.md`

- **Section:** 2. The eight tag layers
- **Quote:** The first four are the user-facing modalities, matching the Hub's groupings.
- **What is true:** The Hub's groupings are the seven named in section 4.1 of the same page: multimodal, nlp, cv, audio, tabular, rl, other. They are not text, image, audio, video: the Hub has no video or image group (both sit under cv) and no text group (nlp).
- **Evidence:** pipelines.ts: "export const MODALITIES = [\"multimodal\", \"nlp\", \"cv\", \"audio\", \"tabular\", \"rl\", \"other\"] as const;" Page line 68: "The Hub groups tasks under seven modalities: multimodal, nlp, cv, audio, tabular, rl, other."
- **Sources:** https://cdn.jsdelivr.net/npm/@huggingface/tasks@0.22.26/src/pipelines.ts
- **Proposed text:** The first four are the user-facing modalities. They are this plan's own input and output vocabulary **[P]** and are not the Hub's seven task groups (multimodal, nlp, cv, audio, tabular, rl, other), which are kept separately as the task's group.

### C-27 · misleading · low · `03-capability-and-tag-taxonomy.md`

- **Section:** 8. Layer 7: governance tags
- **Quote:** \| `gated` \| The source requires accepting terms \| Declared by the hub \|
- **What is true:** Gating is a repository setting on the Hub, not a model-card field and not something a file on disk carries. The Hub API reports it per repository with three values: false, "auto" (granted automatically) and "manual" (the author approves each request). It can therefore only be recorded at download time, as provenance, and is lost for a file found locally.
- **Evidence:** Hub API 2026-11-24: meta-llama/Llama-3.1-8B-Instruct returns gated "manual"; pyannote/speaker-diarization-3.1 and sesame/csm-1b return gated "auto"; openai/whisper-large-v3 returns gated false. Hub docs: "To enable access requests, go to the model settings page. By default, the model is not gated."
- **Sources:** https://huggingface.co/api/models/meta-llama/Llama-3.1-8B-Instruct, https://huggingface.co/api/models/sesame/csm-1b, https://huggingface.co/docs/hub/models-gated.md
- **Proposed text:** \| `gated:<auto or manual>` \| The source repository requires an access request: granted automatically, or approved by the author \| Recorded at download from the Hub API field `gated` (false, "auto" or "manual") **[L]** (Hub API and gated-models documentation, 2026-11-24). It is a repository setting, not a model-card field: for a file found on disk it is unknown, never "not gated". \|

### C-11 · confirmed · medium · `03-capability-and-tag-taxonomy.md`

- **Section:** 4.1 The Hugging Face task list
- **Quote:** The package registry showed 0.22.26 as the newest version on that day; the difference between the two was not examined (task `UNX-TAX-02`).
- **What is true:** All 57 ids, their modality groups and the counts 9, 15, 19, 6, 4, 2, 2 match 0.21.28 exactly; no id is in a wrong group. 0.22.26 is still the newest version on 2026-11-24 (published 2026-11-23). `src/pipelines.ts` is byte-identical in 0.21.28 and 0.22.26: no id, modality or subtask was added, removed or renamed. The only difference in the two files the page uses is the removed-pipelines list (C-09).
- **Evidence:** registry: dist-tags latest "0.22.26", time 0.21.28 = 2026-07-23, 0.22.26 = 2026-11-23. `cmp` of the two pipelines.ts files reports no difference. Parsed counts: cv 19, nlp 15, multimodal 9, audio 6, tabular 4, rl 2, other 2 = 57. "export const MODALITIES = [\"multimodal\", \"nlp\", \"cv\", \"audio\", \"tabular\", \"rl\", \"other\"] as const;"
- **Sources:** https://registry.npmjs.org/@huggingface%2Ftasks, https://cdn.jsdelivr.net/npm/@huggingface/tasks@0.21.28/src/pipelines.ts, https://cdn.jsdelivr.net/npm/@huggingface/tasks@0.22.26/src/pipelines.ts
- **Proposed text:** The newest version on 2026-11-24 was 0.22.26. Its `src/pipelines.ts` is byte-identical to 0.21.28: the same 57 ids, modalities and subtasks **[L]** (cdn.jsdelivr.net, 2026-11-24). Between the two versions only `src/library-to-tasks.ts` changed, in the list of pipelines removed from Transformers 5 (section 4.2). Task `UNX-TAX-02` is done for these two files.

### C-17 · confirmed · medium · `03-capability-and-tag-taxonomy.md`

- **Section:** 7. Layer 5: architecture and lineage
- **Quote:** The Hub records the same idea in model cards as a base-model relation **[K]**; GGUF has `general.base_model.*` keys **[L]**.
- **What is true:** Confirmed, with two limits an implementer needs. The Hub field is `base_model_relation` and its values are exactly adapter, merge, quantized, finetune; the plan's `distilled` and `converted` have no Hub value. `base_model` may be one id or a list (a merge has two or more), while the plan's `derived-from:<digest or hub id>` reads as single-valued. The Hub API exposes the relation as tags of the form `base_model:finetune:<id>`. GGUF: `general.base_model.count` plus `general.base_model.{id}.name/author/version/organization/url/doi`; it has no relation key.
- **Evidence:** Hub docs: "The Hub will infer the type of relationship from the current model to the base model (`"adapter", "merge", "quantized", "finetune"`) but you can also set it explicitly if needed: `base_model_relation: quantized` for instance." and "the `base_model` field can either be a single model ID, or a list of one or more base_models". Hub API for meta-llama/Llama-3.1-8B-Instruct: tags "base_model:meta-llama/Llama-3.1-8B", "base_model:finetune:meta-llama/Llama-3.1-8B". GGUF spec: "`general.base_model.count: uint32`: Number of parent models".
- **Sources:** https://huggingface.co/docs/hub/model-cards.md, https://huggingface.co/api/models/meta-llama/Llama-3.1-8B-Instruct, https://raw.githubusercontent.com/ggml-org/ggml/master/docs/gguf.md
- **Proposed text:** - `derived-from:<digest or hub id>`, one entry per parent (a merge has several), each with a relation: `finetune`, `adapter`, `quantized`, `merge`, `distilled`, `converted`. The Hub model card has `base_model` (one id or a list) and `base_model_relation` with exactly four values, `adapter`, `merge`, `quantized`, `finetune` **[L]** (Hub model-cards documentation, 2026-11-24); `distilled` and `converted` are NEXUS-only and are exported to the Hub as `finetune` and `quantized` respectively or left out. GGUF has `general.base_model.count` and `general.base_model.{id}.*` keys but no relation key **[L]** (GGUF specification, 2026-11-24).

### C-28 · confirmed · low · `03-capability-and-tag-taxonomy.md`

- **Section:** 5. Layer 3: features
- **Quote:** LM Studio shows badges for vision, tool use and reasoning.
- **What is true:** LM Studio's model.yaml documentation shows the three flags as `vision`, `reasoning` and `trainedForToolUse` under `metadataOverrides`, and states they are for presentation only. That the app renders them as badges was not checked.
- **Evidence:** lmstudio.ai/docs/app/modelyaml, fetched 2026-11-24: "Overrides the base model's metadata. This is useful for presentation purposes, for example in LM Studio's model catalog or in app model search. It is not used for any functional changes to the model." The example shows "vision: false", "reasoning: true", "trainedForToolUse: true".
- **Sources:** https://lmstudio.ai/docs/app/modelyaml
- **Proposed text:** LM Studio's model.yaml carries the flags `vision`, `reasoning` and `trainedForToolUse` under `metadataOverrides`, for presentation only **[L]** (lmstudio.ai/docs/app/modelyaml, 2026-11-24).

### C-29 · confirmed · low · `03-capability-and-tag-taxonomy.md`

- **Section:** 10.2 Existing NEXUS strings
- **Quote:** \| `native-nexus` \| `exec:nexus-native` \| The component is stored in Nexus tensor types \|
- **What is true:** The six constants in the left column exist exactly as written, as fixed arrays in the runtime server: one array for `.nxm` (safetensors-nx, 1.58-bit-ternary, mamba-ssm, sliced-execution) and one for `.nexus` v1 (native-nexus, 1.58-bit-ternary, mmap-streaming). The four architecture kinds in section 7 also exist. Code under crates/ is unchanged against commit 9143454.
- **Evidence:** crates/nexus-runtime/src/server.rs:3194 `"unified_capabilities": ["safetensors-nx", "1.58-bit-ternary", "mamba-ssm", "sliced-execution"],` (again at :3334); :3206 `"unified_capabilities": ["native-nexus", "1.58-bit-ternary", "mmap-streaming"],`. crates/nexus-ollama/src/arch.rs:849-852 `ModelArchitectureKind::DenseTransformer => "llama"`, `SparseMoe => "mixtral"`, `MambaSsm => "mamba"`, `HybridAttentionSsm => "jamba"`. `git diff --stat 9143454 -- crates` is empty.
- **Sources:** crates/nexus-runtime/src/server.rs:3194, crates/nexus-runtime/src/server.rs:3206, crates/nexus-ollama/src/arch.rs:849
- **Proposed text:** No change to the rows. Add under the table: The six strings are returned today from two fixed arrays, `crates/nexus-runtime/src/server.rs` lines 3194, 3206 and 3334 **[R]**.

### C-30 · confirmed · low · `03-capability-and-tag-taxonomy.md`

- **Section:** 10.3 Other ecosystems
- **Quote:** \| GGUF \| `general.tags`, `general.languages`, `general.license` and the base-model keys **[L]** \| Declared tags of layers 5 and 7 \|
- **What is true:** All four exist in the GGUF specification. Two details matter for the mapping: `general.languages` holds two-letter ISO 639 codes, and `general.license` is an SPDX expression (see C-18). The row sits under a section header that says "[K] Not re-checked", so its own [L] label and the header disagree.
- **Evidence:** GGUF spec, fetched 2026-11-24: "`general.tags: string[]`: List of tags that can be used as search terms for a search engine or social media"; "`general.languages: string[]`: What languages can the model speak. Encoded as ISO 639 two letter codes"; "`general.base_model.count: uint32`: Number of parent models".
- **Sources:** https://raw.githubusercontent.com/ggml-org/ggml/master/docs/gguf.md
- **Proposed text:** \| GGUF **[L]** (GGUF specification, 2026-11-24) \| `general.tags` (free strings), `general.languages` (two-letter ISO 639 codes), `general.license` (an SPDX expression), `general.base_model.count` and `general.base_model.{id}.*` \| Declared tags of layers 5 and 7; `general.tags` values become task tags only when they equal a Hub task id \|

**Could not be decided:**

- `03-capability-and-tag-taxonomy.md`: \| `image-text-to-text` \| `llm`, `vision-encoder`, `mm-projector` \| (I wanted to check whether llama.cpp projector files carry the vision encoder and the projector in one file with keys that name the projector type, which would change how the two roles are detected. The header file could not be fetched from raw.githubusercontent.com at the paths tried (404), so the metadata key names stay unknown here. The logic finding C-05 does not depend on it.)
- `03-capability-and-tag-taxonomy.md`: Jan shows "Fits", "May be slow" and "Won't fit" **[L]**, which is a resource verdict, not a capability. (Not re-fetched; it belongs to the catalogue page and was outside this dimension.)
- `03-capability-and-tag-taxonomy.md`: with the site's base-model field mapped to `base:` (The list of base-model names used by the image-model sharing site could not be read: the constants file is a re-export of a package whose source path returned 404. The model type list was verified; the base-model names were not.)
- `03-capability-and-tag-taxonomy.md`: \| `insert` \| intrinsic \| Fill-in-the-middle completion \| Infill special tokens present \| (Ollama derives its `insert` capability from the prompt template (the code appends it in goTemplateCapabilities), not from special tokens; I did not read enough of that function to quote the exact condition, and whether infill tokens in GGUF metadata are a reliable signal was not checked.)
- `03-capability-and-tag-taxonomy.md`: \| `text-to-image` \| `text-encoder` (one or more), `denoiser-unet` or `denoiser-dit`, `vae`, `scheduler-config` \| (That all-in-one single-file checkpoints contain no scheduler configuration and no tokenizer is general knowledge; I did not open such a file to prove it. The tokenizer part of finding C-02 is proven from Diffusers pipeline indexes; the single-file part is not.)
- `03-capability-and-tag-taxonomy.md`: Ollama reports per-model capabilities named `completion`, `tools`, `insert`, `vision`, `embedding` and `thinking`. (The ten names were read from the source on the main branch. Which released version first included `image`, `audio`, `decision` and `speech`, and what `decision` and `speech` mean exactly, is unknown.)

## F. What the plan still misses (completeness critic)

**Summary:** Completeness review (reviewer F). I did not check individual facts in the plan; I looked for what is absent or thin against the owner's request.  Overall: the plan answers every part of the request in some form, and the five tools the owner named have fact sheets. Of 19 asks, 9 are covered and 10 are thin; none is missing outright. The thin ones are: capabilities, Hugging Face tag categories (only tasks are fully mapped; the Hub exposes nine tag types), the Stable Diffusion / ComfyUI tag set (a from-memory list of eight kinds against 23 live model types and 27 ComfyUI folders), interoperability of existing .nxm mechanisms in a multi-component file, 'run it all' (no backend distribution or feasibility plan), 'ComfyUI Desktop' itself, 'much more' software, desktop needs and backend needs.  Most valuable gaps: (1) the container does not define a component made of several files, a home for existing mechanisms when more than one native component is present, writer locking, or signature stability when linked files move; (2) the described 'extension lost' detection does not work with the existing writer, which carries the root through unchanged; (3) roadmap ordering - job/progress, isolation and API authentication are scheduled after the phases that need them, and the prerequisite on the earlier consolidation stage could block everything; (4) the backend handshake cannot express model family, so 'available' will be wrong; (5) llama.cpp's server now documents speech and realtime endpoints, which changes the speech backend choice.  Coverage of this review: all ten plan pages were read in full. Repository facts were sampled, not audited (runtime server, the safetensors-nx writer, desktop model registry and catalogue, existing roadmap and validation report, and the separate desktop redesign plan, all read-only). Live checks were made on 2026-11-24 against public sources only: the Hub tag API and the @huggingface/tasks package files (pipelines, local-apps, model-libraries), ComfyUI folder_paths.py, llama.cpp gguf constants and server README, Hub DDUF docs, OpenSSF model-signing spec, model.yaml, Ollama cloud docs, ComfyUI Desktop README, ModelSpec, Spandrel, sherpa-onnx, the image-sharing site's public enum endpoint, one OSV record, and PyPI metadata and download counts.  How the software list was checked: page 06 was compared with the Hub's own local-apps registry (25 apps) and library registry (304 entries), PyPI last-month download counts for about 45 packages, and a README-exists check on raw.githubusercontent.com for about 95 projects. Not checked: GitHub star counts (API access is refused by design and I did not work around it), so popularity rests on PyPI numbers and registry presence and is weak for desktop apps with no package. README paths for Fooocus, Intel AI Playground, Foundry Local, Olive and onnxruntime-genai returned 404, so those are named from memory. The EU AI Act point (F-G31) rests on search-result headlines only. Items marked [K] or 'unknown' were not verified. No fact sheets were written and nothing in the repository was changed.

### Coverage of the request

| Ask | Where covered | Verdict | Note |
|---|---|---|---|
| Plan and brainstorm only; no source changes | README.md (scope statement), 09 (docs-only task families); repo docs/README.md, CHANGELOG, ROADMAP_STATUS and SECURITY-LOG already index the plan | covered | No gap found. |
| Other model formats (beyond today's .nxm inputs) | 02 (format tables, encodings, safety class S0-S2, tiers T1-T4) | covered | Broad, but several packaging kinds are absent (DDUF, ONNX Runtime GenAI folders, LiteRT-LM/.task, .nemo, shard sets, non-LLM GGUF kinds). See missing_formats and F-G15, F-G16. |
| Other model capabilities | 03 (roles, features, capability status), 07 (PAR rows) | thin | Roles and features for speech/image helpers (phonemizer, refiner, tagger, wake word, enhancer, turn detector), embedding features and reasoning are missing (F-G23); several page-06 capability groups have no PAR row and no out-of-scope note (F-G24). |
| Tags: a tag taxonomy | 03 (eight tag layers, Tag Record, trust levels, relations) | covered | Structure is there; content gaps listed under the Hugging Face and Comfy/SD asks. |
| Hugging Face 'has all of its unique tag categories' - support them | 03 (task ids from pipelines.ts), 04 (card reading) | thin | Only the task category is mapped in full. The live Hub tag API returns nine tag types (pipeline_tag, library, license, language, dataset, other, deploy, region, bucket); library, other, deploy, language-code handling, base_model_relation and new_version have no mapping (F-G13). |
| Automatic tagging | 04 (detection pipeline, group kinds, fingerprints, opt-in probes) | covered | Gaps: non-LLM GGUF kinds, variant/duplicate grouping, partial downloads, remote models, readers for image-tool stores (F-G15, F-G16, F-G18, F-G19). |
| ComfyUI Desktop and Stable Diffusion: 'its own set of tags and capabilities' | 03 section 10.3 ([K] list of eight model kinds), 02 section 3.3 (nine ComfyUI folders), 06 (ComfyUI sheet) | thin | Live ComfyUI folder list has 27 keys; the main image-model sharing site's public enum lists 23 model types and 122 base models; ModelSpec keys are not mapped; usage hints (trigger words, prediction type, resolution) are not in the Tag Record (F-G14, F-G15). |
| Image, voice and video generation models supported inside .nxm | 05 (linked/packed/native, passthrough components), 07 (candidate backends), 09 (P3-P5) | covered | As passthrough plus external backends. Thin spots: multi-file components (F-G01), generation parameter schema (F-G17), stale speech backend facts (F-G22). |
| Combine everything into a single .nxm | 05 (Option A v2.1, composition levels C0-C4), 09 (CON and CMP tasks) | covered | Default is linked, not packed; the owner should see that stated as a decision. Container gaps F-G01 to F-G05. |
| Tags determined automatically 'as it grows' | 03 (derived composite tags), 05 (ledger, re-derivation on add/remove) | covered | State machine for available/unverified/verified is ambiguous (F-G11). |
| GGUF and other Hugging Face formats | 02 (GGUF, safetensors, Diffusers, ONNX, MLX and more), 04 (GGUF metadata reading) | covered | GGUF section is LLM-centred; general.type/adapter.type left 'not confirmed' although they are in the live constants file (F-G16). |
| All existing .nxm architecture, design and capabilities interoperable | 01 (G6 matrix), 05 (existing segments kept) | thin | The matrix marks cells but the container gives no per-component home for the SEG3-SEG7 mechanisms when a composite holds more than one native component, and the 'A'/'M' cells have no test or study task (F-G02, F-G32). |
| Backward compatible | 01 (INV-01..10), 05 section 6 (old reader / new reader behaviour) | covered | One soundness problem: 'extension lost' cannot be detected from the root alone because the existing writer carries root and page 0 through unchanged (F-G04). No baseline/golden-file task (F-G32). |
| 'Single go-to to run it all' | 07 (backend contract, handshake, API table), 09 (RUN tasks) | thin | No plan for how backends are shipped, selected per hardware and updated, no feasibility spike for GPU inside the isolation profile, handshake lacks architecture family (F-G07, F-G10, F-G12). |
| Document ComfyUI, Stable Diffusion, AnythingLLM, LM Studio, Ollama in plain text | 06 (full fact sheets) | covered | The five named tools have sheets. 'Comfy desktop' specifically is thin: bundling, auto-update, uv-installed Python and model-path config file are not recorded (F-G34). |
| '...and much more' - other popular software | 06 (about 13-14 full sheets; one-line [K] rows; section 9 'named but not reviewed') | thin | README line 20 promises 'more than twenty other tools'; many popular tools are [K]-only, unreviewed or unnamed. See missing_software. |
| Everything the desktop application will need (requirements only, no redesign) | 07 (DR-01..40), 09 (DSK hand-over tasks) | thin | DRs do not say which new actions need approval, rely on a swarm editor the redesign drops, and have no contract test or deeplink/storage requirements (F-G26). |
| Everything the backend will need | 07 (BR-01..44), 08 (SR-01..18) | thin | Missing: job/progress primitive early, route placement proxy vs runtime, chat-template ownership, embedding-space identity, helper process lifetime, Host-header check (F-G06, F-G08, F-G20, F-G21, F-G27, F-G28). |
| Roadmap goals and tasks | 01 (G1-G10, D1-D10), 09 (phases UNX-P0..P8, task families, gates) | covered | Ordering problems: tasks scheduled after the phases that need them, a prerequisite that may block the plan, gates with no task (F-G06, F-G07, F-G08, F-G09, F-G32, F-G33). |

### Software with no fact sheet in the catalog

To be researched with sources before it is added to page 06.

| Name | Cluster | Why it matters | Priority |
|---|---|---|---|
| SillyTavern | chat-rag-agent-frontends | Not named. Large front-end user base; origin of character cards, personas and lorebooks, which page 06 lists as a capability without a source. | high |
| Civitai (site, API and metadata conventions) | hubs-registries-gateways | Hubs table does not name it; it is where most Stable Diffusion tags, base-model names, trigger words and hash kinds come from (civitai.com/api/v1/enums, 2026-11-24). | high |
| LiteLLM | hubs-registries-gateways | Not named; 102M PyPI downloads last month. Reference for a multi-provider gateway and model-capability map. | high |
| llama-swap | hubs-registries-gateways | Not named. Prior art for exactly the 'supervisor that starts one backend per model on demand' design on page 07. | high |
| ComfyUI Desktop (the owner's 'comfy desktop') | image-video | Named by the owner; page 06 treats it inside the ComfyUI sheet. Its README (raw.githubusercontent.com/Comfy-Org/desktop/main/README.md, 2026-11-24) says it bundles ComfyUI, the frontend, ComfyUI-Manager and uv, installs Python dependencies on startup, auto-updates, and keeps model paths in extra_models_config.yaml. None of that is recorded. | high |
| SwarmUI | image-video | [K] row only; front end over ComfyUI with its own model metadata handling (ModelSpec). | high |
| SD.Next | image-video | [K] row only; broadest model-family coverage among the A1111 descendants. | high |
| Stability Matrix | image-video | 'Named but not reviewed'. It is a shared model store across image tools - the closest existing thing to the plan's 'one place for all image models'. | high |
| ComfyUI-Manager and ComfyUI-GGUF | image-video | Not reviewed. Manager is bundled in ComfyUI Desktop and is the custom-node install path (supply-chain relevance); ComfyUI-GGUF is why image models now ship as GGUF. | high |
| Spandrel / chaiNNer | image-video | Not named. Spandrel 'automatically detects the model architecture and hyperparameters from model files' (README, 2026-11-24) - prior art for the page-04 fingerprint approach for upscalers. | high |
| Wan2GP and FramePack | image-video | Not named; popular low-VRAM local video generation front ends - the owner asked for video generation specifically. | high |
| MLX LM, mlx-vlm, mlx-audio | mobile-edge-apple | MLX appears as a format but the runners have no sheet; MLX LM is in the Hub local-apps registry. PyPI last month: 0.6M / 0.26M / 0.4M. | high |
| Draw Things | mobile-edge-apple | [K] row only; in the Hub local-apps registry; uses its own model file layout (details unknown - not verified). | high |
| sherpa-onnx | speech-audio-music | No mention. One runtime covering ASR, TTS, diarization, VAD, keyword spotting, enhancement and separation on all desktop and mobile platforms (README, 2026-11-24); PyPI 4.5M downloads last month. Direct candidate backend for P4. | high |
| whisper.cpp and faster-whisper | speech-audio-music | [K] one-line rows only, yet whisper.cpp is a named candidate backend on page 07. faster-whisper: 21.0M PyPI downloads last month. | high |
| Piper (now OHF-Voice/piper1-gpl) and Kokoro | speech-audio-music | [K] rows only. Both are the likeliest local TTS defaults; Piper moved repositories and licence family (name says GPL - licence impact unverified), which matters for bundling. | high |
| vLLM | text-runners-servers | [K] row only; PyPI 2.8M downloads last month; listed in the Hub local-apps registry. | high |
| text-generation-webui | text-runners-servers | [K] row only; long-standing multi-loader runner with its own model folder and preset conventions. | high |
| Docker Model Runner | text-runners-servers | 'Named but not reviewed'; in the Hub local-apps registry; distributes models as OCI artifacts. | high |
| kohya sd-scripts / kohya_ss | training-merging-conversion | No training cluster on page 06. These write the ss_* metadata keys that detection on page 04 relies on. | high |
| ai-toolkit (ostris) | training-merging-conversion | Not named; a common LoRA trainer for current image and video families, hence a source of LoRA metadata variants. | high |
| Unsloth and Unsloth Desktop | training-merging-conversion | Not named; Unsloth Desktop is in the Hub local-apps registry; PyPI 0.73M downloads last month; a major source of GGUF quantisations. | high |
| mergekit | training-merging-conversion | Not named. Page 03 has a 'merge' relation and the Hub has a 'merge' tag, but the tool that writes merge metadata has no sheet. | high |
| Msty, Cherry Studio, LibreChat, Lobe Chat, Chatbox, Page Assist | chat-rag-agent-frontends | All 'named but not reviewed' in section 9; Msty is in the Hub local-apps registry with a deeplink scheme. | medium |
| GPT4All | chat-rag-agent-frontends | [K] row only. PyPI package last uploaded 2024-08-14 - maintenance status should be checked before it is used as a parity reference. | medium |
| Dify, Flowise, Langflow, RAGFlow, Khoj | chat-rag-agent-frontends | Not named. Workflow/RAG builders - comparison points for the Workflows and Memory sections of the desktop. | medium |
| Coding and agent clients: Continue, Cline, OpenCode, Goose, Aider, Pi, Hermes Agent, OpenClaw | chat-rag-agent-frontends | Not named. They are the main consumers of a local OpenAI-compatible endpoint; the last three are in the Hub local-apps registry, which tests for tool-calling via the chat template. | medium |
| ModelScope, OpenModelDB, OpenRouter | hubs-registries-gateways | Not named in the hubs table. ModelScope is a second large hub with its own tags; OpenModelDB is the upscaler registry; OpenRouter is the common remote-provider catalogue. | medium |
| OCI model packaging: KitOps and OCI artifacts for models | hubs-registries-gateways | Not named; a competing 'one package for model plus extras' approach worth recording as prior art for the composite. | medium |
| Fooocus, Krita AI Diffusion, Pinokio, DiffusionBee, mflux, Upscayl | image-video | [K] rows or 'named but not reviewed' or unnamed. Pinokio is a script-running installer with supply-chain relevance. | medium |
| LiteRT-LM / Google AI Edge Gallery, ExecuTorch, MNN, WhisperKit | mobile-edge-apple | Not named. Each brings its own file kind (.litertlm/.task, .pte, .mnn, compiled Core ML). | medium |
| Document extraction: Docling, MinerU, Marker, PaddleOCR | other | Not named. BR-40 requires OCR 'through a backend' but no candidate is surveyed. docling 4.3M, paddleocr 1.3M PyPI downloads last month. | medium |
| Model file scanners: modelscan, fickling, picklescan | other | Page 08 describes scanning but no tool is surveyed as a candidate or as prior art for S2 handling. | medium |
| Voice cloning and TTS apps: GPT-SoVITS, F5-TTS, Chatterbox, CosyVoice, Fish Speech, Coqui TTS fork | speech-audio-music | Coqui XTTS is [K] only, others unnamed. Voice cloning is the consent-sensitive capability of pages 07/08, so their file layouts and safeguards should be on record. | medium |
| RVC WebUI / Applio, UVR / audio-separator | speech-audio-music | RVC is [K] only; voice conversion and stem separation model kinds (.pth plus .index) need detection rules. | medium |
| pyannote.audio / WhisperX, NVIDIA NeMo (Parakeet), FunASR | speech-audio-music | Not named. Diarization and non-Whisper ASR; NeMo brings the .nemo archive kind. PyPI last month: 1.35M / 0.63M / 0.53M / 0.47M. | medium |
| Speaches, Kokoro-FastAPI, TTS-WebUI | speech-audio-music | Not named. They show the de-facto OpenAI-compatible speech API surface the plan intends to copy. | medium |
| Wyoming protocol / Home Assistant voice, Pipecat, LiveKit Agents | speech-audio-music | Not named. Voice-pipeline protocols and frameworks (STT-LLM-TTS chaining, turn detection) relevant to the realtime voice requirement. | medium |
| TabbyAPI / ExLlamaV3 | text-runners-servers | TabbyAPI 'named but not reviewed'; EXL3 format appears on page 02 but its only runner has no sheet. exllamav3 1.6.7 on PyPI, 2026-11-13. | medium |
| SGLang, Text Generation Inference, Text Embeddings Inference | text-runners-servers | 'Named but not reviewed' (TEI not named). SGLang and TGI are in the Hub local-apps registry. | medium |
| Lemonade, oMLX, exo, MLC-LLM / WebLLM | text-runners-servers | 'Named but not reviewed'. exo is the reference for the distributed inference capability page 06 lists without a PAR row. | medium |
| node-llama-cpp, Transformers.js, wllama | text-runners-servers | Not named. In-process and in-browser runners relevant to a desktop shell; node-llama-cpp is in the Hub local-apps registry. | medium |
| ONNX Runtime GenAI / Foundry Local, OpenVINO GenAI / Model Server | text-runners-servers | Not named. They define folder formats (genai_config.json; OpenVINO IR folders) that page 02 must recognise. Repository README paths returned 404 for Foundry Local and onnxruntime-genai - existence of sheets' sources unverified. | medium |
| RamaLama / Podman AI Lab | text-runners-servers | Not named. Container-isolated model running in the Red Hat ecosystem the project standards point to; prior art for RUN-03 isolation. ramalama 0.26.0 on PyPI, 2026-11-04. | medium |
| Xinference, Triton Inference Server, Nexa SDK, mistral.rs, candle | text-runners-servers | Not named. Multi-modal runners; mistral.rs and candle are Rust and relevant to a Rust runtime's candidate backends. | medium |
| Quantisation and conversion tools: llm-compressor, GPTQModel, Optimum, Olive, coremltools | training-merging-conversion | Not named; they produce the encodings page 02 lists (AWQ, GPTQ, ONNX, Core ML). | medium |
| Remaining Hub local-apps entries: Atomic Chat, Backyard AI, Jellybox, RecurseChat, JoyFusion, Llama (llama-app) | chat-rag-agent-frontends | Listed in the Hub's own local-apps registry (@huggingface/tasks local-apps.ts, 25 apps, 2026-11-24) but absent from page 06. | low |
| PocketPal, Maid, ChatterUI | mobile-edge-apple | Not named; mobile GGUF chat apps, relevant to the 'mobile' column of any parity table. | low |
| Robotics and detection toolkits: LeRobot, Ultralytics, InsightFace, rembg | other | Not named. They account for Hub task ids the plan maps (robotics, object detection) and for helper models used in image pipelines (face, background removal). | low |
| Silero VAD, openWakeWord | speech-audio-music | Silero VAD is [K] only; wake word not named. Small always-on models with a distinct privacy posture. | low |
| Music generation tools (ACE-Step, Stable Audio tools, YuE and similar) | speech-audio-music | Page 06 has a single [K] line for 'music models'; no tool is named or reviewed. | low |
| Embedding runners: fastembed, model2vec, sentence-transformers server usage | text-runners-servers | Not named; fastembed 8.1M PyPI downloads last month. Relevant to embedding-space identity (F-G27). | low |
| OneTrainer, SimpleTuner, musubi-tuner, LLaMA-Factory, Axolotl | training-merging-conversion | Not named; needed only if training is in scope, which the plan does not state (F-G25). | low |

### Formats page 02 does not cover

| Name | Why | Priority |
|---|---|---|
| DDUF (single-file Diffusers package) | A Hub-defined single-file multi-component package - the nearest existing design to the composite .nxm. Hub docs (huggingface.co/docs/hub/dduf, 2026-11-24): 'a .dduf file is a .zip archive', 'Data must be stored uncompressed (flag 0), allowing lazy-loading using memory-mapping.' Also a Hub library tag. | high |
| Multi-file weight sets: safetensors shard sets (model-0000N-of-0000M), ONNX external-data files, and the .sft extension | Most large models ship as several files forming one logical component; page 04 group kinds and page 05 components do not define this. ComfyUI's loader accepts '.sft' (folder_paths.py, 2026-11-24). | high |
| GGUF kinds other than a text model: general.type = adapter / imatrix, projector files with audio encoders, speech generators and speaker encoders | Page 02 section 6 says general.type and adapter.type were not confirmed; both are in gguf-py constants.py (2026-11-24) along with about 92 projector types and 180 architecture names including TTS and OCR ones. | high |
| ComfyUI model folder kinds beyond the nine listed | Live folder_paths.py has 27 keys incl. audio_encoders, background_removal, detection, diffusers, frame_interpolation, gligen, hypernetworks, latent_upscale_models, model_patches, optical_flow, photomaker, style_models, vae_approx, classifiers, geometry_estimation. | high |
| Model-store layouts and path config of image tools (A1111/Forge, InvokeAI, ComfyUI extra_model_paths / Desktop extra_models_config.yaml) | Page 02 covers Ollama, LM Studio and HF cache stores for text but gives no equivalent import-from-store description for image tools. | high |
| ONNX Runtime GenAI model folder (genai_config.json) | Hub library registry marker: path_filename 'genai_config' with extension json (model-libraries.ts, 2026-11-24). A plain ONNX rule would misclassify it. | medium |
| LiteRT-LM .litertlm and MediaPipe .task bundles | Hub registry markers for litert-lm and mediapipe; bundle formats with tokenizer and weights inside. | medium |
| NeMo .nemo archives | Hub registry marker for nemo; a tar archive holding config plus checkpoint - safety class needs deciding. | medium |
| Diffusers modular pipelines (modular_model_index.json) and diffusion-single-file | Both present in the Hub library registry; detection keyed only on model_index.json will miss the first. | medium |
| Model descriptor files: model.yaml, Ollama Modelfile as a standalone file, runner preset files | model.yaml 'defines all possible sources and formats of a model' and delegates variant choice to the runtime (modelyaml README, 2026-11-24) - direct prior art for the linked composite manifest. | medium |
| Adapter kinds: LoCon / LyCORIS family, DoRA, control-LoRA, IP-Adapter and identity adapters (PhotoMaker, InstantID), style models, GLIGEN, model patches, aesthetic gradients | Page 03 says 'LoRA and its variants' without enumerating; the sharing site's enum separates LORA, LoCon, DoRA and ComfyUI has photomaker, style_models, gligen, model_patches folders. | medium |
| Sidecar and metadata files of the image ecosystem: .civitai.info / .json sidecars, preview images, AutoV1/AutoV2/AutoV3/BLAKE3/CRC32 hash kinds, legacy .yaml inference configs | These carry the tags the owner asked for (base model, trigger words, licence flags) and the hash kinds needed to match a local file to its catalogue record. | medium |
| Workflow and recipe files: ComfyUI workflow JSON, PNG-embedded generation parameters, wildcards, pose files | The sharing site's model types include Workflows, ComfyWorkflows, Wildcards, Poses; a 'run it all' package for image generation normally needs the workflow as well as weights. | medium |
| Speech auxiliary files: voice packs/voice embeddings, tokens.txt, phonemizer data (espeak-ng), speaker reference clips, RVC .index | A TTS or voice-conversion model does not run without them; page 02 treats aux files mainly for text models. | medium |
| Pickle-based toolkit files: Ultralytics .pt, SpeechBrain hyperparams.yaml (executable YAML), stable-baselines3 .zip, fastText .bin | Each needs an explicit S2 classification; SpeechBrain's YAML is code-bearing, which a 'YAML is config' rule would miss. | medium |
| Newer GGUF tensor encodings: MXFP4, NVFP4, Q1_0, Q2_0, F8_E4M3 (alongside TQ1_0/TQ2_0) | Present in gguf-py constants.py (2026-11-24); Q1_0/Q2_0 and TQ* are directly relevant to the project's ternary work and to FMT-13. | medium |
| Archive and download wrappers (.zip, .tar, .7z model downloads) and partial-download files (.part, .incomplete, .crdownload, cloud placeholder files) | Common on sharing sites and in sync folders; detection needs a rule to skip or unpack safely. | medium |
| OpenSSF Model Signing detached signature files | A detached signature 'typically distributed within the model folder' (ossf/model-signing-spec README, 2026-11-24) is an auxiliary file kind detection will meet and should preserve. | medium |
| Core ML compiled bundles (.mlmodelc) and WhisperKit layout | Hub registry marks whisperkit by model.mil; page 02 lists Core ML packages only. | low |
| OpenVINO GenAI folders, MLC layout (mlc-chat-config.json), ncnn (.param/.bin), RKLLM (.rkllm), Unity Sentis (.sentis), gemma.cpp (.sbs), MLX function files (.mlxfn) | All have file markers in the Hub library registry; need at least a 'recognised, not runnable' row. | low |
| PaddlePaddle inference files (.pdiparams / .pdmodel) | paddlepaddle and PaddleOCR are Hub library filter tags; relevant to the OCR requirement. | low |
| Flax/JAX .msgpack, TensorFlow SavedModel / .h5 / TF.js | jax and tf-keras are Hub library filter tags; safety class and 'recognised only' status should be stated. | low |
| Mistral native layout (params.json, tekken.json) [K, not re-checked] | Some Mistral-family repositories ship without config.json; listed from memory only, verify before adding. | low |
| Character cards, lorebooks, persona files | Page 06 lists personas as a capability; these are the files that carry them and can sit beside a model. | low |
| The project's own .nxt extension | desktop/electron/src/lib/model-registry.js:26 maps '.nxt': 'nexus-ternary'; it appears nowhere on page 02. | low |

### Other gaps

#### F-G01 · container · high: A component that is several files is not defined

- **Why it matters:** Page 05 defines a component as a blob or a named part of a blob. Sharded safetensors, ONNX with external data, Diffusers sub-folders and tokenizer folders are one logical component in many files. Without a rule, packing, digests, linked-mode path hints and backend hand-off all have to be invented per format.
- **Where to add:** 05 (component model and directory schema), 04 section 4.1 (group kinds), 09 (new CON task in P1)
- **Proposed content:** Define a 'file set' component: ordered list of members, each with relative name, length and SHA-256, plus a set digest computed over the canonical member list. State how a backend receives it (directory view or list of offsets) in linked and in packed mode. Add group kinds 'shard set' and 'weights with external data' to page 04.

#### F-G02 · container · high: No per-component home for the existing .nxm mechanisms in a composite

- **Why it matters:** G6 promises every existing mechanism keeps working, but the existing segments describe one model per file. If a composite holds two native components (for example a text model and an embedder), the plan does not say which one the existing segments belong to or where the second one's data lives. Open questions in 05 section 12 do not list it.
- **Where to add:** 05 (new subsection after the extension directory), 01 (G6 matrix footnote), 05 section 12
- **Proposed content:** Decide one of: (a) exactly one native component per file in v2.1, others linked or passthrough - simplest, state it as a limit; (b) a per-component segment table in the extension directory. Recommend (a) for v2.1 and record (b) as a later option.

#### F-G03 · container · high: No writer exclusion, and compaction versus memory-mapped readers

- **Why it matters:** A file that 'grows' is written while the runtime, a helper backend and the desktop may have it open or mapped. On Windows a mapped file cannot be replaced or truncated. The plan has no lock, no single-writer rule and no reader-generation rule; 05 section 12 does not raise it.
- **Where to add:** 05 (append and compaction sections, open questions), 07 (BR list), 09 (CON task and a QA test)
- **Proposed content:** State: one writer at a time, enforced by an OS advisory lock on a sidecar lock file; readers pin a directory generation; compaction writes a new file and swaps by rename, deferred while readers hold the old one; define behaviour on Windows where rename over an open file fails. Add a crash-during-append test.

#### F-G04 · container · high: 'Extension lost' cannot be detected the way page 05 describes

- **Why it matters:** 05 section 6.5 says a new reader 'sees a 2.1 root with no matching directory'. The root is an opaque 32 bytes; the existing writer copies it through unchanged and zero-fills the rest of page 0 (crates/nexus-ollama/src/safetensors_nx.rs: 'dir.extend_from_slice(&self.global_merkle_root);' and 'dir.resize(SAFETENSORS_NX_PAGE_ALIGNMENT, 0u8);'), and the reader copies bytes[16..48] without verifying. So a rewrite by an old tool yields a root that looks valid with locator slots zeroed - indistinguishable from a plain 2.0 file with a mismatched root.
- **Where to add:** 05 section 6.5 and the Option A layout; 09 FMT/CON tasks
- **Proposed content:** Add an explicit marker that old writers preserve: a key inside the existing SEG0 metadata string (which the old writer carries unchanged) recording 'extension present, directory digest X'. Detection rule: marker present and locator slots empty means extension lost. Add a golden test that round-trips a 2.1 file through the current writer.

#### F-G05 · container · high: Path hints inside the signed directory; signature life across relink and compaction

- **Why it matters:** The directory's blob entries hold path hints and the root is the SHA-256 of the canonical directory. Moving a linked file then changes the root and breaks any signature although no model byte changed. Compaction has the same question.
- **Where to add:** 05 (directory schema, signature section, open questions)
- **Proposed content:** Split the directory into an identity part (digests, roles, sizes - covered by the root) and a location part (path hints, offsets - not covered). State that compaction keeps the identity root, and that a signature covers the identity root only.

#### F-G06 · roadmap · high: Job, progress and cancel primitive arrives in P5 but is needed from P1

- **Why it matters:** RUN-08 (job queue) is in P5. Long operations appear earlier: store scans (DET-12, P1), downloads and conversion (CMP-07, SEC-03, P2), backend start and OCR (P3), file transcription (P4). The desktop redesign plan already expects 'Conversion is a supervised job with progress and a cancel button' and a backend event stream.
- **Where to add:** 09 (move or split RUN-08; phase gates), 07 (BR for jobs, API table)
- **Proposed content:** Split RUN-08: 'RUN-08a job record, progress events, cancel, resume after restart' in P1; 'RUN-08b GPU queue and scheduling' stays in P5. Tie the event shape to the event stream named in the desktop redesign plan instead of defining a second one.

#### F-G07 · roadmap · high: Isolation is scheduled after the first things that need it; no feasibility spike

- **Why it matters:** RUN-03 (isolation profiles) is P3, but page 04 runs risky parsers in a helper process in P1 and SEC-03 sandboxes the converter in P2. The whole runtime design also rests on an unproven assumption: that a GPU backend works inside the isolation profile on Windows, Linux and macOS, and can read a packed component from an offset.
- **Where to add:** 09 (P0 and P1 task lists, P0 gate), 07 section 6
- **Proposed content:** Add 'RSH: isolation feasibility spike' in P0: one CPU parser helper and one GPU backend under the intended profile on each OS; record what works. Move the minimal 'no network, read-only input' profile to P1; keep full profiles in P3. Make P0's gate depend on the spike result.

#### F-G08 · security · high: Local API: authentication ordering, Host-header check, and TLS off loopback

- **Why it matters:** API-03 management routes land in P2 'reachable and authorised' but API-06 (auth and origin rules) is P3. SR-08 has no Host-header allow-list for loopback; the runtime today only adds CORS headers for localhost origins and rejects nothing (crates/nexus-runtime/src/server.rs:479-496). DNS rebinding against a local model API is a known issue class: OSV record CVE-2024-28224, 'Ollama before 0.1.29 has a DNS rebinding vulnerability that can inadvertently allow remote access to the full API' (api.osv.dev, 2026-11-24). PAR-J3 allows non-loopback binding with no transport protection stated.
- **Where to add:** 08 (SR-08), 07 (PAR-J3, BR list), 09 (move API-06 before API-03)
- **Proposed content:** SR-08 additions: reject requests whose Host header is not an allowed loopback name; reject state-changing requests with a foreign Origin; token required for every management route from the first phase it exists; non-loopback binding requires TLS and a token, off by default. Reorder API-06 into P2.

#### F-G09 · roadmap · high: Prerequisite on the earlier consolidation stage may block the whole plan; P0 gate contradicts the first-stretch list

- **Why it matters:** Page 09 assumes 'Stage 2 of the consolidation plan' before P1/P2, and that stage's own exit needs real checkpoints at '>= 0.96' while page 05 reports about 0.78-0.85 measured. The existing roadmap also says 'N1 - Finish the measurement backbone (blocking everything else)' and the latest validation report shows '79 passed, 77 failed out of 156' (docs/reports/20261121-050658-validation-followup.md:13). Separately, the P0 gate says specifications are 'reviewed and merged' but the first-stretch order puts CON-01 after P1 tasks and RUN-01 is 'P0, final in P3'.
- **Where to add:** 09 (prerequisite paragraph, P0 gate, section 7 first stretch, dependency table)
- **Proposed content:** State exactly which part of Stage 2 is needed (the single loader) and which is not (the quality threshold); say whether passthrough work in P1-P5 may proceed while N1 is open; list the 77 failing checks as a named risk with an owner decision. Make the P0 gate say 'draft specifications' and name which become final in which phase.

#### F-G10 · backend · high: Backend handshake cannot tell which model families it can run

- **Why it matters:** Page 07's handshake lists '(role, format, encoding) combinations'. A backend that loads safetensors diffusion models still cannot run every architecture family. Status 'available' computed from this will be wrong for new families - the most visible failure the user can meet.
- **Where to add:** 07 section 6 (handshake), 03 section 9.1 (status rules), 09 RUN-01
- **Proposed content:** Add architecture family (and optional version range) to the handshake tuple, plus a cheap 'preflight' call: given a Tag Record, the backend answers can-load / cannot-load / unknown with a reason, without loading weights. 'available' requires can-load.

#### F-G12 · backend · high: How backends are obtained, matched to hardware and updated is not planned

- **Why it matters:** 'Run it all' depends on separate executables per modality. The plan does not say whether they ship in the installer or download on demand, how the CUDA / Vulkan / Metal / CPU variant is chosen (the repo's only GPU dependency today is wgpu), how they are signed and updated, or what the disk cost is. Platform statements also disagree: RUN-03 includes macOS, while the P3 gate and QA-08 name Windows and Linux only.
- **Where to add:** 07 (new section after candidate backends; BR rows), 08 (supply-chain rule for backend binaries), 09 (RUN task, platform matrix)
- **Proposed content:** Add a 'backend distribution' section: catalogue of backends with version, platform, accelerator, digest and signature; install on demand with approval; pinned versions; rollback; licence record per backend. Add one platform support table (OS x accelerator x phase) and make gates and QA tasks cite it.

#### F-G13 · taxonomy · high: Hub tag categories other than tasks are not mapped

- **Why it matters:** The owner asked for Hugging Face's 'unique tag categories'. The Hub tag API (huggingface.co/api/models-tags-by-type, 2026-11-24) returns nine types: pipeline_tag (52), library (55), license (83), language (5650), dataset (3128), other (8, e.g. merge, moe, custom_code, 4-bit, 8-bit), deploy (3), region (2), bucket (8). Page 03's eight layers have no library layer and no mapping for other/deploy; model cards also carry base_model_relation (adapter, merge, quantized, finetune) and new_version, while 03 section 7 has six relations. Five task ids are hidden from the Hub filter (multiple-choice, other, table-to-text, tabular-to-text, text-retrieval), which weakens 03's claim that a NEXUS tag 'can be searched for on the Hub with the same word'.
- **Where to add:** 03 (layer table, new 'Hub category map' subsection, section 7), 09 (TAX-02 can be closed for pipelines.ts: the 0.21.28 and latest files were byte-identical on 2026-11-24)
- **Proposed content:** Add a table: each Hub tag type -> NEXUS layer or 'kept as source tag only'. Add a library layer (or fold into format with a stated rule) seeded from the 55 filter tags. Map 'custom_code' to safety class S2. Map the four Hub relation values onto the six NEXUS relations and record new_version as a 'superseded by' relation. Mark the five hidden task ids.

#### F-G14 · taxonomy · high: Image-ecosystem tags are a [K] list of eight kinds; usage hints missing from the Tag Record

- **Why it matters:** This is the owner's 'own set of tags' for Stable Diffusion. The main sharing site's public enum (civitai.com/api/v1/enums, 2026-11-24) has 23 model types (incl. LoCon, DoRA, TextEncoder, UNet, CLIPVision, Detection, VisionLanguage, Workflows), 122 base-model names and a base-model type (Standard, Inpainting, Refiner, Pix2Pix); file records carry format, pruned/full, precision, seven hash kinds, scan results, trigger words and licence permission flags. ModelSpec defines keys such as architecture, resolution, prediction_type, trigger_phrase, usage_hint, merged_from (Stability-AI/ModelSpec README, 2026-11-24). Page 04 section 11 leaves prediction type and control kind as 'declared or unknown'.
- **Where to add:** 03 section 10.3 (replace list with mapping tables), 03 Tag Record (new 'usage' block), 04 (metadata readers), 09 (TAX task)
- **Proposed content:** Add three tables: sharing-site model type -> NEXUS role; base-model name -> NEXUS architecture family (kept as data, since the list changes); ModelSpec key -> Tag Record field. Add a 'usage' block to the Tag Record: trigger words, native resolution, prediction type, clip skip, recommended sampler settings, inpainting/refiner variant, licence permission flags, each with its source and trust level.

#### F-G15 · detection · high: No reader for image-tool model stores

- **Why it matters:** The desktop today scans only text-model roots (desktop/electron/src/lib/model-registry.js:46-52). Page 02 lists nine ComfyUI folders; the live list has 27 and legacy aliases ('unet' -> diffusion_models, 'clip' -> text_encoders). In these stores the folder is often the only evidence of a file's role. ComfyUI Desktop keeps the paths in extra_models_config.yaml under the user's application-data folder.
- **Where to add:** 04 (new store-reader subsection), 02 section 3.3 (full folder table), 09 (new DET task in P3)
- **Proposed content:** Add a store reader per tool (ComfyUI and Desktop, A1111/Forge, InvokeAI, SwarmUI, Stability Matrix): where the store and its path config live, folder -> role table, sidecar files read, trust level 'folder hint'. Read-only, never moves files. Keep the folder table as data so it can follow upstream.

#### F-G16 · detection · high: GGUF rules assume a text model

- **Why it matters:** 04 section 5.2 has one rule for a projector sidecar. gguf-py constants.py (2026-11-24) defines general.type values model / adapter / imatrix / mmproj, adapter.type, clip.has_vision_encoder and clip.has_audio_encoder, about 92 projector types including speech generators and speaker encoders, 180 architecture names including TTS and OCR ones, split.* keys and general.sampling.* defaults. Image diffusion models also ship as GGUF. Page 02 section 6 left general.type 'not confirmed'.
- **Where to add:** 02 section 6, 04 section 5.2, 09 (DET task)
- **Proposed content:** Add a decision table: general.type first; then architecture name -> role (text, embedding, reranker, tts, asr, ocr, diffusion); projector flags -> vision and/or audio input; imatrix -> auxiliary, never runnable; split.* -> shard set; general.sampling.* -> default parameters. Unknown architecture -> 'recognised, role unknown'.

#### F-G17 · backend · high: No generation-parameter schema for image, video and speech

- **Why it matters:** DR-20 asks the desktop to show generation controls, but the API table uses the OpenAI image dialect, which cannot carry sampler, scheduler, steps, guidance, seed, LoRA weights, control inputs or frame count. Without a neutral schema each backend invents its own and the desktop cannot build one form.
- **Where to add:** 07 section 7 (API), 03 (features), 09 (API task in P3)
- **Proposed content:** Define a neutral parameter schema per task with: name, type, range, default, and 'supported by this backend' reported in the handshake. Include a sampler/scheduler name registry with aliases across tools. Native NEXUS route carries the full schema; OpenAI dialect maps a subset.

#### F-G22 · catalog · high: Speech facts for llama.cpp are out of date, which changes the backend choice

- **Why it matters:** Page 06 says of llama.cpp 'Not present [L]: speech synthesis and image generation in the server.' The server README now documents 'POST /tts: Generate speech audio from text', an OpenAI-compatible '/v1/audio/speech' and a WebSocket '/v1/realtime' (raw.githubusercontent.com/ggml-org/llama.cpp/master/tools/server/README.md, 2026-11-24). Page 07's candidate table lists whisper.cpp or ONNX Runtime for speech and omits sherpa-onnx. The phonemizer dependency of common TTS models (often GPL-licensed data) is not mentioned.
- **Where to add:** 06 (llama.cpp sheet), 07 (candidate backends table), 08 (licence note)
- **Proposed content:** Re-check the llama.cpp sheet and add its speech and realtime endpoints; add a candidate comparison for speech: one text backend covering TTS versus a dedicated speech backend (sherpa-onnx, whisper.cpp), with licence, platform and model-coverage columns; add 'phonemizer / G2P' as a required auxiliary with its licence.

#### F-G11 · taxonomy · medium: Capability status has no state machine

- **Why it matters:** 03 section 9.1 lists available, incomplete, no-runtime, blocked, unverified, and page 04 says probes are opt-in and never automatic. It is unclear whether an unprobed capability shows as 'available' or 'unverified', and what moves it back (backend update, file change, failed run).
- **Where to add:** 03 section 9 (new table), 04 section 8
- **Proposed content:** Add a transition table: evidence needed for each state, which events invalidate it (component added or removed, backend version change, probe failure, run failure), and precedence when two apply (blocked beats everything). Separate 'declared' from 'verified' as a second field instead of overloading status.

#### F-G18 · detection · medium: Models that are not local files have no Tag Record path

- **Why it matters:** The existing proxy forwards to an upstream runner, the desktop redesign has a Connections section for remote providers, and Ollama now lists cloud models: 'Inference runs on Ollama's cloud service' and they can be used 'from the Ollama app, CLI, local API' (ollama docs/cloud.mdx, 2026-11-24). Such entries appear in a model list next to local ones; the plan gives them no tags, no status and no rule under the offline switch.
- **Where to add:** 03 (Tag Record: 'location' field), 04 (source kinds), 08 (offline rule), 07 (DR/BR)
- **Proposed content:** Add location values local / upstream-local / remote. Remote entries get a Tag Record with trust 'declared by provider', are always visibly marked, are hidden or blocked when offline mode is on, and never count toward a composite's capabilities.

#### F-G19 · detection · medium: Variants, duplicates and incomplete files

- **Why it matters:** The same model exists as several quantisations and precisions, and the same bytes often sit in two tool stores. Downloads in progress and cloud-sync placeholder files look like models. Page 04 group kinds cover none of this; file SHA-256 differs between two safetensors files with equal tensors and different headers.
- **Where to add:** 04 section 4.1 and identity section, 03 (relations)
- **Proposed content:** Add group kind 'variant set' (same base, different encoding) and a 'same content' link across stores. Add a second identity: tensor-payload digest (ModelSpec defines hash_sha256 as the hash of tensor content excluding the header). Add skip rules for partial and placeholder files with status 'incomplete'.

#### F-G20 · backend · medium: Which process owns the new routes, and limits for media bodies

- **Why it matters:** Today requests pass through a proxy with packing and airlock stages in front of the runtime, and the runtime caps bodies at 4 MiB (crates/nexus-runtime/src/server.rs:68). The plan does not say whether image, audio and video routes go through the proxy, what the existing stages do with non-text parts, or how large uploads and outputs are carried.
- **Where to add:** 07 section 7 and BR list, 09 (API task)
- **Proposed content:** State route placement per modality; rule that text-only stages pass media parts through untouched and say so in the trace; per-route body limits; file-reference or streamed upload for audio/video instead of inline base64; output delivered as file handles with retention rules.

#### F-G21 · backend · medium: Chat-template rendering and tool-call parsing ownership

- **Why it matters:** The runtime uses fixed renderers today (no template engine), while GGUF and Hub models carry Jinja templates, sometimes several named ones (tokenizer.chat_template.{name}). The Hub's own client-capability test is 'template includes tools'. If the runtime renders, it needs an engine and a sandbox; if the backend renders, the runtime loses control of tool-call format.
- **Where to add:** 07 (BR list, backend contract), 08 (template as untrusted input), 03 (tool-calling feature evidence)
- **Proposed content:** Decide and record: backend renders by default and reports rendered-prompt token counts; runtime keeps fixed renderers for native components. Template text is untrusted data with size and time limits. Tool-calling feature is 'declared' from the template and 'verified' only by a probe.

#### F-G23 · taxonomy · medium: Missing roles and features

- **Why it matters:** Composite capability derivation depends on roles. Absent: phonemizer, speaker encoder, vocoder/codec decoder as distinct roles, refiner, prior, latent upscaler, video VAE, identity encoder, tagger/captioner, background remover, frame interpolator, wake word, speech enhancer, source separator, turn detector, watermark detector, router (CMP-09 names a 'router' component with no contract). Features absent: embedding dimension truncation, sparse and multi-vector output, query/document prompts, pooling type; reasoning output; ASR timestamps, diarization, streaming; TTS voice list, cloning, streaming, languages.
- **Where to add:** 03 (role table, feature table, new role -> task table)
- **Proposed content:** Extend the role and feature tables with the items above, each marked required / optional per task, and add a table 'task needs roles' so that 'incomplete' can name the missing part. Define the router role's inputs, outputs and failure rule or remove CMP-09.

#### F-G24 · catalog · medium: Capabilities found in the survey with neither a parity row nor an out-of-scope note

- **Why it matters:** Page 06 section 7 lists distributed or peer-to-peer inference, 3D generation, cloud providers, metrics endpoints, client SDKs, workflow templates, personas, code execution, model comparison, model keep-alive and unload, token counting. Page 07 has no PAR row for them and page 01 does not exclude them, so a reader cannot tell 'decided no' from 'forgotten'.
- **Where to add:** 07 (PAR tables), 01 (non-goals)
- **Proposed content:** Add one row per item with a verdict: planned (phase), existing, or out of scope with a reason. Model lifecycle (load, unload, keep-alive, memory budget across several backends) and token counting should be planned, since multi-backend running needs them.

#### F-G25 · roadmap · medium: Training, fine-tuning, merging and quantising: in or out is not stated

- **Why it matters:** The owner asked for 'all the things' the app and backend need. Page 03 has merge and adapter relations and page 06 mentions these activities, but no goal, non-goal, catalog cluster or PAR row covers producing models. This decides whether the composite must record training provenance and whether a whole tool cluster needs surveying.
- **Where to add:** 01 (goals / non-goals, a decision D11), 06 (new cluster if in scope)
- **Proposed content:** Record a decision. Suggested: running and packaging are in scope; training and merging are out of scope for this plan, but their output metadata (trainer keys, merge recipes) is read for tagging. Then add the trainers and merge tools to page 06 only as metadata sources.

#### F-G26 · desktop · medium: Desktop requirements miss links to the separate redesign plan

- **Why it matters:** The redesign plan (read-only reference under (project shared files)) has one approval model for downloads, restarts and outbound calls, drops the swarm topology editor ('no service consumed it') that PAR-I1 uses as today's baseline, and states the new apps 'open no local HTTP server'. The DR list does not say which new actions need approval, has no requirement for storage management across large media models, no Hub 'open in app' deeplink (the Hub registry comment: 'you need to support deeplinks'), and no statement of who changes the current Electron app (whose catalogue knows only text sources: desktop/electron/src/lib/catalog.js:20).
- **Where to add:** 07 (DR list, PAR-I1), 09 (DSK tasks)
- **Proposed content:** Add DRs: approval required for download, conversion, backend install, probe, recording, non-loopback exposure; storage view (size per model, shared blobs, safe delete); optional URL-scheme handler with confirmation; first-run hardware check feeding recommendations. Fix PAR-I1 baseline. State that the old app receives no new features. Add a contract test per DR group so the hand-over is checkable.

#### F-G27 · backend · medium: Embedding-space identity when the embedder changes

- **Why it matters:** The store keeps 'embedding BLOB' with no embedder id and there is a deterministic fallback embedder (PROJECT.md:85-101). Once the composite can swap or add embedders, vectors from different models will be compared silently.
- **Where to add:** 07 (BR list), 03 (embedding features), 09 (RUN task)
- **Proposed content:** Requirement: every stored vector records embedder digest, dimension, pooling and prompt variant; search refuses mixed spaces; changing the embedder triggers a visible re-index job.

#### F-G28 · backend · medium: Helper process lifetime under two supervisors

- **Why it matters:** Page 07 has the runtime's supervisor start backends; the desktop redesign has the shell supervise services. If the runtime dies, GPU-holding helpers can be orphaned; nothing covers crash loops, idle unload or port/pipe allocation.
- **Where to add:** 07 section 6 (supervisor contract), 09 RUN tasks
- **Proposed content:** Add rules: helpers die with the parent (job object / process group / parent-death signal per OS); health check and restart budget; idle unload timer; local pipes or loopback with a per-launch token; orphan sweep at start.

#### F-G29 · container · medium: No place in the composite for run defaults

- **Why it matters:** Ollama layers carry system prompt, parameters and template; GGUF has general.sampling.* keys; image models have recommended settings. A 'single go-to' file needs these to run as intended, and the plan's directory has components and tags only.
- **Where to add:** 05 (directory schema), 03 (usage block, see F-G14)
- **Proposed content:** Add a 'defaults' record per component and per composite: source, values, and precedence (user > composite > component > backend). Treat system prompts as untrusted text shown to the user on import.

#### F-G30 · security · medium: No interop position on existing signing and packaging standards

- **Why it matters:** Page 08 designs signing without mentioning OpenSSF Model Signing: 'a detached signature file that is typically distributed within the model folder ... supports signing with bare keys, PKI certificate chains, or identity-based keyless signing with Sigstore' (ossf/model-signing-spec README, 2026-11-24). Models will arrive carrying such signatures. DDUF and model.yaml are not recorded as prior art for the composite either.
- **Where to add:** 08 (signature section), 05 (prior-art subsection), 09 (RSH task)
- **Proposed content:** Add: verify and preserve upstream OMS signatures as provenance evidence (raises trust level of the source digest); decide whether the composite's own signature uses the OMS manifest form; define trust anchors and who may add them. Add a short prior-art comparison of DDUF, model.yaml and OCI model artifacts against Option A.

#### F-G31 · security · medium: D10 is 'informed by law' with no review task

- **Why it matters:** Synthetic-media marking and voice-cloning consent are legal questions. Search results suggest EU AI Act transparency duties apply from August 2026 (law-firm headlines only; weak evidence, not fetched). The plan has no task to get this checked.
- **Where to add:** 09 (SEC or RSH task before P4), 01 (D10)
- **Proposed content:** Add a task: obtain a legal read on labelling of generated audio, image and video and on voice-cloning consent for the target markets; record the result in page 08 before the P4 gate.

#### F-G32 · roadmap · medium: Goals and gates with no task behind them

- **Why it matters:** G3 says formats are 'encoded as data' but DOC-03's data list omits formats; G5 and the invariants have no baseline or golden-file task; the G6 matrix's 'A' and 'M' cells have no test or study; the P6 gate has no QA task; BR-40 (OCR) is delivered only inside RUN-14 with no candidate chosen.
- **Where to add:** 09 (task tables), 01 (traceability)
- **Proposed content:** Add tasks: format registry as a data file with schema; golden corpus of existing .nxm files with byte-level expectations, run before any container change; one task per 'A'/'M' cell; a QA task for the P6 gate; an OCR backend selection task. Add a goal -> task -> gate table to page 09.

#### F-G33 · roadmap · medium: Generation record scheduled after the first generating phase

- **Why it matters:** SEC-08 (generation record) is P5, but D8 recommends speech first (P4), so synthetic speech would ship without the record that page 08 relies on.
- **Where to add:** 09 (SEC-08 phase)
- **Proposed content:** Move SEC-08 to P4, or split it: record format in P4, image and video specifics in P5. Also move the 'recording state is always visible' item out of the P4 backend gate into the desktop requirements, with the backend gate being 'recording state is reported on the event stream'.

#### F-G34 · catalog · medium: Catalog promise and depth do not match

- **Why it matters:** README line 20 promises fact sheets for 'more than twenty other tools'; about 13-14 full sheets exist, 16 tools have one-line [K] rows and 17 are 'named but not reviewed'. The owner asked for a plain-text reference to plan from, so the gap should be visible and scheduled.
- **Where to add:** README.md line 20, 06 section 9, 09 (DOC task)
- **Proposed content:** Correct the count; add a coverage table per cluster (full sheet / one line / not reviewed); add a DOC task to bring the high-priority items in missing_software to full sheets, starting with ComfyUI Desktop, speech runtimes and the image front ends.

#### F-G35 · formats · medium: Convert-or-passthrough rule and conversion sources

- **Why it matters:** The current app notes that PyTorch files need 'a safetensors export first'. The plan does not say, per format, whether NEXUS converts, asks the user to convert elsewhere, or only links; nor who may run a converter on S2 input.
- **Where to add:** 02 (new column in format tables), 08 (conversion rule)
- **Proposed content:** Add a column 'action': link as-is / convert in sandbox / refuse with guidance. S2 formats: never loaded in the runtime; conversion only in the isolated helper with user approval, output re-scanned.

#### F-G36 · other · medium: Resource fit across several loaded backends

- **Why it matters:** A composite that runs text, image and speech on one machine needs a memory and VRAM budget, an eviction rule and a 'will this fit' estimate before load. Neither BR nor DR lists address it beyond single-model loading.
- **Where to add:** 07 (BR list, DR list), 03 (Tag Record: resource estimate)
- **Proposed content:** Add a resource-estimate field (weights size, expected working memory by resolution or context) with source and confidence; a runtime budget and eviction policy; a pre-load fit check surfaced to the desktop.

## Next steps

1. Run the skeptic re-check for E, B and C (the review script is reusable; only those three stages remain).
2. Apply the confirmed findings to the plan pages in one follow-up pull request, upgrading **[K]** labels to **[L]** where a finding confirmed a statement.
3. Research the software and formats listed under F with sources, then add fact sheets to page 06 and rows to page 02.
4. Add the critic's gaps as tasks or requirements on pages 07 and 09, keeping ids stable and updating the counts in `docs/README.md` and `docs/CHANGELOG.md`.
