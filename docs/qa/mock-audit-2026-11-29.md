# Mock and placeholder audit, 2026-11-29

**Scope.** Every tracked file outside `HistoryTest/` was searched for production-path mocks, stubs, fakes,
placeholders, hard-coded results and roadmap ticks that are not backed by working code. Test doubles used only
inside unit tests (for example `FakeSpawner`, `FakeHttp`) are not findings. Labelled, opt-in demo modes that tests
depend on are listed with their status but kept. **Requested by:** the project owner on 2026-11-29 ("remove any mock
functionalities ... make sure all features are fully capable"). **Method:** `git grep` for
`mock|stub|fake|placeholder|scaffold|simulat|dummy|planned|not implemented|.repeat(64)` across `crates/`,
`packages/`, `claude-ui/src`, `claude-rust/`, `scripts/` and `docs/`, then reading each hit on a production path.

**Security framing.** Fabricated scores, hashes and ticks are integrity failures (CWE-345 insufficient verification
of data authenticity; NIST SP 800-53 SI-7, SA-11; NIST SSDF PW.8). Defaults that answer with canned text violate
CISA Secure by Design "secure and honest defaults". Fixes below replace the fake value with a measured one or
remove the claim; none of them weakens an access-control, isolation or content-safety control. The locked
child-safety rule (D10) is untouched.

## Findings

| Id | Where | What was fake | Fix | Status |
|---|---|---|---|---|
| MA-01 | `docs/track2/fourth-mode-500-plus-capabilities-encyclopedia.md` and `.txt` | All 16,860 capabilities ticked `[x]`; 16,691 of the ids appear nowhere in source | All ticks reset to `[ ]`; status line corrected | Fixed (this change) |
| MA-02 | `scripts/verify-fourth-mode-checklist.py` (run in CI) | Passed only when every capability was ticked, checking nothing but the ticks and that four files exist | Rewritten as an honesty gate: a tick needs an archived `HistoryTest/runs/...` folder listed in `docs/track2/fourth-mode-cap-evidence.json` | Fixed (this change) |
| MA-03 | `docs/track2/FOURTH-MODE-IMPLEMENTATION-CHECKLIST.md`, `README.md`, `HANDOFF.md`, `TEST_READY.md` | "16,860 / 16,860 implemented and verified" banners | Corrected to 0 verified; the 114 named Rust symbols do exist (checked), which is now what a section-2 tick means | Fixed (this change) |
| MA-04 | Desktop settings default (`claude-ui/src/shared/config.ts`, `claude-rust/core/src/config.rs`) | `mockUpstream: true` by default, so a new install that skipped the wizard chatted with canned demo replies | Default is now real replies; demo replies stay an explicit switch in Settings and the wizard | Fixed (this change) |
| MA-05 | Desktop Model Workshop, Fuse tab (`claude-ui/src/views/ModelWorkshop.tsx`) | Only printed a JSON spec with `"status": "planned"`; never called the runtime, although a real native merger exists | Runtime fuse job built (`POST /v1/nexus/jobs/fuse`); Workshop wiring next | Fixed: backend PR #317; Workshop runs the real job, polls it and offers Convert to .nxm (run `2026-11-29_052545Z_workshop-real_8c2f38b`) |
| MA-06 | Model Workshop, Provenance tab | Submitted a production record with made-up hashes (`"c"*64`, `"d"*64`, `"e"*64`, parent `"a"*64`) and invented evaluation scores 0.82 to 0.85 with `passed_threshold: true` | Remove the fabricated form; show only records written by real jobs | Fixed: the form is gone; the tab lists records real jobs wrote (native jobs now add theirs) and a record without a time gets the real time, not 2026-11-26 |
| MA-07 | Model Workshop, Compose tab | Hard-coded `file_uuid`, and every component declared `Apache-2.0` and `commercial-allowed` whatever its real licence | Fresh UUID per bundle; licence from the model's detected record or `NOASSERTION` | Fixed: random UUID (`crypto.randomUUID`), the role and licence the person picks, NOASSERTION when blank |
| MA-08 | Model Workshop, Convert tab | Sent `policy: "nxm-v2"` and `format: "nexus-ternary"`, which the runtime refuses; the output folder field was ignored; GGUF to safetensors and PyTorch to safetensors shown as "planned" | Send valid policy and format; offer the paths the runtime really supports | Fixed: `convertRequest` sends a valid policy (q8_0, q4_0, f16, ternary-hybrid, ternary-all) and `nxm-v2`; the output-folder field is labelled command-line only |
| MA-09 | Models view, "Save note" (`claude-ui/src/views/Models.tsx`) | Saved every user note under model hash `"0"*64`, so all notes collided on one fake identity | Use the model's real sha256 from the explain record; refuse when unknown | Fixed: the note is keyed by the model path, the key explain reads it back with; the all-zero digest is refused |
| MA-10 | `crates/nexus-runtime/src/sandboxed_converter.rs` (`POST /v1/nexus/converter/sandboxed`) | The sandbox exists but no converter binary ships, so PyTorch `.bin`/`.pt` conversion always refuses | Ship a real converter (restricted unpickler, no code execution) | Fixed: `nexus-runtime --sandboxed-converter-v1` reads zip and legacy `torch.save` files with a data-only unpickler and is the route's default converter; an argv bug that hid the protocol flag was fixed. Real TinyLLama-v0 and GPT-2 checkpoints match the official safetensors bit for bit; evidence [`2026-11-29_060856Z_s2-converter_5194e00`](../../HistoryTest/runs/2026-11-29_060856Z_s2-converter_5194e00/RUN.md), [`2026-11-29_061008Z_s2-converter-real_5194e00`](../../HistoryTest/runs/2026-11-29_061008Z_s2-converter-real_5194e00/RUN.md). Windows: AppContainer + Job Object profile, 26/26 on the owner's PC ([`2026-11-29_065038Z_s2-converter-pc_2673d17`](../../HistoryTest/runs/2026-11-29_065038Z_s2-converter-pc_2673d17/RUN.md)) |
| MA-11 | Native merge (`merge_native.rs`, `native_work.rs`) | Real, but limited to two safetensors files; the desktop offered up to 8 models and GGUF inputs | `fuse_native.rs`: 2..=8 models, sharded safetensors, GGUF and Ollama blobs, GGUF or safetensors output; real-model run 2026-11-29_050828Z | Fixed |
| MA-12 | Production job default caps (`production_job.rs`) | Real limits, but the 4 GiB disk and 8 GiB memory defaults refuse ordinary 7B-class merges unless the caller passes caps | The fuse route sizes caps from the models (documented in the feature page section 4a) | Fixed for fuse |
| MA-13 | `benchmarks/baseline-runner` | Only a synthetic "mock" comparison; live mode throws "not implemented" | Kept, labelled; `nexus-cli benchmark` defaults to real HTTP measurements | Accepted, labelled |
| MA-14 | `nexus-proxy --mock-ollama`, `NEXUS_MOCK_TOOLS` | Canned replies and simulated write tools | Opt-in only, every reply labelled `nexus_execution_mode: "mock"`; used by headless tests | Accepted, labelled |
| MA-15 | `crates/nexus-ir` `simulate_*`, `decode_loop.rs`, `connector_training::produce_connector` | Simulations and record-shape scaffolds | Labelled `simulated` / scaffold in the API output; real counterparts exist (`connector_native.rs`, serving path) | Accepted, labelled |
| MA-16 | `claude-ui/src/bridge/mock.ts` | Demo data | Used only in the browser preview with a permanent "Demo data" banner | Accepted, labelled |
| MA-17 | Models view, Model Card (`claude-ui/src/views/Models.tsx`) | Built against the demo bridge: it asks explain with `?path=` (runtime wanted `?file=`) and reads fields the runtime does not send (`local_support`, `refusal`, `store.badge`, `fit.badge`); a note saved with a digest was never read back | Runtime accepts `?path=` (done); map the card to the real `Explained` fields | Fixed: `adaptExplained` maps the real answer (kind, trust, safety, licence, store, readiness, refusal, fit, note), tested on an answer captured from the release runtime |
| MA-18 | `POST /v1/nexus/production/records` | A record without `created_at` was stamped with the fixed date 2026-11-26 | The real UTC time | Fixed |
| MA-19 | Tag detection (`crates/nexus-runtime/src/tags.rs` explain) | Not a mock, found by the real run: a `.nxm` v2 file made by the convert job is listed with unknown tasks, architecture, licence and encoding, because detection reads headers only for GGUF, safetensors and ONNX | Read the embedded `.nexus` manifest / tensor table of `.nexus` v1 and `.nxm` v2 files | Fixed: the runtime reads the verified manifest from the confined handle; new `text.decoder.nexus` fingerprint; layers, width, context and encoding filled. The licence is still unknown, because the manifest does not carry the source's licence |
| MA-20 | Safetensors compile (`crates/nexus-ollama/src/safetensors.rs`) | Not a mock in name, but a silent placeholder found by the MA-10 real run: a checkpoint with only a SentencePiece `tokenizer.model` got a made-up byte tokenizer, so the model ran but printed `<tok_N>` | Read `tokenizer.model` | Fixed: `crates/nexus-ollama/src/spm.rs`; the converted TinyLLama writes the same story as the official weights ([`2026-11-29_060856Z_s2-converter_5194e00`](../../HistoryTest/runs/2026-11-29_060856Z_s2-converter_5194e00/RUN.md), [`2026-11-29_061008Z_s2-converter-real_5194e00`](../../HistoryTest/runs/2026-11-29_061008Z_s2-converter-real_5194e00/RUN.md)) |
| MA-21 | Convert job (`crates/nexus-runtime/src/jobs.rs`) | Not a mock, found on the owner's PC: every failed conversion said only "the conversion failed", so an unsupported architecture looked like a broken file | Report the cause, sanitised | Fixed: the error carries the path-stripped cause ([`2026-11-29_070047Z_local-models-pc_5ac7259`](../../HistoryTest/runs/2026-11-29_070047Z_local-models-pc_5ac7259/RUN.md)) |
| MA-22 | Native graph, Phi-3/4 (`arch.rs`, `engine.rs`) | Fused `attn_qkv` / fused `ffn_up`, partial rotary and LongRoPE are not implemented; conversion is refused (correctly) | Implement them | Open ([`2026-11-29_070047Z_local-models-pc_5ac7259`](../../HistoryTest/runs/2026-11-29_070047Z_local-models-pc_5ac7259/RUN.md)) |
| MA-23 | Native graph, Gemma 3/4 | `post_attention_norm`, `post_ffw_norm` and `layer_output_scale` are not implemented; conversion is refused | Implement them | Open |
| MA-24 | GGUF reader and graph, gpt-oss | MXFP4 (ggml type 39) has no reader, and the gpt-oss attention and MoE details are not in the graph; conversion is refused | Add an MXFP4 reader and the architecture | Open |
| MA-25 | Native graph, Granite 4 hybrid | Converts but chat fails (`Input vector length mismatch: expected 2560, found 512`): per-layer KV-head counts, SSM layers and the Granite embedding, residual and logit scales are ignored. Conversion should refuse until they are supported | Refuse, then implement | Open |

## Capability ids that appear in source (169)

These ids are referenced by code or scripts and are the first candidates for an acceptance check. None is ticked
until its behaviour has been executed and archived:

CAP-001 CAP-002 CAP-003 CAP-004 CAP-005 CAP-007 CAP-008 CAP-009 CAP-011 CAP-012 CAP-013 CAP-014 CAP-016 CAP-017 CAP-019 CAP-027 CAP-028 CAP-029 CAP-035 CAP-038 CAP-041 CAP-042 CAP-043 CAP-044 CAP-045 
CAP-046 CAP-047 CAP-048 CAP-049 CAP-050 CAP-051 CAP-053 CAP-055 CAP-065 CAP-071 CAP-081 CAP-082 CAP-083 CAP-084 CAP-085 CAP-087 CAP-088 CAP-089 CAP-093 CAP-094 CAP-100 CAP-101 CAP-102 CAP-10710 
CAP-10711 CAP-11710 CAP-11711 CAP-120 CAP-121 CAP-122 CAP-123 CAP-124 CAP-125 CAP-127 CAP-12710 CAP-12711 CAP-128 CAP-131 CAP-134 CAP-13710 CAP-138 CAP-139 CAP-140 CAP-147 CAP-14861 CAP-156 CAP-160 
CAP-164 CAP-165 CAP-16860 CAP-170 CAP-1711 CAP-172 CAP-181 CAP-185 CAP-200 CAP-201 CAP-203 CAP-204 CAP-206 CAP-207 CAP-209 CAP-210 CAP-212 CAP-240 CAP-241 CAP-243 CAP-245 CAP-246 CAP-258 CAP-261 
CAP-2710 CAP-2711 CAP-280 CAP-281 CAP-299 CAP-302 CAP-320 CAP-321 CAP-322 CAP-323 CAP-324 CAP-325 CAP-326 CAP-327 CAP-334 CAP-335 CAP-336 CAP-346 CAP-359 CAP-360 CAP-361 CAP-362 CAP-364 CAP-365 
CAP-368 CAP-3710 CAP-3711 CAP-374 CAP-381 CAP-384 CAP-387 CAP-400 CAP-401 CAP-402 CAP-403 CAP-404 CAP-405 CAP-406 CAP-407 CAP-408 CAP-409 CAP-429 CAP-440 CAP-441 CAP-443 CAP-456 CAP-457 CAP-4710 
CAP-4711 CAP-480 CAP-481 CAP-484 CAP-488 CAP-495 CAP-514 CAP-520 CAP-521 CAP-527 CAP-528 CAP-529 CAP-543 CAP-545 CAP-5710 CAP-5711 CAP-600 CAP-6710 CAP-6711 CAP-7710 CAP-7711 CAP-8710 CAP-8711 
CAP-9710 CAP-9711

## How to re-run this audit

```bash
git grep -n -i -E '\b(mock|stub|fake|scaffold|simulat|dummy|not implemented|planned)\b' -- crates packages claude-ui/src claude-rust/core scripts
python3 scripts/verify-fourth-mode-checklist.py
```
