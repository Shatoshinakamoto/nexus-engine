# Real-run bug ledger

*Created 2026-11-28 by workstream W8. One entry per defect found by a real run. Status values: fixed, open,
accepted risk (with the reason and the owner's date). Severity: blocker, high, medium, low. A friction caused by a
safeguard uses the area `safeguard-friction`.*

Columns: id, area, found by, run folder, severity, status, fixing PR, regression test.

| Id | Area | Found by | Run folder | Severity | Status | Fixing PR | Regression test |
|---|---|---|---|---|---|---|---|
| RRB-001 | build | first `cargo test --workspace` on main | `HistoryTest/runs/2026-11-28_120830Z_workspace_fa52c63` | blocker | fixed | #246 | workspace suite |
| RRB-002 | isolation | seccomp filter review and run | same | high | fixed | #246 | `isolation.rs`, `sandboxed_converter.rs` tests |
| RRB-003 | isolation | review | same | medium | fixed | #246 | no x32 check, filter allocated after fork |
| RRB-004 | supervisor | `UNX-RUN-02` run | `2026-11-28_121624Z_workspace_8a63875` | high | fixed | #246 | supervisor respawn tests |
| RRB-005 | hub lookup | route test (missing `#[tokio::test]`, transport ignored) | `2026-11-28_121340Z_hub-lookup_fa52c63` | medium | fixed | #246 | hub lookup route test |
| RRB-006 | docs tooling | fresh `coverage-audit` run | `2026-11-28_121844Z_docs-tests_8a63875` | low | fixed | #246 | `tests/test_coverage_audit.py` |
| RRB-007 | docs | W8 review | none (static) | medium | fixed | this branch | `master-roadmap-check`, `coverage-audit --check` |

RRB-007: `ROADMAP_STATUS.md` and page 09 quoted route counts and "verified" claims that contradicted the executed
runs (see the reconciliation list in the changelog entry of this change).

Entries from W1 to W7 are added below as they report. Source: [`w3-merge.md`](w3-merge.md), runs of commit `ad975ec`.

| Id | Area | Found by | Severity | Status | Fixing PR | Note |
|---|---|---|---|---|---|---|
| RRB-008 | merge/quantize/training | W3 F1 | high | fixed | native backends PR | No real backend; `produce_*` scaffolds fabricated scores (CWE-345); regression test `native_backends` (14 tests), run `2026-11-28_153706Z_native-backends_3d44f22`. W8: closed for native merge, LoRA merge, quantise and a small classifier train; mergekit, llama.cpp, projector training and LLM-scale fine-tuning remain unimplemented (see `RRB-066`) |
| RRB-009 | safeguard-friction | W3 F2 (RR-W3-062/064) | medium | fixed | #251 | Training consent check ignored the D10 switch |
| RRB-010 | cli | W3 F3 (RR-W3-206) | medium | fixed | #251 | `composite-verify` exited 0 on a tampered container |
| RRB-011 | cli | W3 F4 (RR-W3-207) | low | fixed | #251 | `composite-verify` ignored `--store`; older copy passed |
| RRB-012 | research | W3 F5 | low | fixed | #251 | `scikit-learn` missing from requirements |
| RRB-013 | runtime | W3 F6 | medium | fixed 2026-12-26 | this change | The runtime could not load the text model of a v2.1 composite. It opens the one `.nexus` model packed in it, after hashing its bytes; two packed models are refused. Regression test `tests/composite_text_model.rs`. Packed Safetensors or GGUF parts are still not run from inside a composite |
| RRB-014 | convert | W3 F7 | low | fixed (checked 2026-12-26) | earlier | Without `config.json`, `compile` of a real SmolLM2 now stops with `num_attention_heads is missing`. Was: `compile` guesses architecture without `config.json` |
| RRB-015 | qa | W3 F9 | gap | open | none | No public LoRA pinned; no perplexity or task eval of merged models |

Source: W5 results page `docs/qa/real-run/w5-production.md` (PR #253; runs of commit `6e3f172`). W5 ids in brackets.

| Id | Area | Found by | Severity | Status | Fixing PR | Note |
|---|---|---|---|---|---|---|
| RRB-016 | safeguard | W5-F1 | high | fixed | #253 | `/v1/nexus/safeguards/profile` and `/evaluate` needed no management token. Desktop apps send no token, so W6 should confirm they can still toggle |
| RRB-017 | consent | W5-F2 | high | fixed | #253 | Voice fine-tune accepted any `consent-` string |
| RRB-018 | consent | W5-F3 | high | fixed (revocation quarantines outputs of text, speech, transcription and image production; since 2026-11-29 also the training jobs linked to the consent, `training_consent_link.rs`) | #266, claude/project-thread-3bcjl8 | Revoking consent quarantines nothing; no code registers outputs (needs a producing backend) |
| RRB-019 | consent | W5-F4, F5 | low, medium | fixed | #253 | Impossible consent date accepted; job gate matched exact kind strings |
| RRB-020 | safeguard | W5-F6 | high | fixed for chat, completions, production text, speech, transcription and image generation (lexical baseline, DistilBERT text layer, ViT image layer, fail closed) | this branch | Child-safety and intimate-content rules block nothing: no route passes content to them |
| RRB-021 | safeguard | W5-F7 | high | fixed | #253 | Scope matcher compared text (`127.attacker.example` matched `127.0.0.1/8`) |
| RRB-022 | fourth-mode | W5-F8 | medium | fixed (checked 2026-12-26) | earlier | Receipts are HMAC-SHA-256 with a key (`fourth_mode_safeguards.rs`). Was: `nxguard_` receipts unkeyed, detect accident not forgery; owner decision |
| RRB-023 | fourth-mode | W5-F9 | high | fixed | #253 | A tampered state file switched the non-disableable core off |
| RRB-024 | tool review | W5-F10 | medium | fixed | #253 | Review with telemetry on or unpinned installer was accepted |
| RRB-025 | tool review | W5-F11 | medium | fixed (checked 2026-12-26) | earlier | Refused with `tool-review-not-recorded`; test `a_production_job_needs_a_recorded_tool_review`. Was: Production jobs accepted for a tool with no recorded review |
| RRB-026 | production | W5-F12 | info | partly fixed (real text, speech, transcription and image generation; video and audio generation follow) | this branch | No speech, image, video, audio or text production backend exists |
| RRB-027 | metadata | W5-F13 | medium | fixed (checked 2026-12-26) | earlier | Keys match in any case, and values that look like a local path are removed (`metadata_hygiene.rs`). Was: Sanitiser matches exact keys; author, URL and a Windows user path survive |
| RRB-028 | docs honesty | W5-F14 | high | open | none | Shared capability receipts and the constant 100% checklist are not evidence; 15,000 of 16,860 entries are template-generated |
| RRB-029 | qa gate | W5-F15 | medium | fixed (checked 2026-12-26) | earlier | The request's `passed_threshold` counts only when the scores support it (`qa_eval_gate.rs`). Was: `UNX-QA-10` gate trusts `passed_threshold` from the request |

Source: W6 results page `docs/qa/real-run/w6-desktop.md` (PR #254; runs of 2026-11-28 `132540Z`, base `4b6ffa4`). W6 ids in brackets.

| Id | Area | Found by | Severity | Status | Fixing PR | Note |
|---|---|---|---|---|---|---|
| RRB-030 | safeguard-friction | W6 F1 | medium | fixed | #254 | First-run wizard: model download with default Offline Mode on was a dead end; now explains where to switch it off. Offline Mode not bypassed |
| RRB-031 | safeguard-friction | W6 F2 | high | fixed | #254 | Chat over about 250 exchanges or 2 MiB failed on every send; UI now fits history inside the shell caps (caps unchanged) |
| RRB-032 | safeguard-friction | W6 F3 | medium | fixed | #254 | Expired approval dialog stayed on screen on Linux |
| RRB-033 | accessibility | W6 F4 | low | fixed | #254 | Help arrow keys onto Guides jumped focus into the article |
| RRB-034 | docs vs code | W6 open observation | medium | fixed (checked 2026-12-26) | earlier | The Rust shell refuses downloads while Offline Mode is on (`offline_state` in its bridge). Was: `SECURITY-LOG.md` (2026-11-26, DR-28) says shells refuse `models.pull`/`catalog.search` in Offline Mode; in `claude-rust` only the demo bridge does, the real pull is gated by the approval dialog and privacy switch. Owner decision: change the shell or the wording |
| RRB-035 | desktop | W6 open observation | low | open | none | Ollama is looked up on `127.0.0.1` only; an instance bound to `[::1]` is not found |

Source: W4 results page `docs/qa/real-run/w4-middleware.md` (PR #255; runs of commit `3534a17`). W4 ids in brackets. W6 chat results (`w6-desktop-chat.md`, PR #254): the desktop window chatted with a real model, 31/31, no new bug.

| Id | Area | Found by | Severity | Status | Fixing PR | Note |
|---|---|---|---|---|---|---|
| RRB-036 | proxy | W4-01, W4-02 | medium | fixed (checked 2026-12-26) | #249 | Through the proxy to a real SmolLM2: `/api/embed` 200 with 576 numbers, `/api/ps` 200. Was: Proxy `/api/embed` and `/api/ps` forward to runtime routes that do not exist; embeddings through the proxy fail (502) |
| RRB-037 | proxy | W4-03 | low | fixed 2026-12-26 | this change | An unknown field is refused with 422 and changes nothing. Was: `POST /nexus/offline` accepts unknown fields; docs say exactly two |
| RRB-038 | proxy | W4-04 | high | fixed | #255 | Fixed 30 s upstream timeout cut off CPU chats (502); now `NEXUS_UPSTREAM_TIMEOUT_SECS` |
| RRB-039 | proxy | W4-05 | medium | partly fixed | none | Measured 2026-12-26: a 4-word chat becomes 361 prompt tokens, 277 of them added by the proxy. A model with a context of 128 cannot hold that; since 2026-12-26 the answer is a 400 that names both numbers and what to do. Was: Proxy packs about 560 tokens around a 2-token message: 14x slower on CPU, and a context-128 model cannot be used through it |
| RRB-040 | tooling | W4-06 | medium | fixed | #255 | `conformance-suite.py` crashed and reported "blocked" for any model; `--model` runs real checks |
| RRB-041 | docs honesty | W4-07 | info | open | none | `nexus-ir route` output is simulated, not evidence of routing |
| RRB-042 | tests | W4-08 | low | fixed | #255 | T2-F20-02 weak-crypto scan matched a comment |
| RRB-043 | docs | W4-09 | info | fixed | #250 | `test_master_roadmap_inventory` failed on main because the roadmap checklist was stale; regenerated in this PR, `pytest tests/test_master_roadmap_inventory.py` passes (8) |
| RRB-044 | coverage | W4-10 | info | open | none | Not covered: live Ollama, `live-model-validation.py`, session roots, long chats, IPv6 |
| RRB-045 | runtime | W4 benchmark | low | open | none | q4_0 decode (6.7 tok/s) is slower than q8_0 (14.2); a W1 matter |

Source: W1 results page `docs/qa/real-run/w1-runtime.md` (PR #256; runs of commits `9d2f42e`, `60f2cd9`, `7bf0152`). W1 ids in brackets.

| Id | Area | Found by | Severity | Status | Fixing PR | Note |
|---|---|---|---|---|---|---|
| RRB-046 | runtime | RRW1-01 | high | fixed | #256 | Qwen2.5 q/k/v biases dropped at compile and unsupported in the engine: garbage output. Since then `compile` refuses a source with layer tensors that it does not implement (`check_unmapped_layer_tensors`, checked 2026-12-26) |
| RRB-047 | runtime | RRW1-02 | high | fixed | #256 | Safetensors tokenizer ignored `added_tokens` and the pre-tokenizer |
| RRB-048 | runtime | RRW1-03 | high | fixed | #256 | BOS always prepended; new optional `add_bos` manifest field |
| RRB-049 | runtime | RRW1-04 | high | fixed | #256 | No ChatML renderer; model never stopped |
| RRB-050 | integrity | RRW1-05 | high | fixed | #256 | `.nexus` weights were not verified at load (flipped byte ran); verified by default, `NEXUS_VERIFY_WEIGHTS=0` skips |
| RRB-051 | runtime | RRW1-06 | medium | fixed | #256 | Runtime lacked `/api/embed` and `/api/ps` (closes the runtime half of RRB-036; re-check the proxy path) |
| RRB-052 | runtime | RRW1-07 | medium | fixed | #256 | Q4_0 matvec was scalar (about half the speed of Q8_0); AVX2 kernel added (6.9 to 10.2 tok/s) |
| RRB-053 | tool calls | RRW1-08 | low | fixed (checked 2026-12-26) | earlier | `arguments_match_schema` in `tool_calls.rs`. Was: Tool-call arguments are not validated against the declared schema |
| RRB-054 | runtime | RRW1-09 | medium | fixed (partly) | #267, #268, #275, supervisor PR, batched-forward, health-probe, prefix-sharing PRs | Wired into the served path with real-model tests: row-sharded matvec (`sharding`), paged KV cache and `paged` attention gather (`paged_kv` accounting through `batch`), continuous batching scheduler (`batch` + `paged_kv`, `NEXUS_BATCHING=1`), greedy prompt-lookup speculative decoding (`speculative`), the process supervisor (`supervisor` via `supervised_service`), and a batched multi-sequence weight pass used by prefill, speculation and the batching tick (x3 prefill and speculation, x1.4-1.9 concurrent on real models). Still not on the served path: `decode_loop` (rehearsal only), `paged_attention` f64 reference kernel, `tensor_shards` routed/buffered primitives and `shard_buffer`, model-based and stochastic speculation. See `docs/features/serving-runtime.md` |
| RRB-055 | qa | W1 not-run list | info | open | none | Not run: speculative equality, paged KV, batching, sharding, memory arbiter, GPU, vision/speech/realtime, real embedding model, sampler variants, fault injection, full 228-route sweep |

Source: W2 results page `docs/qa/real-run/w2-formats.md` (PR #252, merged; runs of commits `2b59392`, `f74ecca`, `44f63f3`). W2 ids in brackets.

| Id | Area | Found by | Severity | Status | Fixing PR | Note |
|---|---|---|---|---|---|---|
| RRB-056 | detection | W2-01 | medium | fixed | #252 | Tied-embedding decoders (SmolLM2, Qwen2.5-0.5B, Llama-3.2) got no task: fingerprint required `lm_head.weight` |
| RRB-057 | detection | W2-02 | low | fixed 2026-12-26 | this change | The encoding comes from the stored tensors when the file declares none; checked with four real files. Was: GGUF without `general.file_type` reports encoding `unknown` although tensors show F32 |
| RRB-058 | parser | W2-03 | high | fixed | #252 | `parse_json_no_dup_top` panicked on a `""` key and refused `{"a":"x","b":"x"}` as duplicate |
| RRB-059 | convert | W2-04 | high | fixed | #252 | `compile-nxm` (`UNX-CON-13`) wrote a `.nxm` the runtime could not load, while the row said Met; now carries a runnable `.nexus` segment |
| RRB-060 | convert | W2-05, 05b | medium | fixed | #252 | Safetensors without `config.json` compiled with a guessed head count; composite unpack dropped config JSON files |
| RRB-061 | convert | W2-06 | high | fixed | #252 | A real BitNet GGUF compiled and ran as plain llama, producing fluent garbage; now refused with a named reason |
| RRB-062 | security | W2-07 | low | fixed | #252 | Errors carried absolute file paths (CWE-200) |
| RRB-063 | integrity | W2-08, 09 | medium | fixed | #252, #256 | `.nexus` payload digest recorded and checked at open by W2 and verified at load by W1 (`RRB-050`); trailing bytes refused. Re-run driver case R6-flip-weights after both merge |
| RRB-064 | sandbox | W2-10 | high | fixed | #252 | An idle or stderr-flooding converter hung the runtime forever; wall-clock limit and draining reader added |
| RRB-065 | qa | W2 not-covered list | info | open | none | Not run on real files: Ollama store, ComfyUI/A1111/Optuna stores, DDUF, ONNX, zip/tar; safetensors to GGUF to safetensors (no GGUF writer); GGUF to `.nxm` to GGUF and v2 to v2.1 (no command); perplexity; real pickle conversion |

| RRB-066 | production | W8 review of #274 | medium | open | none | External production tools (mergekit, pinned llama.cpp step with imatrix and projectors, TRL/PEFT LLM fine-tuning, connector training `UNX-RUN-34`) are not run; native jobs run on a runtime thread, not under the supervisor, which the server does not call (`RRB-054`) |
| RRB-067 | evidence | W8 | info | open | none | W7 reports the Windows workspace at `ec529be` (1017 passed, real tests pass, RAM correct); no PC run for it is in `HistoryTest/` on main yet, so it is a reported figure until archived |
| RRB-068 | runtime | W8 review of #267, #268, #275, #280 | medium | partly fixed | #267, #268, #275, #280 | Closes the main part of `RRB-054`: sharded matvec (identical token ids, 4.4 to 11.7 tok/s on 4 threads), paged KV, continuous batching (8 concurrent chats equal serial replies, preemption seen, oversized prompt refused), greedy prompt-lookup speculative decoding and the supervisor routes are on the served path with real-model runs. Still open: draft-model speculation, tensor shards and the memory arbiter under `ulimit` have no real run; the supervisor's health probe, orphan sweep and isolation profile are not wired (`UNX-RUN-02` stays Partial) |
| RRB-069 | safeguard | W8 review of #266, #269, #282 | medium | partly fixed (2026-11-29: the streamed, `/api/chat` and `/api/generate` gaps are closed; the rest stay accepted risks) | #286, #291, #296, claude/project-thread-3bcjl8 | Residual gaps of the content safeguards: streamed chat output is gated on the prompt only; `/api/chat` and `/api/generate` are not behind the gate; the child-safety layer on text is a lexical baseline plus a classifier with no child category (conjunction with a minor term), and on images a conjunction with the prompt, so it is not a guarantee; the provenance mark is unsigned metadata and a re-encode strips it; video and audio generation are not built; speech output is checked by its text only. Documented in `docs/features/real-media-production.md` section 6. **Update 2026-11-29:** streamed chat output is gated in windows (`media_stream_gate.rs`) and `/api/chat` and `/api/generate` pass the prompt and output gates (W5-F6); a dedicated minor-in-sexual-context detector was added beside the baseline (#286, still a screen, not a trained child-safety model); the provenance mark is signed with Ed25519 (#291; a re-encode still strips it, and it is not C2PA); text-to-music (#296) and voice cloning (consent-gated, locked child-safety rule on the text) were built; video generation is not built (not feasible on CPU). Accepted risks that remain: speech and cloned-voice output are checked by their text only (no audio classifier, no audio age check of a reference voice), a re-encode strips the mark, the child-safety layer is not a guarantee. |
| RRB-070 | scripts | script sweep (all of `scripts/`) | medium | fixed (mirror checks removed) | this branch | 57 verify scripts needed mirror files that were never committed (hard-coded `/home/user/patches/`). The check now SKIPs visibly; the mirrors still need to be written or recovered. Also fixed: `--help` handled as an argument in `docs-tests.py`, `master-roadmap-check.py`, `setup-dev.sh`; `release-check.sh --tiers 1`; `generate-registry.mjs --bogus` wrote files; `conformance-suite.py` traceback |
| RRB-071 | build hygiene | `validate-all.py` run (gates 13 and 14) | medium | fixed (fmt #298, clippy this branch; the `#[allow]`s tagged RRB-071 are accepted style lints) | #298 and the clippy PR | `cargo fmt --check` reports differences in many crates (nexus-airlock, nexus-detect and others) and `cargo clippy` stops with 21 errors in `nexus-detect` (10 `useless format!`, 7 `no effect` operations, others). The runner is correct to report them; the code needs a format and lint pass. `validate-all.py` was stopped after gate 15 began (cargo release build), so the later gates were not run |

RRB-070 resolution: the 57 "Python mirror" checks are removed from the verify scripts. The mirrors were never committed, were a second hand-written copy of logic that the Rust unit tests already pin, and could not be recreated honestly without the original. Source-text, unit-test and docs-row checks in each script remain. Side effect found on the way: `cargo fmt` and import sorting changed two source strings that `verify-det15` and `verify-sec18` search for; both now match whitespace-insensitively.
